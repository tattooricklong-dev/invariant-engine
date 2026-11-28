"""parts_inverter.py

Idempotent Tinker Toy prompt-fragment inverter, SQLite WAL ledger,
and Rig/Tech golden skeleton assembler (Python 3.12 stdlib only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import sys
import time
import zlib
from pathlib import Path
from typing import cast

BASE_DIR = Path(__file__).resolve().parent
BUCKETS_DIR = BASE_DIR / "buckets"
LEDGER_DB = BASE_DIR / "parts_ledger.db"
PULSE_FILE = BASE_DIR / "telemetry" / "pulse.txt"

if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from triad_prefetch_medium import SharedMemoryRing

MAX_FILES_PER_SWEEP = 100
MAX_REFS_PER_PART = 25

# Match complete ``` or ''' fenced code blocks intact, or split on Markdown H1-H3 / XML tags
FENCE_PATTERN = re.compile(
    r"(?ms)^(?P<fence>`{3,}|'{3,})(?![`'])[^\n]*\n.*?^(?P=fence)[ \t]*\r?$"
)
HEADER_OR_XML_SPLIT = re.compile(r"(?m)(?=^#{1,3}\s+|^<[a-zA-Z_][\w-]*>)")

SLOT_ORDER = (
    "ROLE_FRAME",
    "DOMAIN_FRAGMENT",
    "CODE_OR_PAYLOAD",
    "CONSTRAINT_GUARD",
    "OUTPUT_SCHEMA",
)


def resolve_effective_intensity(dial_value: int) -> tuple[int, bool]:
    """Enforces the 90% Arbiter ceiling: UI 10 maps to effective level 9 + burst flag."""
    clamped = max(1, min(10, int(dial_value)))
    burst_shutter = clamped == 10
    effective = 9 if burst_shutter else clamped
    return effective, burst_shutter


def init_ledger(db_path: Path = LEDGER_DB) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=15.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS parts_inversion (
            part_hash TEXT PRIMARY KEY,
            slot_type TEXT NOT NULL,
            hit_count INTEGER NOT NULL DEFAULT 1,
            peak_dial INTEGER NOT NULL,
            peak_effective INTEGER NOT NULL,
            golden_flag INTEGER NOT NULL DEFAULT 0,
            raw_fragment TEXT NOT NULL,
            origin_refs TEXT NOT NULL,
            updated_utc REAL NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS bucket_offsets (
            bucket_name TEXT PRIMARY KEY,
            last_offset INTEGER NOT NULL,
            updated_utc REAL NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def classify_fragment(fragment: str) -> str:
    """Assigns a Tinker Toy slot type based on structural markers."""
    stripped = fragment.lstrip()
    if stripped.startswith(("```", "'''")):
        return "CODE_OR_PAYLOAD"
    head = stripped[:64].lower()
    if any(k in head for k in ("constraint", "rule", "guard", "never", "strict")):
        return "CONSTRAINT_GUARD"
    if any(k in head for k in ("schema", "json", "format", "output", "table")):
        return "OUTPUT_SCHEMA"
    if head.startswith("<") or head.startswith("# role") or "system" in head:
        return "ROLE_FRAME"
    if "```" in fragment or "'''" in fragment:
        return "CODE_OR_PAYLOAD"
    return "DOMAIN_FRAGMENT"


def disassemble_prompt(
    prompt_text: str, min_chunk_len: int = 24
) -> list[tuple[str, str, str]]:
    """Splits a compiled prompt into unique (part_hash, slot_type, raw_fragment) tuples.

    Preserves fenced ```...``` and '''...''' blocks intact before splitting headers and XML blocks.
    Deduplicates identical canonical chunks within the same prompt.
    """
    raw_chunks: list[str] = []
    cursor = 0
    for match in FENCE_PATTERN.finditer(prompt_text):
        prose_before = prompt_text[cursor : match.start()]
        if prose_before.strip():
            raw_chunks.extend(
                c.strip() for c in HEADER_OR_XML_SPLIT.split(prose_before) if c.strip()
            )
        raw_chunks.append(match.group(0).strip())
        cursor = match.end()

    tail = prompt_text[cursor:]
    if tail.strip():
        raw_chunks.extend(
            c.strip() for c in HEADER_OR_XML_SPLIT.split(tail) if c.strip()
        )

    parts: list[tuple[str, str, str]] = []
    seen_hashes: set[str] = set()
    for chunk in raw_chunks:
        if len(chunk) < min_chunk_len:
            continue
        canonical = re.sub(r"\s+", " ", chunk.strip()).lower()
        digest = hashlib.blake2b(canonical.encode("utf-8"), digest_size=12).hexdigest()
        if digest in seen_hashes:
            continue
        seen_hashes.add(digest)
        slot = classify_fragment(chunk)
        parts.append((digest, slot, chunk))
    return parts


def index_bucket_file(bucket_path: Path, conn: sqlite3.Connection) -> int:
    """Reads new bytes from a .jsonl bucket using bucket_offsets and upserts into SQLite."""
    if not bucket_path.exists():
        return 0

    row = conn.execute(
        "SELECT last_offset FROM bucket_offsets WHERE bucket_name = ?",
        (bucket_path.name,),
    ).fetchone()
    start_offset = row[0] if row else 0
    file_size = bucket_path.stat().st_size
    if file_size < start_offset:
        start_offset = 0  # File truncated or rotated

    if start_offset == file_size:
        return 0

    indexed_parts = 0
    end_offset = start_offset
    with bucket_path.open("rb") as f:
        f.seek(start_offset)
        while True:
            offset = f.tell()
            raw_line = f.readline()
            if not raw_line:
                end_offset = offset
                break
            if not raw_line.endswith(b"\n"):
                # Partial line still being written; stop before it for idempotency
                end_offset = offset
                break

            line_stripped = raw_line.strip()
            if not line_stripped:
                continue

            try:
                record = json.loads(line_stripped.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue

            expected_crc = record.get("crc32")
            prompt_body = record.get("compiled_prompt") or record.get("compiled_output", "")
            if not isinstance(prompt_body, str) or not prompt_body:
                continue

            if expected_crc is not None:
                if isinstance(expected_crc, bool) or not isinstance(expected_crc, int):
                    continue
                actual_crc = zlib.crc32(prompt_body.encode("utf-8")) & 0xFFFFFFFF
                if actual_crc != expected_crc:
                    continue

            raw_intensity = record.get("intensity", record.get("level"))
            try:
                dial_val = int(5 if raw_intensity is None else raw_intensity)
            except (TypeError, ValueError):
                dial_val = 5
            eff_val, _ = resolve_effective_intensity(dial_val)
            ref_pointer = f"{bucket_path.name}:{offset}"

            for part_hash, slot_type, fragment in disassemble_prompt(prompt_body):
                existing = conn.execute(
                    "SELECT hit_count, peak_dial, peak_effective, origin_refs "
                    "FROM parts_inversion WHERE part_hash = ?",
                    (part_hash,),
                ).fetchone()

                if existing:
                    hits, p_dial, p_eff, refs_json = existing
                    refs = json.loads(refs_json)
                    if ref_pointer not in refs and len(refs) < MAX_REFS_PER_PART:
                        refs.append(ref_pointer)
                    conn.execute(
                        """
                        UPDATE parts_inversion
                        SET hit_count = ?, peak_dial = ?, peak_effective = ?,
                            origin_refs = ?, updated_utc = ?
                        WHERE part_hash = ?
                        """,
                        (
                            hits + 1,
                            max(p_dial, dial_val),
                            max(p_eff, eff_val),
                            json.dumps(refs),
                            time.time(),
                            part_hash,
                        ),
                    )
                else:
                    conn.execute(
                        """
                        INSERT INTO parts_inversion
                        (part_hash, slot_type, hit_count, peak_dial, peak_effective,
                         golden_flag, raw_fragment, origin_refs, updated_utc)
                        VALUES (?, ?, 1, ?, ?, 0, ?, ?, ?)
                        """,
                        (
                            part_hash,
                            slot_type,
                            dial_val,
                            eff_val,
                            fragment,
                            json.dumps([ref_pointer]),
                            time.time(),
                        ),
                    )
                indexed_parts += 1

    conn.execute(
        """
        INSERT INTO bucket_offsets (bucket_name, last_offset, updated_utc)
        VALUES (?, ?, ?)
        ON CONFLICT(bucket_name) DO UPDATE SET
            last_offset = excluded.last_offset,
            updated_utc = excluded.updated_utc
        """,
        (bucket_path.name, end_offset, time.time()),
    )
    conn.commit()
    return indexed_parts


def promote_golden_parts(
    conn: sqlite3.Connection, min_hits: int = 3, min_eff: int = 8
) -> int:
    """Marks high-frequency, high-intensity fragments as golden_flag = 1."""
    cur = conn.execute(
        """
        UPDATE parts_inversion
        SET golden_flag = 1
        WHERE golden_flag = 0 AND hit_count >= ? AND peak_effective >= ?
        """,
        (min_hits, min_eff),
    )
    conn.commit()
    return cur.rowcount


def inspect_slot_distribution(conn: sqlite3.Connection) -> list[tuple[str, int, int]]:
    """Returns (slot_type, count, golden_sum) grouped by slot_type."""
    return conn.execute(
        """
        SELECT slot_type, COUNT(*), COALESCE(SUM(golden_flag), 0)
        FROM parts_inversion
        GROUP BY slot_type
        ORDER BY COUNT(*) DESC
        """
    ).fetchall()


def assemble_golden_skeleton(
    conn: sqlite3.Connection, per_slot_limit: int = 3
) -> str:
    """Assembles top golden fragments in deterministic Rig/Tech slot order."""
    sections: list[str] = []
    for slot in SLOT_ORDER:
        rows = conn.execute(
            """
            SELECT raw_fragment FROM parts_inversion
            WHERE slot_type = ? AND golden_flag = 1
            ORDER BY hit_count DESC, peak_effective DESC, updated_utc DESC
            LIMIT ?
            """,
            (slot, per_slot_limit),
        ).fetchall()
        if rows:
            sections.append("\n\n".join(r[0] for r in rows))
    return "\n\n".join(sections)


def get_rig_tech_seed(db_path: Path = LEDGER_DB, per_slot_limit: int = 2) -> str:
    """Launcher hook for Rig/Tech mode: returns golden skeleton or empty string on fallback."""
    if not db_path.exists():
        return ""
    conn: sqlite3.Connection | None = None
    try:
        conn = init_ledger(db_path)
        return assemble_golden_skeleton(conn, per_slot_limit=per_slot_limit)
    except sqlite3.Error:
        return ""
    finally:
        if conn is not None:
            conn.close()


def record_fault_pulse(reason: str, pulse_path: Path = PULSE_FILE) -> None:
    """Reports inverter faults via telemetry/pulse.txt without writing to the shared ring."""
    try:
        pulse_path.parent.mkdir(parents=True, exist_ok=True)
        with pulse_path.open("a", encoding="utf-8") as pf:
            pf.write(f"FAULT: {time.time()} | SOURCE: parts_inverter | REASON: {reason}\n")
    except OSError:
        pass


def run_batch_inversion(
    buckets_dir: Path = BUCKETS_DIR,
    db_path: Path = LEDGER_DB,
    ring_name: str | None = None,
) -> int:
    """Bounded batch sweep with artificial mortality (max 100 files per sweep)."""
    if not buckets_dir.exists():
        print(f"[HOLD] Buckets directory not found: {buckets_dir}", file=sys.stderr)
        return 1

    ring: SharedMemoryRing | None = None
    if ring_name:
        try:
            ring = SharedMemoryRing(name=ring_name, create=False)
        except FileNotFoundError:
            print(
                f"[HOLD] SharedMemoryRing '{ring_name}' not active; continuing local sweep.",
                file=sys.stderr,
            )

    conn: sqlite3.Connection | None = None
    try:
        conn = init_ledger(db_path)
        total = 0
        for idx, bucket in enumerate(sorted(buckets_dir.glob("*.jsonl"))):
            if idx >= MAX_FILES_PER_SWEEP:
                break
            total += index_bucket_file(bucket, conn)

        skip_promotion = False
        if ring is not None:
            try:
                latest = ring.read_latest()
            except ValueError as exc:
                print(
                    f"[HOLD] Ring frame CRC fault ({exc}); skipping golden promotion.",
                    file=sys.stderr,
                )
                record_fault_pulse(f"ring_crc_fault: {exc}")
                skip_promotion = True
            else:
                if isinstance(latest, dict):
                    arbiter = latest.get("ARBITER")
                    if isinstance(arbiter, dict):
                        arbiter_map = cast(dict[str, object], arbiter)
                        if arbiter_map.get("state") == "LOCKED":
                            print(
                                "[HOLD] ARBITER is LOCKED; skipping golden promotion.",
                                file=sys.stderr,
                            )
                            skip_promotion = True

        promoted = 0 if skip_promotion else promote_golden_parts(conn)
        rows = inspect_slot_distribution(conn)
        print(f"[OK] Indexed {total} new fragments | Promoted {promoted} golden parts")
        print("slot_type | count | golden")
        print("---------------------+-------+-------")
        for slot_type, count, golden_sum in rows:
            print(f"{slot_type:<20} | {count:>5} | {golden_sum:>6}")
        return 0
    except (OSError, sqlite3.Error) as exc:
        record_fault_pulse(str(exc))
        print(f"[ERROR] Inversion sweep failed: {exc}", file=sys.stderr)
        return 1
    finally:
        if ring is not None:
            ring.close(unlink=False)
        if conn is not None:
            conn.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Tinker Toy Parts Inverter & WAL Ledger")
    parser.add_argument("--buckets", type=Path, default=BUCKETS_DIR)
    parser.add_argument("--db", type=Path, default=LEDGER_DB)
    parser.add_argument(
        "--ring",
        type=str,
        default=None,
        help="Optional SharedMemoryRing name to attach read-only (e.g. prompt_engine_tcip)",
    )
    parser.add_argument("--assemble", action="store_true", help="Print Rig/Tech golden skeleton")
    parser.add_argument("--stats", action="store_true", help="Print slot distribution only")
    args, _ = parser.parse_known_args(argv)

    if args.assemble:
        seed = get_rig_tech_seed(args.db)
        print(seed if seed else "[HOLD] No golden fragments promoted yet.")
        return 0

    if args.stats:
        if not args.db.exists():
            print(f"[HOLD] Ledger not found: {args.db}", file=sys.stderr)
            return 1
        conn = sqlite3.connect(f"{args.db.resolve().as_uri()}?mode=ro", uri=True, timeout=15.0)
        try:
            for slot_type, count, golden_sum in inspect_slot_distribution(conn):
                print(f"{slot_type:<20} | {count:>5} | {golden_sum:>6}")
            return 0
        except sqlite3.Error as exc:
            print(f"[ERROR] Stats read failed: {exc}", file=sys.stderr)
            return 1
        finally:
            conn.close()

    return run_batch_inversion(args.buckets, args.db, ring_name=args.ring)


if __name__ == "__main__":
    raise SystemExit(main())
