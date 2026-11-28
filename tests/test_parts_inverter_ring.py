"""Focused integration tests for parts_inverter, FENCE_PATTERN, CRC32/WAL parity, and SharedMemoryRing."""

from __future__ import annotations

import contextlib
import inspect
import io
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
import uuid
import zlib

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import parts_inverter
from triad_prefetch_medium import (
    FRAME_FMT,
    FRAME_SIZE,
    FRAME_STRUCT,
    Chamber,
    RecursivePrefetchMedium,
    SharedMemoryRing,
)


def _make_high_bit_prompt() -> str:
    """Builds a multi-section prompt whose unsigned CRC32 has its MSB set (>= 0x80000000)."""
    base = (
        "# Role System Architect\n"
        "Enforce deterministic Windows 11 shared-memory boundaries and WAL persistence.\n\n"
        "## Constraint Guardrails\n"
        "Never promote unverified fragments while the Arbiter gate is latched in LOCKED state.\n\n"
        "## Output Schema\n"
        "Return JSON summary rows with slot_type, hit_count, and golden_flag counters."
    )
    nonce = 0
    while True:
        candidate = f"{base}\n<!-- seq:{nonce} -->"
        crc = zlib.crc32(candidate.encode("utf-8")) & 0xFFFFFFFF
        if crc >= 0x80000000:
            return candidate
        nonce += 1


def _write_bucket_record(bucket_file: Path, prompt: str, intensity: int = 10) -> int:
    bucket_file.parent.mkdir(parents=True, exist_ok=True)
    crc = zlib.crc32(prompt.encode("utf-8")) & 0xFFFFFFFF
    record = {
        "intensity": intensity,
        "crc32": crc,
        "compiled_prompt": prompt,
    }
    with bucket_file.open("a", encoding="utf-8") as bf:
        bf.write(json.dumps(record) + "\n")
    return crc


class PartsInverterRingTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.buckets_dir = self.tmp_path / "buckets"
        self.db_path = self.tmp_path / "parts_ledger.db"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_frame_struct_invariant(self) -> None:
        """Locks the 32-byte TCIP wire format invariant."""
        self.assertEqual(FRAME_FMT, "<" + "I Bb4s Bb4s Bb4s 6s I")
        self.assertEqual(FRAME_STRUCT.format, FRAME_FMT)
        self.assertEqual(FRAME_SIZE, 32)
        self.assertEqual(FRAME_STRUCT.size, 32)

    def test_unsigned_crc32_indexing_and_malformed_rejection(self) -> None:
        """Verifies unsigned int CRC32 indexing and rejection of signed/hex/corrupt/boolean CRCs."""
        bucket_file = self.buckets_dir / "prompts_rig.jsonl"
        high_crc_prompt = _make_high_bit_prompt()
        expected_crc = _write_bucket_record(bucket_file, high_crc_prompt, intensity=10)
        self.assertGreaterEqual(expected_crc, 0x80000000)

        signed_neg = expected_crc - 0x100000000
        bad_records: list[dict[str, object]] = [
            {
                "compiled_prompt": "# Role Bad Signed\nThis line uses a negative signed CRC32 integer value.",
                "intensity": 9,
                "crc32": signed_neg,
            },
            {
                "compiled_prompt": "# Role Bad Hex\nThis line uses a hex string CRC32 instead of unsigned int.",
                "intensity": 9,
                "crc32": hex(expected_crc),
            },
            {
                "compiled_prompt": "# Role Bad Bool\nThis line uses a boolean CRC32 instead of unsigned int.",
                "intensity": 9,
                "crc32": True,
            },
            {
                "compiled_prompt": "# Role Bad Corrupt\nThis line has a mismatched unsigned CRC32 checksum.",
                "intensity": 9,
                "crc32": expected_crc ^ 0xFF,
            },
        ]
        with bucket_file.open("a", encoding="utf-8") as bf:
            for rec in bad_records:
                bf.write(json.dumps(rec) + "\n")

        conn = parts_inverter.init_ledger(self.db_path)
        try:
            indexed = parts_inverter.index_bucket_file(bucket_file, conn)
            self.assertEqual(indexed, 3)
            fragments = [
                str(r[0]) for r in conn.execute("SELECT raw_fragment FROM parts_inversion").fetchall()
            ]
            joined = "\n".join(fragments)
            self.assertNotIn("Bad Signed", joined)
            self.assertNotIn("Bad Hex", joined)
            self.assertNotIn("Bad Bool", joined)
            self.assertNotIn("Bad Corrupt", joined)
        finally:
            conn.close()

    def test_ring_graceful_hold_when_host_not_running(self) -> None:
        """Verifies --ring logs [HOLD] and completes local sweep when SharedMemoryRing is absent."""
        bucket_file = self.buckets_dir / "prompts_rig.jsonl"
        prompt = _make_high_bit_prompt()
        for _ in range(3):
            _write_bucket_record(bucket_file, prompt, intensity=10)

        missing_ring = f"tcip_missing_{uuid.uuid4().hex[:12]}"
        stderr_buf = io.StringIO()
        stdout_buf = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf), contextlib.redirect_stdout(stdout_buf):
            rc = parts_inverter.main(
                ["--buckets", str(self.buckets_dir), "--db", str(self.db_path), "--ring", missing_ring]
            )

        self.assertEqual(rc, 0)
        self.assertIn("[HOLD]", stderr_buf.getvalue())
        self.assertIn("Promoted 3 golden parts", stdout_buf.getvalue())

    def test_arbiter_locked_blocks_golden_promotion_until_unlatched(self) -> None:
        """Verifies ARBITER == LOCKED skips promote_golden_parts() and unlatching allows promotion."""
        bucket_file = self.buckets_dir / "prompts_rig.jsonl"
        prompt = _make_high_bit_prompt()
        for _ in range(3):
            _write_bucket_record(bucket_file, prompt, intensity=9)

        ring_name = f"tcip_gate_{uuid.uuid4().hex[:12]}"
        medium = RecursivePrefetchMedium(invariant_seed="TEST-GATE")
        host_ring = SharedMemoryRing(name=ring_name, capacity=64, create=True)
        try:
            medium.pulse(Chamber.ARBITER, "fault:test_lock", 90, "mid_fault_hold")
            host_ring.publish(medium)

            stderr_locked = io.StringIO()
            stdout_locked = io.StringIO()
            with contextlib.redirect_stderr(stderr_locked), contextlib.redirect_stdout(stdout_locked):
                rc1 = parts_inverter.main(
                    ["--buckets", str(self.buckets_dir), "--db", str(self.db_path), "--ring", ring_name]
                )

            self.assertEqual(rc1, 0)
            self.assertIn("[HOLD] ARBITER is LOCKED", stderr_locked.getvalue())
            self.assertIn("Promoted 0 golden parts", stdout_locked.getvalue())

            stats_out = io.StringIO()
            with contextlib.redirect_stdout(stats_out):
                self.assertEqual(parts_inverter.main(["--db", str(self.db_path), "--stats"]), 0)

            conn = sqlite3.connect(f"{self.db_path.resolve().as_uri()}?mode=ro", uri=True, timeout=15.0)
            try:
                golden_total = conn.execute("SELECT SUM(golden_flag) FROM parts_inversion").fetchone()[0]
                self.assertEqual(golden_total, 0)
            finally:
                conn.close()

            medium.pulse(Chamber.ARBITER, "recover:clear", 10, "ceiling_ok")
            host_ring.publish(medium)

            stdout_unlocked = io.StringIO()
            with contextlib.redirect_stdout(stdout_unlocked):
                rc2 = parts_inverter.main(
                    ["--buckets", str(self.buckets_dir), "--db", str(self.db_path), "--ring", ring_name]
                )
            self.assertEqual(rc2, 0)
            self.assertIn("Promoted 3 golden parts", stdout_unlocked.getvalue())

            assemble_out = io.StringIO()
            with contextlib.redirect_stdout(assemble_out):
                self.assertEqual(parts_inverter.main(["--db", str(self.db_path), "--assemble"]), 0)
            self.assertIn("# Role System Architect", assemble_out.getvalue())
        finally:
            host_ring.close(unlink=True)

    def test_sqlite_wal_and_timeout_parity(self) -> None:
        """Confirms parts_inverter.init_ledger enforces WAL + synchronous=NORMAL + 15.0s timeout."""
        src = inspect.getsource(parts_inverter.init_ledger)
        self.assertIn("timeout=15.0", src)
        conn = parts_inverter.init_ledger(self.db_path)
        try:
            journal_mode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
            synchronous = int(conn.execute("PRAGMA synchronous;").fetchone()[0])
            self.assertEqual(journal_mode, "wal")
            self.assertEqual(synchronous, 1)
        finally:
            conn.close()

    def test_disassemble_prompt_backtick_and_triple_single_quote_fences(self) -> None:
        """Verifies both ``` and ''' fenced blocks detach cleanly and classify as CODE_OR_PAYLOAD."""
        prompt = (
            "<role>\n"
            "You are the Bare-Metal Systems Engineer enforcing deterministic WAL parity.\n"
            "</role>\n\n"
            "# Constraint Guards\n"
            "Never promote unverified fragments while Arbiter is latched in LOCKED state.\n\n"
            "'''python\n"
            "# Internal strict schema helper inside triple-single-quote fence\n"
            "def verify_frame_crc(frame: bytes) -> bool:\n"
            "    return len(frame) == 32\n"
            "'''\n\n"
            "```json\n"
            '{"frame_bytes": 32, "wal_status": "NORMAL", "strict": true}\n'
            "```\n\n"
            "# Output Schema\n"
            "Return compact JSON diagnostics containing wal_status and ring_health fields."
        )

        parts = parts_inverter.disassemble_prompt(prompt)
        slots = [slot for _, slot, _ in parts]
        fragments = [frag for _, _, frag in parts]

        self.assertEqual(
            slots,
            [
                "ROLE_FRAME",
                "CONSTRAINT_GUARD",
                "CODE_OR_PAYLOAD",
                "CODE_OR_PAYLOAD",
                "OUTPUT_SCHEMA",
            ],
        )
        self.assertNotIn("'''python", fragments[1])
        self.assertTrue(fragments[2].startswith("'''python") and fragments[2].endswith("'''"))
        self.assertTrue(fragments[3].startswith("```json") and fragments[3].endswith("```"))

        nested_crlf = (
            "# Constraint Rule\r\n"
            "Strict delimiter isolation across mixed fenced blocks.\r\n\r\n"
            "```python\r\n"
            "def documented() -> str:\r\n"
            "'''\r\n"
            "Column-zero docstring inside backtick fence.\r\n"
            "'''\r\n"
            "    return 'ok'\r\n"
            "```\r\n\r\n"
            "'''markdown\r\n"
            "```sql\r\n"
            "SELECT 1;\r\n"
            "```\r\n"
            "'''\r\n"
        )
        nested_parts = parts_inverter.disassemble_prompt(nested_crlf)
        self.assertEqual(
            [slot for _, slot, _ in nested_parts],
            ["CONSTRAINT_GUARD", "CODE_OR_PAYLOAD", "CODE_OR_PAYLOAD"],
        )
        self.assertIn("Column-zero docstring", nested_parts[1][2])
        self.assertIn("SELECT 1;", nested_parts[2][2])

    def test_shared_memory_ring_try_finally_cleanup_prevents_orphan_handles(self) -> None:
        """Verifies SharedMemoryRing(create=True) wrapped in try/finally releases Windows mapping cleanly."""
        ring_name = f"tcip_cleanup_{uuid.uuid4().hex[:12]}"

        def simulated_crashing_host() -> None:
            ring: SharedMemoryRing | None = None
            try:
                ring = SharedMemoryRing(name=ring_name, capacity=64, create=True)
                raise RuntimeError("simulated host crash")
            finally:
                if ring is not None:
                    ring.close(unlink=True)

        with self.assertRaises(RuntimeError):
            simulated_crashing_host()

        with self.assertRaises(FileNotFoundError):
            SharedMemoryRing(name=ring_name, capacity=64, create=False)

        restarted = SharedMemoryRing(name=ring_name, capacity=64, create=True)
        try:
            self.assertIsNone(restarted.read_latest())
        finally:
            restarted.close(unlink=True)

    def test_shared_memory_ring_default_read_only_compatibility(self) -> None:
        """Verifies create=True sets read_only=False and create=False sets read_only=True blocking publish()."""
        ring_name = f"tcip_ro_{uuid.uuid4().hex[:12]}"
        medium = RecursivePrefetchMedium(invariant_seed="TEST-RO")
        medium.pulse(Chamber.ARCHITECT, "probe:read_only_guard", 25, "verify_default_ro")

        writer = SharedMemoryRing(name=ring_name, capacity=16, create=True)
        reader: SharedMemoryRing | None = None
        try:
            self.assertIs(writer.read_only, False)
            reader = SharedMemoryRing(name=ring_name, capacity=16, create=False)
            self.assertIs(reader.read_only, True)

            with self.assertRaises(PermissionError):
                reader.publish(medium)

            self.assertEqual(writer.write_idx, 0)
            self.assertIsNone(reader.read_latest())

            slot = writer.publish(medium)
            self.assertEqual(slot, 0)
            self.assertEqual(writer.write_idx, 1)
            latest = reader.read_latest()
            assert latest is not None
            self.assertEqual(latest["cycle"], 1)
        finally:
            if reader is not None:
                reader.close(unlink=False)
            writer.close(unlink=True)

    def test_shared_memory_ring_capacity_mismatch_cleanup(self) -> None:
        """Verifies opening a smaller segment with larger capacity raises ValueError with _closed=True and zero leaked handles."""
        ring_name = f"tcip_cap_{uuid.uuid4().hex[:12]}"
        small_ring = SharedMemoryRing(name=ring_name, capacity=16, create=True)
        try:
            ring = SharedMemoryRing.__new__(SharedMemoryRing)
            with self.assertRaises(ValueError):
                ring.__init__(name=ring_name, capacity=256, create=False)
            self.assertIs(ring._closed, True)  # pyright: ignore[reportPrivateUsage]
            self.assertIsNone(ring.shm.buf)

            with self.assertRaises(ValueError):
                SharedMemoryRing(name=ring_name, capacity=256, create=False)
        finally:
            small_ring.close(unlink=True)

        with self.assertRaises(FileNotFoundError):
            SharedMemoryRing(name=ring_name, capacity=16, create=False)

    def test_shared_memory_ring_hud_held_restart_persistence(self) -> None:
        """Verifies HUD-held segment survives writer restart via create=False, read_only=False without resetting write_idx."""
        ring_name = f"tcip_hud_{uuid.uuid4().hex[:12]}"
        gui_medium_1 = RecursivePrefetchMedium(invariant_seed="GUI-SESSION-1")

        writer1: SharedMemoryRing | None = SharedMemoryRing(
            name=ring_name, capacity=64, create=True
        )
        hud_reader: SharedMemoryRing | None = None
        writer2: SharedMemoryRing | None = None
        try:
            for step in range(3):
                gui_medium_1.pulse(Chamber.ARCHITECT, f"compile:{step}", 40, "hud_live")
                writer1.publish(gui_medium_1)
            self.assertEqual(writer1.write_idx, 3)

            hud_reader = SharedMemoryRing(name=ring_name, capacity=64, create=False)
            self.assertIs(hud_reader.read_only, True)
            hud_before = hud_reader.read_latest()
            assert hud_before is not None
            self.assertEqual(hud_before["cycle"], 3)

            writer1.close(unlink=True)
            writer1 = None

            with self.assertRaises(FileExistsError):
                SharedMemoryRing(name=ring_name, capacity=64, create=True)

            writer2 = SharedMemoryRing(
                name=ring_name, capacity=64, create=False, read_only=False
            )
            self.assertIs(writer2.read_only, False)
            self.assertEqual(writer2.write_idx, 3)

            gui_medium_2 = RecursivePrefetchMedium(invariant_seed="GUI-SESSION-2")
            gui_medium_2.pulse(Chamber.ARBITER, "reattach:engine_gui_ready", 15, "ceiling_9_armed")
            slot = writer2.publish(gui_medium_2)
            self.assertEqual(slot, 3)
            self.assertEqual(writer2.write_idx, 4)

            expected_zp = gui_medium_2.zero_point_hash
            latest_from_writer = writer2.read_latest()
            latest_from_hud = hud_reader.read_latest()
            assert latest_from_writer is not None
            assert latest_from_hud is not None
            self.assertEqual(latest_from_writer, latest_from_hud)
            self.assertEqual(latest_from_hud["cycle"], 1)
            self.assertEqual(latest_from_hud["zero_point_hash"], expected_zp)
        finally:
            if writer1 is not None:
                writer1.close(unlink=True)
            if writer2 is not None:
                writer2.close(unlink=False)
            if hud_reader is not None:
                hud_reader.close(unlink=False)

        with self.assertRaises(FileNotFoundError):
            SharedMemoryRing(name=ring_name, capacity=64, create=False)


if __name__ == "__main__":
    unittest.main()
