"""
Tri-Cameral Recursive Prefetch Medium (TCIP-RPM v1.1)
Zero-dependency Python 3.12+ standard-library implementation.
- Exact integer reflection (333,000 x 3 + 1,000 medium -> 333 x 3 + 1 zero-point)
- Exact 32-byte half-cache-line binary wire format with CRC32 verification
- Unlatching state transitions & CAS-safe zero_point_hash
- Built-in multiprocessing.shared_memory ring buffer for local IPC
"""

from __future__ import annotations
from dataclasses import dataclass, field
from enum import IntEnum
import hashlib
import json
from multiprocessing import shared_memory
import struct
import time
import zlib


# Exact integer allocation constants (1,000,000 micro-units = 100.0000%)
TOTAL_BUDGET = 1_000_000
PRIMARY_SLICE = 333_000      # 33.3000% per chamber (999,000 total)
MEDIUM_BAND = 1_000          # 0.1000% conductive tether/medium
MEDIUM_SLICE = 333           # 33.3% of the 0.1% medium per chamber (999 total)
ZERO_POINT_INVARIANT = 1     # 0.0001% indivisible anchor

# Exact 32-byte wire layout (split "<" endian prefix so markdown/HTML tokenizers never strip it):
# cycle(I:4) + 3 * [state(B:1), grad(b:1), raw_sig(4s:4)] (18) + raw_zp(6s:6) + crc32(I:4) = 32 bytes
FRAME_FMT = "<" + "I Bb4s Bb4s Bb4s 6s I"
HEADER_FMT = "<" + "I Bb4s Bb4s Bb4s 6s"
CRC_FMT = "<" + "I"
RING_IDX_FMT = "<" + "Q"

FRAME_STRUCT = struct.Struct(FRAME_FMT)
HEADER_STRUCT = struct.Struct(HEADER_FMT)
CRC_STRUCT = struct.Struct(CRC_FMT)
RING_IDX_STRUCT = struct.Struct(RING_IDX_FMT)
FRAME_SIZE = FRAME_STRUCT.size  # 32 bytes


class Chamber(IntEnum):
    ARCHITECT = 0     # Structure, synthesis, forward trajectory
    SHADOWSMITH = 1   # 180-degree inversion, stress-test, failure modes
    ARBITER = 2       # Hard boundaries, ceiling enforcement (e.g., 10->9 cap)


class SignalState(IntEnum):
    IDLE = 0
    ACTIVE = 1
    PREFETCHING = 2
    YIELDING = 3
    LOCKED = 4


@dataclass(slots=True)
class MediumSlice:
    """One 333-unit recursive slice of the 1,000-unit conductive medium."""
    chamber: Chamber
    allocation: int = MEDIUM_SLICE
    state: SignalState = SignalState.IDLE
    raw_sig: bytes = b"\x00\x00\x00\x00"
    gradient: int = 0          # -100 to +100 rate of change / pressure
    prefetch_hint: str = ""    # Next-cycle rulebook, test vector, or gate ID
    timestamp_ns: int = field(default_factory=time.perf_counter_ns)

    @property
    def vector_hash(self) -> str:
        return self.raw_sig.hex()

    def update(self, state: SignalState, payload_sig: str, gradient: int, hint: str) -> int:
        self.state = state
        self.raw_sig = hashlib.blake2b(payload_sig.encode("utf-8"), digest_size=4).digest()
        self.gradient = max(-100, min(100, gradient))
        self.prefetch_hint = hint
        self.timestamp_ns = time.perf_counter_ns()
        return self.gradient


@dataclass
class RecursivePrefetchMedium:
    """
    Shared conductive medium connecting Architect, Shadowsmith, and Arbiter.
    Supports bidirectional integer reflection and 32-byte binary frame packing.
    """
    cycle: int = 0
    invariant_seed: str = "TCIP-ZERO-POINT"
    slices: dict[Chamber, MediumSlice] = field(default_factory=lambda: {
        Chamber.ARCHITECT: MediumSlice(Chamber.ARCHITECT),
        Chamber.SHADOWSMITH: MediumSlice(Chamber.SHADOWSMITH),
        Chamber.ARBITER: MediumSlice(Chamber.ARBITER),
    })

    def __post_init__(self) -> None:
        total = (PRIMARY_SLICE * 3) + sum(s.allocation for s in self.slices.values()) + ZERO_POINT_INVARIANT
        if total != TOTAL_BUDGET:
            raise ValueError(f"Budget conservation fault: {total} != {TOTAL_BUDGET}")

    @property
    def raw_zero_point(self) -> bytes:
        """6-byte CAS-safe anchor hashing full chamber state, gradients, and hints."""
        composite = f"{self.invariant_seed}:{self.cycle}:" + ":".join(
            f"{c.name}:{self.slices[c].state.name}:{self.slices[c].vector_hash}:"
            f"{self.slices[c].gradient}:{self.slices[c].prefetch_hint}"
            for c in Chamber
        )
        return hashlib.blake2b(composite.encode("utf-8"), digest_size=6).digest()

    @property
    def zero_point_hash(self) -> str:
        return self.raw_zero_point.hex()

    def reflect_scale(self, depth: int = 0) -> dict[str, int]:
        """
        Bidirectional integer reflection generator:
        - depth =  0 -> base 1,000,000 micro-unit allocation
        - depth =  1 -> 1,000,000,000 macro-unit allocation
        - depth = -1 -> 1,000-unit medium micro-allocation (333 + 333 + 333 + 1)
        """
        if depth >= 0:
            factor = 1000 ** depth
            return {
                "total_units": TOTAL_BUDGET * factor,
                "architect_primary": PRIMARY_SLICE * factor,
                "shadowsmith_primary": PRIMARY_SLICE * factor,
                "arbiter_primary": PRIMARY_SLICE * factor,
                "medium_total": MEDIUM_BAND * factor,
                "medium_per_chamber": MEDIUM_SLICE * factor,
                "zero_point_anchor": ZERO_POINT_INVARIANT * factor,
            }

        divisor = 1000 ** abs(depth)
        if TOTAL_BUDGET % divisor != 0:
            raise ValueError(f"Depth {depth} exceeds integer divisibility of {TOTAL_BUDGET}")
        return {
            "total_units": TOTAL_BUDGET // divisor,
            "architect_primary": PRIMARY_SLICE // divisor,
            "shadowsmith_primary": PRIMARY_SLICE // divisor,
            "arbiter_primary": PRIMARY_SLICE // divisor,
            "medium_total": max(1, MEDIUM_BAND // divisor),
            "medium_per_chamber": MEDIUM_SLICE // divisor,
            "zero_point_anchor": max(1, ZERO_POINT_INVARIANT // divisor),
        }

    def pulse(self, source: Chamber, payload_sig: str, gradient: int, hint: str) -> dict[Chamber, str]:
        """
        Writes a clamped state delta into the source chamber's medium slice and
        updates state/prefetch directives across the remaining two chambers.
        """
        self.cycle += 1
        current = self.slices[source]
        initial_state = SignalState.YIELDING if gradient < -50 else SignalState.ACTIVE
        grad = current.update(initial_state, payload_sig, gradient, hint)

        directives: dict[Chamber, str] = {}
        arch = self.slices[Chamber.ARCHITECT]
        shad = self.slices[Chamber.SHADOWSMITH]
        arbi = self.slices[Chamber.ARBITER]

        if source == Chamber.ARCHITECT:
            if arbi.state == SignalState.LOCKED:
                # Respect active Arbiter lock until cleared
                arch.state = SignalState.YIELDING
                directives[Chamber.ARCHITECT] = f"HOLD_LOCKED: arbiter gate active ({arbi.prefetch_hint})"
            else:
                shad.state = SignalState.PREFETCHING
                shad.prefetch_hint = f"INVERT[{hint}]"
                directives[Chamber.SHADOWSMITH] = f"PREFETCH_INVERSION: {hint} (grad={grad:+d})"

                arbi.state = SignalState.PREFETCHING
                arbi.prefetch_hint = f"GATE[{hint}]"
                directives[Chamber.ARBITER] = f"STAGE_BOUNDARY: verify constraints for {hint}"

        elif source == Chamber.SHADOWSMITH:
            if grad >= 60:
                arch.state = SignalState.YIELDING
                arch.prefetch_hint = f"FIX[{hint}]"
                directives[Chamber.ARCHITECT] = f"YIELD_EXECUTION: flaw pressure {grad:+d} on {hint}"

                arbi.state = SignalState.LOCKED
                arbi.prefetch_hint = f"BLOCK[{hint}]"
                directives[Chamber.ARBITER] = f"ENFORCE_CAP: block commit until {hint} resolved"
            else:
                # Unlatch Architect and Arbiter when Shadowsmith pressure clears
                if arch.state == SignalState.YIELDING:
                    arch.state = SignalState.ACTIVE
                    arch.prefetch_hint = f"RESUME[{hint}]"
                if arbi.state == SignalState.LOCKED:
                    arbi.state = SignalState.PREFETCHING
                    arbi.prefetch_hint = f"REVERIFY[{hint}]"
                directives[Chamber.ARCHITECT] = f"CONTINUE_WITH_PATCH: {hint} (grad={grad:+d})"
                directives[Chamber.ARBITER] = f"MONITOR_DELTA: unlatched, verifying {hint}"

        elif source == Chamber.ARBITER:
            if grad >= 80:
                arbi.state = SignalState.LOCKED
                for target in (Chamber.ARCHITECT, Chamber.SHADOWSMITH):
                    self.slices[target].state = SignalState.YIELDING
                    self.slices[target].prefetch_hint = f"ROLLBACK[{hint}]"
                    directives[target] = f"ARBITER_DIRECTIVE: HALT_AND_ROLLBACK ({hint})"
            else:
                arbi.state = SignalState.ACTIVE
                for target in (Chamber.ARCHITECT, Chamber.SHADOWSMITH):
                    if self.slices[target].state == SignalState.YIELDING:
                        self.slices[target].state = SignalState.ACTIVE
                    directives[target] = f"ARBITER_DIRECTIVE: PROCEED_WITHIN_CEILING ({hint})"

        return directives

    def pack_binary(self) -> bytes:
        """
        Packs the entire medium state into an exact 32-byte half-cache-line frame:
        [cycle:4B][arch:6B][shad:6B][arbi:6B][zp_hash:6B][crc32:4B] = 32 bytes.
        """
        arch = self.slices[Chamber.ARCHITECT]
        shad = self.slices[Chamber.SHADOWSMITH]
        arbi = self.slices[Chamber.ARBITER]

        header_28 = HEADER_STRUCT.pack(
            self.cycle,
            int(arch.state), arch.gradient, arch.raw_sig,
            int(shad.state), shad.gradient, shad.raw_sig,
            int(arbi.state), arbi.gradient, arbi.raw_sig,
            self.raw_zero_point,
        )
        checksum = zlib.crc32(header_28) & 0xFFFFFFFF
        return header_28 + CRC_STRUCT.pack(checksum)

    @staticmethod
    def unpack_binary(frame: bytes) -> dict[str, object]:
        """Unpacks and CRC32-verifies a 32-byte medium frame."""
        if len(frame) != FRAME_SIZE:
            raise ValueError(f"Expected {FRAME_SIZE}-byte frame, got {len(frame)} bytes")
        expected_crc = zlib.crc32(frame[:28]) & 0xFFFFFFFF
        (
            cycle,
            arch_st, arch_gr, arch_sig,
            shad_st, shad_gr, shad_sig,
            arbi_st, arbi_gr, arbi_sig,
            raw_zp,
            actual_crc,
        ) = FRAME_STRUCT.unpack(frame)

        if actual_crc != expected_crc:
            raise ValueError(f"Frame CRC32 mismatch: {actual_crc:#010x} != {expected_crc:#010x}")

        return {
            "cycle": cycle,
            "zero_point_hash": raw_zp.hex(),
            "ARCHITECT": {"state": SignalState(arch_st).name, "gradient": arch_gr, "sig": arch_sig.hex()},
            "SHADOWSMITH": {"state": SignalState(shad_st).name, "gradient": shad_gr, "sig": shad_sig.hex()},
            "ARBITER": {"state": SignalState(arbi_st).name, "gradient": arbi_gr, "sig": arbi_sig.hex()},
        }

    def to_skill_header(self) -> str:
        """Renders the live medium as a compact 4-line CAS-anchored skill header."""
        lines = [f"[TCIP-MEDIUM | CYCLE:{self.cycle} | ZP:{self.zero_point_hash}]"]
        for c in Chamber:
            s = self.slices[c]
            lines.append(
                f"  {c.name:<11} ({s.allocation}/1000) | {s.state.name:<11} | "
                f"grad:{s.gradient:+4d} | sig:{s.vector_hash} | next:{s.prefetch_hint or 'NONE'}"
            )
        return "\n".join(lines)


class SharedMemoryRing:
    """
    Zero-dependency circular ring buffer over multiprocessing.shared_memory
    for publishing 32-byte TCIP medium frames across local processes.
    Layout: [write_idx: 8B uint64][slots: capacity * 32B]
    """
    HEADER_SIZE = 8

    def __init__(
        self,
        name: str,
        capacity: int = 64,
        create: bool = True,
        read_only: bool | None = None,
    ) -> None:
        self._closed: bool = True
        self._unlinked: bool = False
        if capacity <= 0:
            raise ValueError(f"Ring capacity must be positive, got {capacity}")
        self.capacity: int = capacity
        self.read_only: bool = (not create) if read_only is None else bool(read_only)
        total_bytes = self.HEADER_SIZE + (capacity * FRAME_SIZE)
        self.shm = shared_memory.SharedMemory(
            name=name,
            create=create,
            size=total_bytes if create else 0,
        )
        self._closed = False
        try:
            if self.shm.size < total_bytes:
                actual_size = self.shm.size
                raise ValueError(
                    f"SharedMemory segment '{name}' size ({actual_size}B) is smaller "
                    f"than required {total_bytes}B for capacity={capacity}"
                )
            if create and self.shm.buf is not None:
                RING_IDX_STRUCT.pack_into(self.shm.buf, 0, 0)
        except BaseException:
            self.close(unlink=create)
            raise

    @property
    def write_idx(self) -> int:
        if self._closed or self.shm.buf is None:
            raise RuntimeError("SharedMemory buffer is closed")
        return int(RING_IDX_STRUCT.unpack_from(self.shm.buf, 0)[0])

    def publish(self, medium: RecursivePrefetchMedium) -> int:
        if self._closed or self.shm.buf is None:
            raise RuntimeError("SharedMemory buffer is closed")
        if self.read_only:
            raise PermissionError("Cannot publish to a read-only SharedMemoryRing")
        idx = int(RING_IDX_STRUCT.unpack_from(self.shm.buf, 0)[0])
        slot_offset = self.HEADER_SIZE + ((idx % self.capacity) * FRAME_SIZE)
        self.shm.buf[slot_offset:slot_offset + FRAME_SIZE] = medium.pack_binary()
        RING_IDX_STRUCT.pack_into(self.shm.buf, 0, idx + 1)
        return idx

    def read_latest(self) -> dict[str, object] | None:
        if self._closed or self.shm.buf is None:
            raise RuntimeError("SharedMemory buffer is closed")
        idx = int(RING_IDX_STRUCT.unpack_from(self.shm.buf, 0)[0])
        if idx == 0:
            return None
        slot_offset = self.HEADER_SIZE + (((idx - 1) % self.capacity) * FRAME_SIZE)
        with self.shm.buf[slot_offset:slot_offset + FRAME_SIZE] as slot_view:
            raw_frame = slot_view.tobytes()
        return RecursivePrefetchMedium.unpack_binary(raw_frame)

    def close(self, unlink: bool = False) -> None:
        if not getattr(self, "_closed", False):
            self._closed = True
            if hasattr(self, "shm"):
                self.shm.close()
        if unlink and not getattr(self, "_unlinked", False):
            self._unlinked = True
            if hasattr(self, "shm"):
                try:
                    self.shm.unlink()
                except FileNotFoundError:
                    pass


if __name__ == "__main__":
    medium = RecursivePrefetchMedium(invariant_seed="CODEX-DIGITALIS-B-DRIVE")

    print("--- 1. Architect advances ---")
    print(json.dumps({k.name: v for k, v in medium.pulse(
        Chamber.ARCHITECT, "module:bucket_inverter_v2", 45, "sqlite_wal_concurrency"
    ).items()}, indent=2))

    print("\n--- 2. Shadowsmith spikes flaw pressure (latches YIELDING/LOCKED) ---")
    print(json.dumps({k.name: v for k, v in medium.pulse(
        Chamber.SHADOWSMITH, "fault:unbounded_queue_growth", 75, "enforce_level_9_ceiling"
    ).items()}, indent=2))
    print(medium.to_skill_header())

    print("\n--- 3. Shadowsmith verifies patch (unlatches medium) ---")
    print(json.dumps({k.name: v for k, v in medium.pulse(
        Chamber.SHADOWSMITH, "patch:bounded_ring_applied", 15, "enforce_level_9_ceiling"
    ).items()}, indent=2))
    print(medium.to_skill_header())

    print("\n--- 4. Bidirectional Integer Reflection (depth=-1 base 1,000 units) ---")
    print(json.dumps(medium.reflect_scale(depth=-1), indent=2))

    ring = SharedMemoryRing(name="tcip_medium_ring_test", capacity=16, create=True)
    try:
        slot = ring.publish(medium)
        decoded = ring.read_latest()
        print(f"\n--- 5. SharedMemoryRing Slot {slot} ({FRAME_SIZE}B verified) ---")
        print(json.dumps(decoded, indent=2))
    finally:
        ring.close(unlink=True)
