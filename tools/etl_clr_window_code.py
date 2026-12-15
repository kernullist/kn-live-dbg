"""Check self-reported code digests around a named arithmetic window in a saved ETL."""
from dataclasses import dataclass
import struct

from owned_module_benchmark import check


CODE_PAYLOAD = struct.Struct("<4s16sIIIIQQQIIIqqqQQQIIII32s")


@dataclass(frozen=True, slots=True)
class CodeRead:
    record: int
    tick: int
    serial: int
    pid: int
    tid: int
    phase: int
    method: int
    module: int
    start: int
    size: int
    flags: int
    instance: int
    received: int
    begin: int
    end: int
    allocation: int
    base: int
    region_size: int
    initial_protect: int
    state: int
    protect: int
    kind: int
    digest: bytes

    def mapping(self):
        return self.allocation, self.base, self.region_size, self.initial_protect, self.state, self.protect, self.kind

    def verify(self, life):
        w, m = life.window, life.load
        check((self.serial, self.pid, self.tid, self.method, self.module, self.start, self.size, self.flags, self.instance)
              == (w.serial, w.pid, w.tid, m.method, m.module, m.start, m.size, m.flags, m.instance)
              and not m.rejit and 0 < self.size <= 1024, "code read and runtime declaration differ")
        check(65536 <= self.allocation <= self.base <= self.start and
              self.start+self.size <= self.base+self.region_size <= 1 << 47 and
              (self.allocation | self.base | self.region_size) & 4095 == 0 and
              self.initial_protect in (1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80) and
              self.state == 0x1000 and self.protect in (0x20, 0x40, 0x80) and
              self.kind in (0x20000, 0x40000) and any(self.digest), "invalid code region or digest")
        check(m.tick < self.received < self.begin < self.end < self.tick, "code read clock conflict")
        if self.phase == 1:
            check(m.record < self.record < w.record and self.tick < w.begin, "late pre-window read")
        else:
            check(w.record < self.record < life.unload.record and w.tick < self.begin and
                  self.tick < life.unload.tick and self.received < w.begin, "misplaced post-window read")

    def report(self):
        return dict(window_code_read_record=self.record, marker_qpc=str(self.tick),
                    begin_qpc=str(self.begin), end_qpc=str(self.end), window_code_sha256=self.digest.hex())


def code_window(life, reads, gaps):
    """Report one-sided observations too, but only return stable evidence for comparison."""
    serial = life.window.serial
    before, after = (reads.get((serial, phase)) for phase in (1, 2))
    for point in (before, after):
        if point:
            point.verify(life)
    row = dict(serial=serial, code_extent_bytes=life.load.size, before=before and before.report(),
               after=after and after.report(), window_hashes_equal=None, window_mappings_equal=None)
    if not before or not after:
        gaps["missing_code_reads"] += int(not before) + int(not after)
        return row, None
    check(before.received == after.received, "different load notification times")
    row["window_hashes_equal"] = before.digest == after.digest
    row["window_mappings_equal"] = before.mapping() == after.mapping()
    if not row["window_hashes_equal"]:
        gaps["window_hash_changed"] += 1
    if not row["window_mappings_equal"]:
        gaps["window_mapping_changed"] += 1
    stable = row["window_hashes_equal"] and row["window_mappings_equal"]
    return row, before if stable else None


def compare_code(prior, life, stable, item, result):
    """Equal starts with unequal lengths cannot be compared by whole-method digest."""
    a, b = stable[prior.window.serial], stable[life.window.serial]
    same_size = prior.load.size == life.load.size
    item.update(same_method_id=prior.load.method == life.load.method, same_code_extent=same_size,
                reuse_hashes_equal=None, reuse_mappings_equal=None, samples_between_reads=False)
    if not same_size:
        result["gaps"]["unequal_code_extents"] += 1
    if not a or not b or not same_size:
        return
    item["reuse_hashes_equal"] = a.digest == b.digest
    item["reuse_mappings_equal"] = a.mapping() == b.mapping()
    result["code_compared_reused_starts"] += 1
    result["code_changed_reused_starts"] += int(a.digest != b.digest)
