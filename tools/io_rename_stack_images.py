"""Identify recorded x64 wait frames in explicitly supplied Windows image files."""
from bisect import bisect_right
import struct
import uuid

from owned_module_benchmark import check


SYSTEM_IMAGES = {"ntoskrnl.exe": "ntkrnlmp.pdb", "ntfs.sys": "ntfs.pdb"}


class WaitImage:
    def __init__(self, data, leaf, pin):
        self.data, self.leaf, self.pin = data, leaf, pin
        check(leaf in SYSTEM_IMAGES and 64 <= len(data) <= 64 << 20 and data[:2] == b"MZ", "invalid wait image")
        pe, = struct.unpack_from("<I", data, 60)
        check(64 <= pe <= len(data)-24 and data[pe:pe+4] == b"PE\0\0", "invalid PE signature")
        machine, count = struct.unpack_from("<HH", data, pe+4)
        self.stamp, = struct.unpack_from("<I", data, pe+8)
        optional_size, = struct.unpack_from("<H", data, pe+20)
        opt = pe+24
        check(machine == 0x8664 and 0 < count <= 96 and 168 <= optional_size <= len(data)-opt and
              struct.unpack_from("<H", data, opt)[0] == 0x20b, "expected x64 PE32+ image")
        self.size, headers, self.checksum = struct.unpack_from("<III", data, opt+56)
        dirs, = struct.unpack_from("<I", data, opt+108)
        sections = opt+optional_size
        check(7 <= dirs <= (optional_size-112)//8 and sections+40*count <= headers <= min(self.size, len(data)), "invalid PE extents")
        self.sections = []
        raw_ranges = []
        for i in range(count):
            pos = sections+40*i
            virtual, address, raw, offset = struct.unpack_from("<4I", data, pos+8)
            flags, = struct.unpack_from("<I", data, pos+36)
            check(headers <= address <= self.size and max(virtual, raw) <= self.size-address and
                  (not raw or headers <= offset <= len(data)-raw), "invalid PE section")
            self.sections.append((address, address+max(virtual, raw), min(virtual, raw), offset, flags))
            if raw:
                raw_ranges.append((offset, offset+raw))
        for ranges in (sorted((s[0], s[1]) for s in self.sections), sorted(raw_ranges)):
            check(all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])), "overlapping PE sections")
        def directory(index):
            return struct.unpack_from("<II", data, opt+112+8*index)
        self.guid, self.age = self.codeview(*directory(6))
        self.ranges = self.functions(*directory(3))
        self.starts = [r[0] for r in self.ranges]
        self.exports = self.names(*directory(0))

    def extent(self, rva, size=1, executable=False):
        for start, _, backed, offset, flags in self.sections:
            if start <= rva and 0 < size <= start+backed-rva and (not executable or flags & 0x20000000):
                return offset+rva-start, start+backed-rva
        raise ValueError("RVA is outside the required file-backed section")

    def codeview(self, rva, size):
        check(0 < size <= 28*1024 and not size % 28, "invalid debug directory size")
        off, _ = self.extent(rva, size)
        entries = [v for v in struct.iter_unpack("<IIHHIIII", self.data[off:off+size]) if v[4] == 2]
        check(len(entries) == 1, "expected one CodeView record")
        length, address, pointer = entries[0][-3:]
        check(25 <= length <= 65536 and self.extent(address, length)[0] == pointer, "invalid CodeView location")
        cv = self.data[pointer:pointer+length]
        name, terminator, tail = cv[24:].partition(b"\0")
        check(cv[:4] == b"RSDS" and name and terminator and not tail.strip(b"\0"), "invalid CodeView record")
        check(name.replace(b"\\", b"/").rsplit(b"/", 1)[-1].lower() == SYSTEM_IMAGES[self.leaf].encode("ascii"),
              "unexpected CodeView PDB for the wait image")
        guid, age = uuid.UUID(bytes_le=cv[4:20]), struct.unpack_from("<I", cv, 20)[0]
        check(guid.int and age, "missing image build identity")
        return str(guid), age

    def functions(self, rva, size):
        check(0 < size <= 12*500000 and not size % 12, "invalid x64 exception directory")
        off, _ = self.extent(rva, size)
        ranges = []
        for begin, end, unwind in struct.iter_unpack("<III", self.data[off:off+size]):
            check(begin < end <= self.size and 0 < unwind < self.size and (not ranges or ranges[-1][1] <= begin),
                  "invalid or overlapping runtime functions")
            ranges.append((begin, end))
        return ranges

    def names(self, rva, size):
        if not rva and not size:
            return {}
        check(40 <= size <= self.size-rva, "invalid export directory")
        off, _ = self.extent(rva, size)
        count, named, addresses, names, ordinals = struct.unpack_from("<5I", self.data, off+20)
        check(0 < count <= 65536 and named <= 65536, "invalid export counts")
        result = {}
        functions, _ = self.extent(addresses, count*4)
        if not named:
            return result
        pointers, _ = self.extent(names, named*4)
        indices, _ = self.extent(ordinals, named*2)
        for i in range(named):
            ordinal, = struct.unpack_from("<H", self.data, indices+2*i)
            check(ordinal < count, "export index outside address table")
            address, = struct.unpack_from("<I", self.data, functions+4*ordinal)
            if not address or rva <= address < rva+size:
                continue
            pointer, = struct.unpack_from("<I", self.data, pointers+4*i)
            start, remaining = self.extent(pointer)
            end = self.data.find(b"\0", start, start+min(remaining, 1024))
            check(end > start, "unterminated export name")
            name = self.data[start:end].decode("ascii")
            check(all(32 < ord(c) < 127 for c in name), "invalid export name")
            result.setdefault(address, set()).add(name)
        return result

    def frame(self, frame, offset):
        index = frame["frame_index"]
        # The top frame contains the sampled PC. A caller PC can point just past a call.
        # Require the raw PC and preceding byte in one function rather than guessing at a boundary.
        pos = bisect_right(self.starts, offset)-1
        if pos < 0:
            return dict(status="runtime_range_missing")
        begin, end = self.ranges[pos]
        if not begin <= offset < end or (index and offset == begin):
            return dict(status="runtime_range_or_return_boundary_unqualified")
        self.extent(begin, end-begin, executable=True)
        names = self.exports.get(begin, ())
        return dict(status="bounded_export" if len(names) == 1 else "runtime_range_without_unique_export",
                    runtime_begin_rva=begin, runtime_end_rva=end, export_name_count=len(names),
                    export_names=list(names) if len(names) == 1 else [])
