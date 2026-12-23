"""File-backed AMD64 image windows for the signed crash reference comparison."""
import struct


class Unavailable(ValueError):
    """A comparison prerequisite was missing or inconsistent."""


def require(condition, reason):
    if not condition:
        raise Unavailable(reason)


class ReferenceImage:
    def __init__(self, data):
        self.data = data
        require(len(data) >= 64 and data[:2] == b"MZ", "invalid_reference_header")
        nt, = struct.unpack_from("<I", data, 60)
        require(64 <= nt <= len(data)-24 and data[nt:nt+4] == b"PE\0\0", "invalid_reference_header")
        machine, count, self.stamp = struct.unpack_from("<HHI", data, nt+4)
        size, self.flags = struct.unpack_from("<HH", data, nt+20)
        opt = nt+24
        require(machine == 0x8664 and 0 < count <= 96 and 168 <= size <= len(data)-opt and
                data[opt:opt+2] == b"\x0b\x02", "unsupported_reference_image")
        self.preferred, = struct.unpack_from("<Q", data, opt+24)
        self.size, headers, self.checksum = struct.unpack_from("<III", data, opt+56)
        directories, = struct.unpack_from("<I", data, opt+108)
        table = opt+size
        require(7 <= directories <= min(16, (size-112)//8) and
                table+40*count <= headers <= min(self.size, len(data)) and
                0 < self.preferred <= (1 << 64)-self.size, "invalid_reference_extents")
        self.directories = list(struct.iter_unpack("<II", data[opt+112:opt+112+8*directories]))
        self.sections = []
        virtual_spans, file_spans = [], []
        for i in range(count):
            at = table + 40*i
            size, rva, raw, offset = struct.unpack_from("<IIII", data, at+8)
            flags, = struct.unpack_from("<I", data, at+36)
            end = rva+max(raw, size)
            require(headers <= rva < end <= self.size and (not raw or headers <= offset <= len(data)-raw),
                    "invalid_reference_section")
            virtual_spans.append((rva, end))
            if raw:
                file_spans.append((offset, offset+raw))
            self.sections.append((rva, rva+min(raw, size), offset, flags))
        for spans in (virtual_spans, file_spans):
            spans.sort()
            require(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), "ambiguous_reference_sections")
        # The certificate table uses a file offset and cannot supply image bytes.
        cert, length = self.directories[4]
        if cert or length:
            require(headers <= cert <= len(data)-length and length > 0 and
                    all(end <= cert or start >= cert+length for start, end in file_spans),
                    "invalid_certificate_extent")
        self.leaf = self.export_leaf()

    def extent(self, rva, length, *, code=False):
        for begin, end, offset, flags in self.sections:
            if begin <= rva and 0 < length <= end-rva:
                if code:
                    require(flags & 0x20000000 and not flags & 0x80000000, "not_read_only_executable")
                return offset+rva-begin, end-rva
        raise Unavailable("reference_bytes_not_backed")

    def export_leaf(self):
        start, size = self.directories[0]
        require(size >= 40, "reference_export_unavailable")
        offset, _ = self.extent(start, size)
        rva, = struct.unpack_from("<I", self.data, offset+12)
        pos, remaining = self.extent(rva, 1)
        end = self.data.find(b"\0", pos, pos+min(remaining, 261))
        require(end > pos, "reference_export_unavailable")
        name = self.data[pos:end]
        require(all(32 < c < 127 and c not in b"/\\:" for c in name), "invalid_reference_name")
        return name.decode("ascii").lower()

    def relocations(self, loaded):
        start, size = self.directories[5]
        if not start and not size:
            require(loaded == self.preferred, "relocation_data_unavailable")
            return []
        require(not self.flags & 1 and 0 < size <= 4 << 20, "unsupported_relocation_directory")
        cursor, _ = self.extent(start, size)
        end = cursor+size
        targets = []
        while cursor < end:
            require(end-cursor >= 8, "invalid_relocation_header")
            page, block = struct.unpack_from("<II", self.data, cursor)
            require(not page % 4096 and 8 <= block <= end-cursor and not block % 4, "invalid_relocation_block")
            for entry, in struct.iter_unpack("<H", self.data[cursor+8:cursor+block]):
                kind = entry >> 12
                if not kind:
                    continue
                require(kind == 10, "unsupported_relocation_kind")
                target = page+(entry & 4095)
                require(target+8 <= self.size and len(targets) < 262144, "invalid_relocation_target")
                targets.append(target)
            cursor += block
        targets.sort()
        require(all(a+8 <= b for a, b in zip(targets, targets[1:])), "overlapping_relocations")
        return targets

    def normalized(self, loaded, rva, length):
        require(0 < length <= 16 and 0 < loaded <= (1 << 64)-self.size, "invalid_comparison_extent")
        offset, _ = self.extent(rva, length, code=True)
        if len(self.directories) > 12:
            iat, size = self.directories[12]
            require((not iat and not size) or (0 < iat <= self.size-size and size > 0),
                    "invalid_import_extent")
            require(not size or iat+size <= rva or iat >= rva+length, "import_slot_overlap")
        original = self.data[offset:offset+length]
        adjusted = bytearray(original)
        touched = []
        for target in self.relocations(loaded):
            if target >= rva+length or target+8 <= rva:
                continue
            # Read the entire field even for a window beginning or ending inside it.
            pos, _ = self.extent(target, 8, code=True)
            value, = struct.unpack_from("<Q", self.data, pos)
            changed = ((value + loaded - self.preferred) % (1 << 64)).to_bytes(8, "little")
            lo, hi = max(rva, target), min(rva+length, target+8)
            adjusted[lo-rva:hi-rva] = changed[lo-target:hi-target]
            touched.append(target)
        return offset, original, bytes(adjusted), touched
