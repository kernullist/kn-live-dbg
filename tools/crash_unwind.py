"""Bounded fixed-stack AMD64 return positions in separately verified images."""
from bisect import bisect_right
import struct

from crash_image_reference import Unavailable, require
from owned_module_benchmark import sha


def conventional(payload, count, version, prolog, span, pc, *, chained=False, inherited=False):
    """V1/V2 code offsets point just past each completed instruction."""
    slots = list(struct.iter_unpack("<BB", payload[:count*2]))
    i = 0
    if version == 2 and count and slots[0][1] & 15 == 6:
        width, tag = slots[0]
        require(width and tag in (6, 22), "invalid_epilog_header")
        distances = [width] if tag == 22 else []
        i = 1
        while i < count and slots[i][1] & 15 == 6:
            low, code = slots[i]
            i += 1
            distance = low + (code >> 4)*256
            if distance == 0:  # Padding must be the last epilog slot.
                break
            distances.append(distance)
        require(distances and i % 2 == 0, "incomplete_epilog_directory")
        previous = 0
        for distance in distances:
            require(previous+width <= distance <= span-prolog, "invalid_epilog_extent")
            start = span-distance
            require(not start <= pc < start+width, "inside_epilog")
            previous = distance
    elif version == 1 and pc >= prolog and not inherited:
        # V1 needs instruction decoding to rule out an epilog.
        raise Unavailable("version_one_body")

    ops = []
    previous = prolog+1
    while i < count:
        after, tag = slots[i]
        i += 1
        op, info = tag & 15, tag >> 4
        if chained:
            require(op in (4, 5, 8, 9), "secondary_stack_change")
        if op == 10:
            raise Unavailable("machine_frame")
        # A save and the fixed adjustment it describes can have the same
        # completion offset. A second adjustment there would double-count it.
        require((0 if chained else 1) <= after < previous or
                (after == previous and ops and ops[-1][1] == 0), "invalid_code_order")
        previous = after
        extra = 0
        if op == 0:
            require(info != 4, "stack_pointer_push")
            delta = 8
        elif op == 1:
            require(info <= 1, "invalid_allocation")
            extra = 1+info
            delta = None
        elif op == 2:
            delta = (info+1)*8
        elif op in (4, 5, 8, 9):
            extra = 1+(op & 1)
            delta = 0
        elif op == 3:
            raise Unavailable("frame_register_required")
        else:
            raise Unavailable("unsupported_unwind_code")
        require(i+extra <= count, "truncated_unwind_operand")
        if delta is None:
            delta = int.from_bytes(payload[i*2:(i+extra)*2], "little") * (1 if info else 8)
            require(delta and delta % 8 == 0, "invalid_allocation")
        i += extra
        ops.append((after <= pc, delta))
    return prolog, ops


def version_three(payload, counts, large, prolog, span, pc):
    """V3 uses instruction starts, packed descriptors and a shared operation pool."""
    cursor = 0

    def take(width, signed=False):
        nonlocal cursor
        require(cursor+width <= len(payload), "truncated_v3_payload")
        cursor += width
        return int.from_bytes(payload[cursor-width:cursor], "little", signed=signed)

    if large:
        prolog += take(1)*256
    require(prolog <= span, "invalid_prolog_extent")
    starts = [take(2 if large else 1) for _ in range(counts & 31)]
    epilogs = []
    inherited = direction = None
    for _ in range(counts >> 5):
        tag, distance = take(1), take(2, True)
        flags, count = tag & 7, tag >> 3
        require(not flags & 4 and distance != 0, "invalid_v3_epilog")
        if direction is None:
            direction = distance < 0
            start = span if direction else 0
        require(direction == (distance < 0), "invalid_v3_epilog_order")
        start += distance
        if count:
            width = 2 if flags & 2 else 1
            first, last = take(2), take(width)
            offsets = [take(width) for _ in range(count)]
            require(all(a < b for a, b in zip(offsets, offsets[1:])) and offsets[-1] <= last,
                    "invalid_v3_epilog_positions")
            inherited = flags, count, first, last
        else:
            require(inherited and flags == inherited[0], "missing_v3_epilog_parent")
            _, count, first, last = inherited
        require(prolog <= start <= start+last < span, "invalid_v3_epilog_extent")
        require(not start <= pc <= start+last, "inside_epilog")
        epilogs.append((start, start+last, first, count))
    epilogs.sort()
    require(all(a[1] < b[0] for a, b in zip(epilogs, epilogs[1:])), "overlapping_v3_epilogs")

    pool = cursor
    boundaries = set()
    occupied = set()

    def operation():
        begin = cursor
        tag = take(1)
        if tag == 0:
            raise Unavailable("frame_register_required")
        if tag in (1, 2):
            delta = take(4) if tag == 1 else take(2)*8
            require(delta and delta % 8 == 0, "invalid_allocation")
        elif tag == 3:
            raise Unavailable("machine_frame")
        elif tag & 7 == 4:
            require(tag >> 3 != 4, "stack_pointer_push")
            delta = 8
        elif tag & 7 == 7:
            require(tag >> 3 not in (3, 4, 31), "invalid_v3_register_pair")
            delta = 16
        elif tag & 7 in (5, 6) or tag & 15 in (9, 10):
            take(4 if tag & 1 else 2)
            delta = 0
        elif tag & 15 == 8:
            delta = (1+(tag >> 4))*8
        elif tag & 63 == 32:
            regs = take(1)
            require(4 not in ((tag >> 6) + ((regs & 7) << 2), regs >> 3), "invalid_v3_register_pair")
            delta = 16
        else:
            raise Unavailable("unsupported_v3_operation")
        if begin not in boundaries:
            require(occupied.isdisjoint(range(begin, cursor)), "overlapping_v3_operations")
            boundaries.add(begin)
            occupied.update(range(begin, cursor))
        return delta

    ops = [(ip < pc, operation()) for ip in starts]
    require(not starts or prolog, "unsupported_zero_length_prolog")
    require(all(ip < prolog and (i == 0 or starts[i-1] > ip or
                                (starts[i-1] == ip and ops[i-1][1] == 0))
                for i, ip in enumerate(starts)), "invalid_v3_code_order")
    for _, _, first, count in epilogs:
        cursor = pool+first
        for _ in range(count):
            operation()
    return prolog, ops


class Functions:
    def __init__(self, image):
        self.image = image
        start, size = image.directories[3]
        require(start and not start % 4 and 0 < size <= 12*262144 and not size % 12,
                "invalid_function_directory")
        self.offset, _ = image.extent(start, size)
        self.data = image.data[self.offset:self.offset+size]
        self.begins = []
        end = 0
        for begin, limit, info in struct.iter_unpack("<III", self.data):
            require(end <= begin < limit <= image.size and 0 < info <= image.size-4 and not info % 4,
                    "invalid_runtime_function")
            self.begins.append(begin)
            end = limit

    def position(self, rva, *, chains=False):
        index = bisect_right(self.begins, rva)-1
        require(index >= 0, "no_runtime_function")
        first, parent = self._record(index, rva, chains)
        if parent is None:
            return first
        seen = {index}
        records = [first]
        while parent is not None:
            require(len(records) < 16, "unwind_chain_limit")
            index = bisect_right(self.begins, parent[0])-1
            require(index >= 0 and struct.unpack_from("<III", self.data, 12*index) == parent,
                    "unconfirmed_unwind_parent")
            require(index not in seen, "cyclic_unwind_chain")
            seen.add(index)
            record, parent = self._record(index, None, True)
            records.append(record)
        spans = sorted((r["unwind_record_offset"], r["unwind_record_length"]) for r in records)
        require(all(start+length <= nxt for (start, length), (nxt, _) in zip(spans, spans[1:])),
                "overlapping_unwind_records")
        # Secondary entries only describe saves. The primary allocation applies once.
        first["unwind_parents"] = records[1:]
        first["unwind_stack_adjustment"] = records[-1]["unwind_stack_adjustment"]
        return first

    def _record(self, index, rva, chains):
        begin, end, info = struct.unpack_from("<III", self.data, index*12)
        require(rva is None or begin <= rva < end, "no_runtime_function")
        self.image.extent(begin, end-begin, code=True)
        offset, available = self.image.extent(info, 4)
        data = self.image.data
        tag, prolog, count, frame = data[offset:offset+4]
        flags, version = tag >> 3, tag & 7
        require(version in (1, 2, 3), "unsupported_unwind_version")
        secondary = bool(flags & 4)
        require(chains or not secondary, "chained_unwind")
        require(not (secondary and flags & 3) and flags & ~(15 if version == 3 else 7) == 0,
                "unsupported_unwind_flags")
        length = 4 + count*2
        if secondary or flags & 3:
            length = (length+3)//4*4 + (12 if secondary else 4)
        require(length <= available and prolog <= end-begin, "invalid_unwind_extent")
        if flags & 3:
            handler, = struct.unpack_from("<I", data, offset+length-4)
            self.image.extent(handler, 1, code=True)
        payload = data[offset+4:offset+4+count*2]
        parent = struct.unpack_from("<III", data, offset+length-12) if secondary else None
        # A parent describes an already completed prolog, not another live instruction.
        pc = end-begin if rva is None else rva-begin
        if version == 3:
            prolog, ops = version_three(payload, frame, flags & 8, prolog, end-begin, pc)
        else:
            require(not frame, "frame_register_required")
            prolog, ops = conventional(payload, count, version, prolog, end-begin, pc,
                                       chained=secondary, inherited=rva is None)
        require(not secondary or all(delta == 0 for _, delta in ops), "secondary_stack_change")
        if chains:
            require(offset+length <= self.offset or self.offset+len(self.data) <= offset,
                    "unwind_directory_overlap")
        return dict(unwind_ip_rva=rva, runtime_entry_offset=self.offset+12*index,
                    runtime_begin_rva=begin, runtime_end_rva=end, unwind_record_rva=info,
                    unwind_record_offset=offset, unwind_record_length=length,
                    unwind_record_sha256=sha(data[offset:offset+length]), unwind_version=version,
                    unwind_prolog_bytes=prolog, unwind_inside_prolog=pc < prolog, unwind_operations=len(ops),
                    applied_unwind_operations=sum(active for active, _ in ops),
                    unwind_stack_adjustment=sum(delta for active, delta in ops if active)), parent


def stack_source(read, doc, mode, location, proof):
    header = read(0, 0x2080)

    def integer(offset, width=4):
        return int.from_bytes(header[offset:offset+width], "little")

    stack, length, top = integer(0x2028), integer(0x202c), integer(0x2048, 8)
    auxiliary, auxiliary_length = integer(0x2070), integer(0x2074)
    table, count = integer(0x2030), integer(0x2034)
    saved = doc["header"]["control_context"]
    require(integer(0x200c) == 0x348 and integer(0x2010) >= 0x100 and
            integer(0x378) & 0x100001 == 0x100001 and integer(0x3e0, 8) == top and
            saved == dict(ip=hex(integer(0x440, 8)), sp=hex(top)), "stack_origin_conflict")
    directory = location["window_table_offset"]
    names_end = integer(0x2038)+integer(0x203c)
    require(8 <= length <= 65536 and 0x2080 <= stack <= directory-length and
            (stack+length <= table or stack >= names_end) and
            (not auxiliary_length or stack+length <= auxiliary or stack >= auxiliary+auxiliary_length) and
            0xffff800000000000 <= top <= (1 << 64)-length and not top % 8, "invalid_stack_block")
    blocks = read(directory, 16*location["window_block_count"])
    for address, offset, size in struct.iter_unpack("<QII", blocks):
        require(address+size <= top or address >= top+length, "ambiguous_stack_bytes")
        require(offset+size <= stack or offset >= stack+length, "ambiguous_stack_bytes")
    modules = read(table, 144*count)
    ranges = []
    for offset in range(0, len(modules), 144):
        start, _, size = struct.unpack_from("<QQI", modules, offset+56)
        require(size and start+size <= 1 << 64 and (start+size <= top or start >= top+length),
                "invalid_module_extent")
        ranges.append((start, start+size, table+offset))
    ranges.sort()
    require(all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])), "overlapping_module_ranges")
    stack_data = read(stack, length)
    proof.update(stack_file_offset=stack, stack_byte_count=length, stack_block_sha256=sha(stack_data))
    excluded = []
    sp = top
    if mode == "exception":
        details = doc["exception_context"]["details"]
        frames = details["exception_frames"]
        control = details["exception_control"]
        for key in ("context_record_read", "exception_record_read"):
            record = details[key]
            if not record:
                continue
            address, size = int(record["address"], 16), record["required_bytes"]
            require(size == record["captured_bytes"] and 0 < size <= 1232, "exception_record_incomplete")
            pos = address-top
            require(0 <= pos <= length-size and sha(stack_data[pos:pos+size]) == record["exception_prefix_sha256"],
                    "exception_record_outside_stack")
            excluded.append((address, address+size))
            if key == "context_record_read":
                sp = int(control["sp"], 16)
                require(size == 1232 and struct.unpack_from("<Q", stack_data, pos+0x98)[0] == sp and
                        hex(struct.unpack_from("<Q", stack_data, pos+0xf8)[0]) == control["ip"],
                        "exception_context_conflict")
        require(details["context_record_read"] and frames and frames[0]["reconstructed_control_matches"] is True,
                "exception_context_missing")
    else:
        control = saved
        frames = doc["dbgeng"]["frames"]
        selected = doc["dbgeng"]["selected_context"]
        require(all(selected[k] in (None, saved[k]) for k in ("ip", "sp")), "selected_context_conflict")
        proof["selected_control_available"] = selected == saved
        if mode == "top":
            record = doc["whea_driver"]["whea_driver_record"]
            start, size = integer(0x48, 8), record["captured_bytes"]
            require(record["status"] == "linked" and size == record["header"]["length"] and
                    size > 0 and start+size <= 1 << 64, "unconfirmed_error_record")
            excluded.append((start, start+size))
    ip = location["crash_image_base"]+location["crash_ip_rva"]
    require(frames and control["ip"] == frames[0]["ip"] == hex(ip) and frames[0]["sp"] == hex(sp) and
            not sp % 8 and top <= sp <= top+length-8, "unconfirmed_starting_frame")
    return top, stack_data, sp, frames, excluded, ranges


def reader_step(frames, index, prefix, ip, sp, caller, next_sp):
    # Once the two paths diverge, later rows at the same index need not be related.
    if index != prefix or index+1 >= len(frames):
        return None
    current, following = frames[index:index+2]
    fields = (current["ip"], current["sp"], current["return"], following["ip"], following["sp"])
    if any(v in (None, "0x0") for v in fields) or following.get("reconstructed_control_matches", True) is not True:
        return None
    return fields == tuple(map(hex, (ip, sp, caller, caller, next_sp)))


def project(image, read, doc, mode, location, proof, modules, window):
    """Follow calculated positions independently of the reader's next frame."""
    top, data, sp, frames, excluded, ranges = stack_source(read, doc, mode, location, proof)
    base = location["crash_image_base"]
    entry = location["triage_entry_offset"]
    rva = location["crash_ip_rva"]
    multi = modules is not None
    if multi:
        proof.update(unwind_directories=[], unwind_code_windows=[])
    else:
        modules = {entry: image}
    tables = {}
    for index in range(32):
        if entry not in tables:
            functions = Functions(modules[entry])
            tables[entry] = functions
            directory = dict(runtime_directory_offset=functions.offset, runtime_directory_sha256=sha(functions.data),
                             runtime_function_count=len(functions.begins))
            if multi:
                proof["unwind_directories"].append(dict(triage_entry_offset=entry, **directory))
            else:
                proof.update(directory)
        if multi:
            code = window(modules[entry], base, rva)
            proof["unwind_code_windows"].append(dict(triage_entry_offset=entry, **code))
            require(code["unwind_code_status"] != "conflicting_copies", "inconsistent_saved_slices")
            require(code["unwind_code_status"] != "different", "projected_code_difference")
        row = tables[entry].position(rva, chains=multi)
        if multi:
            row["triage_entry_offset"] = entry
        slot = sp+row["unwind_stack_adjustment"]
        require(slot <= top+len(data)-8, "return_outside_saved_stack")
        require(all(slot+8 <= start or sp >= end for start, end in excluded), "overlaps_saved_record")
        value = data[slot-top:slot-top+8]
        caller = int.from_bytes(value, "little")
        require(caller >= 0xffff800000000000, "unmapped_return")
        match = next(((begin, offset) for begin, end, offset in ranges if begin <= caller < end), None)
        require(match, "unmapped_return")
        begin, offset = match
        if offset in modules:
            modules[offset].extent(caller-begin, 1, code=True)
        same = reader_step(frames, index, proof["reader_agreement_prefix"], base+rva, sp, caller, slot+8)
        row.update(unwind_stack_offset=sp-top, unwind_slot_offset=slot-top, unwind_slot_sha256=sha(value),
                   unwind_caller_entry=offset, unwind_caller_rva=caller-begin, reader_transition_agrees=same)
        proof["unwind_steps"].append(row)
        if same is True:
            proof["reader_agreement_prefix"] += 1
        if offset not in modules:
            if len(tables) < len(modules):
                return "unvisited_caller_reference"
            return "different_loaded_module"
        entry, base, rva, sp = offset, begin, caller-begin, slot+8
    return "frame_limit"


def unwind(image, read, doc, mode, location, *, modules=None, window=None):
    proof = dict(unwind_steps=[], reader_agreement_prefix=0, unwind_verified=False)
    try:
        stop = project(image, read, doc, mode, location, proof, modules, window)
    except Unavailable as exc:
        stop = str(exc)
    proof["unwind_stop"] = stop
    return proof
