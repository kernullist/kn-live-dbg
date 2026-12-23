"""Bounded AMD64 return positions in separately verified images."""
from bisect import bisect_right
from collections import Counter
import struct
from typing import NamedTuple

from crash_image_reference import Unavailable, require
from owned_module_benchmark import sha


NONVOLATILE = {3: "rbx", 5: "rbp", 6: "rsi", 7: "rdi", 12: "r12", 13: "r13", 14: "r14", 15: "r15"}


def context_registers(context, file_offset, origin):
    """Keep raw words internal. Only a register actually used for a frame leaves a digest."""
    flags, = struct.unpack_from("<I", context, 0x30)
    if flags & 0x100003 != 0x100003:
        return {}
    sources = {}
    for reg in NONVOLATILE:
        at = 0x78+8*reg
        sources[reg] = (context[at:at+8], file_offset+at, origin, None)
    return sources


def expand_pairs(actions):
    """The second operand is at the lower stack address for both V3 pair encodings."""
    for kind, reg, arg in actions:
        if kind == "pair":
            yield "pair_word", arg, 8
            yield "pair_word", reg, 8
        else:
            yield kind, reg, arg


def restore_layout(actions):
    """Compare register locations without assuming equal operation counts or grouping."""
    delta = 0
    locations = []
    for kind, reg, arg in expand_pairs(actions):
        if kind == "alloc":
            delta += arg
        elif kind in ("push", "pair_word"):
            locations.append(("push", reg, delta))
            delta += 8
        else:
            # Displacement-based saves must still refer to the same fixed frame.
            require(delta == 0, "unsupported_epilog_restore_order")
            locations.append((kind, reg, arg))
    # Check the whole record before dropping completed operations. A pop or
    # displacement save must not become unambiguous just because its peer ran.
    intervals = [(delta, delta+8)]
    for kind, reg, pos in locations:
        if kind != "frame":
            intervals.append((pos, pos+(16 if kind == "xmm" else 8)))
    intervals.sort()
    require(all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:])), "overlapping_epilog_saves")
    return sorted(locations)


class RegisterPlan:
    """Actions in unwind order, specific to one PC and its verified parent records."""
    def __init__(self):
        self.actions = []
        self.frame = None
        self.active = False
        self.chained_frame = None
        self.epilog = None
        # None means an ordinary return. Otherwise this is the size of the error word before RIP.
        self.machine = None

    def add(self, action, completed):
        if action[0] == "frame":
            require(self.frame is None and action[1] in NONVOLATILE, "invalid_frame_register")
            self.frame = action[1:]
            self.active = completed
        if completed:
            require(self.machine is None, "invalid_machine_order")
            if action[0] == "machine":
                self.machine = action[2]
            self.actions.append(action)

    def select_epilog(self, actions, completed, *, version):
        require(self.machine is None and all(kind != "machine" for kind, _, _ in actions), "machine_epilog")
        destinations = [reg for kind, reg, _ in expand_pairs(self.actions)
                        if kind in ("push", "pair_word", "save") and reg in NONVOLATILE]
        require(len(destinations) == len(set(destinations)), "duplicate_epilog_register")
        layout = restore_layout(self.actions)
        if version == 3:
            require(not self.frame or actions[0][0] == "frame", "unsupported_epilog_restore_order")
            require(layout == restore_layout(actions), "inconsistent_epilog_restores")
        # Keep instruction granularity until after slicing. A pair completes atomically.
        self.epilog = actions[completed:]
        self.active = any(kind == "frame" for kind, _, _ in self.epilog)

    def apply(self, row, registers, sp, top, length, stack_offset):
        if self.chained_frame is not None:
            require(self.chained_frame == (self.frame or ()), "inconsistent_frame_register")
        if "unwind_epilog_start" in row:
            require(self.epilog is not None, "frame_dependent_epilog")
            row["unwind_epilog_pending_registers"] = [
                NONVOLATILE[reg] for kind, reg, _ in expand_pairs(self.epilog)
                if kind in ("push", "pair_word", "save") and reg in NONVOLATILE
            ]
        if not self.active:
            return
        reg, displacement = self.frame
        require(reg in registers, "frame_register_unavailable")
        word, offset, origin, source_step = registers[reg]
        base = int.from_bytes(word, "little")-displacement
        require(not base % 8 and sp <= base <= top+length-8, "invalid_frame_base")
        fixed = row["unwind_stack_adjustment"]
        slot = stack_offset+base-top+fixed
        require(offset != slot, "frame_source_is_return")
        if self.machine is not None:
            require(offset+8 <= slot-self.machine or offset >= slot+40, "frame_source_is_machine")
        row.update(unwind_frame_register=NONVOLATILE[reg], unwind_frame_displacement=displacement,
                   unwind_frame_source=origin, unwind_frame_file_offset=offset, unwind_frame_sha256=sha(word),
                   unwind_frame_base_offset=base-top, unwind_fixed_adjustment=fixed,
                   unwind_stack_adjustment=base-sp+fixed)
        if source_step is not None:
            row["unwind_frame_saved_by"] = source_step

    def restore(self, row, registers, index, top, data, stack_offset, excluded):
        """A missing, ambiguous or excluded save must never reuse an older value."""
        if "unwind_epilog_start" in row and self.epilog is None:
            registers.clear()
            return
        base = row.get("unwind_frame_base_offset", row["unwind_stack_offset"])
        slot = row["unwind_slot_offset"]
        cursor = base
        # Count every touched eight-byte interval, including unaligned far saves.
        saves, occupied = {}, Counter()
        # An interrupt has no caller home slots. No part of its frame is a register spill.
        first = slot if self.machine is None else slot-self.machine
        last = slot+8 if self.machine is None else slot+40
        limit = slot+32 if self.machine is None else first-8
        for reg, (_, at, _, _) in list(registers.items()):
            if at < stack_offset+last and stack_offset+first < at+8:
                del registers[reg]
        if self.frame:
            reg = self.frame[0]
            saved = any(k in ("push", "pair_word", "save") and r == reg
                        for k, r, _ in expand_pairs(self.actions))
            if self.active or (self.epilog is not None and not saved):
                registers.pop(reg, None)
        actions = self.actions if self.epilog is None else self.epilog
        for kind, reg, arg in expand_pairs(actions):
            if kind == "frame":
                continue
            if kind in ("alloc", "machine"):
                cursor += arg
                continue
            if kind in ("push", "pair_word"):
                pos = cursor
                cursor += 8
            elif kind == "xmm":
                occupied.update(range((base+arg)//8, (base+arg+15)//8+1))
                continue
            else:
                pos = base+arg
            occupied.update(range(pos//8, (pos+7)//8+1))
            if reg in NONVOLATILE:
                registers.pop(reg, None)
                saves.setdefault(reg, []).append((pos, kind))
        require(cursor == slot, "inconsistent_register_plan")
        for reg, locations in saves.items():
            if len(locations) != 1:
                continue
            pos, kind = locations[0]
            # A callee may also save into the four eight-byte home slots above the return.
            if (pos % 8 or not base <= pos <= min(limit, len(data)-8) or pos == slot or
                    occupied[pos//8] != 1 or any(top+pos < end and start < top+pos+8 for start, end in excluded)):
                continue
            origin = kind
            if self.epilog is not None:
                origin = "epilog_pop" if kind == "push" else "epilog_"+kind
            registers[reg] = (data[pos:pos+8], stack_offset+pos, origin, index)


def conventional(payload, count, version, prolog, span, pc, *, chained=False, inherited=False,
                 boundary=None, plan=None, frame=0):
    """V1/V2 code offsets point just past each completed instruction."""
    require(not frame or plan is not None, "frame_register_required")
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
            if start <= pc < start+width:
                require(boundary is not None, "inside_epilog")
                boundary.update(unwind_epilog_start=start, unwind_epilog_last=start+width-1)
            previous = distance
    elif version == 1 and pc >= prolog and not inherited:
        # V1 needs instruction decoding to rule out an epilog.
        raise Unavailable("version_one_body")

    setup = False
    if frame:
        require((frame & 15) in NONVOLATILE, "invalid_frame_register")
    if chained and plan is not None:
        descriptor = (frame & 15, frame & 0xf0) if frame else ()
        require(plan.chained_frame in (None, descriptor), "inconsistent_frame_register")
        plan.chained_frame = descriptor
    ops, descriptions = [], []
    previous = prolog+1
    while i < count:
        after, tag = slots[i]
        i += 1
        op, info = tag & 15, tag >> 4
        if chained:
            require(op in (4, 5, 8, 9), "secondary_stack_change")
        if op == 10:
            require(plan is not None, "machine_frame")
            require(i == count and info in (0, 1), "invalid_machine_frame")
        # A save and the fixed adjustment it describes can have the same
        # completion offset. A second adjustment there would double-count it.
        require((0 if chained or op == 10 else 1) <= after < previous or
                (after == previous and ops and ops[-1][1] == 0), "invalid_code_order")
        previous = after
        extra = 0
        if op == 0:
            require(info != 4, "stack_pointer_push")
            delta = 8
        elif op == 10:
            delta = 8*info  # Distance to RIP, not to the interrupted stack pointer.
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
            require(plan is not None and frame, "frame_register_required")
            require(not setup and not any(n for _, n in ops), "invalid_frame_setup")
            setup = True
            delta = 0
        else:
            raise Unavailable("unsupported_unwind_code")
        require(i+extra <= count, "truncated_unwind_operand")
        if delta is None:
            delta = int.from_bytes(payload[i*2:(i+extra)*2], "little") * (1 if info else 8)
            require(delta and delta % 8 == 0, "invalid_allocation")
        if plan is not None:
            if op == 3:
                # OpInfo is reserved. The register and scaled offset come from the header.
                action = ("frame", frame & 15, frame & 0xf0)
            elif op == 10:
                action = ("machine", None, delta)
            elif op == 0:
                action = ("push", info, 8)
            elif op in (4, 5, 8, 9):
                value = int.from_bytes(payload[i*2:(i+extra)*2], "little")
                scale = 1 if op & 1 else 8 if op == 4 else 16
                action = ("save" if op < 8 else "xmm", info, value*scale)
            else:
                action = ("alloc", None, delta)
            plan.add(action, after <= pc)
        i += extra
        ops.append((after <= pc, delta))
        descriptions.append((op, info))
    require(not frame or chained or setup, "missing_frame_setup")
    if not chained and boundary is not None and "unwind_epilog_start" in boundary:
        # In V2 the stack allocation has already been released. The primary
        # record supplies the mirrored pop sequence, even for a separate fragment.
        first = next((k for k, (op, _) in enumerate(descriptions) if op == 0), len(descriptions))
        tail = descriptions[first:]
        registers = []
        for j, (op, info) in enumerate(tail):
            if op == 2 and not info and j == len(tail)-1:
                registers.append(1)  # Optional flags cleanup via a one-byte pop.
            else:
                require(op == 0 and info in (3, 5, 6, 7, 12, 13, 14, 15), "unsupported_epilog_restore")
                registers.append(info)
        boundary["_pop_registers"] = registers
    return prolog, ops


def version_three(payload, counts, large, prolog, span, pc, *, boundary=None, plan=None):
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
            inherited = flags, count, first, last, offsets
        else:
            require(inherited and flags == inherited[0], "missing_v3_epilog_parent")
            _, count, first, last, offsets = inherited
        require(prolog <= start <= start+last < span, "invalid_v3_epilog_extent")
        if start <= pc <= start+last:
            require(boundary is not None, "inside_epilog")
            require(not flags & 1, "epilog_parent_transfer")
            # The fixed restores must precede the final control transfer.
            require(offsets[-1] < last, "epilog_restore_at_transfer")
        epilogs.append((start, start+last, first, offsets))
    epilogs.sort()
    require(all(a[1] < b[0] for a, b in zip(epilogs, epilogs[1:])), "overlapping_v3_epilogs")

    pool = cursor
    boundaries = set()
    occupied = set()

    def operation():
        begin = cursor
        tag = take(1)
        action = None
        if tag == 0:
            require(plan is not None, "frame_register_required")
            descriptor = take(1)
            require((descriptor & 15) in NONVOLATILE, "invalid_frame_register")
            action = ("frame", descriptor & 15, descriptor & 0xf0)
            delta = 0
        elif tag in (1, 2):
            delta = take(4) if tag == 1 else take(2)*8
            require(delta and delta % 8 == 0, "invalid_allocation")
        elif tag == 3:
            require(plan is not None, "machine_frame")
            form = take(1)
            require(form in (0, 1), "unsupported_machine_type")
            delta = form*8
            action = ("machine", None, delta)
        elif tag & 7 == 4:
            require(tag >> 3 != 4, "stack_pointer_push")
            action = ("push", tag >> 3, 8)
            delta = 8
        elif tag & 7 == 7:
            require(tag >> 3 not in (3, 4, 31), "invalid_v3_register_pair")
            action = ("pair", tag >> 3, (tag >> 3)+1)
            delta = 16
        elif tag & 7 in (5, 6) or tag & 15 in (9, 10):
            value = take(4 if tag & 1 else 2)
            if tag & 7 in (5, 6):
                action = ("save", tag >> 3, value if tag & 1 else 8*value)
            else:
                action = ("xmm", tag >> 4, value if tag & 1 else 16*value)
            delta = 0
        elif tag & 15 == 8:
            delta = (1+(tag >> 4))*8
        elif tag & 63 == 32:
            regs = take(1)
            pair = (tag >> 6) + ((regs & 7) << 2), regs >> 3
            require(4 not in pair and (plan is None or pair[0] != pair[1]), "invalid_v3_register_pair")
            action = ("pair", *pair)
            delta = 16
        else:
            raise Unavailable("unsupported_v3_operation")
        if begin not in boundaries:
            require(occupied.isdisjoint(range(begin, cursor)), "overlapping_v3_operations")
            boundaries.add(begin)
            occupied.update(range(begin, cursor))
        return delta, action or ("alloc", None, delta)

    ops = []
    machine = False
    for i, ip in enumerate(starts):
        delta, action = operation()
        if action[0] == "machine":
            require(i == len(starts)-1, "invalid_machine_order")
            machine = True
        if plan is not None:
            if action[0] == "frame":
                require(not any(n for _, n in ops), "invalid_frame_setup")
            plan.add(action, ip < pc)
        ops.append((ip < pc, delta))
    if starts and not prolog:
        require(boundary is not None and not large and not any(starts), "unsupported_zero_length_prolog")
        if machine:
            # Several synthetic operations can describe one entry, all at offset zero.
            if counts == 1:
                require(len(payload) == 4 and not payload[-1], "unsupported_zero_length_prolog")
            boundary.update(unwind_adjustment_basis="v3_zero_prolog_machine")
        else:
            require(counts == 1 and len(payload) == 2 and payload[1] & 15 == 8, "unsupported_zero_length_prolog")
            boundary.update(unwind_adjustment_basis="v3_zero_prolog_small_allocation")
    else:
        for i, ip in enumerate(starts):
            final_machine = machine and i == len(starts)-1
            # A synthetic machine operation can share the first push's offset,
            # or be the single operation at the final byte of an entry stub.
            stub = final_machine and i == 0 and ip == prolog == span-1
            tied = i and starts[i-1] == ip and (ops[i-1][1] == 0 or final_machine)
            require((ip < prolog or stub) and (not i or starts[i-1] > ip or tied), "invalid_v3_code_order")
    for start, last, first, offsets in epilogs:
        cursor = pool+first
        decoded = [operation() for _ in offsets]
        if start <= pc <= last:
            require(not machine, "machine_epilog")
            effects = [delta for delta, _ in decoded]
            require(sum(effects) == sum(delta for _, delta in ops), "inconsistent_epilog_adjustment")
            # An operation whose instruction starts exactly at PC is still pending.
            remaining = [n for off, n in zip(offsets, effects) if start+off >= pc]
            if plan is not None:
                plan.select_epilog([action for _, action in decoded], len(offsets)-len(remaining), version=3)
            boundary.update(unwind_adjustment_basis="v3_epilog_descriptors",
                            unwind_epilog_start=start, unwind_epilog_last=last,
                            unwind_epilog_operations=len(offsets), unwind_epilog_remaining=len(remaining),
                            unwind_stack_adjustment=sum(remaining))
    return prolog, ops


def v2_return_suffix(image, begin, pc, boundary, *, plan=None):
    """Match a canonical V2 pop sequence and near return against file-backed code."""
    start, last = boundary["unwind_epilog_start"], boundary["unwind_epilog_last"]
    registers = boundary.pop("_pop_registers", None)
    require(registers is not None, "missing_epilog_primary")
    size = last-start+1
    offset, _ = image.extent(begin+start, size, code=True)
    data = image.data[offset:offset+size]
    position = 0
    boundaries = []
    for reg in registers:
        boundaries.append(position)
        if reg >= 8:
            require(data[position:position+1] == b"\x41", "epilog_instruction_conflict")
            position += 1
        require(data[position:position+1] == bytes([0x58+(reg & 7)]), "epilog_instruction_conflict")
        position += 1
    require(position == size-1 and data[-1] == 0xc3, "unsupported_epilog_transfer")
    require(pc-start in boundaries or pc == last, "not_epilog_instruction_start")
    remaining = sum(start+n >= pc for n in boundaries)
    if plan is not None:
        plan.select_epilog([("push", reg, 8) for reg in registers], len(registers)-remaining, version=2)
    boundary.update(unwind_adjustment_basis="v2_pop_return", unwind_epilog_operations=len(registers),
                    unwind_epilog_remaining=remaining, unwind_stack_adjustment=8*remaining,
                    unwind_epilog_file_offset=offset, unwind_epilog_code_sha256=sha(data))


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

    def position(self, rva, *, chains=False, boundaries=False, plan=None):
        index = bisect_right(self.begins, rva)-1
        require(index >= 0, "no_runtime_function")
        boundary = {} if boundaries else None
        first, parent = self._record(index, rva, chains, boundary, plan)
        seen = {index}
        records = [first]
        while parent is not None:
            require(len(records) < 16, "unwind_chain_limit")
            index = bisect_right(self.begins, parent[0])-1
            require(index >= 0 and struct.unpack_from("<III", self.data, 12*index) == parent,
                    "unconfirmed_unwind_parent")
            require(index not in seen, "cyclic_unwind_chain")
            seen.add(index)
            record, parent = self._record(index, None, True, boundary, plan)
            records.append(record)
        spans = sorted((r["unwind_record_offset"], r["unwind_record_length"]) for r in records)
        require(all(start+length <= nxt for (start, length), (nxt, _) in zip(spans, spans[1:])),
                "overlapping_unwind_records")
        # Secondary entries only describe saves. The primary allocation applies once.
        if len(records) > 1:
            first["unwind_parents"] = records[1:]
            first["unwind_stack_adjustment"] = records[-1]["unwind_stack_adjustment"]
        if boundary:
            if "unwind_epilog_start" in boundary:
                if first["unwind_version"] == 2:
                    begin = first["runtime_begin_rva"]
                    v2_return_suffix(self.image, begin, rva-begin, boundary, plan=plan)
                first["unwind_body_stack_bytes"] = first["unwind_stack_adjustment"]
            first.update(boundary)
        return first

    def _record(self, index, rva, chains, boundary, plan):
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
            direct = boundary if rva is not None and not secondary else None
            if flags and not prolog and not flags & 8 and (frame & 31) <= 1:
                direct = None  # Flagged zero-length entries need the grouped machine description.
            prolog, ops = version_three(payload, frame, flags & 8, prolog, end-begin, pc,
                                        boundary=direct, plan=plan)
            require(not secondary or plan is None or plan.frame is None, "secondary_frame_setup")
        else:
            prolog, ops = conventional(payload, count, version, prolog, end-begin, pc,
                                       chained=secondary, inherited=rva is None, boundary=boundary,
                                       plan=plan, frame=frame)
        require(not secondary or (all(delta == 0 for _, delta in ops) and
                                  (plan is None or plan.machine is None)), "secondary_stack_change")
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
    registers = {}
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
                registers = context_registers(stack_data[pos:pos+size], stack+pos, "exception_context")
        require(details["context_record_read"] and frames and frames[0]["reconstructed_control_matches"] is True,
                "exception_context_missing")
    else:
        registers = context_registers(header[0x348:0x448], 0x348, "header_context")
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
    return top, stack_data, sp, frames, excluded, ranges, registers


def reader_step(frames, index, prefix, ip, sp, caller, next_sp):
    # Once the two paths diverge, later rows at the same index need not be related.
    if index != prefix or index+1 >= len(frames):
        return None
    current, following = frames[index:index+2]
    fields = (current["ip"], current["sp"], current["return"], following["ip"], following["sp"])
    if any(v in (None, "0x0") for v in fields) or following.get("reconstructed_control_matches", True) is not True:
        return None
    return fields == tuple(map(hex, (ip, sp, caller, caller, next_sp)))


def reader_divergence(frames, index, ip, sp, slot, caller, top, data, excluded, *, machine_rsp=None):
    """Compare the conventional slot before the reader's next SP, without following it."""
    current, following = frames[index:index+2]
    result = dict(unwind_step_index=index, reader_slot_status="unavailable")
    if (current["ip"], current["sp"]) != (hex(ip), hex(sp)):
        result["reader_slot_status"] = "different_start"
        return result
    result.update(reader_return_matches_caller=current["return"] == hex(caller),
                  reader_next_ip_matches_caller=following["ip"] == hex(caller))
    if machine_rsp is not None:
        result.update(reader_slot_status="machine_frame",
                      reader_next_sp_matches_machine=following["sp"] == hex(machine_rsp))
        return result
    result["reader_next_sp_matches_slot"] = following["sp"] == hex(slot+8)
    try:
        next_sp = int(following["sp"], 16)
    except (TypeError, ValueError):
        return result
    if next_sp % 8 or not sp+8 <= next_sp <= top+len(data):
        result["reader_slot_status"] = "invalid_stack_position"
        return result
    if any(sp < end and start < next_sp for start, end in excluded):
        result["reader_slot_status"] = "overlaps_saved_record"
        return result
    pos = next_sp-top-8
    value = data[pos:pos+8]
    address = hex(int.from_bytes(value, "little"))
    result.update(reader_slot_offset=pos, reader_slot_sha256=sha(value),
                  reader_slot_matches_return=address == current["return"],
                  reader_slot_matches_next_ip=address == following["ip"])
    if address != current["return"] or address != following["ip"]:
        result["reader_slot_status"] = "word_conflict"
    else:
        result["reader_slot_status"] = "different_saved_slot"
    return result


class StackBlock(NamedTuple):
    top: int
    data: bytes
    offset: int
    index: int | None


def switched_stack(read, location, ranges, proof, resume):
    """Use an independently captured block only if its memory and file ranges are unique."""
    directory, count = location["window_table_offset"], location["window_block_count"]
    blocks = list(struct.iter_unpack("<QII", read(directory, 16*count)))
    hits = [i for i, (start, _, size) in enumerate(blocks) if start <= resume < start+size]
    require(hits, "machine_stack_not_saved")
    require(len(hits) == 1, "ambiguous_machine_stack")
    index = hits[0]
    require(all(item["unwind_stack_block_index"] != index for item in proof.get("unwind_stack_blocks", [])),
            "repeated_machine_stack")
    address, offset, length = blocks[index]
    end, = struct.unpack("<I", read(0x2008, 4))
    require(8 <= length <= 65536 and 0xffff800000000000 <= address <= (1 << 64)-length and
            not address % 8 and resume+8 <= address+length and
            directory+16*count <= offset <= end-length, "invalid_machine_stack")
    require(all(address+length <= start or stop <= address for start, stop, _ in ranges), "machine_stack_in_image")
    for i, (start, pos, size) in enumerate(blocks):
        if i == index:
            continue
        require((start+size <= address or address+length <= start) and
                (pos+size <= offset or offset+length <= pos), "ambiguous_machine_stack")
    data = read(offset, length)
    require(len(data) == length, "truncated_machine_stack")
    proof.setdefault("unwind_stack_blocks", []).append(
        dict(unwind_stack_block_index=index, stack_file_offset=offset, stack_byte_count=length,
             stack_block_sha256=sha(data)))
    return StackBlock(address, data, offset, index)


def machine_transition(block, sp, slot, error_bytes, excluded, read, location, ranges, proof, row):
    """A suspended RIP and its saved RSP form one transition, not a normal return."""
    top, data, _, _ = block
    start, end = slot-error_bytes, slot+40
    require(sp <= start and end <= top+len(data), "truncated_machine_frame")
    require(all(end <= lo or sp >= hi for lo, hi in excluded), "overlaps_saved_record")
    raw = data[start-top:end-top]
    ip, cs, flags, resume, ss = struct.unpack_from("<5Q", raw, error_bytes)
    frame = dict(machine_frame_offset=start-top, machine_frame_bytes=len(raw), machine_frame_sha256=sha(raw),
                 machine_error_code_present=bool(error_bytes), machine_rsp_offset=slot-top+24,
                 machine_rsp_sha256=sha(raw[-16:-8]))
    row["unwind_machine_frame"] = frame
    # Preserve the checked extent on a stop, but never publish the saved addresses.
    proof["unwind_machine_boundary"] = row
    require(cs & 3 == 0 and ss & 3 == 0, "machine_privilege_transition")
    require(cs & 0xfff8 and flags & 2 and ip >= 0xffff800000000000, "invalid_machine_control")
    require(resume >= 0xffff800000000000 and not resume % 8, "invalid_machine_rsp")
    if top <= resume < top+len(data):
        require(end <= resume <= top+len(data)-8, "invalid_machine_rsp")
        following = block
    else:
        following = switched_stack(read, location, ranges, proof, resume)
    require(all(resume+8 <= lo or resume >= hi for lo, hi in excluded), "overlaps_saved_record")
    frame["machine_resume_offset"] = resume-following.top
    if following.index is not None:
        frame["machine_resume_block_index"] = following.index
    return resume, following


def project(image, read, doc, mode, location, proof, modules, window):
    """Follow calculated positions independently of the reader's next frame."""
    top, data, sp, frames, excluded, ranges, registers = stack_source(read, doc, mode, location, proof)
    base = location["crash_image_base"]
    entry = location["triage_entry_offset"]
    rva = location["crash_ip_rva"]
    multi = modules is not None
    if multi:
        proof.update(unwind_directories=[], unwind_code_windows=[])
    else:
        modules = {entry: image}
    tables = {}
    block = StackBlock(top, data, proof["stack_file_offset"], None)
    for index in range(32):
        top, data, stack_offset, block_index = block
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
        plan = RegisterPlan() if multi else None
        row = tables[entry].position(rva, chains=multi, boundaries=multi, plan=plan)
        if multi:
            row["triage_entry_offset"] = entry
            if block_index is not None:
                row["unwind_stack_block_index"] = block_index
            plan.apply(row, registers, sp, top, len(data), stack_offset)
            if row.get("unwind_adjustment_basis") == "v2_pop_return":
                length = row["runtime_begin_rva"]+row["unwind_epilog_last"]-rva+1
                require(code["unwind_code_status"] == "matched" and code["window_covered_bytes"] >= length
                        and not code["window_dir64_rvas"], "unconfirmed_epilog_bytes")
        slot = sp+row["unwind_stack_adjustment"]
        require(slot <= top+len(data)-8, "return_outside_saved_stack")
        require(all(slot+8 <= start or sp >= end for start, end in excluded), "overlaps_saved_record")
        value = data[slot-top:slot-top+8]
        caller = int.from_bytes(value, "little")
        row.update(unwind_stack_offset=sp-top, unwind_slot_offset=slot-top, unwind_slot_sha256=sha(value))
        machine = plan is not None and plan.machine is not None
        next_sp, following = slot+8, block
        if machine:
            next_sp, following = machine_transition(block, sp, slot, plan.machine, excluded, read, location,
                                                   ranges, proof, row)
        elif multi and caller == 0:
            row["unwind_slot_zero"] = True
            proof["unwind_terminal_slot"] = row
            return "zero_return_slot"
        require(caller >= 0xffff800000000000, "unmapped_return")
        match = next(((begin, offset) for begin, end, offset in ranges if begin <= caller < end), None)
        require(match, "unmapped_return")
        begin, offset = match
        if offset in modules:
            modules[offset].extent(caller-begin, 1, code=True)
        same = reader_step(frames, index, proof["reader_agreement_prefix"], base+rva, sp, caller, next_sp)
        row.update(unwind_caller_entry=offset, unwind_caller_rva=caller-begin, reader_transition_agrees=same)
        if machine:
            del proof["unwind_machine_boundary"]
        if multi and same is False:
            proof["reader_divergence"] = reader_divergence(frames, index, base+rva, sp, slot, caller,
                                                            top, data, excluded,
                                                            machine_rsp=next_sp if machine else None)
        proof["unwind_steps"].append(row)
        if same is True:
            proof["reader_agreement_prefix"] += 1
        if offset not in modules:
            if len(tables) < len(modules):
                return "unvisited_caller_reference"
            return "different_loaded_module"
        if multi:
            plan.restore(row, registers, index, top, data, stack_offset, excluded)
        entry, base, rva, sp, block = offset, begin, caller-begin, next_sp, following
    return "frame_limit"


def unwind(image, read, doc, mode, location, *, modules=None, window=None):
    proof = dict(unwind_steps=[], reader_agreement_prefix=0, unwind_verified=False)
    try:
        stop = project(image, read, doc, mode, location, proof, modules, window)
    except Unavailable as exc:
        stop = str(exc)
    proof["unwind_stop"] = stop
    return proof
