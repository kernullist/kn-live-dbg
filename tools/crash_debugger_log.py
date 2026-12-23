"""Compare pinned AMD64 SDK debugger text with saved stack positions. Never execute log contents."""
from datetime import datetime, timedelta
import re
import struct

from crash_debugger_images import (WORD, image_pairs, image_targets, module_commands, module_receipts,
                                  number, table_warning)
from crash_image_reference import Unavailable, require
from owned_module_benchmark import sha


LOG_LIMIT = 4 << 20
ROW = re.compile(rb"([a-fA-F0-9]{2}) +("+WORD+rb") +("+WORD+rb") +(\S.*)")
CLOCK = re.compile(rb"Debug session time: ([A-Za-z]{3}) ([A-Za-z]{3}) +(\d{1,2}) +"
                   rb"(\d{1,2}):(\d\d):(\d\d)\.(\d{3}) (\d{4}) \(UTC ([+-]) (\d{1,2}):(\d\d)\)")
UPTIME = re.compile(rb"System Uptime: (\d{1,7}) days? +(\d{1,2}):([0-5]\d):([0-5]\d)\.(\d{3})")


def clock_matches(timestamp, uptime, ticks, elapsed):
    """Both SDK fields truncate FILETIME units to milliseconds. Avoid host locale and timezone."""
    stamp, span = CLOCK.fullmatch(timestamp), UPTIME.fullmatch(uptime)
    if not stamp or not span or ticks <= 0 or elapsed <= 0:
        return False
    try:
        month = b"Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split().index(stamp[2])+1
        day, hour, minute, second, ms, year = map(int, stamp.group(3, 4, 5, 6, 7, 8))
        when = datetime(year, month, day, hour, minute, second, ms*1000)
        if b"Mon Tue Wed Thu Fri Sat Sun".split()[when.weekday()] != stamp[1]:
            return False
        hours, minutes = int(stamp[10]), int(stamp[11])
        if hours*60+minutes > 14*60 or minutes >= 60 or int(span[2]) >= 24:
            return False
        zone = timedelta(hours=hours, minutes=minutes)*(1 if stamp[9] == b"+" else -1)
        lifetime = timedelta(days=int(span[1]), hours=int(span[2]), minutes=int(span[3]),
                             seconds=int(span[4]), milliseconds=int(span[5]))
        unit = timedelta(milliseconds=1)
        return (when-zone-datetime(1601, 1, 1))//unit == ticks//10000 and lifetime//unit == elapsed//10000
    except (ValueError, OverflowError):
        return False


def commands(line, mode, code, args, targets):
    """Accept a single, fixed initial selection. Other debugger contexts cannot supply the table."""
    if targets is not None:
        # SDK -logo output records the prompt and command but omits the debugger executable name.
        match = re.fullmatch(rb"(?:[0-9a-f]+: )?kd> ([^']+)", line)
        require(match, "unsupported_debugger_command")
        kind, command = "sdk_log", match[1]
    else:
        match = re.fullmatch(rb"(?:[0-9a-f]+: )?kd> (kd|cdb): Reading initial command '([^']+)'", line)
        require(match, "unsupported_debugger_command")
        kind, command = match[1].decode("ascii"), match[2]
    parts = [item.strip().lower() for item in command.split(b";")]
    require(3 <= len(parts) <= 16 and parts[0] == b".bugcheck" and parts[-1] == b"q",
            "unsupported_debugger_command")
    i = 1
    timed = parts[i] == b".time"
    if timed:
        i += 1
    if mode == "exception":
        ctx = re.fullmatch(rb"\.cxr ("+WORD+rb")", parts[i])
        require(ctx and number(ctx[1]) == args[2 if code == 0x3b else 3], "debugger_context_mismatch")
        i += 1
    elif parts[i].startswith(b"!errrec"):
        record = re.fullmatch(rb"!errrec ("+WORD+rb")", parts[i])
        require(mode == "top" and record and number(record[1]) == args[1], "debugger_context_mismatch")
        i += 1
    explicit = parts[i:i+2] == [b"r rip", b"r rsp"]
    require(explicit or mode != "exception", "debugger_context_mismatch")
    i += 2 if explicit else 0
    stack = re.fullmatch(rb"(kv?) ([0-9a-f]{1,2})", parts[i])
    require(stack and 0 < int(stack[2], 16) <= 128, "unsupported_debugger_stack_command")
    tail = parts[i+1:-1]
    if targets is not None:
        require(explicit and not timed and i == (4 if mode == "exception" else 3), "debugger_module_commands")
        tail = module_commands(tail, targets)
    else:
        require(tail in ([], [b"lm t n"]) or (tail and tail[0] == b"!analyze -v" and
                all(p in (b"!blackboxpnp", b"!blackboxntfs") or re.fullmatch(rb"lmvm [a-z0-9_]+", p)
                    for p in tail[1:])), "unsupported_debugger_command")
    return kind, timed, explicit, stack[1] == b"kv", int(stack[2], 16), tail


def parse(data, header, kernel, mode, ip, sp, *, targets=None, pdbs=None):
    require(0 < len(data) <= LOG_LIMIT and data.endswith(b"\n") and data.count(b"\n") <= 65536 and
            not re.search(rb"[\x00-\x08\x0b\x0c\x0e-\x1f]|\r(?!\n)", data), "invalid_debugger_log")
    raw = data.splitlines(keepends=True)
    require(all(len(line) <= 16384 for line in raw), "debugger_line_limit")
    lines = [line.strip() for line in raw]

    def unique(prefix):
        indices = [i for i, line in enumerate(lines) if line.startswith(prefix)]
        require(len(indices) == 1, "ambiguous_debugger_log")
        return indices[0]

    version = unique(b"Microsoft (R) Windows Debugger Version ")
    banner = re.fullmatch(rb"Microsoft \(R\) Windows Debugger Version (\d{1,5}(?:\.\d{1,5}){3}) AMD64", lines[version])
    require(banner, "unsupported_debugger_build")
    mini = unique(b"Mini Kernel Dump File:")
    base = unique(b"Kernel base =")
    prompts = [i for i, line in enumerate(lines) if b"kd>" in line]
    require(len(prompts) == 1, "ambiguous_debugger_log")
    prompt = prompts[0]
    stop = unique(b"Bugcheck code")
    require(unique(b"Arguments ") == stop+1, "debugger_stop_mismatch")
    heading = unique(b"# Child-SP")
    end = unique(b"quit:")
    if targets is not None:
        require(unique(b"Opened log file ") == 0 and lines[end] == b"quit:", "invalid_debugger_order")
    require(version < mini < base < prompt < stop and stop+1 < heading < end, "invalid_debugger_order")
    code, = struct.unpack_from("<I", header, 0x38)
    args = struct.unpack_from("<4Q", header, 0x40)
    tool, timed, explicit, verbose, limit, tail = commands(lines[prompt], mode, code, args, targets)
    address = re.fullmatch(rb"Kernel base = 0x("+WORD+rb") PsLoadedModuleList = 0x"+WORD, lines[base])
    require(address and number(address[1]) == kernel, "debugger_kernel_mismatch")
    ticks, = struct.unpack_from("<Q", header, 0xfa8)
    elapsed, = struct.unpack_from("<Q", header, 0x1030)
    times = [i for i, line in enumerate(lines) if line.startswith(b"Debug session time:")]
    spans = [i for i, line in enumerate(lines) if line.startswith(b"System Uptime:")]
    require(len(times) == 1+timed and spans == [i+1 for i in times] and base < times[0] < prompt and
            (not timed or stop+1 < times[1] < heading) and
            all(clock_matches(lines[i], lines[i+1], ticks, elapsed) for i in times), "debugger_clock_mismatch")
    check = re.fullmatch(rb"Bugcheck code ([a-fA-F0-9]{8})", lines[stop])
    values = re.fullmatch(rb"Arguments +("+WORD+rb"(?: +"+WORD+rb"){3})", lines[stop+1])
    require(check and number(check[1]) == code and values and
            tuple(map(number, values[1].split())) == args, "debugger_stop_mismatch")
    context = lines[stop+2:heading]
    registers = []
    for line in context:
        if not re.search(rb"\b(?:rip|rsp)=", line, re.I):
            continue
        single = re.fullmatch(rb"(rip|rsp)=("+WORD+rb")", line)
        combined = re.fullmatch(rb"rip=("+WORD+rb") +rsp=("+WORD+rb") +rbp="+WORD, line)
        if single:
            registers.append((single[1], number(single[2])))
        elif combined and mode == "exception":
            registers.append((b"cxr", (number(combined[1]), number(combined[2]))))
        else:
            raise Unavailable("debugger_context_mismatch")
    wanted = [(b"cxr", (ip, sp))] if mode == "exception" else []
    if explicit:
        wanted.extend(((b"rip", ip), (b"rsp", sp)))
    require(registers == wanted and not any(b"unable to read context" in line.lower() for line in context),
            "debugger_context_mismatch")
    title = b"# Child-SP RetAddr "+(b": Args to Child : " if verbose else b"")+b"Call Site"
    require(b" ".join(lines[heading].split()) == title, "unsupported_debugger_table")
    rows, receipts, warnings = [], [], []
    pos = sum(map(len, raw[:heading+1]))
    i = heading+1
    while i < end:
        if targets is not None and lines[i].startswith(b"*** WARNING:"):
            table_warning(lines[i], raw[i], pos, len(rows), targets, warnings)
            pos += len(raw[i])
            i += 1
            require(i < end and ROW.fullmatch(lines[i]), "invalid_debugger_table_notice")
        row = ROW.fullmatch(lines[i])
        if not row:
            break
        require(len(rows) < limit and number(row[1]) == len(rows), "invalid_debugger_ordinal")
        if verbose:
            require(re.fullmatch(rb": +(?:"+WORD+rb" +){4}: +\S.*", row[4]), "invalid_debugger_arguments")
        else:
            require(not row[4].startswith(b":"), "invalid_debugger_arguments")
        require(not rows or rows[-1][1] != 0, "debugger_rows_after_zero")
        rows.append((number(row[2]), number(row[3])))
        receipts.append(dict(debugger_row_offset=pos, debugger_row_bytes=len(raw[i]),
                             debugger_row_sha256=sha(raw[i])))
        pos += len(raw[i])
        i += 1
    require(rows and rows[0][0] == sp, "debugger_stack_origin_mismatch")
    if targets is not None:
        modules = module_receipts(raw, lines, i, end, pos, tail, targets, (ip, sp), mode, pdbs)
    elif not tail:
        require(i == end, "incomplete_debugger_table")
    elif tail[0] == b"lm t n":
        require(b" ".join(lines[i].split()) == b"start end module name", "incomplete_debugger_table")
    else:
        require(re.fullmatch(rb"\*{40,}", lines[i]), "incomplete_debugger_table")
    require(not any(ROW.fullmatch(line) for line in lines[i:]), "ambiguous_debugger_table")
    info = dict(debugger_kind=tool, debugger_version=banner[1].decode("ascii"),
                debugger_stack_command="kv" if verbose else "k", debugger_registers_checked=explicit,
                debugger_row_receipts=receipts)
    if targets is not None:
        unresolved = {m["triage_entry_offset"] for m in modules
                      if m["debugger_symbol_state"] == "none" or m.get("debugger_timestamp_flag")}
        require(all(w["triage_entry_offset"] in unresolved for w in warnings), "debugger_table_notice_mismatch")
        info.update(debugger_module_receipts=modules, debugger_stack_limit=limit, debugger_table_warnings=warnings)
    return rows, info


def projected_positions(read, header, location, proof):
    """Expand block-relative positions privately. Stacked RIP and restored RSP can be in different blocks."""
    blocks = {None: (struct.unpack_from("<Q", header, 0x2048)[0], proof["stack_file_offset"])}
    for block in proof.get("unwind_stack_blocks", []):
        index = block["unwind_stack_block_index"]
        require(0 <= index < location["window_block_count"], "debugger_block_mismatch")
        pos = location["window_table_offset"]+16*index
        top, offset, size = struct.unpack("<QII", read(pos, 16))
        require((offset, size) == (block["stack_file_offset"], block["stack_byte_count"]), "debugger_block_mismatch")
        blocks[index] = top, offset
    result = []
    for step in proof["unwind_steps"] + ([proof["unwind_terminal_slot"]] if "unwind_terminal_slot" in proof else []):
        base, offset = blocks[step.get("unwind_stack_block_index")]
        sp = base+step["unwind_stack_offset"]
        slot = step["unwind_slot_offset"]
        word = read(offset+slot, 8)
        require(sha(word) == step["unwind_slot_sha256"], "debugger_slot_mismatch")
        ret, = struct.unpack("<Q", word)
        if "unwind_machine_frame" in step:
            frame = step["unwind_machine_frame"]
            dest, _ = blocks[frame.get("machine_resume_block_index")]
            following = dest+frame["machine_resume_offset"]
            saved = read(offset+frame["machine_rsp_offset"], 8)
            require(sha(saved) == frame["machine_rsp_sha256"] and struct.unpack("<Q", saved)[0] == following,
                    "debugger_block_mismatch")
        else:
            following = base+slot+8 if ret else None
        require(not result or result[-1][2] == sp, "debugger_block_mismatch")
        result.append((sp, ret, following))
    return result


def compare_rows(rows, expected):
    """A disagreement ends positional alignment. Do not try to resynchronize on similar addresses."""
    checked = []
    matched = transitions = 0
    status = "incomplete"
    for i, ((sp, ret), (want_sp, want_ret, want_next)) in enumerate(zip(rows, expected)):
        if want_sp is None or want_ret is None:
            break
        item = dict(debugger_row_index=i, debugger_sp_equal=sp == want_sp, debugger_return_equal=ret == want_ret)
        checked.append(item)
        if (sp, ret) != (want_sp, want_ret):
            status = "conflict"
            break
        matched += 1
        if ret == 0:
            if i+1 == len(rows) == len(expected):
                status = "agrees_through_zero"
            break
        if want_next is None or i+1 == len(rows):
            break
        item["debugger_next_sp_equal"] = rows[i+1][0] == want_next
        if not item["debugger_next_sp_equal"]:
            status = "conflict"
            break
        transitions += 1
        if i+1 == len(expected):
            status = "prefix_agrees"
    return dict(status=status, debugger_expected_rows=len(expected), debugger_matching_rows=matched,
                debugger_matching_transitions=transitions, debugger_checked_rows=checked,
                debugger_uncompared_rows=len(rows)-len(checked))


def compare_logs(read, doc, mode, location, proof, logs, *, modules=None, pdbs=None):
    """The log supplies observations only. It cannot choose a caller, image or stack position."""
    header = read(0, 0x2080)
    table, = struct.unpack_from("<I", header, 0x2030)
    kernel, = struct.unpack("<Q", read(table+56, 8))
    if mode == "exception":
        details = doc["exception_context"]["details"]
        control, frames = details["exception_control"], details["exception_frames"]
    else:
        control, frames = doc["header"]["control_context"], doc["dbgeng"]["frames"]
    ip, sp = int(control["ip"], 16), int(control["sp"], 16)
    observed = []
    for i, frame in enumerate(frames):
        next_sp = frames[i+1]["sp"] if i+1 < len(frames) else None
        fields = frame["sp"], frame["return"], next_sp
        observed.append(tuple(int(value, 16) if value is not None else None for value in fields))
    targets = image_targets(read, modules) if modules is not None else None
    output, tables = [], {}
    for index, (role, data) in enumerate(logs):
        item = dict(debugger_input_role=role, status="unavailable", debugger_provenance_verified=False)
        output.append(item)
        try:
            rows, info = parse(data, header, kernel, mode, ip, sp, targets=targets, pdbs=pdbs)
            require(proof.get("unwind_code_windows") and ip == location["crash_image_base"]+location["crash_ip_rva"],
                    "debugger_start_unavailable")
            projected = projected_positions(read, header, location, proof)
            item.update(info, status="compared", debugger_vs_projection=compare_rows(rows, projected),
                        debugger_vs_reader=compare_rows(rows, observed))
            if targets is not None:
                tables[index] = rows
        except Unavailable as exc:
            item["reason"] = str(exc)
    return output, image_pairs(output, tables) if targets is not None else None


def assess_logs(report):
    assessment = dict(candidate="recorded_stack_matches_calculation", support=[], contrary=[], missing=[],
                      next="Compare register selection, debugger build and image availability on the same dump.")
    report["debugger_log_assessment"] = assessment
    for index, entry in enumerate(report["debugger_log_comparisons"]):
        root = f"/debugger_log_comparisons/{index}"
        if entry["status"] != "compared":
            assessment["missing"].append(root+"/reason")
            continue
        if not entry["debugger_registers_checked"]:
            assessment["missing"].append(root+"/debugger_registers_checked")
        result = entry["debugger_vs_projection"]
        bucket = {"conflict": "contrary", "incomplete": "missing"}.get(result["status"], "support")
        assessment[bucket].append(root+"/debugger_vs_projection")
    return bool(assessment["support"] and not assessment["contrary"] and not assessment["missing"])
