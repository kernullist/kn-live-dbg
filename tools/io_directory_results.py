"""Read terminal results from the two owned OVERLAPPED requests and their optional private completion port."""
import hashlib
import re


def validate(row, check, uint, decimal):
    kind = row["kind"]

    def shape(value, names):
        check(type(value) is dict and set(value) == set(names.split()), "unexpected directory result fields")

    def number(value):
        if value is not None:
            decimal(value)

    if kind == "plan":
        check(row.get("terminal_source") in ("event", "port") and row.get("requests") == 2, "unexpected directory result plan")
        check(uint(row.get("terminal_word_bytes")) in (4, 8), "invalid result word width")
        return ("terminal_source", "terminal_word_bytes")
    if kind == "submit":
        association = row.get("terminal_association")
        if association is not None:
            shape(association, "port returned key win32")
            number(association["port"])
            number(association["returned"])
            decimal(association["key"])
            uint(association["win32"])
        return ("terminal_association",)
    if kind == "result":
        block = row.get("terminal_block")
        if block is not None:
            shape(block, "qpc words_hex")
            number(block["qpc"])
            check(isinstance(block["words_hex"], str) and re.fullmatch(r"(?:[0-9a-f]{16}|[0-9a-f]{32})", block["words_hex"]),
                  "invalid original OVERLAPPED result words")
        return ("terminal_block",)
    if kind == "end":
        port = row.get("terminal_port")
        if port is not None:
            shape(port, "port setup_win32 receiver_tid last_remove_status overflow packets")
            number(port["port"])
            uint(port["setup_win32"])
            uint(port["receiver_tid"])
            if port["last_remove_status"] is not None:
                uint(port["last_remove_status"])
            check(type(port["overflow"]) is bool and type(port["packets"]) is list and len(port["packets"]) <= 2,
                  "invalid completion packet extent")
            for pkt in port["packets"]:
                shape(pkt, "key context begin_qpc end_qpc status information")
                for key in ("key", "context", "begin_qpc", "end_qpc"):
                    number(pkt[key])
                uint(pkt["status"])
                decimal(pkt["information"])
        return ("terminal_port",)
    return ()


def compare(rows, lines, selected):
    """Qualify original result words first. Require separate key and context agreement for a port receipt."""
    plan, end = rows[0], rows[-1]
    source = plan["terminal_source"]
    report = dict(source=source, status="original_results_unqualified", requests=[], port_status=None)
    if (end["kind"] != "end" or plan["requests"] != 2 or selected not in (1, 2) or
            len(rows) != len(lines) or any(r["seq"] != i or r["run"] != plan["run"] for i, r in enumerate(rows))):
        return report
    port = end["terminal_port"]
    wait = [r for r in rows if r["kind"] == "wait"]
    if (len(wait) != 2 or wait[0]["generations"] != [1, 2] or wait[0]["result"] != selected-1 or
            wait[1]["generations"] != [3-selected] or wait[1]["result"] != 258):
        return report
    wait_return = int(wait[0]["event_witness"]["wait_return_qpc"] or 0)
    next_begin, next_return = (int(wait[1]["event_witness"][k] or 0) for k in ("wait_begin_qpc", "wait_return_qpc"))
    cutoff = int((end["rename_reference"] or {}).get("begin_qpc") or 0)
    if not 0 < wait_return <= next_begin <= next_return <= cutoff:
        return report
    if source == "port":
        report["port_status"] = "completion_packets_unqualified"
    elif port is not None:
        return report

    def reference(i):
        return dict(line=i+1, sha256=hashlib.sha256(lines[i]).hexdigest())

    associations, operations, dirs, events = [], [], [], []
    for g in (1, 2):
        indices = {k: [i for i, r in enumerate(rows) if r["kind"] == k and r["generation"] == g] for k in
                   ("admit", "submit", "probe", "cancel", "result", "release")}
        if any(len(v) != (int(g != selected) if k == "cancel" else 1) for k, v in indices.items()):
            return report
        a, s, p, f, z = [indices[k][0] for k in ("admit", "submit", "probe", "result", "release")]
        admit, sub, probe, final, release = (rows[i] for i in (a, s, p, f, z))
        cancels = indices["cancel"]
        calls = [sub, probe, final, release] + [rows[i] for i in cancels]
        block = final["terminal_block"]
        if (not a < s < p < wait[0]["seq"] < f < z or admit["stage"] != "ready" or not sub["ok"] or
                not all(r["directory_handle"] == sub["directory_handle"] and r["overlapped"] == sub["overlapped"] for r in calls) or
                not all(r["operation_event"] == admit["created_event"] for r in calls if r["kind"] != "release") or
                not all(r["checked_event"] == admit["created_event"] for r in (probe, final, release)) or
                probe["ok"] or probe["error"] != 996 or probe["event_result"] != 258 or final["event_result"] != 0 or
                not release["close_attempted"] or release["quiesce_result"] != 0 or
                any(release[k] is not None for k in ("quiesce_error", "directory_error", "event_error")) or not block):
            return report
        tick = int(block["qpc"] or 0)
        begin, ret = (int(sub[k] or 0) for k in ("submit_begin_qpc", "submit_return_qpc"))
        if (not 0 < begin <= ret <= wait_return or
                (g == selected and (z >= wait[1]["seq"] or not wait_return <= tick <= next_begin)) or
                (g != selected and not next_return <= tick <= cutoff)):
            return report
        raw = bytes.fromhex(block["words_hex"])
        width = plan["terminal_word_bytes"]
        if len(raw) != width*2 or any(int(sub[k]) >= 1 << (8*width) for k in ("overlapped", "directory_handle", "operation_event")):
            return report
        word, info = (int.from_bytes(v, "little") for v in (raw[:width], raw[width:]))
        expected = 0 if g == selected else 0xc0000120
        high = word >> 32
        if (word & 0xffffffff != expected or high not in ((0, 0xffffffff) if width == 8 and expected >> 31 else (0,)) or
                (g == selected and (not final["ok"] or final["error"] is not None or not 0 < info == final["bytes"] <= plan["buffer_bytes"])) or
                (g != selected and (final["ok"] or final["error"] != 995 or final["bytes"] is not None or
                                    not rows[cancels[0]]["ok"] or not wait[1]["seq"] < cancels[0] < f))):
            return report
        if source == "event" and sub["terminal_association"] is not None:
            return report
        associations.append(sub["terminal_association"])
        operations.append(sub["overlapped"])
        dirs.append(sub["directory_handle"])
        events.append(admit["created_event"])
        report["requests"].append(dict(generation=g, submit=reference(s), result=reference(f), block_qpc=block["qpc"],
                                       pointer_bytes=width, words_sha256=hashlib.sha256(raw).hexdigest(), ntstatus=expected,
                                       information=str(info), transferred=final["bytes"], completion_packet=None))
    if len(set(operations)) != 2 or len(set(dirs+events)) != 4:
        return report
    report["status"] = "both_original_results_observed"
    if source == "event":
        return report
    if (not port or not port["port"] or port["port"] in dirs+events or not port["receiver_tid"] or port["receiver_tid"] == plan["tid"] or
            port["setup_win32"] or port["overflow"] or port["last_remove_status"] != 0x102 or len(port["packets"]) != 2):
        return report
    if any(not a or a["win32"] or a["port"] != port["port"] or a["returned"] != port["port"] or a["key"] != str(g)
           for g, a in enumerate(associations, 1)):
        return report
    receipts = {}
    previous = 0
    for i, packet in enumerate(port["packets"]):
        key = packet["key"]
        if key not in ("1", "2") or key in receipts:
            return report
        g = int(key)
        observed = report["requests"][g-1]
        sub = rows[observed["submit"]["line"]-1]
        begin, finish = (int(packet[k] or 0) for k in ("begin_qpc", "end_qpc"))
        if (packet["context"] != operations[g-1] or packet["status"] != observed["ntstatus"] or
                packet["information"] != observed["information"] or not 0 < begin <= finish <= cutoff or
                begin < previous or finish < int(sub["submit_begin_qpc"]) or (g != selected and finish < next_return)):
            return report
        receipts[key] = dict(index=i, **reference(len(rows)-1))
        previous = finish
    for observed in report["requests"]:
        observed["completion_packet"] = receipts[str(observed["generation"])]
    report["port_status"] = "both_kernel_completion_packets_observed"
    return report
