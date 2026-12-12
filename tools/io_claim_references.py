"""Cross-check directory request outcomes using the original status block and a second thread's packet."""
import io
import json
from collections import Counter

import claim_cohort as cohort
from owned_module_benchmark import encoded, sha


FAMILY = "kn.io_reference"
READER = cohort.directory.READER
CANCELLED = 0xc0000120
OUTCOMES = {0: cohort.directory.SUCCESS, CANCELLED: cohort.directory.ABORT}
TRUST = "two_channels_same_local_collector"


def bound(rows, calls):
    """Require two distinct pending requests and an intact wait-any transcript before joining receipts."""
    plan = rows[0]
    width = plan["terminal_word_bytes"]
    handles, contexts, directories = set(), set(), set()
    if not plan["event_qpc_frequency"]:
        return False
    expected = [("plan", 0)]
    for g in (1, 2):
        expected.extend((name, g) for name in ("admit", "issue", "submit", "probe"))
        op = calls[g]
        if not {"admit", "issue", "submit", "probe", "result", "release"} <= op.keys():
            return False
        admit, sub, probe, final, release = (op[k] for k in ("admit", "submit", "probe", "result", "release"))
        if (admit["stage"] != "ready" or not sub["ok"] or probe["ok"] or probe["error"] != 996 or
                probe["event_result"] != 258 or final["event_result"] != 0 or not release["close_attempted"] or
                release["quiesce_result"] != 0 or release["event_error"] is not None or release["directory_error"] is not None):
            return False
        event = admit["created_event"]
        for call in (op[k] for k in ("submit", "probe", "cancel", "result", "release") if k in op):
            if (call["directory_handle"] != sub["directory_handle"] or call["overlapped"] != sub["overlapped"] or
                    call.get("operation_event", event) != event or call.get("checked_event", event) != event):
                return False
        directories.add((admit["volume"], admit["file_id"]))
        handles.update((sub["directory_handle"], event))
        contexts.add(sub["overlapped"])
    if (len(directories) != 2 or len(handles) != 4 or len(contexts) != 2 or
            any(int(v) >= 1 << (8 * width) for v in handles | contexts)):
        return False

    # A wait controls collection order only. It says nothing about success or cancellation.
    expected.append(("monitor", 0))
    monitor = next((r for r in rows if r["kind"] == "monitor"), None)
    active = [1, 2]
    for wait in (r for r in rows if r["kind"] == "wait"):
        if (not monitor or wait["generations"] != active or
                wait["timeout_ms"] != max(0, plan["wait_ms"] - (wait["start"] - monitor["tick"]))):
            return False
        for g, slot in zip(active, wait["event_witness"]["slots"], strict=True):
            event = calls[g]["admit"]["created_event"]
            if slot["wait_input"] != event or slot["operation_event"] != event:
                return False
        expected.append(("wait", 0))
        if wait["result"] < len(active):
            finished = [active.pop(wait["result"])]
        else:
            finished, active = active, []
            expected.extend(("cancel", g) for g in finished)
        for g in finished:
            expected.extend([("result", g), ("release", g)])
    expected.append(("end", 0))
    return not active and expected == [(r["kind"], r["generation"]) for r in rows]


def ordered(rows):
    """Only compare timestamps taken on the issuer thread here."""
    previous = 0
    for row in rows:
        if row["kind"] == "submit":
            ticks = row["submit_begin_qpc"], row["submit_return_qpc"]
        elif row["kind"] == "wait":
            witness = row["event_witness"]
            ticks = witness["wait_begin_qpc"], witness["wait_return_qpc"]
        elif row["kind"] == "result" and row["terminal_block"]:
            ticks = [row["terminal_block"]["qpc"]]
        else:
            continue
        for tick in ticks:
            if not tick or int(tick) <= 0 or int(tick) < previous:
                return False
            previous = int(tick)
    return True


def receipts(plan, port, calls):
    """Reject an ambiguous private port as a whole. Arrival order need not match generation order."""
    if (not port or not 0 < int(port["port"] or 0) < 1 << (8 * plan["terminal_word_bytes"]) or
            port["setup_win32"] or not port["receiver_tid"] or port["receiver_tid"] == plan["tid"] or
            port["overflow"] or port["last_remove_status"] != 258 or len(port["packets"]) != 2):
        return {}
    result = {}
    previous = 0
    for i, packet in enumerate(port["packets"]):
        g = int(packet["key"] or 0)
        if g not in calls or g in result:
            return {}
        sub = calls[g]["submit"]
        link = sub["terminal_association"]
        begin, finish = (int(packet[k] or 0) for k in ("begin_qpc", "end_qpc"))
        if (not link or link["win32"] or link["port"] != port["port"] or link["returned"] != port["port"] or
                port["port"] in (sub["directory_handle"], sub["operation_event"]) or link["key"] != packet["key"] or
                packet["context"] != sub["overlapped"] or not 0 < begin <= finish or
                begin < previous or finish < int(sub["submit_begin_qpc"])):
            return {}
        result[g] = (i, packet)
        previous = finish
    return result


def inspect_request(plan, op, receipt, lines):
    sub, final = op["submit"], op["result"]
    block = final["terminal_block"]
    width = plan["terminal_word_bytes"]
    request = dict(generation=sub["generation"], submit=lines[sub["seq"]], result=lines[final["seq"]],
                   block_status=None, block_information=None, packet=None, terminal_outcome=None,
                   win32_matches=None, reason="block_unavailable")
    if receipt:
        i, packet = receipt
        request["packet"] = dict(index=i, end=lines[-1], status=packet["status"], information=packet["information"])
    if not block:
        return request
    raw = bytes.fromhex(block["words_hex"])
    if len(raw) != width * 2:
        return dict(request, reason="word_width_mismatch")
    word = int.from_bytes(raw[:width], "little")
    information = int.from_bytes(raw[width:], "little")
    status = word & 0xffffffff
    if word >> 32 not in ((0, 0xffffffff) if status >> 31 else (0,)):
        return dict(request, reason="invalid_status_extension")
    request.update(block_status=status, block_information=str(information))
    if plan["terminal_source"] == "event":
        return dict(request, reason="event_only")
    if not receipt:
        return dict(request, reason="port_unqualified")
    if status != packet["status"] or str(information) != packet["information"]:
        return dict(request, reason="channels_disagree")
    if status not in OUTCOMES or (status == 0 and information > plan["buffer_bytes"]):
        return dict(request, reason="unsupported_result")

    # The Win32 observation participates only in the comparison, never in the label.
    # InternalHigh on cancellation is not a transferred-byte count.
    matches = (final["ok"] and final["bytes"] == information) if status == 0 else (
        not final["ok"] and final["error"] == 995)
    return dict(request, terminal_outcome=OUTCOMES[status], win32_matches=matches,
                reason="corroborated" if matches else "win32_conflict")

def source(raw, pin):
    lines = []
    # The separate --completion-port protocol is a valid input but has no second terminal observer.
    header = json.loads(raw[:4097].split(b"\n", 1)[0].decode("utf-8-sig"), object_pairs_hook=READER["unique"])
    is_port = isinstance(header, dict) and header.get("schema") == READER["PORT_SCHEMA"]
    rows, gaps, tail = READER["read_journal_stream"](io.BytesIO(raw), pin, port=is_port, event_lines=lines, cite_all=True)
    plan = rows[0]
    report = dict(schema=FAMILY + "_journal.v1", source_sha256=pin, trust=TRUST, complete=False,
                  terminal_source=plan.get("terminal_source"), coverage=cohort.fraction(0, plan["requests"]),
                  committed_lines=len(rows), missing_sequences=gaps, trailing_bytes=tail, requests=[])

    def rejected(reason):
        return plan["run"], dict(report, state=reason)

    if plan["schema"] not in READER["RESULT_SCHEMAS"]:
        return rejected("unsupported_journal")
    if gaps or tail or rows[-1]["kind"] != "end":
        return rejected("incomplete_journal")
    calls = {g: {r["kind"]: r for r in rows if r["generation"] == g} for g in (1, 2)}
    if not bound(rows, calls):
        return rejected("requests_unqualified")
    if not ordered(rows):
        return rejected("clock_unqualified")
    port = rows[-1]["terminal_port"]
    if plan["terminal_source"] == "event" and (
            port is not None or any(op["submit"]["terminal_association"] is not None for op in calls.values())):
        return rejected("unexpected_port")
    packets = receipts(plan, port, calls)
    requests = [inspect_request(plan, op, packets.get(g), lines) for g, op in calls.items()]
    known = sum(bool(r["terminal_outcome"]) for r in requests)
    complete = all(r["win32_matches"] is True for r in requests)
    state = "corroborated" if complete else "win32_conflict" if known == 2 else "unconfirmed"
    return plan["run"], dict(report, requests=requests, state=state, complete=complete, coverage=cohort.fraction(known, 2))


def sources(registration):
    """One source per digest. Distinct encodings of the same provider run cannot be separate observations."""
    reports, runs = {}, {}
    for case in registration.cases:
        pin = case["source_sha256"]
        if case["family"] != "io" or pin in reports:
            continue
        raw = registration.originals[pin]
        if raw is not None:
            try:
                runs[pin], reports[pin] = source(raw, pin)
                continue
            except cohort.INVALID:
                pass
        reports[pin] = dict(source_sha256=pin, state="source_missing" if raw is None else "source_invalid",
                            requests=[], complete=False)
    counts = Counter(runs.values())
    for pin, run in runs.items():
        if counts[run] > 1:
            reports[pin] = dict(source_sha256=pin, state="repeated_run", requests=[], complete=False)
    return reports


def question(row, report):
    selection = row["selection"]
    generation = selection.get("generation")
    reference = "unknown"
    reason = "unsupported_question"
    evidence_id = None
    if report and row["claim"] in OUTCOMES.values() and not selection["completion_port"]:
        reason = report["state"]
        if report["requests"]:
            reason = "generation_unavailable"
            for request in report["requests"]:
                if request["generation"] != generation:
                    continue
                reason = request["reason"]
                outcome = request["terminal_outcome"]
                if outcome:
                    reference = "supported" if row["claim"] == outcome else "refuted"
                    evidence_id = sha(encoded([FAMILY + "_evidence.v1", row["source_sha256"], generation,
                                               request["packet"]["index"], request["result"]["line_sha256"]]))
    return dict(case=row["case"], family=row["family"], claim=row["claim"], source_sha256=row["source_sha256"],
                generation=generation, terminal_reference=reference, reason=reason, terminal_evidence_id=evidence_id,
                submitted_reference=row["reference"], submitted_conflict=cohort.conflict(reference, row["reference"]),
                native_verdict=row["policy_verdict"], native_conflict=cohort.conflict(reference, row["policy_verdict"]))


def adjudicate(registration, execution):
    reports = sources(registration)
    questions = [question(row, reports.get(row["source_sha256"])) for row in execution["questions"]]
    references = [q["terminal_reference"] for q in questions]
    scores, paired, matches = cohort.rescore(execution, references)
    for q, values in zip(questions, matches, strict=True):
        q["matches_terminal"] = values
    verified = sum(r["complete"] for r in reports.values())
    known = len(questions) - references.count("unknown")
    complete = (execution["complete"] and verified == len(reports) and known == len(questions) and
                all(q["native_conflict"] is False and not q["submitted_conflict"] for q in questions))
    return dict(schema=FAMILY + "_report.v1", trust=TRUST, complete=complete, execution=execution,
                corroborated_io_sources=cohort.fraction(verified, len(reports)),
                adjudicated_claims=cohort.fraction(known, len(questions)),
                submitted_conflicts=sum(q["submitted_conflict"] is True for q in questions),
                native_conflicts=sum(q["native_conflict"] is True for q in questions),
                sources=list(reports.values()), questions=questions, terminal_scores=scores, paired_terminal_correct=paired)
