"""Compare activity request lifetimes and dispatch times with independent TDH reads."""
import argparse
from copy import deepcopy
from itertools import pairwise
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

import etl_file_disk_lifetimes as lifetimes
from etl_disk_waits import Unavailable
from etl_traceprocessor import DISK_PROGRAM, FILE_RECORD_PROGRAM, unpack


FILES = runpy.run_path(str(Path(__file__).with_name("test-etl-file-operations.py")))
DISK, WAITS, TDH, PIN, call, pin = (FILES[k] for k in ("DISK", "WAITS", "TDH", "PIN", "call", "pin"))
SEGMENTS = ("file_to_disk_init", "disk_init_to_switch_out", "switch_out_to_disk_end",
            "disk_end_to_ready", "ready_to_switch_in", "switch_in_to_file_end")


def verify(report, a, b, oracle, etl, markers, schedule, rows, pairs):
    result = report["result"]
    disk, files, data = (result[k] for k in ("disk_requests", "file_operations", "file_disk_lifetimes"))
    start, stop = markers[a], markers[b]
    tid = start["header_thread_id"]
    bounds, ready, transitions = schedule
    DISK["check_native"](disk["native_pages"], rows)
    selected = DISK["check_sdk"](disk["sdk_query"]["page"], rows, pairs)
    parts = DISK["scheduler_parts"](start, stop, bounds, ready, transitions)
    DISK["check_accounting"](disk["summary"], selected, parts, stop)
    span = FILES["WINDOWS"][a, b]
    FILES["compare_source"](oracle, etl, span, tid, disk, files)
    raw = subprocess.run([oracle, etl, "--file-window", *map(str, span)], capture_output=True, timeout=120, check=True)
    original = {r["record"]: r for r in map(json.loads, raw.stdout.splitlines()[:-1])}
    before, after, steps = TDH["intervals"](tid, a, int(start["raw_timestamp"]), int(stop["raw_timestamp"]),
                                            bounds[tid], transitions[tid])
    assert data["status"] == "compared" and not data["gaps"]
    assert data["same_request_established"] is data["cause_established"] is False and data["attributed_delay_ticks"] is None
    summary = data["summary"]
    assert not summary["disk_rows_without_wait_overlap"] and not summary["disk_rows_without_file_context"]
    assert len(summary["comparisons"]) == len(data["native_queries"]) == len(selected)
    assert len(summary["waiting_fragments"]) == len(selected)
    seen, waiting = set(), 0
    for fragment in summary["waiting_fragments"]:
        overlap = disk["summary"]["overlaps"][fragment["disk_overlap"]]
        assert overlap["state"] == "waiting_before_ready" and fragment["request_wait_order"] == "observed"
        assert len(fragment["comparison_indices"]) == 1 and not fragment["unresolved_disk_rows"]
        comparison = summary["comparisons"][fragment["comparison_indices"][0]]
        index = comparison["file_context"]
        context, query = files["summary"]["contexts"][index], data["native_queries"][index]
        assert index == query["file_context"] and query["binding_status"] == "temporal_candidate"
        assert query["reader"]["exit_code"] == 0 and query["page"]["lifetime_status"] == "boundaries_unobserved"
        assert comparison["request_wait_order"] == "observed" and overlap["table_rows"] == [context["disk_table_row"]]
        view = query["page"]["file_disk_lifetime"]
        for side, bound in (("before", before), ("after", after)):
            TDH["source_fields"](view["issuer_"+side], bound, ("record_ordinal", "raw_timestamp", "logger_id", "opcode"))
        first, last = (original[context[k]] for k in ("file_start_record", "file_end_record"))
        init, done = selected[context["disk_table_row"]]
        assert first["packet"] == last["packet"] != 0 and first["record"] not in seen
        seen.add(first["record"])
        # Derive the containing wait from the TDH stream, independently of
        # the reported fragment, selected ReadyThread or interval number.
        n = done["record_ordinal"]
        [(ordinal, x, y)] = [(k, s, t) for k, (running, s, t, _, _) in enumerate(steps, 1)
                             if not running and s["record_ordinal"] < n < t["record_ordinal"]]
        [r] = [p for p in ready[tid] if x["record_ordinal"] < p["record_ordinal"] < y["record_ordinal"]]
        assert x["old_state"] == 5 and ordinal == comparison["interval_ordinal"] == fragment["interval_ordinal"]
        assert (overlap["switch_start_record"], overlap["ready_record"], overlap["switch_stop_record"]) == (
            x["record_ordinal"], r["record_ordinal"], y["record_ordinal"])
        points = (init, x, done, r, y)
        records = [first["record"], *(p["record_ordinal"] for p in points), last["record"]]
        ticks = [first["tick"], *(int(p["raw_timestamp"]) for p in points), last["tick"]]
        assert all(u < v for seq in (records, ticks) for u, v in pairwise(seq))
        keys = ("file_start", "disk_init", "switch_out", "disk_end", "ready", "switch_in", "file_end")
        assert comparison["request_wait_records"] == dict(zip(keys, records))
        assert comparison["segment_ticks"] == dict(zip(SEGMENTS, (str(v-u) for u, v in pairwise(ticks))))
        assert sum(map(int, comparison["segment_ticks"].values())) == int(context["file_elapsed_ticks"])
        waiting += ticks[3]-ticks[2]
        print(*records, "wait to disk completion", ticks[3]-ticks[2], flush=True)
    assert waiting == DISK["POSITIVES"][a, b][1]
    assert summary["request_wait_ticks"] == dict(observed=str(waiting), other_order="0", unresolved="0")
    return seen


def controls(report):
    result = report["result"]
    common = report["pages"][0]["schedule"]["page"]
    window = common["activity_schedule"]
    original = result["file_disk_lifetimes"]
    episodes = {}
    for part in report["pages"]:
        for row in part["waits"]:
            if row["dispatch_relation"] == "waiting_ready_switch_in":
                interval = window["intervals"][row["interval_ordinal"]-1]
                points = interval["readiness"]
                episodes[interval["start"]["record_ordinal"]] = dict(switch_out=interval["start"],
                    ready_event=points["last_ready"] or points["first_ready"], switch_in=interval["end"],
                    interval_ordinal=row["interval_ordinal"])

    def replay(edit):
        queries = deepcopy(original["native_queries"])
        edit(queries)
        pending = iter(queries)
        return lifetimes.measure(lambda *_: next(pending), common, window, result, episodes)

    assert replay(lambda q: None) == original
    for edit in (lambda v: v.update(requested_disk_init=1),
                 lambda v: v.update(issuing_pid=9),
                 lambda v: v["issuer_after"].update(record_ordinal=1),
                 lambda v: v["disk_candidate_end"].update(transferred_bytes="2"),
                 lambda v: v.update(disk_response_ticks=v["file_disk_candidate"]["disk_elapsed_ticks"]),
                 lambda v: v.update(same_value_previous_end=None),
                 lambda v: v["file_disk_candidate"].update(file_key_to_disk_object="different"),
                 lambda v: v["file_disk_candidate"].update(before_disk_ticks="2"),
                 lambda v: v.update(same_request_established=True),
                 lambda v: v.update(cause_established=True)):
        changed = replay(lambda q: edit(q[1]["page"]["file_disk_lifetime"]))
        assert changed["status"] == "inconsistent_file_disk_evidence" and changed["summary"] is None
    for edit in (lambda q: q[0]["page"].update(source_sha256="0"*64),
                 lambda q: q[0]["page"]["lifetime_passes"][2]["coverage"].update(records_seen=1),
                 lambda q: q[1]["page"]["file_start"].update(logger_id=7),
                 lambda q: q[1]["page"]["file_disk_lifetime"]["issuer_before"].update(payload_sha256="0"*64),
                 lambda q: q[0]["reader"].update(exit_code=1), lambda q: q.reverse()):
        assert replay(edit)["status"] == "inconsistent_file_disk_evidence"
    limited = replay(lambda q: q[0]["reader"].update(stdout_bytes=lifetimes.MAX_PAGE_BYTES+1))
    assert limited["status"] == "lifetime_page_budget" and limited["summary"] is None
    assert limited["native_queries"][-1]["page"] is None
    failed = replay(lambda q: q[0].update(page=None))
    assert failed["status"] == "partial" and failed["summary"]["request_wait_ticks"] == dict(
        observed="3295", other_order="0", unresolved="5457")
    assert failed["native_queries"][0]["binding_status"] == "file_disk_reader_unavailable"
    assert failed["summary"]["comparisons"][0]["segment_ticks"] is None
    TDH["require_private"](failed["summary"])
    TDH["require_private"](failed["summary"]["comparisons"][1])
    TDH["require_private"](failed["summary"]["comparisons"][1]["segment_ticks"])
    TDH["require_private"](failed["summary"]["comparisons"][1]["request_wait_records"])


def repeated_endpoints(root, adapter, exe, etl, oracle, report, pairs, bounds):
    # The write and flush examples have no activity markers. Exercise
    # only the generation joins, without inventing a scheduler episode.
    (root/"wpt"/"Catalog").mkdir(parents=True)
    unpack(adapter, root, disk=True)
    common = report["pages"][0]["schedule"]["page"]
    pages = report["result"]["disk_requests"]["native_pages"]

    def read(*command):
        p = subprocess.run(command, check=True, capture_output=True, timeout=120)
        return dict(reader=dict(exit_code=p.returncode, stdout_bytes=len(p.stdout), stderr_bytes=len(p.stderr)),
                    page=json.loads(p.stdout))

    for tid, first, last, span, expected in (
            (11796, 86040, 86117, (86020, 86130), [(86029, 86040), (86029, 86081), (86038, 86040)]),
            (15792, 87770, 87790, (87725, 87804), [(87737, 87770)])):
        before, after = bounds[tid]
        endpoints = {r["record_ordinal"]: r for pair in pairs[tid] for r in pair}
        lo, hi = (endpoints[n]["raw_timestamp"] for n in (first, last))
        pid = before["payload_pid"]
        relation = "start_end" if (before["opcode"], after["opcode"]) == (1, 2) else "rundown_bracket"
        window = dict(start=dict(raw_timestamp=lo, header_process_id=pid, header_thread_id=tid, logger_id=before["logger_id"]),
                      stop=dict(raw_timestamp=hi), thread_evidence=dict(before=before, after=after, relation=relation, paired_record_pid=pid))
        args = [str(pid), str(tid), lo, hi]
        disk, timeline = FILES["etl_disk_waits"].prepare(read(root/DISK_PROGRAM, etl, *args),
                                                        lambda n, _: pages[n//128], common, window)
        assert timeline is not None, disk["status"]
        disk.update(status="measured", summary=dict(requests=timeline.requests))
        files = FILES["etl_file_operations"].measure(lambda: read(root/DISK_PROGRAM, etl, "--file-operations", *args),
            lambda ns: read(root/FILE_RECORD_PROGRAM, etl, PIN, ",".join(map(str, ns))), common, disk, window)
        FILES["compare_source"](oracle, etl, span, tid, disk, files)
        result, gaps = dict(native_queries=[]), set()

        def query(start, init):
            return read(exe, "--etl-file-lifetime", etl, "--sha256", PIN, "--record", str(start), "--disk-init", str(init))

        lifetimes.collect(query, common, window, disk, files, None, result, gaps)
        assert not gaps
        assert sorted((q["page"]["requested_file_start"], q["page"]["file_disk_lifetime"]["requested_disk_init"])
                      for q in result["native_queries"] if q["binding_status"] == "temporal_candidate") == expected


def overlaps():
    def point(n, at=None):
        return dict(record_ordinal=n, raw_timestamp=str(n if at is None else at))

    def candidate(completion, end):
        view = dict(disk_init=point(15), disk_candidate_end=point(completion))
        return dict(binding_status="temporal_candidate", page=dict(file_start=point(10), file_disk_lifetime=view,
                    io_completion=dict(candidate_end=point(end))))

    def part(lo, hi, active):
        return dict(start_qpc=str(lo), stop_qpc=str(hi), table_rows=active, state="waiting_before_ready",
                    switch_start_record=20, ready_record=60, switch_stop_record=70)

    episode = dict(interval_ordinal=2, switch_out=point(20), ready_event=point(60), switch_in=point(70))
    ops = dict(summary=dict(contexts=[dict(disk_table_row=i) for i in (1, 1, 2)], disk_rows_without_file_context=[]))
    periods = [part(20, 40, [1, 2]), part(40, 60, [2])]
    disk = dict(requests=[dict(table_row=i) for i in (1, 2)], overlaps=periods, waiting_before_ready_ticks="40")
    queries = [candidate(40, 80), candidate(40, 50), candidate(65, 85)]
    result = lifetimes.account(disk, ops, queries, {20:episode}, set())
    assert result["request_wait_ticks"] == dict(observed="20", other_order="20", unresolved="0")
    assert [p["comparison_indices"] for p in result["waiting_fragments"]] == [[0,1,2], [2]]
    assert [r["request_wait_order"] for r in result["comparisons"]] == ["observed", "other_order", "other_order"]
    assert not result["comparisons"][1]["segment_ticks"]
    for at in (59, 60, 70):
        changed = deepcopy(queries)
        changed[2]["page"]["file_disk_lifetime"]["disk_candidate_end"] = point(65, at)
        gaps = set()
        r = lifetimes.account(disk, ops, changed, {20:episode}, gaps)
        assert gaps == {"request_wait_order_unresolved"}
        assert r["request_wait_ticks"] == dict(observed="20", other_order="0", unresolved="20")
    one = dict(summary=dict(contexts=ops["summary"]["contexts"][:2], disk_rows_without_file_context=[2]))
    gaps = set()
    r = lifetimes.account(disk, one, queries[:2], {20:episode}, gaps)
    assert gaps == {"disk_without_file_context"} and r["request_wait_ticks"]["unresolved"] == "20"
    # The same request may intersect several distinct waits. Preserve
    # a contrary observation in the earlier wait, even with a later match.
    earlier = dict(interval_ordinal=1, switch_out=point(16), ready_event=point(18), switch_in=point(19))
    first = dict(part(16, 18, [1]), switch_start_record=16, ready_record=18, switch_stop_record=19)
    longer = dict(disk, waiting_before_ready_ticks="42", overlaps=[first, *periods])
    r = lifetimes.account(longer, ops, queries, {16:earlier, 20:episode}, set())
    assert [p["request_wait_order"] for p in r["waiting_fragments"]] == ["other_order", "observed", "other_order"]
    assert r["request_wait_ticks"]["other_order"] == "22"
    try:
        lifetimes.account(dict(disk, overlaps=periods*2), ops, queries, {20:episode}, set())
    except ValueError:
        pass
    else:
        raise AssertionError("overlapping spans counted twice")
    full = dict(summary=dict(contexts=[dict(disk_table_row=1)]*128, disk_rows_without_file_context=[2]))
    slices = [dict(part(i, i+1, [1]), ready_record=90, switch_stop_record=100) for i in range(20, 85)]
    long_wait = dict(episode, ready_event=point(90), switch_in=point(100))
    try:
        lifetimes.account(dict(disk, overlaps=slices, waiting_before_ready_ticks="65"), full,
                          [candidate(85, 110)]*128, {20:long_wait}, set())
    except Unavailable as exc:
        assert str(exc) == "request_wait_link_limit"
    else:
        raise AssertionError("excessive pair references admitted")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("exe", "etl", "oracle", "adapter"):
        parser.add_argument("--"+key, type=Path, required=True)
    parser.add_argument("--legacy-exe", type=Path, help="older reader with activity waits but without --disk-init")
    args = parser.parse_args()
    if not __debug__:
        parser.error("requires assertions")
    exe, etl, oracle, adapter = (v.resolve(strict=True) for v in (args.exe, args.etl, args.oracle, args.adapter))
    assert pin(etl) == PIN
    overlaps()
    rows, pairs = DISK["disk_records"](oracle, etl)
    _, _, groups, _ = WAITS["SCHED"]["ACTIVITY"]["read_oracle"](oracle, etl)
    markers = {r["record_ordinal"]: r for group in groups.values() for r in group}
    schedule = TDH["tdh"](oracle, etl)[3:]
    first = next(iter(FILES["WINDOWS"]))
    seen = set()
    option = "--file-disk-lifetimes"
    disk = ["--disk-requests", adapter, pin(adapter)]

    def select(a, b, program=exe):
        return [sys.executable, "-B", WAITS["CLI"], "--exe", program, "--exe-sha256", pin(program),
                "--etl", etl, "--sha256", PIN, "--start", str(a), "--stop", str(b)]

    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        for a, b in FILES["WINDOWS"]:
            query = [*select(a, b), *disk, option]
            if (a, b) == first:
                query.extend(["--file-names", "--fault-io"])
            path = root / f"waits {a}.json"
            receipt = call([*query, "--output", path], 0)
            report = json.loads(path.read_bytes())
            assert report["schema"] == "kn.etl_activity_waits.v7" and receipt["schema"] == "kn.etl_activity_waits_receipt.v7"
            assert receipt["report_sha256"] == pin(path) and receipt["file_disk_lifetimes_status"] == "compared"
            seen.update(verify(report, a, b, oracle, etl, markers, schedule, rows, pairs))
            if (a, b) != first:
                continue
            assert receipt["file_names_status"] == receipt["fault_io_status"] == "compared"
            TDH["require_private"](receipt)
            controls(report)
            repeated_endpoints(root, adapter, exe, etl, oracle, report, pairs, schedule[0])
            assert call([*query, "--check-report", pin(path)], 0)["status"] == "matched"
            assert call([*query, "--check-report", "0"*64], 1)["status"] == "mismatch"
            assert call([*query, "--output", path], 2) is None and pin(path) == receipt["report_sha256"]
            small = root/"paged.json"
            assert call([*select(a, b), option, "--output", small], 2) is None and not small.exists()
            call([*query, "--page-size", "2", "--output", small], 0)
            assert json.loads(small.read_bytes())["result"] == report["result"]
        for a, b, code, expected in ((87258, 87264, 0, "no_disk_requests"), (726753, 731848, 1, "file_operations_unavailable")):
            path = root/f"probe-{a}.json"
            receipt = call([*select(a, b), *disk, option, "--output", path], code)
            data = json.loads(path.read_bytes())["result"]["file_disk_lifetimes"]
            assert receipt["file_disk_lifetimes_status"] == data["status"] == expected and not data["native_queries"]
            if code:
                assert data["summary"] is None
            else:
                assert set(data["summary"]["request_wait_ticks"].values()) == {"0"}
        if args.legacy_exe:
            path = root/"legacy.json"
            query = [*select(*first, args.legacy_exe.resolve(strict=True)), *disk, option]
            receipt = call([*query, "--output", path], 1)
            data = json.loads(path.read_bytes())["result"]["file_disk_lifetimes"]
            assert receipt["file_disk_lifetimes_status"] == data["status"] == "partial"
            assert all(q["reader"]["exit_code"] == 2 and q["page"] is None for q in data["native_queries"])
            assert data["summary"]["request_wait_ticks"] == dict(observed="0", other_order="0", unresolved="8752")
            assert call([*query, "--check-report", pin(path)], 1)["status"] == "matched"
    assert seen == {373168, 373244, 397441, 398318, 418377, 452060}
    print("Six reads across four marked windows, disjoint wait totals, conflicts and replay passed.")


if __name__ == "__main__":
    main()
