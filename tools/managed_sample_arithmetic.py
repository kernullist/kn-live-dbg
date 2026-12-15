"""Compare an owned process's private ETL with its supervised EventPipe recordings."""
from pathlib import Path
import runpy
from types import SimpleNamespace
import uuid

from managed_sample_trace import MAX_TRACE, positive, verify_controller, verify_supervision
from managed_sample_profile import check_transition, compare_profile
from managed_sample_unload import UnloadRecording, summarize, verify_lifetimes
from owned_module_benchmark import check, sha


RUN = "kn.managed_arithmetic_run.v1"
RESULT = "kn.managed_sample_replay.v7"
MAX_BUNDLE = 4 + 12 * (4 + MAX_TRACE)
MAX_ETL = 8 << 20


def read_etl(path, pin, exe, binary):
    """Use the same pinned Windows and native readers as the standalone checker."""
    def read(run_id, expected=pin):
        check(expected == pin, "different arithmetic ETL")
        args = SimpleNamespace(etl=str(path), sha256=pin, exe=exe, exe_sha256=binary,
                               run_id=run_id, require_code=True)
        module = runpy.run_path(str(Path(__file__).with_name("check-etl-clr-windows.py")))
        return module["read_windows"](args)
    return read


def check_declaration(main, generation, life, issues):
    i = generation["index"]
    body, w = generation["method"], life.window
    load, unload = life.load, life.unload
    check((w.serial, w.pid, w.tid) == (i+1, main.pid, body["tid"]) and
          (load.method, load.module, load.instance, load.token, load.start, load.size, load.flags, load.rejit or 0) ==
          (body["method_id"], body["module_id"], body["instance"], body["token"], body["start_address"],
           body["size"], generation["flags"], body["rejit_id"]), "different arithmetic method")
    bounds = check_transition(main.checkpoints, generation, life)
    for key in ("unload", "auxiliary_unload"):
        retired = generation[key]
        if retired:
            check(retired["tid"] == unload.tid, "different unload thread")
        else:
            issues.add("missing_method_unload")
    return bounds


def cross_check(events, report, main, generations, issues):
    """A thread sample must fall in the actual calculation, inside both observers' reads."""
    check(not events.samples and not events.switch_count and not events.thread_count and not events.process_count,
          "expected the private CLR-only recording")
    check(int(report["source_clock"]["header_perf_frequency"]) == main.frequency and events.width == 8,
          "different arithmetic clock or architecture")
    allowed = {"no_cpu_samples", "no_context_switches", "process_lifetime_unavailable",
               "thread_lifetime_unavailable", "missing_scheduled_sample", "no_start_reuse"}
    issues.update("etl_"+gap for gap in report["gaps"] if gap not in allowed)
    check(events.window_version == 2 and all(w.pid == main.pid and w.tid == main.stamps[0][-1]
                                             for w in events.windows), "missing or unrelated arithmetic run")
    if not report["arithmetic_windows"]:
        issues.add("missing_arithmetic_windows")
        return 0
    agreements = 0
    for g, life in zip(generations, events.lifetimes(main.frequency), strict=True):
        start, end = check_declaration(main, g, life, issues)
        w = life.window
        # Only the narrower QPC interval may supply a witness.
        g.update(work_begin_qpc=w.begin, work_end_qpc=w.end, window_marker_record=w.record,
                 arithmetic_jit_record=life.jit.record, arithmetic_load_record=life.load.record,
                 arithmetic_unload_record=life.unload.record)
        for phase, parent in enumerate(g["reads"], 1):
            point = events.code_reads.get((w.serial, phase))
            if point is None:
                issues.add("missing_child_read")
                continue
            if phase == 1:
                check(parent["end_qpc"] < start < point.begin, "misordered initial reads")
            else:
                check(point.tick < end < parent["begin_qpc"], "misordered final reads")
            mapping = tuple(parent[k] for k in ("allocation", "region", "region_size", "initial_protect",
                                                 "state", "protect", "type"))
            same_region = point.mapping() == mapping
            same_hash = point.digest.hex() == parent["jit_code_sha256"]
            parent.update(child_code_record=point.record, child_hash_agrees=same_hash,
                          child_region_agrees=same_region)
            if not same_region:
                issues.add("observer_region_disagreement")
            if not same_hash:
                issues.add("observer_hash_disagreement")
            agreements += int(same_region and same_hash)
    return agreements


def thread_pairs(result, report):
    """Account for all repeated starts separately from the kernel CPU comparison."""
    hits = [[] for _ in result["method_generations"]]
    for sample in result["samples"]:
        if sample["method_generation"] is not None:
            hits[sample["method_generation"]].append(sample)
    for generation, rows in zip(result["method_generations"], hits, strict=True):
        generation["arithmetic_thread_samples"] = len(rows)
    pairs = []
    for item in report["sampled_reuse_pairs"]:
        a, b = item["previous_window"] - 1, item["next_window"] - 1
        different = item["reuse_hashes_equal"] is False
        left = max(hits[a], key=lambda s: s["tick"], default=None)
        right = min(hits[b], key=lambda s: s["tick"], default=None)
        paired = different and left is not None and right is not None
        pairs.append(dict(before_generation=a, after_generation=b, same_method_id=item["same_method_id"],
                          first_eventpipe_ordinal=left["ordinal"] if left else None,
                          second_eventpipe_ordinal=right["ordinal"] if right else None,
                          sampled_digest_change=paired))
    return pairs


def analyze_arithmetic(raw, control, archive, challenge, reader, profile=None):
    check(type(control) is dict and control.get("nettrace_sha256") == sha(raw), "wrong arithmetic recording")
    seed = f'{challenge}{positive(control["challenge"]):016x}'.encode("ascii")
    run_id = uuid.UUID(bytes_le=bytes.fromhex(sha(seed)[:32])).hex
    main = UnloadRecording(run_id).parse(raw)
    typed, lost = verify_controller(control, main, True, unload=True, arithmetic=True)
    main.compare(typed, control["traceevent"]["loader"])
    supervision = verify_supervision(control, main, challenge)
    generations, errors, sibling, loader = verify_lifetimes(control, main, lost, archive)
    window = control["code_window"]
    check(window["run_id"] == run_id, "different arithmetic run")
    events, report = reader(run_id, window["arithmetic_etl_sha256"])
    issues = set(errors)
    agreements = cross_check(events, report, main, generations, issues)
    result = summarize(control, main, archive, lost, supervision, generations, sorted(issues), sibling, loader)
    result["arithmetic_archive_sha256"] = result.pop("unload_archive_sha256")
    result.update(arithmetic_etl=report, matching_observer_reads=agreements, thread_reuse_pairs=thread_pairs(result, report),
                  sequence_point_ticks=main.points,
                  sample_time_bytes_verified=False, execution_independently_verified=False)
    if profile is not None:
        read_profile, ready = profile
        merged, other = read_profile(run_id)
        comparison = compare_profile(dict(control, supervisor_ready_qpc=ready), result, events, merged, other,
                                     main.checkpoints)
        result.update(managed_status=result["status"], merged_etl=other, merged_profile=comparison,
                      status=comparison["status"])
    return result
