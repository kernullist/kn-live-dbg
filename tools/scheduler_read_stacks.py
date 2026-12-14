"""Attach saved inline ReadyThread stacks only to launch-qualified cooperative READ waits."""

from owned_module_benchmark import check
import scheduler_io_wake as wake


def select(report, batches):
    """A READ without an episode stays in the comparison and never selects a nearby event."""
    check(len(batches) == 2, "expected cancellation and drain batches")
    rows, selected = [], set()
    for index, batch in enumerate(batches):
        check(len(batch["reads"]) == 2, "expected two issuing threads")
        for side, read in enumerate(batch["reads"]):
            match = read["episode"]
            if match is None:
                continue
            number = match["episode_index"]
            episode = report["actors"][side]["episodes"][number]
            records = [episode[k]["record_ordinal"] for k in ("switch_out", "ready_event", "switch_in")]
            check(records == match["scheduler_records"] and records[1] not in selected,
                  "different or repeated READ ReadyThread")
            selected.add(records[1])
            rows.append(dict(trace_stack_batch=index, actor=side, actor_episode=number,
                             trace_caller_pending_sequence=read["trace_caller_pending_sequence"],
                             trace_disposition_sequence=read["trace_disposition_sequence"],
                             ready_record=records[1], wake_query=None, stack_record=None, trace_stack_frames=None))
    return rows


def measure(report, comparison, runtime, source, coverage):
    gaps = set(comparison["gaps"])
    result = dict(status="partial", gaps=sorted(gaps), episodes=None, wake_queries=[], totals=None,
                  waking_thread_established=False, wait_cause_established=False, critical_path=None)
    if comparison["batches"] is None:
        return result

    rows = select(report, comparison["batches"])
    result.update(episodes=rows, totals={})
    common = dict(source, decoded_switches=coverage["switch_rows"])
    wake.collect(report, runtime, result, 4, gaps, source=common)
    for row in rows:
        if row["stack_record"] is not None:
            query = result["wake_queries"][row["wake_query"]]
            stack, = query["page"]["ready_stack"]["stack_records"]
            row["trace_stack_frames"] = stack["frame_count"]
    result.update(status="partial" if gaps else "evaluated", gaps=sorted(gaps))
    return result


def counts(result):
    totals = result["totals"]
    return dict(trace_read_stack_queries=len(result["wake_queries"]) if totals is not None else None,
                trace_read_stacks=totals["matched_wake_stacks"] if totals is not None else None)
