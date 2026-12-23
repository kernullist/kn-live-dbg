"""Check synthetic cross-view reports with an independent JSON oracle."""
import argparse
import json
import subprocess
from pathlib import Path


def check_boundary_rounds(exe):
    run = subprocess.run([str(exe), "--boundary-json"], check=True, capture_output=True, text=True, timeout=45)
    reports = json.loads(run.stdout)
    expected = [(100, 101, 102), (102, 103, 104), (104, 105, 106), (106, 107, 100),
                (), (100, 101, 102), (100, 101, 102), (102, 103)]
    assert len(reports) == len(expected)
    since = {}
    for index, (report, calls) in enumerate(zip(reports, expected)):
        s = report["scheduling"]
        assert s["policy"] == "fair-fresh-batch-v1" and s["after_policy"] == "oldest-boundary-v1"
        assert s["success_revisit_measured"] is False
        assert s["candidates"] == s["attempted"] == len(report["records"]) == 8 and s["deferred"] == 0
        assert s["source_epoch"] == (1 if index < 6 else 2)
        assert report["coverage_complete"] is False
        if index in (0, 6):
            since = dict.fromkeys(range(100, 108), s["started_ms"])
        completed = calls[:2] if index != 7 else ()
        assert s["completed_boundaries"] == len(completed) and s["after_attempted"] == len(calls)
        waits = []
        for offset, pid in enumerate(completed, 1):
            end = report["comparison_finished_ms"] + offset
            waits.append(end - since[pid])
            since[pid] = end
        assert s["max_completed_boundary_wait_ms"] == max(waits, default=0)
        pending = s["finished_ms"] - min(since.values())
        assert s["max_pending_boundary_wait_ms"] == (0 if index == 7 else pending)
        assert [r["pid"] for r in report["records"]] == list(since)
        for r in report["records"]:
            pid, q = r["pid"], r["qualification"]
            assert q["attempted"] and q["after_attempted"] == (pid in calls)
            assert q["boundary_complete"] == (pid in completed)
            assert q["source_changed"] == (index == 7)
            if index == 7:
                assert r["reason"] == "source_changed"
            elif pid not in completed:
                assert r["reason"] == "qualification_budget" and not q["after"]["identity_valid"]
            elif pid == 100:
                assert r["reason"] == "identity_unavailable" and not q["budget_exceeded"]
            else:
                assert q["before"]["create_time"] == q["after"]["create_time"] == hex(100000 * (index + 2) + pid)
            assert r["suspicious"] == (pid in completed and pid != 100)
            assert r["unverified"] != r["suspicious"]
        assert report["unverified"] == 8 - report["suspicious"] == sum(r["unverified"] for r in report["records"])
    print("hidden-process boundary JSON oracle passed: 8 batches, short deadlines, failures and source changes")


def main():
    if not __debug__:
        raise RuntimeError("The JSON checks require Python assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    run = subprocess.run([str(args.exe.resolve()), "--json"], check=True,
                         capture_output=True, text=True, timeout=30)
    data = json.loads(run.stdout)
    assert data["schema"] == "kn-live-dbg.hidden-process.v1"
    assert data["policy"] == "lifetime-cross-view-v2"
    assert data["membership_scope"] == "discovery"
    assert data["consistency"] == "live_non_atomic"
    assert data["api_dependency"] == "shared_process_list"
    assert data["actor_attributed"] is False
    assert data["inventory_complete"] is True and data["coverage_complete"] is False
    assert data["suspicious"] == 1 and data["unverified"] == 3
    assert data["ignored"] == 3 and data["reconciled"] == 1
    assert data["ignored_auxiliary"] == 1 and data["ignored_terminating"] == 1
    assert data["ignored_race"] == 0
    assert data["warnings"] == ['synthetic "warning"\nwith newline']
    records = data["records"]
    assert len(records) == 7
    s = data["scheduling"]
    assert s["candidates"] == s["selected"] == s["attempted"] == s["after_attempted"] == 7
    assert s["deferred"] == 0 and s["completed_boundaries"] == 6
    assert all(r["qualification"]["after_attempted"] for r in records)
    assert [r["qualification"]["boundary_complete"] for r in records] == [True]*6 + [False]
    assert [r["state"] for r in records] == [
        "cross_view_discrepancy", "unverified", "unverified", "terminating",
        "reconciled", "auxiliary", "unverified"]
    assert [r["reason"] for r in records] == [
        "cid_only", "lifecycle_unavailable", "identity_changed", "terminating",
        "reconciled", "auxiliary", "qualification_budget"]
    assert records[1]["qualification"]["after"]["exit_time"] is None
    assert records[2]["qualification"]["stable_lifetime"] is False
    assert records[2]["has_exit_time"] is False
    assert records[6]["qualification"]["after"]["active_threads"] is None
    assert records[4]["kernel"] is False
    assert records[4]["qualification"]["kernel"] is True
    assert records[0]["eprocess"] == records[0]["qualification"]["after"]["eprocess"]
    assert records[0]["eprocess_scope"] == "qualification"
    assert records[0]["discovery_eprocess"] == "0x0"
    assert records[2]["eprocess_scope"] == "discovery"
    assert records[0]["image_scope"] == "discovery_pid_hint"
    for r in records:
        q = r["qualification"]
        if r["suspicious"]:
            assert q["stable_lifetime"] and q["kernel_complete"] and q["spi_complete"] and q["toolhelp_complete"]
            assert q["before"]["pid"] == q["after"]["pid"] == r["pid"]
            assert q["before"]["eprocess"] == q["after"]["eprocess"]
            assert q["before"]["create_time"] == q["after"]["create_time"]
            assert q["before"]["exit_time"] == q["after"]["exit_time"] == "0x0"
            assert q["before"]["active_threads"] > 0 and q["after"]["active_threads"] > 0
            assert q["before"]["state_transition"] is False and q["after"]["state_transition"] is False
        assert not (r["unverified"] and r["suspicious"])
    print("hidden-process JSON oracle passed: 7 retained dispositions and scoped requirements")
    run = subprocess.run([str(args.exe.resolve()), "--schedule-json"], check=True,
                         capture_output=True, text=True, timeout=30)
    rounds = json.loads(run.stdout)
    assert len(rounds) == 3
    ever_visited = set()
    for index, report in enumerate(rounds):
        scheduling = report["scheduling"]
        assert scheduling["policy"] == "fair-fresh-batch-v1"
        assert scheduling["candidates"] == len(report["records"]) == 257
        assert scheduling["attempted"] == scheduling["completed_boundaries"] == 128
        assert scheduling["deferred"] == report["unverified"] == 129
        assert scheduling["attempted"] + scheduling["deferred"] == scheduling["candidates"]
        assert scheduling["source_epoch"] == 1
        assert scheduling["success_revisit_measured"] is False
        assert scheduling["wait_scope"] == "discovered_pid_scheduling_hint"
        assert scheduling["started_ms"] <= report["comparison_started_ms"]
        assert report["comparison_finished_ms"] <= scheduling["finished_ms"]
        assert scheduling["max_serviced_wait_ms"] >= (5000 if index else 0)
        visited = set()
        for record in report["records"]:
            q = record["qualification"]
            assert not q["cancelled"] and not q["source_changed"]
            if q["attempted"]:
                visited.add(record["pid"])
                assert q["stable_lifetime"] and record["suspicious"]
                assert q["before"]["pid"] == q["after"]["pid"] == record["pid"]
                assert q["before"]["create_time"] == q["after"]["create_time"]
                assert q["before"]["eprocess"] == q["after"]["eprocess"]
            else:
                assert q["before"]["identity_valid"] is False
                assert q["after"]["identity_valid"] is False
                assert record["unverified"] and record["reason"] == "qualification_budget"
        assert len(visited) == 128
        assert len(ever_visited | visited) == min((index + 1) * 128, 257)
        ever_visited |= visited
    assert ever_visited == set(range(100, 357))
    print("hidden-process scheduling JSON oracle passed: all 257 candidates, 3 fresh batches")
    check_boundary_rounds(args.exe.resolve())


if __name__ == "__main__":
    main()
