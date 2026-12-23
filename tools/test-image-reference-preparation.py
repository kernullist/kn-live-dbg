"""Independent dispatch model and asynchronous reference-preparation contracts."""
import argparse
from collections import deque
import json
from pathlib import Path
import subprocess


class Oracle:
    checks = 0

    def check(self, value, reason):
        self.checks += 1
        if not value:
            raise AssertionError(reason)


def run(exe, *arguments):
    result = subprocess.run([str(exe.resolve()), *arguments], capture_output=True, text=True, encoding="utf-8", timeout=90)
    if result.returncode:
        raise AssertionError(f"fixture exit {result.returncode}: {result.stderr}")
    return json.loads(result.stdout)


def worker_signals(report, taken):
    signals = report["worker_signals"]
    names = ("after_submit", "after_take", "after_abandon", "after_cancel", "after_expiry")
    if set(signals) != {"schema", *names} or signals["schema"] != "kn.preparation_worker_signals.v1":
        raise ValueError("unknown preparation worker counters")
    values = [report["worker_waiters"], *(signals[k] for k in names)]
    if not all(isinstance(x, str) and x.isascii() and x.isdecimal() and len(x) <= 20 and
               str(int(x)) == x and int(x) < 2**64 for x in values):
        raise ValueError("invalid preparation worker counter")
    waiting, submits, takes, abandoned, cancelled, expired = map(int, values)
    if (waiting + int(report["running"]) > 2 or submits > int(report["admitted"]) or takes > taken or
            abandoned + cancelled > int(report["abandoned"]) or
            abandoned + int(report["expired_ready"]) > int(report["discarded_ready"]) or
            cancelled > int(report["normal"]["cancelled"]) or expired > int(report["expired_ready"])):
        raise ValueError("more worker signals than dispatch opportunities")
    return {k: int(signals[k]) for k in names}


def contract(check, report, content=False):
    check(report["schema"] == "kn.image_reference_preparation.v1" and
          report["success_scope"] == ("file_lease_prepared_not_live_image_verified" if content else "metadata_prepared_not_live_image_verified") and
          report["phase"] == ("content" if content else "metadata"), "preparation cannot qualify live bytes")
    check(not report["hard_deadline_enforced"] and not report["native_io_cancellation_guaranteed"] and
          not report["shutdown_in_normal_samples"] and not report["hard_process_memory_bound"], "bounded cancellation and allocation claims")
    check(int(report["resident"]) == sum(int(report[k]) for k in ("running", "ready", "queued")) <= 64 and
          int(report["running"]) <= 2 and int(report["running"]) + int(report["ready"]) <= 4, "all retained owner populations bounded")
    for phase in ("normal", "shutdown"):
        t = report[phase]
        check(int(t["attempts"]) == sum(int(t[k]) for k in ("prepared", "failed", "cancelled")), "every completed attempt classified")
        check(t["prepared_service"]["samples"] == t["prepared"] and t["failed_service"]["samples"] == t["failed"] and
              t["cancelled_service"]["samples"] == t["cancelled"], "outcome-specific service denominators")
    check(report["invalid_clocks"] == report["worker_faults"] == "0", "no silent dispatch/clock faults")
    delivery = report["preparation_delivery"]
    check(delivery["schema"] == "kn.preparation_delivery.v1" and delivery["clock_domain"] == "collector_steady_us",
          "transfer durations use a distinct collector clock")
    for kind in ("prepared", "other"):
        row = delivery[kind]
        check(set(row) == {"samples", "invalid", "queue_us", "worker_us", "publish_us", "ready_to_take_us"} and
              row["invalid"] == "0" and all(isinstance(x, str) and x.isascii() and x.isdecimal() and
                                          int(x) < 2**64 and str(int(x)) == x for x in row.values()),
              "valid unsigned transfer counters")
        check(int(row["samples"]) or not any(map(int, row.values())), "no costs without a transfer")
    taken = sum(int(delivery[k]["samples"]) for k in ("prepared", "other"))
    if "worker_waiters" in report or "worker_signals" in report:
        worker_signals(report, taken)
    check(int(report["applied"]) + int(report["stale_completions"]) <= taken and
          taken + int(report["ready"]) + int(report["discarded_ready"]) <=
          sum(int(report[k]["attempts"]) for k in ("normal", "shutdown")), "transfer and disposition bounds")


def transfers(check, data, expected):
    for name, (prepared, other) in expected.items():
        d = data[name]["preparation_delivery"]
        check((int(d["prepared"]["samples"]), int(d["other"]["samples"])) == (prepared, other),
              f"{name} counts only taken results by outcome")


def core(check, exe):
    data = run(exe, "--json")
    check(data["schema"] == "kn.image_preparation_core.v1" and data["passed"], "actual queue/worker fixture")
    if "worker_signals" in data["native"]:
        held, resumed, expiry = (data[k] for k in ("held_workers", "cancelled_worker", "expired_with_queue"))
        for report in (held, resumed, expiry):
            contract(check, report, report is expiry)
        check(held["running"] == resumed["running"] == "2" and held["queued"] == "1" and
              resumed["queued"] == "0" and held["ready"] == resumed["ready"] == "2" and
              held["worker_waiters"] == resumed["worker_waiters"] == "0", "two concurrent replacement loaders")
        first, later = (worker_signals(r, 2) for r in (held, resumed))
        check(0 < first["after_submit"] <= 4 and first["after_take"] == 2 and
              not any(first[k] for k in ("after_cancel", "after_abandon", "after_expiry")) and
              later == dict(first, after_cancel=1) and resumed["normal"]["cancelled"] == "1",
              "only real capacity transitions signal work behind a full queue")
        check(expiry["expired_ready"] == "4" and expiry["normal"]["attempts"] == "6" and
              expiry["ready"] == "2" and 1 <= worker_signals(expiry, 0)["after_expiry"] <= 2,
              "expiry can release several slots per notification")
        bound = worker_signals(data["result_bound"], 1)
        check(bound["after_abandon"] == bound["after_take"] == 1, "queued abandonment cannot release a slot")
        for name in ("native", "content", "expired"):
            check(all(v == "0" for k, v in data[name]["worker_signals"].items()
                      if k not in ("schema", "after_submit")), "no worker signal without pending work")
    ring, queues = deque(), {}
    turns, loans = data["initial_turns"], 0
    for work in data["admissions"]:
        pid = work["pid"]
        if pid not in queues:
            queues[pid] = deque()
            ring.append(pid)
        queues[pid].append(work)
    for actual in data["dispatch"]:
        oldest = min(ring, key=lambda pid: queues[pid][0]["queued"])
        if turns % 4 == 3 and oldest != ring[0]:
            pid = oldest
            loans += 1
        else:
            pid = ring.popleft()
            ring.append(pid)
        expected = queues[pid].popleft()
        check(actual == {"pid": pid, "base": expected["base"]}, "independent subject rotation, bounded loan and FIFO")
        turns += 1
        if not queues[pid]:
            del queues[pid]
            ring.remove(pid)
    check(not queues and int(data["fixed"]["debt_loans"]) == loans, "all admitted scopes serviced exactly once")
    for name in ("fixed", "capacity", "result_bound", "native"):
        contract(check, data[name])
    transfers(check, data, {"fixed": (0, 21), "capacity": (0, 0), "result_bound": (0, 1), "native": (1, 0),
                            "content": (2, 0), "expired": (1, 0)})
    check(data["capacity"]["cancelled_queued"] == "62" and data["capacity"]["shutdown"]["cancelled"] == "2", "observed queue/worker shutdown overlap")
    check(data["native"]["normal"]["prepared"] == data["native"]["applied"] == "1", "owned file follows actual native parser")
    for name in ("content", "expired"):
        contract(check, data[name], content=True)
    check(data["expired"]["expired_ready"] == "1" and data["expired"]["resident"] == "0" and
          data["expired"]["ready_lifetime_ms"] == "5000", "unconsumed native lease expires and closes")
    c = data["content"]["normal"]
    check(c["prepared"] == "3" and c["retained_snapshots"] == "2" and c["unretained_leases"] == "1" and
          data["content"]["applied"] == "2", "retention failure is distinct from file-lease preparation and application")


def product(check, exe):
    data = run(exe, "--self-test", "image-preparation")
    check(data["schema"] == "kn.image_preparation_test.v1" and data["passed"] and not data["driver_loaded"], "actual monitor integration")
    handoff, worker = data["handoff"], data["worker_handoff"]
    for report in (handoff, worker):
        check(report["schema"] == "kn.image_content_handoff.v1" and
              report["faults"] == report["refused"] == "0", "bounded file handoff without faults")
    check(handoff == dict(schema="kn.image_content_handoff.v1", candidates="6", queued="1", busy="1",
                          no_slot="1", not_due="2", no_budget="1", refused="0", faults="0"),
          "only the initial routed request qualifies in the controlled drain")
    check(worker["candidates"] == "1" and worker["busy"] == worker["not_due"] == worker["no_slot"] == "0" and
          (worker["queued"], worker["no_budget"]) in (("1", "0"), ("0", "1")),
          "real unbound worker either requested the file or exhausted the callback budget")
    for name in ("pending", "completed", "before_stop", "stopped"):
        contract(check, data[name])
    check(data["pending"]["running"] == data["pending"]["ready"] == "1", "another subject prepared while first worker held")
    done = data["completed"]
    check(done["normal"]["prepared"] == "3" and done["normal"]["failed"] == "2" and done["stale_completions"] == "1", "failure and stale episode remain separate")
    check(data["before_stop"]["queued"] == "6" and data["before_stop"]["running"] == "2" and
          data["stopped"]["resident"] == "0" and data["stopped"]["shutdown"]["cancelled"] == "2", "actual Stop joins and accounts for all owners")
    check("routed_recheck" in data, "missing routed reference recheck fixture")
    for name in ("content_pending", "content_completed", "routed_recheck", "content_before_stop", "content_stopped"):
        contract(check, data[name], content=True)
    replaced = data["routed_recheck"]
    check(replaced["admitted"] == replaced["normal"]["prepared"] == "2" and
          replaced["abandoned"] == replaced["discarded_ready"] == replaced["applied"] == "1" and
          replaced["resident"] == replaced["stale_completions"] == replaced["expired_ready"] == "0",
          "one ready lease discarded on replacement, only the new episode consumed")
    check(data["content_pending"]["running"] == data["content_pending"]["ready"] == "1", "content ready beside held worker")
    c = data["content_completed"]
    check(c["normal"]["prepared"] == c["normal"]["retained_snapshots"] == "2" and c["normal"]["failed"] == "1" and
          c["stale_completions"] == "1", "content success failure and stale application are distinct")
    check(data["content_before_stop"]["queued"] == "6" and data["content_before_stop"]["running"] == "2" and
          data["content_stopped"]["resident"] == "0" and data["content_stopped"]["shutdown"]["cancelled"] == "2",
          "actual content Stop joins all in-flight owners")
    transfers(check, data, {"pending": (0, 0), "completed": (3, 2), "before_stop": (0, 0), "stopped": (0, 0),
                            "content_pending": (0, 0), "content_completed": (2, 1), "routed_recheck": (1, 0),
                            "content_before_stop": (0, 0), "content_stopped": (0, 0)})
    invalid = subprocess.run([str(exe.resolve()), "--self-test", "image-preparation", "extra"], capture_output=True, timeout=30)
    check(invalid.returncode == 2 and not invalid.stdout.strip(), "strict public CLI grammar")
    help_result = subprocess.run([str(exe.resolve()), "--help"], capture_output=True, timeout=30)
    check(help_result.returncode == 0 and b"image-preparation" in help_result.stdout, "self-test discoverable")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-exe", type=Path)
    parser.add_argument("--exe", type=Path)
    args = parser.parse_args()
    if not args.core_exe and not args.exe:
        parser.error("at least one executable is required")
    oracle = Oracle()
    if args.core_exe:
        core(oracle.check, args.core_exe)
    if args.exe:
        product(oracle.check, args.exe)
    print(f"reference preparation oracle passed: {oracle.checks} checks; owned metadata and controlled scheduling; no driver")


if __name__ == "__main__":
    main()
