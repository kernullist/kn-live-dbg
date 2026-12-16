"""Cross-check actual worker starts, including running and never-transferred results."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess

M = runpy.run_path(str(Path(__file__).with_name("analyze-page-backlog.py")))
check, u = M["check"], M["u"]


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--core-exe", type=Path, required=True)
    exe = parser.parse_args().core_exe.resolve(strict=True)
    run = subprocess.run([exe, "--json"], stdout=subprocess.PIPE, check=True, timeout=90)
    data = json.loads(run.stdout, object_pairs_hook=M["LOAD"]["unique_object"])
    check(data["schema"] == "kn.image_preparation_core.v1" and data["passed"] is True, "native harness")
    names = ("fresh_dispatch", "stopped_submit", "native", "capacity", "result_bound", "held_workers",
             "cancelled_worker", "expired_with_queue", "fixed", "content", "expired")
    for key in names:
        pool = data[key]
        check(isinstance(pool, dict), "compile the core test with KN_PREPARATION_TEST")
        ledger = M["read_dispatch"](pool)
        samples = u(ledger["samples"])
        delivery = pool["preparation_delivery"]
        total = sum(u(ledger[k]) for k in M["DISPATCH_PARTS"])
        taken = sum(u(delivery[k]["samples"]) for k in ("prepared", "other"))
        elapsed = sum(u(delivery[k]["queue_us"]) for k in ("prepared", "other"))
        check(samples >= taken and total >= elapsed and (samples != taken or total == elapsed),
              "dispatch and transfer times disagree")
        if key == "native":
            row = ledger["longest"]
            check(samples == taken == 1 and row["ticket"] == "1" and
                  u(row["episode"]) == 0x140000000 and row["sole_request"] and row["signalled"],
                  "one successful native load")
        if key == "stopped_submit":
            check(samples == 2 and taken == 1 and pool["discarded_ready"] == "1" and pool["stopping"] is True
                  and ledger["sole_requests"] == "1" and u(ledger["with_waiters"]) >= 1,
                  "the stalled producer did not extend the file lease")
        if key == "fresh_dispatch":
            check(samples == taken == 0 and ledger["longest"] is None, "reset must clear the start ledger")
        if key == "capacity":
            check(samples == 2 and taken == 0 and pool["cancelled_queued"] == "62",
                  "only actual starts survive shutdown")
        if key == "held_workers":
            check(samples == 6 and taken == 2 and u(ledger["signalled"]) <= 4 and pool["running"] == "2",
                  "both workers started without a new submit signal")
        if key == "expired_with_queue":
            check(samples == 6 and taken == 0 and pool["expired_ready"] == "4",
                  "unclaimed and expired results count once")
    print(f"Verified worker dispatch in {len(names)} native snapshots")


if __name__ == "__main__":
    main()
