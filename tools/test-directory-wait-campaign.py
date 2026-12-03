"""Check registered NTFS waits across process termination, partial originals and later acquisitions."""
import argparse
from fractions import Fraction
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import io_rename_wait_campaign as campaign
from owned_module_benchmark import check, encoded
from saved_etl_comparison import outputs_safe

TOOL = HERE/"measure-directory-rename-trace.py"
CLI = [sys.executable, "-I", "-B", str(TOOL)]
REG = [*CLI, "campaign"]
fixture = runpy.run_path(str(HERE/"test-directory-driver-notify.py"))
run, pin = fixture["run"], fixture["pin"]


def paused_worker(marker, target, when, arguments):
    import io_rename_trace_session as live
    def pause():
        marker.write_bytes(b"at publication")
        sys.stdin.buffer.read(1)
        raise RuntimeError("unexpected continuation of the interrupted worker")
    if when == "active":
        original = live.save
        def save(path, value):
            result = original(path, value)
            if path == target:
                pause()
            return result
        live.save = save
    else:
        original = campaign.publish_new
        def publish(path, write):
            if when == "before" and path == target:
                pause()
            result = original(path, write)
            if when == "after" and path == target:
                pause()
            return result
        campaign.publish_new = publish
    sys.argv = [str(TOOL), *arguments]
    runpy.run_path(str(TOOL), run_name="__main__")


def read(path):
    return json.loads(path.read_bytes())


def rejected(arguments, **streams):
    result = subprocess.run(arguments, stdout=streams.get("stdout", subprocess.PIPE),
                            stderr=streams.get("stderr", subprocess.PIPE), timeout=90)
    check(result.returncode == 2 and not result.stdout, "invalid request accepted or emitted a receipt")


def exercise(root, baseline, candidate, adapter, denied):
    directory = root/"campaign"
    pins = list(map(pin, (baseline, candidate, adapter)))
    common = ["--directory", directory]
    basic = ["--condition", "basic", "event", "1", "off"]
    extended = ["--condition", "extended", "port", "2", "on"]
    create = [*REG, "create", *common, "--issuer-build-pair", *pins[:2], "--reader-sha256", pins[1],
              "--adapter-sha256", pins[2], "--wait-ms", "4000", *basic, *extended, *basic, *extended, *basic, *basic, *basic]
    created = run("register live pairs", create)
    plan_pin = created["plan_sha256"]
    plan_path = directory/campaign.PLAN_FILE
    plan = read(plan_path)
    check(created["planned_pairs"] == 7 and pin(plan_path) == plan_pin, "registration differs")
    for index, condition in enumerate(plan["pairs"]):
        check(condition["order"] == (["candidate", "baseline"] if index%2 else ["baseline", "candidate"]), "wrong launch order")
    common += ["--plan-sha256", plan_pin]
    def command(n, base=baseline):
        return [*REG, "run", *common, "--pair-number", str(n), "--baseline-exe", base, "--candidate-exe", candidate]
    def freeze(label):
        dest = root/(label+".knruns")
        receipt = run("freeze "+label, [*REG, "snapshot", *common, "--output", dest])
        check(receipt["snapshot_sha256"] == pin(dest) and receipt["planned_pairs"] == 7, "snapshot changed its identity or roster")
        return dest, receipt
    def comparison(snap, label, storage=directory):
        path = root/(label+".json")
        cmd = [*REG, "compare", "--directory", storage, "--plan-sha256", plan_pin, "--snapshot", snap,
               "--snapshot-sha256", pin(snap), "--exe", candidate, "--adapter", adapter]
        result = run(label, [*cmd, "--output", path], (1,))
        report = read(path)
        check(result["report_sha256"] == pin(path) and result["planned_pairs"] == report["planned_pairs"] == 7 and
              result["arm_state_counts"] == report["arm_state_counts"] and sum(report["arm_state_counts"].values()) == 14,
              "lost an arm or pair")
        reproduced = run("reproduce "+label, [*cmd, "--check-report", pin(path)], (1,))
        check(reproduced["status"] == "matched", "registered report changed on replay")
        return report, cmd, pin(path)
    def stop_at(n, role, checkpoint, when):
        marker = root/("checkpoint-"+str(n))
        target = (directory/campaign.name(n, role)/checkpoint if when == "active" else campaign.receipt_path(directory, n, role, "ended"))
        child = subprocess.Popen([sys.executable, "-I", "-B", __file__, "--worker", marker, target, when, *command(n)[len(CLI):]],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        cleanup = None
        try:
            deadline = time.monotonic()+120
            while not marker.exists():
                check(child.poll() is None and time.monotonic() < deadline, "worker missed the selected capture boundary")
                time.sleep(0.02)
            before, state = freeze("live-"+str(n))
            if when != "after":
                rejected(command(n))
            if when == "active" and not denied:
                from mutex_scheduler_session import Session
                from uuid import UUID
                owner = read(target.parent/"owner.json")
                handle = int(read(target)["session_handle"])
                logger = Session(target.parent, UUID(hex=owner["session_id"]), campaign.trace.OBJECT_READY_FLAGS)
                check(logger.current_handle(handle) == (0, handle), "original logger was not live at the interruption")
            check(child.poll() is None, "worker exited before termination")
        finally:
            if child.poll() is None:
                child.kill()
            child.communicate(timeout=20)
            if when == "active" and (target.parent/"owner.json").exists():
                admission = read(campaign.receipt_path(directory, n, role, "admitted"))
                owner = pin(target.parent/"owner.json")
                check(admission["owner_sha256"] == owner and admission["session_id"] == read(target.parent/"owner.json")["session_id"],
                      "wrong interrupted owner")
                clean_cmd = [*CLI, "cleanup", "--directory", target.parent, "--owner-sha256", owner]
                cleanup = run("recover interrupted logger", clean_cmd)
                check(run("repeat logger cleanup", clean_cmd)["query_win32"] == 4201, "interrupted logger remains")
        after, after_state = freeze("stopped-"+str(n))
        check(before.read_bytes() == after.read_bytes() and state == after_state, "termination changed the frozen evidence")
        return after, cleanup

    empty, empty_state = freeze("empty")
    check(empty_state["arm_state_counts"] == {"unissued": 14}, "registration issued work")
    rejected(create)
    run("first registered pair", command(1), (0, 1))
    first_stop, _ = stop_at(2, "candidate", None, "after")
    saved_first = campaign.receipt_path(directory, 2, "candidate", "ended")
    first_pin = pin(saved_first)
    run("resume the unissued role", command(2), (0, 1))
    check(pin(saved_first) == first_pin, "resumption replaced the acknowledged first role")
    rejected(command(2))
    stop_at(3, "candidate", None, "before")
    _, clean = stop_at(4, "candidate", "owner.json" if denied else "started.json", "active")
    check(clean["query_win32"] == 4201 or (not denied and clean["query_win32"] == 0 and clean["cleanup"]["final_query_win32"] == 4201),
          "unexpected ETW logger recovery disposition")
    run("wrong baseline image", command(5, base=candidate), (1,))
    run("independent repeated condition", command(7), (0, 1))
    final, _ = freeze("final")
    report, cmd, report_pin = comparison(final, "registered")
    rows = report["pairs"]
    check([g["pair_numbers"] for g in report["registered_conditions"]] == [[1,3,5,6,7],[2,4]] and
          all(g["planned_pairs"] == len(g["pair_numbers"]) and
              g["compared_pairs"] == sum(rows[n-1]["status"] == "compared" for n in g["pair_numbers"]) for g in report["registered_conditions"]),
          "a condition denominator omitted an interrupted or unissued pair")
    def states(row):
        return tuple(row[role]["acquisition"]["state"] for role in campaign.ROLES)
    check(states(rows[2])[1] == "admitted" and states(rows[3]) == ("unissued","admitted") and
          states(rows[4])[0] == "failed" and states(rows[5]) == ("unissued","unissued"), "interrupted or unissued arms misclassified")
    check(rows[4]["baseline"]["acquisition"]["end"]["error"] == dict(domain="issuer_sha256", expected_sha256=pins[0], observed_sha256=pins[1]) and
          (directory/"pair-03-candidate"/"session.json").is_file() and "session_sha256" not in rows[2]["candidate"],
          "unacknowledged original or rejected image was credited")
    for i in (2, 3, 4, 5):
        check(rows[i]["status"] == "measurement_unavailable" and rows[i]["candidate_minus_baseline_ns"] is None,
              "an incomplete pair supplied a timing change")
    complete = (0, 1, 6)
    manual = [*CLI, "compare", "--exe", candidate, "--exe-sha256", pins[1], "--wait-latency", adapter, pins[2],
              "--issuer-build-pair", *pins[:2]]
    for i in complete:
        manual.append("--pair")
        for role in campaign.ROLES:
            original = directory/campaign.name(i+1, role)/"session.json"
            check(rows[i][role]["session_sha256"] == pin(original), "registered pair selected a different source")
            manual.extend([original.parent, pin(original)])
    ordinary = root/"ordinary.json"
    run("compare the same acknowledged originals directly", [*manual, "--output", ordinary], (0, 1))
    direct = read(ordinary)
    for n, pair in zip(complete, direct["pairs"], strict=True):
        for role in campaign.ROLES:
            check({k:v for k,v in rows[n][role].items() if k != "acquisition"} == pair[role], "registered arm differs from original replay")
        check(rows[n]["status"] == pair["status"] and rows[n]["candidate_minus_baseline_ns"] == pair["candidate_minus_baseline_ns"],
              "registered difference differs from independent acquisition replay")
    measured = direct["compared_pairs"]
    check(report["compared_pairs"] == measured and (measured == 0 if denied else measured > 0), "no expected native boundary or measured pair")
    if denied:
        check(all(rows[n][r]["start_win32"] == 5 for n in complete for r in campaign.ROLES), "expected actual StartTrace denial")
    else:
        oracle = runpy.run_path(str(HERE/"test-directory-wait-comparison.py"))
        n = next(i for i in complete if rows[i]["status"] == "compared")
        original_values = []
        for role in campaign.ROLES:
            source = directory/campaign.name(n+1, role)
            note = read(source/"session.json")
            _, ctx = oracle["context"](read(source/"rename.json"), note["capture_sha256"], driver=True)
            output = root/("single-"+role+".json")
            run("read original scheduler rows", [*CLI, "replay", "--directory", source, "--session-sha256", pin(source/"session.json"),
                "--exe", candidate, "--exe-sha256", pins[1], "--wait-latency", adapter, pins[2], "--output", output], (0, 1))
            original_values.append(oracle["recorded_values"](read(output), note, ctx))
        for metric in ("blocked", "ready_queue"):
            change = rows[n]["candidate_minus_baseline_ns"][metric]
            expected = original_values[1][metric][0] - original_values[0][metric][0]
            check(all(Fraction(int(bound["numerator"]), int(bound["denominator"])) == expected for bound in change.values()),
                  "registered time differs from original scheduler records")
        print("blocked and ready differences checked against original native and Microsoft CPU rows for pair", n+1, flush=True)
    print("registered pairs", report["planned_pairs"], "compared", measured, "arm states", report["arm_state_counts"],
          "interrupted logger query", clean["query_win32"], flush=True)
    # A frozen observation is independent of receipts and raw files published later.
    old, _, _ = comparison(first_stop, "before-resume")
    check(states(old["pairs"][1])[0] == "unissued" and states(old["pairs"][1])[1] in ("captured","partial"), "old snapshot adopted a later arm")
    run("issue a formerly empty pair", command(6), (0, 1))
    check(run("replay before later acquisition", [*cmd, "--check-report", report_pin], (1,))["status"] == "matched", "snapshot read through to later work")
    check(comparison(empty, "still-empty")[0]["arm_state_counts"] == {"unissued":14}, "empty snapshot acquired later receipts")
    blocked_output = root/"invalid-output.json"
    for option, value in (("--plan-sha256", "0"*64), ("--snapshot-sha256","0"*64), ("--exe", baseline)):
        wrong = list(cmd)
        wrong[wrong.index(option)+1] = value
        rejected([*wrong, "--output", blocked_output])
    check(not blocked_output.exists(), "rejected campaign input created a report")

    damaged = campaign.receipt_path(directory, 2, "baseline", "ended")
    raw = damaged.read_bytes()
    try:
        damaged.write_bytes(b"x"*2049)
        bad, _ = freeze("damaged")
        altered, _, _ = comparison(bad, "damaged-receipt")
        broken = altered["pairs"][1]["baseline"]["acquisition"]
        check(broken["state"] == "unusable_receipts" and "admission" in broken and
              altered["pairs"][0]["status"] == rows[0]["status"], "damaged receipt erased a valid admission or an independent pair")
    finally:
        damaged.write_bytes(raw)
    # A matching workload and issuer can come from another planned pair.
    # Give the later role a valid receipt for that foreign session and replay its actual bytes.
    destination = root/"substituted"
    destination.mkdir()
    foreign = directory/"pair-07-candidate"
    original = directory/"pair-01-candidate"
    shadow = destination/original.name
    shadow.mkdir()
    for source in (foreign/"session.json", foreign/"owner.json", foreign/"rename.json", *foreign.glob("scheduler-*.etl")):
        os.link(source, shadow/source.name)
    raw_end = campaign.receipt_path(directory, 1, "candidate", "ended")
    original_end = raw_end.read_bytes()
    try:
        replacement = read(raw_end)
        replacement["session_sha256"] = pin(foreign/"session.json")
        raw_end.write_bytes(encoded(replacement))
        swapped, _ = freeze("swapped")
        substitute, _, _ = comparison(swapped, "foreign-session", storage=destination)
        check(substitute["pairs"][0]["candidate"]["status"] == "replay_rejected" and
              substitute["pairs"][0]["candidate_minus_baseline_ns"] is None, "another registration's wait contributed timing")
    finally:
        raw_end.write_bytes(original_end)
    abandoned = campaign.receipt_path(directory, 6, "candidate", "admitted")
    ended = campaign.receipt_path(directory, 6, "candidate", "ended")
    for receipt in (abandoned, ended):
        receipt.rename(root/receipt.name)
    try:
        orphan, _ = freeze("orphan")
        observed, _, _ = comparison(orphan, "orphan-source")
        check(observed["pairs"][5]["candidate"]["acquisition"]["state"] == "unaccounted_source" and
              observed["pairs"][5]["baseline"]["acquisition"]["state"] == "unusable_receipts",
              "unaccounted source or missing predecessor was labeled unissued or measured")
        rejected(command(6))
    finally:
        for receipt in (abandoned, ended):
            (root/receipt.name).rename(receipt)
    missing = directory/"pair-01-baseline"/"rename.json"
    parked = root/"detached-native.json"
    missing.rename(parked)
    try:
        absent, _, _ = comparison(final, "missing-original")
        check(absent["pairs"][0]["baseline"]["missing_original"] == "rename" and
              absent["pairs"][0]["candidate"]["replay_report_sha256"] == rows[0]["candidate"]["replay_report_sha256"], "missing original hid its peer")
    finally:
        parked.rename(missing)
    rejected([*cmd, "--output", directory/"pair-06-baseline"/"future.json"])
    protected = (plan_path, campaign.receipt_path(directory, 1, "baseline", "admitted"), missing, final)
    for i, path in enumerate(protected):
        previous = pin(path)
        alias = root/("sink-"+str(i))
        os.link(path, alias)
        with alias.open("ab", buffering=0) as sink:
            rejected([*cmd, "--help"], **{("stdout","stderr")[i%2]:sink})
        check(pin(path) == previous, "diagnostic changed a registered source")
    check(run("restore and replay original snapshot", [*cmd, "--check-report", report_pin], (1,))["status"] == "matched",
          "restored originals did not reproduce")
    marked = root/"marked"
    pins_only = ["--issuer-build-pair", *pins[:2], "--reader-sha256", pins[1], "--adapter-sha256", pins[2]]
    marked_plan = run("register fixed rename delay", [*REG, "create", "--directory", marked, *pins_only, *basic, *extended,
                      "--wait-ms", "4000", "--rename-delay-ms", "25"])
    reg = ["--directory", marked, "--plan-sha256", marked_plan["plan_sha256"]]
    run("capture fixed rename delay", [*REG, "run", *reg, "--pair-number", "1", "--baseline-exe", baseline, "--candidate-exe", candidate], (0, 1))
    frozen = marked/"fixed.knruns"
    run("snapshot fixed rename delay", [*REG, "snapshot", *reg, "--output", frozen])
    marked_path = marked/"fixed.json"
    run("compare fixed rename delay", [*REG, "compare", *reg, "--snapshot", frozen, "--snapshot-sha256", pin(frozen),
        "--exe", candidate, "--adapter", adapter, "--output", marked_path], (1,))
    result = read(marked_path)
    check(result["rename_delay_ms"] == 25 and result["planned_pairs"] == 2 and
          all(result["pairs"][0][r]["rename_delay"]["requested_ms"] == 25 for r in campaign.ROLES) and
          states(result["pairs"][1]) == ("unissued","unissued"), "fixed delay or unissued condition lost")
    print("fixed-delay comparison", result["compared_pairs"], "of 2 planned pairs", flush=True)
    print("three process terminations, immutable replays, damaged receipts, missing originals and output aliases verified", flush=True)


def main():
    if sys.argv[1:2] == ["--worker"]:
        paused_worker(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4], sys.argv[5:])
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-exe", type=Path, required=True)
    parser.add_argument("--candidate-exe", type=Path, required=True)
    parser.add_argument("--adapter", type=Path, required=True)
    parser.add_argument("--expect-denied", action="store_true")
    parser.add_argument("--keep", type=Path, help="save private test evidence in a new directory")
    args = parser.parse_args()
    tools = [p.resolve(strict=True) for p in (args.baseline_exe, args.candidate_exe, args.adapter)]
    if args.keep:
        root = args.keep.absolute()
        root.mkdir()
        exercise(root, *tools, args.expect_denied)
    else:
        with tempfile.TemporaryDirectory() as temp:
            exercise(Path(temp), *tools, args.expect_denied)


if __name__ == "__main__":
    if not outputs_safe(sys.argv[1:]):
        raise SystemExit(2)
    main()
