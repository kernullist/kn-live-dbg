"""Preregister two fixed read ceilings, record fresh ABBA series and replay their private evidence."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import uuid


HERE = Path(__file__).resolve()
E = runpy.run_path(str(HERE.with_name("page_pacing_exclusions.py")))
P, C = E["P"], E["C"]
check, pin, uint, sha = (C[k] for k in ("check", "pin", "uint", "sha"))
PLAN, SNAPSHOT = C["PLAN"], C["SNAPSHOT"]
START, GUARD = "started.kncampaign", "access.kncampaign"
MODES = (P["LIMIT112"], P["LIMIT32"])
CAPS = (112, 32)
ORDER = (0, 1, 1, 0)
SCHEMA = "kn.page_ceiling_plan.v1"
RECEIPT = "kn.page_pacing_test.v8"
SOURCES = dict(E["readers"](), registration_sha256=sha(HERE.read_bytes()))
OUTCOMES = (*C["OUTCOMES"], *C["REFUSALS"])


def check_sources():
    check(SOURCES == dict(E["readers"](), registration_sha256=sha(HERE.read_bytes())),
          "controller changed during comparison")


def contract(build, series, blocks, development):
    size = 4 * uint(blocks, C["MAX_ATTEMPTS"] // 4)
    check(type(series) is list and 2 <= len(series) and size and size * len(series) <= 2 * C["MAX_ATTEMPTS"],
          "expected at least two series and at most 64 total slots")
    check(all(type(s) is str and re.fullmatch("[0-9a-f]{32}", s) for s in series) and
          len(series) == len(set(series)), "invalid series IDs")
    indexes = development["exclusion_indexes"]
    check(type(indexes) is list and indexes and indexes == sorted({pin(x) for x in indexes}) and
          len(indexes) <= uint(development["excluded_runs"]) <= 36 * len(indexes), "invalid development split")
    return dict(schema=SCHEMA, binary_sha256=pin(build), controller=SOURCES, series_ids=series,
                blocks_per_series=blocks, attempts=size * len(series), pair_order="ABBA",
                command=[[*C["COMMAND"][:-1], mode] for mode in MODES],
                receipt_schema=RECEIPT, timeout_seconds=C["TIMEOUT"], idle_load_limits=P["LIMITS"],
                development=dict(exclusion_indexes=indexes, excluded_runs=development["excluded_runs"]))


def register(root, exe, series_count, blocks, indexes):
    check(2 <= uint(series_count, 16), "expected two to 16 series")
    development, _ = E["exclusions"](indexes)
    plan = contract(C["binary"](exe), [uuid.uuid4().hex for _ in range(series_count)], blocks, development)
    check_sources()
    root.mkdir()
    # Publish the plan last. No capture can claim an incomplete registration.
    C["publish"](root / GUARD, dict(schema="kn.page_ceiling_guard.v1"))
    digest = C["publish"](root / PLAN, plan)
    return dict(plan_sha256=digest, attempts=plan["attempts"], development=development)


def read_plan(root, digest):
    plan = C["document"](root / PLAN, digest)
    expected = contract(plan["binary_sha256"], plan["series_ids"], plan["blocks_per_series"], plan["development"])
    check(C["encoded"](plan) == C["encoded"](expected), "plan or controller mismatch")
    return plan


@contextmanager
def exclusive(root):
    # A crashed process releases this OS lock. The permanent start marker
    # still prevents a retry from replacing any part of the series.
    with (root / GUARD).open("r+b") as guard:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(guard.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def arm(slot):
    return ORDER[(slot - 1) % 4]


def capture(path, exe, build, mode):
    check(mode in MODES, "unsupported ceiling")
    if C["binary"](exe) != build:
        return "binary_mismatch", None
    with path.open("xb") as target:
        try:
            # Only the pinned local executable and the two built-in commands
            # are eligible. No path or argument comes from saved evidence.
            child = subprocess.run([str(exe), "--self-test", "idle-load", mode], stdin=subprocess.DEVNULL,
                                   stdout=target, stderr=subprocess.PIPE, timeout=C["TIMEOUT"], check=False)
        except subprocess.TimeoutExpired:
            return "timed_out", None
        except OSError:
            return "unavailable", None
    if C["binary"](exe) != build:
        return "binary_mismatch", None
    if child.returncode or child.stderr:
        if child.returncode == 1:
            for cause in C["REFUSALS"]:
                error = b"[publication.load] FAIL " + cause.replace("_", "-").encode("ascii")
                if child.stderr in (error + b"\n", error + b"\r\n"):
                    return cause, None
        return "failed", None
    if not 0 < path.stat().st_size <= C["MAX_BYTES"]:
        return "invalid_size", None
    return "recorded", sha(C["read_bytes"](path, C["MAX_BYTES"]))


def start_record(digest):
    return dict(schema="kn.idle_load_start.v1", plan_sha256=digest)


def acquire(root, digest, exe):
    with exclusive(root):
        plan = read_plan(root, digest)
        exe = exe.resolve(strict=True)
        check(C["binary"](exe) == plan["binary_sha256"], "wrong executable")
        check({p.name for p in root.iterdir()} == {GUARD, PLAN}, "comparison not fresh")
        C["publish"](root / START, start_record(digest))
        captured = []
        for slot in range(1, plan["attempts"] + 1):
            outcome, receipt = capture(C["raw_path"](root, slot), exe, plan["binary_sha256"], MODES[arm(slot)])
            row = dict(schema="kn.idle_load_attempt.v1", plan_sha256=digest, slot=slot,
                       outcome=outcome, receipt_sha256=receipt)
            C["publish"](C["outcome_path"](root, slot), row)
            captured.append(row)
            if outcome == "binary_mismatch":
                break
        # Do not accept a substituted receipt and matching outcome between
        # the child process returning and publication of the snapshot.
        roster = attempts(root, plan, digest)
        check(roster["acquisition_started"] and
              roster["idle_load_attempts"] == captured + [None] * (plan["attempts"] - len(captured)),
              "acquisition changed before sealing")
        read_plan(root, digest)
        check_sources()
        snapshot = C["publish"](root / SNAPSHOT, dict(roster, sealed_by_recorder=True))
        return dict(planned=plan["attempts"], recorded=sum(r["outcome"] == "recorded" for r in captured),
                    snapshot_sha256=snapshot)


def attempts(root, plan, digest):
    """Reconcile the entire namespace. Missing outcomes stay in their planned positions."""
    names = {p.name for p in root.iterdir()}
    allowed = {GUARD, PLAN, START, SNAPSHOT}
    if START in names:
        check(C["document"](root / START) == start_record(digest), "wrong start marker")
    rows = []
    for slot in range(1, plan["attempts"] + 1):
        path = C["outcome_path"](root, slot)
        raw = C["raw_path"](root, slot)
        allowed.update((path.name, raw.name))
        if path.name in names or raw.name in names:
            check(START in names, "attempt without start marker")
        if path.name not in names:
            rows.append(None)
            continue
        row = C["document"](path)
        C["fields"](row, "schema plan_sha256 slot outcome receipt_sha256", "ceiling attempt")
        check(row["schema"] == "kn.idle_load_attempt.v1" and row["plan_sha256"] == digest and
              uint(row["slot"]) == slot and row["outcome"] in OUTCOMES, "attempt mismatch")
        if row["outcome"] == "recorded":
            check(sha(C["read_bytes"](raw, C["MAX_BYTES"])) == pin(row["receipt_sha256"]), "recording changed")
        else:
            check(row["receipt_sha256"] is None, "failed attempt with a receipt")
        rows.append(row)
    check(names <= allowed, "unexpected acquisition file")
    return dict(schema="kn.page_ceiling_snapshot.v1", plan_sha256=digest,
                acquisition_started=START in names, idle_load_attempts=rows)


def freeze(root, digest):
    with exclusive(root):
        plan = read_plan(root, digest)
        snapshot = attempts(root, plan, digest)
        check_sources()
        return dict(snapshot_sha256=C["publish"](root / SNAPSHOT, dict(snapshot, sealed_by_recorder=False)))

def arm_summary(rows, side):
    members = [r for r in rows if r["ceiling"] == CAPS[side]]
    observed = [r for r in members if r["outcome"] == "recorded"]
    gaps = [r["slot"] for r in members if r["outcome"] != "recorded"]
    failures = [r["slot"] for r in observed if r["exceeded"]]
    empty = [key for key in P["LIMITS"] if not any(r["pressure_maxima"][key] is not None for r in observed)]
    refused = sum(r["outcome"] in C["REFUSALS"] for r in members)
    return dict(ceiling=CAPS[side], observed=len(observed), unobserved_slots=gaps, exceeded_slots=failures,
                unmeasured_metrics=empty, complete=not (gaps or empty),
                request_coverage=dict(planned=2 * len(members), completed=2 * len(observed),
                                      refused=refused, unobserved=2 * len(gaps) - refused))


def summarize(rows):
    # Compare adjacent attempts only. A broken quartet may still contain
    # one intact pair, but never provides a repeat within the same arm.
    pairs = []
    for left, right in zip(rows[::2], rows[1::2], strict=True):
        if left["outcome"] != "recorded" or right["outcome"] != "recorded":
            continue
        a, b = (left, right) if left["ceiling"] == 112 else (right, left)
        delta = P["differences"](a, b, P["ORDINARY_TIMES"], producer=True)
        pairs.append(dict(limit_112_recording=a["slot"], limit_32_recording=b["slot"], **delta))
    arms = [arm_summary(rows, i) for i in range(2)]
    blocks = sum(all(r["outcome"] == "recorded" for r in rows[i:i + 4]) for i in range(0, len(rows), 4))
    complete = all(a["complete"] for a in arms)
    verdict = "exceeded" if any(a["exceeded_slots"] for a in arms) else "within_limits" if complete else "inconclusive"
    return dict(complete=complete, verdict=verdict, pressure_arms=arms, intact_blocks=blocks,
                planned_pairs=len(rows) // 2, pacing_pairs=pairs, pacing_recordings=rows)


def replay(raw, slot, seen, last):
    digest = sha(raw)
    check(digest not in seen, "reused recording")
    # The ordinary reader registers all 1,024 mixed page timestamps and
    # independently registers the 1,024 control timestamps in the same set.
    result, span = P["analyze"](raw, seen)
    check(result["mode"] == MODES[arm(slot)] and result["receipt_sha256"] == digest, "wrong arm")
    check(last is None or last < span[0], "nonchronological comparison")
    seen.add(digest)
    data = json.loads(raw.decode("utf-8-sig"))
    check(data["schema"] == RECEIPT, "wrong receipt version")
    limit = P["LIMITS"]["read_to_close_us"]
    control = P["PEAKS"]["page_closure"](data["runs"][0], limit)
    result["control_late_closure"] = control["late_closure"]
    return result, span[1]


def evaluate(root, digest, frozen, indexes):
    with exclusive(root):
        plan = read_plan(root, digest)
        snapshot = C["document"](root / SNAPSHOT, frozen)
        sealed = snapshot["sealed_by_recorder"]
        check(type(sealed) is bool and (not sealed or snapshot["acquisition_started"] is True) and
              C["encoded"](snapshot) == C["encoded"](dict(attempts(root, plan, digest), sealed_by_recorder=sealed)),
              "snapshot drift")
        prior, seen = E["exclusions"](indexes)
        check(prior == plan["development"], "different development indexes")
        series, rows, last = [], [], None
        size = 4 * plan["blocks_per_series"]
        for slot, attempt in enumerate(snapshot["idle_load_attempts"], 1):
            outcome = attempt["outcome"] if attempt else "missing"
            row = dict(slot=slot, outcome=outcome, ceiling=CAPS[arm(slot)])
            if outcome == "recorded":
                raw = C["read_bytes"](C["raw_path"](root, slot), C["MAX_BYTES"])
                check(sha(raw) == attempt["receipt_sha256"], "recording changed during replay")
                result, last = replay(raw, slot, seen, last)
                row.update(result)
            rows.append(row)
            if slot % size == 0:
                series.append(dict(series_id=plan["series_ids"][len(series)], **summarize(rows)))
                rows = []
        complete = sealed and all(s["complete"] for s in series)
        verdict = "exceeded" if any(s["verdict"] == "exceeded" for s in series) else (
            "within_limits" if complete else "inconclusive")
        check_sources()
        return dict(schema="kn.page_ceiling_evaluation.v1", plan_sha256=digest, snapshot_sha256=frozen,
                    sealed_by_recorder=sealed, binary_sha256=plan["binary_sha256"],
                    reference_limits=plan["idle_load_limits"], development=prior,
                    repeat_series=series, planned_pairs=plan["attempts"] // 2, complete=complete, verdict=verdict)


def main():
    args = sys.argv[1:]
    if not C["FILES"]["safe_outputs"](args, directories=("--directory",)):
        return 1
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="action", required=True)
    for action, description in (("register", "fix the build, development split and all planned series"),
                                ("run", "claim the plan once and seal a snapshot before returning"),
                                ("snapshot", "preserve an interrupted series without qualifying it"),
                                ("evaluate", "verify the pinned snapshot and compare intact pairs")):
        cmd = sub.add_parser(action, help=description, description=description, allow_abbrev=False)
        cmd.add_argument("--directory", type=Path, required=True)
        if action in ("register", "evaluate"):
            cmd.add_argument("--development", action="append", required=True, nargs=2, metavar=("INDEX", "SHA256"))
        if action in ("register", "run"):
            cmd.add_argument("--exe", type=Path, required=True, help="trusted local KnLiveDbg executable")
        if action == "register":
            cmd.add_argument("--series-count", type=int, required=True, help="at least two series, 64 total runs at most")
            cmd.add_argument("--blocks-per-series", type=int, required=True, help="one to eight ABBA blocks per series")
        else:
            cmd.add_argument("--plan-sha256", required=True)
        if action == "evaluate":
            cmd.add_argument("--snapshot-sha256", required=True)
    flags = [x.partition("=")[0] for x in args if x.startswith("--") and x.partition("=")[0] != "--development"]
    if len(flags) != len(set(flags)):
        parser.error("specify each option once except --development")
    opt = parser.parse_args(args)
    root = opt.directory
    code = 0
    if opt.action == "register":
        result = register(root, opt.exe, opt.series_count, opt.blocks_per_series, opt.development)
    elif opt.action == "run":
        result = acquire(root, opt.plan_sha256, opt.exe)
        if result["recorded"] != result["planned"]:
            code = 2
    elif opt.action == "snapshot":
        result = freeze(root, opt.plan_sha256)
    else:
        result = evaluate(root, opt.plan_sha256, opt.snapshot_sha256, opt.development)
        if result["verdict"] != "within_limits":
            code = 2
    print(json.dumps(result, separators=(",", ":"), allow_nan=False))
    return code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (AssertionError, ArithmeticError, AttributeError, LookupError, OSError, RecursionError,
            StopIteration, TypeError, ValueError) as error:
        print(f"registered page comparison failed ({type(error).__name__})", file=sys.stderr)
        sys.exit(1)
