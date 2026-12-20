"""Register and replay two series with both fixed ceilings at each block position."""
import argparse
import json
from pathlib import Path
import runpy
import sys
import uuid


HERE = Path(__file__).resolve()
D = runpy.run_path(str(HERE.with_name("analyze-registered-polls.py")))
R, P, C, check = (D[k] for k in ("REG", "P", "C", "check"))
E, CAPS, MODES = (R[k] for k in ("E", "CAPS", "MODES"))
PLAN, SNAPSHOT, GUARD, START = (R[k] for k in ("PLAN", "SNAPSHOT", "GUARD", "START"))
SOURCE = C["sha"](HERE.read_bytes())
ORDERS = ("ABBA", "BAAB")


def check_sources():
    R["check_sources"]()
    check(C["sha"](D["HERE"].read_bytes()) == D["SOURCE"] and C["sha"](HERE.read_bytes()) == SOURCE,
          "balanced comparison changed")


def contract(build, series, blocks, prior):
    plan = R["contract"](build, series, blocks, prior)
    check(len(series) == 2 and blocks % 2 == 0, "expected two series of two, four, six or eight blocks")
    orders = [[ORDERS[(s + b) % 2] for b in range(blocks)] for s in range(2)]
    controller = dict(plan["controller"], poll_reader_sha256=D["SOURCE"], balance_reader_sha256=SOURCE)
    return dict(plan, schema="kn.balanced_ceiling_plan.v1", controller=controller,
                pair_order=orders, position_pairing="adjacent_blocks")


def register(root, exe, blocks, indexes, count):
    prior, _ = E["exclusions"](indexes)
    check(prior["excluded_runs"] == C["uint"](count), "incomplete development set")
    plan = contract(C["binary"](exe), [uuid.uuid4().hex for _ in range(2)], blocks, prior)
    check_sources()
    root.mkdir()
    C["publish"](root / GUARD, dict(schema="kn.page_ceiling_guard.v1"))
    digest = C["publish"](root / PLAN, plan)
    return dict(plan_sha256=digest, attempts=plan["attempts"], pair_order=plan["pair_order"], development=prior)


def read_plan(root, digest):
    plan = C["document"](root / PLAN, digest)
    expected = contract(plan["binary_sha256"], plan["series_ids"], plan["blocks_per_series"], plan["development"])
    check(C["encoded"](plan) == C["encoded"](expected), "balanced plan mismatch")
    return plan


def exclusions(plan, indexes):
    prior, seen = E["exclusions"](indexes)
    check(prior == plan["development"], "different development indexes")
    return seen


def schedule(plan):
    slot = 0
    for series, orders in enumerate(plan["pair_order"]):
        for block, order in enumerate(orders, 1):
            for position, label in enumerate(order, 1):
                slot += 1
                yield series, slot, block, position, 0 if label == "A" else 1


def acquire(root, digest, exe, indexes):
    with R["exclusive"](root):
        plan = read_plan(root, digest)
        exclusions(plan, indexes)
        exe = exe.resolve(strict=True)
        check(C["binary"](exe) == plan["binary_sha256"], "wrong executable")
        check({p.name for p in root.iterdir()} == {GUARD, PLAN}, "comparison not fresh")
        C["publish"](root / START, R["start_record"](digest))
        captured = []
        for _, slot, _, _, side in schedule(plan):
            raw = C["raw_path"](root, slot)
            outcome, pin = R["capture"](raw, exe, plan["binary_sha256"], MODES[side])
            row = dict(schema="kn.idle_load_attempt.v1", plan_sha256=digest, slot=slot,
                       outcome=outcome, receipt_sha256=pin)
            C["publish"](C["outcome_path"](root, slot), row)
            captured.append(row)
            if outcome == "binary_mismatch":
                break
        roster = R["attempts"](root, plan, digest)
        planned = plan["attempts"]
        check(roster["acquisition_started"] and
              roster["idle_load_attempts"] == captured + [None] * (planned - len(captured)),
              "attempts changed before sealing")
        exclusions(read_plan(root, digest), indexes)
        check_sources()
        pin = C["publish"](root / SNAPSHOT, dict(roster, sealed_by_recorder=True))
        return dict(planned=planned, recorded=sum(r["outcome"] == "recorded" for r in captured), snapshot_sha256=pin)


def recover(root, digest):
    with R["exclusive"](root):
        plan = read_plan(root, digest)
        state = R["attempts"](root, plan, digest)
        check_sources()
        return dict(snapshot_sha256=C["publish"](root / SNAPSHOT, dict(state, sealed_by_recorder=False)))


def verify_snapshot(root, plan, digest, frozen):
    snapshot = C["document"](root / SNAPSHOT, frozen)
    sealed = snapshot["sealed_by_recorder"]
    actual = R["attempts"](root, plan, digest)
    check(type(sealed) is bool and (not sealed or actual["acquisition_started"]) and
          C["encoded"](snapshot) == C["encoded"](dict(actual, sealed_by_recorder=sealed)), "snapshot mismatch")
    return snapshot


def replay(root, row, side, seen, last):
    raw = C["read_bytes"](C["raw_path"](root, row["slot"]), C["MAX_BYTES"])
    digest = C["sha"](raw)
    check(digest == row["receipt_sha256"] and digest not in seen, "changed or reused recording")
    result, span = P["analyze"](raw, seen)
    check(result["mode"] == MODES[side] and result["receipt_sha256"] == digest, "wrong balanced arm")
    check(last is None or last < span[0], "nonchronological recording")
    seen.add(digest)
    data = json.loads(raw.decode("utf-8-sig"))
    check(data["schema"] == R["RECEIPT"], "wrong receipt version")
    control, mixed = data["runs"][:2]
    closure = P["PEAKS"]["page_closure"](control, P["LIMITS"]["read_to_close_us"])
    limit = P["LIMITS"]["poll_gap_us"]
    gaps = D["replay_intervals"](mixed, limit)
    peak = max(g["gap_us"] for g in gaps)
    check(peak == result["pressure_maxima"]["poll_gap_us"] and
          (peak > limit) == ("poll_gap_us" in result["exceeded"]), "poll results differ")
    row.update(result, control_late_closure=closure["late_closure"], poll_gaps=gaps, poll_limit_exceeded=peak > limit)
    return span[1]


def by_position(rows):
    cells = []
    for position in range(1, 5):
        group = [r for r in rows if r["block_position"] == position]
        for side, cap in enumerate(CAPS):
            members = [r for r in group if r["ceiling"] == cap]
            check(len(members) * 2 == len(group), "unbalanced position")
            cells.append(dict(block_position=position, **R["arm_summary"](group, side),
                              poll_gap_summary=D["summarize"](members, P["LIMITS"]["poll_gap_us"])))
    return cells


def position_pairs(rows):
    # Pair corresponding positions from two consecutive opposite blocks.
    # Keep the original slots even if only one pair survived an interruption.
    pairs = []
    for start in range(0, len(rows), 8):
        for offset in range(4):
            first, second = rows[start + offset], rows[start + offset + 4]
            check(first["block_position"] == second["block_position"] == offset + 1 and
                  first["ceiling"] != second["ceiling"], "wrong position pair")
            if first["outcome"] != "recorded" or second["outcome"] != "recorded":
                continue
            a, b = (first, second) if first["ceiling"] == 112 else (second, first)
            changes = P["differences"](a, b, P["ORDINARY_TIMES"], producer=True)
            pairs.append(dict(block_position=offset + 1, limit_112_recording=a["slot"],
                              limit_32_recording=b["slot"], **changes))
    return pairs


def evaluate(root, digest, frozen, indexes):
    with R["exclusive"](root):
        plan = read_plan(root, digest)
        snapshot = verify_snapshot(root, plan, digest, frozen)
        seen = exclusions(plan, indexes)
        series = [[], []]
        last = None
        for index, slot, block, position, side in schedule(plan):
            attempt = snapshot["idle_load_attempts"][slot - 1]
            outcome = attempt["outcome"] if attempt else "missing"
            row = dict(slot=slot, balance_block=block, block_position=position, ceiling=CAPS[side],
                       outcome=outcome, receipt_sha256=None, poll_gaps=None, poll_limit_exceeded=None)
            if outcome == "recorded":
                row["receipt_sha256"] = attempt["receipt_sha256"]
                last = replay(root, row, side, seen, last)
            series[index].append(row)
        results = []
        for i, rows in enumerate(series):
            results.append(dict(series_id=plan["series_ids"][i], block_orders=plan["pair_order"][i],
                                **R["summarize"](rows), position_pairs=position_pairs(rows),
                                position_cells=by_position(rows)))
        sealed = snapshot["sealed_by_recorder"]
        complete = sealed and all(s["complete"] for s in results)
        verdict = "exceeded" if any(s["verdict"] == "exceeded" for s in results) else (
            "within_limits" if complete else "inconclusive")
        all_rows = series[0] + series[1]
        verify_snapshot(root, read_plan(root, digest), digest, frozen)
        exclusions(plan, indexes)
        check_sources()
        return dict(schema="kn.balanced_ceiling_evaluation.v1", plan_sha256=digest, snapshot_sha256=frozen,
                    sealed_by_recorder=sealed, binary_sha256=plan["binary_sha256"], development=plan["development"],
                    reference_limits=plan["idle_load_limits"], repeat_series=results, position_cells=by_position(all_rows),
                    poll_gap_summary=D["summarize"](all_rows, P["LIMITS"]["poll_gap_us"]),
                    planned_pairs=len(all_rows) // 2, planned_position_pairs=len(all_rows) // 2,
                    complete=complete, verdict=verdict)


def main():
    args = sys.argv[1:]
    if not C["FILES"]["safe_outputs"](args, directories=("--directory",)):
        return 1
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="action", required=True)
    for action, message in (("register", "fix the two series, executable and development split"),
                            ("run", "acquire the registered order once and seal every outcome"),
                            ("snapshot", "recover an interruption without qualifying the series"),
                            ("evaluate", "compare both ceilings within and across successive blocks")):
        cmd = sub.add_parser(action, help=message, description=message, allow_abbrev=False)
        cmd.add_argument("--directory", type=Path, required=True)
        if action != "snapshot":
            cmd.add_argument("--development", action="append", required=True, nargs=2, metavar=("INDEX", "SHA256"))
        if action in ("register", "run"):
            cmd.add_argument("--exe", type=Path, required=True, help="trusted local KnLiveDbg executable")
        if action == "register":
            cmd.add_argument("--blocks-per-series", type=int, choices=(2, 4, 6, 8), required=True)
            cmd.add_argument("--expected-development-runs", type=int, required=True)
        else:
            cmd.add_argument("--plan-sha256", required=True)
        if action == "evaluate":
            cmd.add_argument("--snapshot-sha256", required=True)
    flags = [a.partition("=")[0] for a in args if a.startswith("--") and a.partition("=")[0] != "--development"]
    if len(flags) != len(set(flags)):
        parser.error("specify each option once except --development")
    opt = parser.parse_args(args)
    code = 0
    if opt.action == "register":
        result = register(opt.directory, opt.exe, opt.blocks_per_series, opt.development, opt.expected_development_runs)
    elif opt.action == "run":
        result = acquire(opt.directory, opt.plan_sha256, opt.exe, opt.development)
        if result["recorded"] != result["planned"]:
            code = 2
    elif opt.action == "snapshot":
        result = recover(opt.directory, opt.plan_sha256)
    else:
        result = evaluate(opt.directory, opt.plan_sha256, opt.snapshot_sha256, opt.development)
        if result["verdict"] != "within_limits":
            code = 2
    print(json.dumps(result, separators=(",", ":"), allow_nan=False))
    return code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (AssertionError, ArithmeticError, AttributeError, LookupError, OSError, RecursionError,
            StopIteration, TypeError, ValueError) as error:
        print(f"balanced page comparison failed ({type(error).__name__})", file=sys.stderr)
        sys.exit(1)
