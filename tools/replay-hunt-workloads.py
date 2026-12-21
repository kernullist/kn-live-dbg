"""Recheck an ordered set of private game, CLR and Defender studies on Windows. Offline replay only."""
import argparse
from collections import Counter
from contextlib import ExitStack
from functools import lru_cache
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
from types import SimpleNamespace
from xml.etree.ElementTree import ParseError
import zipfile

HERE = Path(__file__).resolve().parent
if getattr(sys.flags, "safe_path", sys.flags.isolated):
    sys.path.insert(0, str(HERE))
from etl_reader_process import WindowsFiles, own_reader_lifetime
import hunt_clr_checkpoints as checkpoints
import hunt_clr_pairs as clr_pairs
from hunt_clr_coverage import coverage as clr_pair_coverage
from hunt_clr_workload import RESULTS as CLR_RESULTS
import hunt_workload_costs as costs
from hunt_workload_process import BURDEN, read_original
from owned_module_benchmark import check, decimal, encoded, sha, uint
from saved_etl_comparison import digest, local_path, outputs_safe, write_result


SCHEMA = "kn.hunt_workload_coverage.v1"
# Fixed replay entry points. Executable paths always come from the operator.
READERS = {
    "game": ("game-cost", "kn.hunt_game_cost_replay.v1"),
    "rotation": ("game-rotation", "kn.game_rotation_replay.v1"),
    "frames": ("game-frames", "kn.game_frames_replay.v1"),
    "clr": ("clr-workload", CLR_RESULTS),
    "clr-pairs": ("clr-workload", {s.plan: s.replay for s in (clr_pairs.LEGACY, clr_pairs.TIMED)}),
    "clr-checkpoint": ("clr-workload", checkpoints.REPORT),
    "defender": ("defender-cost", "kn.defender_scan_replay.v1"),
}
FLAGS = {**dict.fromkeys(READERS, ("DIR", "SHA256")), "clr": ("DIR", "SHA256", "EXE")}
FLAGS["clr-pairs"] = FLAGS["clr"]
FLAGS["clr-checkpoint"] = (*FLAGS["clr"], "INDEX")
PAIRED_CLR = ("clr-pairs", "clr-checkpoint")
FLAGS["frames"] = FLAGS["rotation-frames"] = ("DIR", "SHA256", "SOURCE_READER", "PRESENTMON")
FAMILIES = {"game": ("game", "rotation", "frames"), "clr": ("clr", *PAIRED_CLR), "defender": ("defender",)}
BAD_INPUT = (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, ArithmeticError,
             RecursionError, ParseError, zipfile.BadZipFile, subprocess.SubprocessError, ImportError)
equal = BURDEN["equal"]


@lru_cache(None)
def reader(kind):
    return runpy.run_path(str(HERE / ("measure-hunt-" + READERS[kind][0] + ".py")))


def safe_output(argv):
    if not outputs_safe(argv):
        return False
    if not any(stat.S_ISREG(os.fstat(s.fileno()).st_mode) for s in (sys.stdout, sys.stderr) if s is not None):
        return True
    # Check implicit inputs even on --help or a malformed invocation.
    for i, arg in enumerate(argv):
        flag, sep, value = arg.partition("=")
        if not flag.startswith("--") or flag[2:] not in FLAGS or not sep and i + 1 == len(argv):
            continue
        directory = str(local_path(value if sep else argv[i + 1]))
        kind = "rotation" if flag == "--rotation-frames" else flag[2:]
        implicit = ["--directory", directory]
        if kind in FAMILIES["clr"]:
            # Also protect nested arm files when a caller uses the wrong CLR option.
            implicit.append("replay-pairs")
        if not reader(kind)["safe_output"](implicit):
            return False
    return True


class Study(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        kind = option_string[2:]
        directory, pin, *programs = values
        if kind == "missing":
            kind, directory = directory, None
        elif kind == "clr-checkpoint":
            programs[1] = uint(decimal(programs[1]), 4 * clr_pairs.MAX_PAIRS)
        elif kind == "rotation-frames":
            kind = "rotation"
        entries = getattr(namespace, self.dest) or []
        entries.append((kind, pin, directory, programs))
        setattr(namespace, self.dest, entries)


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                     epilog="Supply separately saved study.json digests and trusted original executables. "
                                            "For --clr-checkpoint use the receipt digest and index.")
    for flag, names in FLAGS.items():
        parser.add_argument("--" + flag, dest="entries", action=Study, nargs=len(names), metavar=names)
    parser.add_argument("--missing", dest="entries", action=Study, nargs=2, metavar=("KIND", "SHA256"),
                        help="keep an absent study in place (" + ", ".join(READERS) + ")")
    parser.add_argument("--reader-costs", action="store_true",
                        help="include reader CPU, I/O, memory and native sampling intervals from the original studies")
    args = parser.parse_args(argv)
    entries = args.entries
    check(entries and len(entries) <= 32 and all(k in READERS for k, *_ in entries), "expected 1 to 32 known studies")
    check(len({digest(pin) for _, pin, *_ in entries}) == len(entries), "duplicate study")
    return args


def observations(hunts):
    if not hunts:
        return None
    return dict(hunts=len(hunts), **{k: sum(uint(h[k]) for h in hunts)
                                    for k in ("rounds", "exposure_100ns", "investigations")})


def rate(totals):
    if not totals or not totals["exposure_100ns"]:
        return None
    return BURDEN["ratio"](totals["investigations"] * BURDEN["HOUR"], totals["exposure_100ns"])


def clr_coverage(plan, data):
    rows = data["requests"]
    count = len(plan["requests"])
    equal([x["serial"] for x in rows], list(range(1, count + 1)), "CLR order")
    equal(data["registered_requests"], count, "CLR requests")
    for key in ("etl_sha256", "hunt_sha256", "provider_requested"):
        equal(data[key], plan[key], key)
    equal(data["study_run"], plan["run"], "CLR run")
    states = dict(Counter(x["state"] for x in rows))
    equal(data["states"], states, "CLR states")
    positions = Counter(x["declaration_position"] for x in rows if x["state"] == "paired")
    for pos in ("before", "inside", "after"):
        equal(data["paired_" + pos], positions[pos], pos)
    controls = rows[0]["request_position"] == "before" and rows[-1]["request_position"] == "after"
    if data["complete"]:
        check(controls and data["trace_read_complete"] is True and data["native_qpc_available"] is True and
              plan["provider_requested"] is True and positions == Counter(before=1, inside=count-2, after=1),
              "unconfirmed CLR controls or coverage")
    # A request is not an independent period of image-path observation.
    totals = dict(rounds=uint(data["image_rounds"]), exposure_100ns=decimal(data["observed_process_100ns"]),
                  investigations=uint(data["image_path_investigations"]))
    return dict(observed_role="clr_process", clr_observation=totals, registered_requests=count,
                request_states=states, paired_positions=dict(positions), controls_bracket_hunt=controls,
                trace_read_complete=data["trace_read_complete"], native_qpc_available=data["native_qpc_available"])


def paired_coverage(kind, plan, data, order):
    arms, pairs = data["arms"], data["pairs"]
    equal(data["registered_pairs"], plan["pairs"], "registration")
    equal([[x["pair"], x["arm"]] for x in arms], [list(x) for x in order], "arm order")
    equal([x["pair"] for x in pairs], list(range(1, plan["pairs"] + 1)), "pair order")
    published, qualified, gaps = [], [], []
    for row in arms:
        hunt = row["hunt"]
        if hunt is not None:
            check(row["arm"] == "observe", "hunt on baseline")
            published.append(hunt)
        if row["arm"] != "observe":
            continue
        eligible = row["submission"] is not None if kind == "frames" else row["qualified"]
        if eligible:
            check(eligible is True and hunt["complete"] is True, "unconfirmed observation")
            qualified.append(hunt)
        if kind == "rotation":
            gaps.append(dict(pair=row["pair"], mapped_intervals=len(row["intervals"]),
                             intervals_with_scan=sum(bool(x["rounds"]) for x in row["intervals"]),
                             no_scan_ordinals=[x["ordinal"] for x in row["intervals"] if x["rounds"] == 0],
                             unassigned_rounds=row["unassigned_rounds"]))
    all_hunts, totals = observations(published), observations(qualified)
    result = dict(observed_role="scan_client" if kind == "defender" else "game_process",
                  registered_pairs=plan["pairs"], published_observation=all_hunts, eligible_observation=totals,
                  investigations_per_eligible_hour=rate(totals))
    if kind in ("game", "defender"):
        equal(data["published_hunts"], len(published), "published hunts")
        equal(data["published_investigations"], all_hunts and all_hunts["investigations"], "published investigations")
        unit = "client" if kind == "defender" else "process"
        equal(data["incidents_per_observed_" + unit + "_hour"], rate(totals), "eligible rate")
        completed = "completed_scans" if kind == "defender" else "completed_games"
        result[completed] = uint(data[completed], 2 * plan["pairs"])
    if kind != "frames":
        for key in ("rounds", "exposure_100ns", "investigations"):
            expected = totals[key] if totals else (0 if kind == "rotation" else None)
            equal(data["hunt_totals"][key], expected, key)
        delta, summary = (("game_cost_delta", "game_cost_summary") if kind == "rotation"
                          else ("observed_minus_baseline", "delta_summary"))
        matched = [p[delta] for p in pairs if p[delta] is not None]
        equal(data["matched_pairs"], len(matched), "paired costs")
        for name, value in data[summary].items():
            equal(value["pairs"], sum(d[name] is not None for d in matched), name)
        result.update(matched_pairs=len(matched), unmatched_pair_numbers=[p["pair"] for p in pairs if p[delta] is None],
                      paired_cost_changes=data[summary])
    graphics_ok = True
    if kind in ("frames", "rotation"):
        if kind == "frames":
            units, requested, suffix = pairs, plan["pairs"], "_pairs"
        else:
            result.update(rotation_observations=gaps, median_elapsed_delta_ns=data["median_elapsed_delta_ns"])
            requested = plan["pairs"] * plan["intervals"] if plan["window_ms"] else 0
            equal(data["registered_frame_comparisons"], requested, "registered graphics intervals")
            units = [unit for pair in pairs for unit in pair["intervals"]]
            equal(len(units), len(matched) * plan["intervals"], "paired intervals")
            suffix = "_intervals"
        result["registered_frame_comparisons"] = requested
        for metric in ("submission", "display_sync"):
            count = sum(u[metric] is not None for u in units)
            equal(data["matched_" + metric + suffix], count, metric)
            check(count <= requested, "unregistered graphics")
            result["compared_" + metric] = count
            graphics_ok &= count == requested
    costs_ok = kind == "frames" or result["matched_pairs"] == plan["pairs"]
    equal(data["complete"], costs_ok and graphics_ok, "paired completion")
    return result


def paired_clr(plan, data, order, *, checkpoint=None):
    result = clr_pair_coverage(plan, data, order, checkpoint=checkpoint)
    published, eligible, matched = [], [], []
    for row in result["clr_run_coverage"]:
        if "clr_observation" in row:
            published.append(row["clr_observation"])
            if row["eligible"]:
                eligible.append(row["clr_observation"])
                if row["pair"] not in result["unmatched_pair_numbers"]:
                    matched.append(row["clr_observation"])
    totals = observations(eligible)
    result.update(published_observation=observations(published), eligible_observation=totals,
                  matched_clr_observation=observations(matched), investigations_per_eligible_hour=rate(totals))
    return result


def study_inputs(kind, directory, files, manifest, plan, order, data, reader_costs):
    """Collect duplicate checks and, on request, costs from the same pinned inputs as replay."""
    pins, slots, seen = [], [], set()
    if kind == "clr":
        pins.extend((digest(plan["etl_sha256"]), digest(plan["hunt_sha256"])))
        if reader_costs:
            slots.append(costs.clr_reader(plan, data, files, directory, seen))
    else:
        sealed = data["sealed_clr_arms"] if kind == "clr-checkpoint" else len(order)
        check(sealed == len(manifest["arms"]), "missing arms")
        for (pair, arm), pin, result in zip(order[:sealed], manifest["arms"], data["arms"]):
            path = directory / (f"{pair:02}-{arm[0]}" if kind == "defender" else f"{pair:02}-{arm}")
            with files.hold(path, directory=True):
                row = BURDEN["decode"](read_original(files, path / "arm.json", 256 << 10, pin))
                if kind in PAIRED_CLR:
                    equal(row["run"], result["run"], "CLR session")
                    pins.append(digest(row["etl_sha256"]))
                    if arm == "observe":
                        pins.append(digest(row["hunt_sha256"]))
                        if reader_costs:
                            slot = costs.clr_reader(dict(plan, **row), result, files, path, seen)
                            slots.append(dict(slot, pair=pair, eligible=result["eligible"]))
                    continue
                if reader_costs and arm == "observe":
                    slots.append(costs.observed_reader(kind, plan, row, result, files, path, seen))
            if "hunt.json" in row["logs"]:
                original = digest(row["logs"]["hunt.json"])
                if original != sha(b""):
                    pins.append(original)
        if reader_costs and kind == "clr-checkpoint":
            for arm in data["arms"][sealed:]:
                if arm["arm"] == "observe":
                    slots.append(dict(pair=arm["pair"], eligible=False, arm_outcome=arm["clr_arm_state"],
                                      terminal_state=None, terminal_exit_code=None, terminal_counters=None,
                                      clr_reader_bracket_100ns=None, native_sampling=None))
    return [*pins, *seen], costs.summarize(plan, slots) if reader_costs else None


def recheck(kind, pin, folder, programs, files, reader_costs):
    with ExitStack() as stack:
        api = reader(kind)
        directory = local_path(folder)
        held = set()
        files.parents(stack, directory, held)
        index = programs[1] if kind == "clr-checkpoint" else None
        name = "study.json" if index is None else checkpoints.filename(index)
        manifest = BURDEN["decode"](read_original(files, directory / name, 128 << 10, pin))
        args = SimpleNamespace(sha256=pin, checkpoint=index, source_reader=None, presentmon=None)
        # Invoke the same replay functions as the single-study CLIs, never capture or recover.
        if kind == "clr":
            plan, plan_pin, order = manifest, pin, None
        else:
            plan_pin = digest(manifest["plan_sha256"])
            plan = BURDEN["decode"](read_original(files, directory / "plan.json", 16384, plan_pin))
            order = clr_pairs.validate_plan(plan) if kind in PAIRED_CLR else api["schedule"](plan)
        if kind in FAMILIES["clr"]:
            args.exe = local_path(programs[0])
            files.parents(stack, args.exe.parent, held)
            exe = stack.enter_context(files.hold(args.exe))
            args.dispatch_timing = False
            # The workload roster counts sealed arms only. A separate native notice never closes an arm.
            args.native_publication = args.reader_start = args.progress = None
            invoke = api["replay_pairs"] if kind in PAIRED_CLR else api["replay"]
            data, status = invoke(args, directory, exe, files, stack)
            equal(status, int(not data["complete"]), "CLR replay status")
        else:
            if kind in ("frames", "rotation"):
                check(bool(programs) == bool(plan["window_ms"]), "supply graphics readers only for graphics studies")
                if programs:
                    args.source_reader, args.presentmon = programs
                data = api["replay"](args, directory, files, stack)
            else:
                data = api["replay"](args, directory, files)
        expected = READERS[kind][1]
        if isinstance(expected, dict):
            key = clr_pairs.schemas(plan).plan if kind == "clr-pairs" else plan["schema"]
            expected = expected[key]
        equal(data["schema"], expected, "replay schema")
        identity = {"rotation": "original_sha256", "clr-checkpoint": "clr_checkpoint_sha256"}.get(kind, "study_sha256")
        equal(data[identity], pin, "study identity")
        check(type(data["complete"]) is bool, "missing replay outcome")
        if kind in PAIRED_CLR:
            equal(data["plan_sha256"], plan_pin, "CLR plan")
            coverage = paired_clr(plan, data, order, checkpoint=index)
        else:
            coverage = clr_coverage(plan, data) if kind == "clr" else paired_coverage(kind, plan, data, order)
        inputs, measurements = study_inputs(kind, directory, files, manifest, plan, order, data, reader_costs)
        runs = plan["clr_pair_runs"] if kind in PAIRED_CLR else [plan["run"]]
        identities = [*runs, plan_pin, *inputs]
        settings = {k: plan[k] for k in ("schema", "rounds", "pause_ms", "timeout_ms", "os_build", "per_gap",
                                         "provider_requested", "intervals", "renderer", "window_ms", "start_trigger",
                                         "layout", "source_reader_sha256", "presentmon_sha256") if k in plan}
        if kind == "defender":
            settings["archives_per_scan"] = len(plan["corpus"])
        if kind in PAIRED_CLR:
            settings.update({k: plan[k] for k in ("pairs", "qpc_frequency", "worker_sha256", "workload_source_sha256")})
            if plan["schema"] == clr_pairs.PROGRESS_PLAN:
                equal(data["clr_progress_recording"], plan["clr_progress_recording"], "CLR progress registration")
                settings["clr_progress_recording"] = plan["clr_progress_recording"]
        detail = dict(workload_plan_sha256=plan_pin, workload_reader_sha256=digest(plan["reader_sha256"]),
                      workload_settings=settings, workload_replay_sha256=sha(encoded(data)), workload_metrics=coverage)
        if reader_costs:
            detail["reader_costs"] = measurements
        return ("complete" if data["complete"] else "incomplete"), detail, identities


def evaluate(entries, files, reader_costs=False):
    rows, used = [], set()
    for ordinal, (kind, pin, folder, programs) in enumerate(entries, 1):
        row = dict(ordinal=ordinal, workload_kind=kind, study_sha256=pin, workload_status="missing")
        rows.append(row)
        if folder is None:
            continue
        try:
            status, detail, identities = recheck(kind, pin, folder, programs, files, reader_costs)
        except FileNotFoundError:
            row["workload_status"] = "unavailable"
        except BAD_INPUT:
            row["workload_status"] = "rejected"
        else:
            check(len(set(identities)) == len(identities) and used.isdisjoint(identities), "reused workload evidence")
            used.update(identities)
            row.update(workload_status=status, **detail)
    counts = {}
    for family, kinds in FAMILIES.items():
        subset = [r["workload_status"] for r in rows if r["workload_kind"] in kinds]
        counts[family] = dict(requested=len(subset), replayed=sum(s in ("complete", "incomplete") for s in subset),
                              complete=subset.count("complete"))
    roster = [[r["workload_kind"], r["study_sha256"]] for r in rows]
    schema = costs.SCHEMA if reader_costs else SCHEMA
    if any(kind == "clr-checkpoint" for kind, _ in roster):
        schema = "kn.hunt_workload_costs.v3" if reader_costs else "kn.hunt_workload_coverage.v3"
    elif any(kind == "clr-pairs" for kind, _ in roster):
        schema = "kn.hunt_workload_costs.v2" if reader_costs else "kn.hunt_workload_coverage.v2"
    return dict(schema=schema, workload_roster_sha256=sha(encoded(roster)), workload_counts=counts,
                workload_studies=rows, complete=all(0 < v["requested"] == v["complete"] for v in counts.values()))


def main(argv):
    try:
        if not safe_output(argv):
            return 2
        args = arguments(argv)
        check(os.name == "nt", "Windows required")
        if any(folder and kind in ("rotation", "frames") for kind, _, folder, _ in args.entries):
            own_reader_lifetime()
        result = evaluate(args.entries, WindowsFiles(), args.reader_costs)
        if not safe_output(argv):
            return 2
        return write_result(encoded(result)) or int(not result["complete"])
    except BAD_INPUT:
        try:
            if safe_output(argv):
                print("Workload coverage failed. Check the study list, identities and local prerequisites.", file=sys.stderr)
        except BAD_INPUT:
            pass
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
