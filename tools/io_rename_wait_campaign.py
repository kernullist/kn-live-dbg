"""Pre-register live NTFS waits and replay the evidence available at a saved observation."""
from collections import Counter
from contextlib import ExitStack, suppress
import os
import re
import stat
import sys
import time
from types import SimpleNamespace
import uuid

import io_rename_trace_evidence as trace
from io_rename_delay import MAX_MS
from io_rename_wait_comparison import MAX_PAIRS, issuer_builds, summarize
from owned_module_benchmark import check, decimal, encoded, fields, publish_new, sha, uint
from saved_etl_campaign import decode_observation, directory_files, observe_receipt, read_bounded, strict_object
from saved_etl_comparison import InputPinMismatch, MIB, digest, local_path, outputs_safe


PREFIX = trace.PREFIX + "_campaign"
PLAN_FILE = "plan.kncampaign"
ROLES = ("baseline", "candidate")
PHASES = ("admitted", "ended")


def name(number, role):
    return f"pair-{number:02d}-{role}"


def receipt_path(directory, number, role, phase):
    return directory / (name(number, role) + "." + phase + ".json")


def owner_pin(session_id):
    return sha(encoded(dict(schema=trace.PREFIX+"_owner.v1", session_id=session_id)))


def identity(value):
    check(type(value) is str and re.fullmatch("[0-9a-f]{32}", value) and int(value, 16), "invalid campaign identity")
    return value


def validate_plan(plan, pin):
    fields(plan, "schema campaign_id issuer_build_sha256 reader_sha256 adapter_sha256 wait_ms rename_delay_ms pairs", "live wait plan")
    check(plan["schema"] == PREFIX+"_plan.v1" and sha(encoded(plan)) == pin, "live wait plan pin mismatch")
    identity(plan["campaign_id"])
    builds = plan["issuer_build_sha256"]
    fields(builds, "baseline candidate", "issuer roles")
    check(builds == issuer_builds([digest(builds[r]) for r in ROLES]), "invalid issuer builds")
    digest(plan["reader_sha256"])
    digest(plan["adapter_sha256"])
    check(1 <= uint(plan["wait_ms"], 30000), "invalid registered wait")
    if plan["rename_delay_ms"] is not None:
        uint(plan["rename_delay_ms"], MAX_MS)
    pairs = plan["pairs"]
    check(type(pairs) is list and 1 <= len(pairs) <= MAX_PAIRS, "invalid registered pair count")
    for i, pair in enumerate(pairs):
        fields(pair, "notification_api terminal_source selected_generation ready_stack order", "planned directory wait")
        check(pair["notification_api"] in ("basic", "extended") and pair["terminal_source"] in ("event", "port") and
              uint(pair["selected_generation"]) in (1, 2) and type(pair["ready_stack"]) is bool and
              pair["order"] == list(ROLES if i % 2 == 0 else reversed(ROLES)), "invalid registered condition or order")
    return plan


def create(directory, args):
    pairs = []
    for i, (api, terminal, generation, stack) in enumerate(args.condition):
        check(generation in ("1", "2") and stack in ("on", "off"), "expected slot 1 or 2 and stack on or off")
        pairs.append(dict(notification_api=api, terminal_source=terminal, selected_generation=int(generation),
                          ready_stack=stack == "on", order=list(ROLES if i % 2 == 0 else reversed(ROLES))))
    plan = dict(schema=PREFIX+"_plan.v1", campaign_id=uuid.uuid4().hex, issuer_build_sha256=issuer_builds(args.issuer_build_pair),
                reader_sha256=digest(args.reader_sha256.lower()), adapter_sha256=digest(args.adapter_sha256.lower()),
                wait_ms=args.wait_ms, rename_delay_ms=args.rename_delay_ms, pairs=pairs)
    raw = encoded(plan)
    pin = sha(raw)
    validate_plan(plan, pin)
    with directory_files(directory.parent):
        directory.mkdir()
        created = directory.lstat()
        try:
            with directory_files(directory):
                publish_new(directory/PLAN_FILE, lambda f: f.write(raw))
        except (OSError, ValueError):
            with suppress(OSError):
                if os.path.samestat(created, directory.lstat()):
                    directory.rmdir()
            raise
    return dict(schema=PREFIX+"_plan_receipt.v1", plan_sha256=pin, planned_pairs=len(pairs)), 0


def observed_role(directory, number, role, hold):
    raw = {phase: observe_receipt(receipt_path(directory, number, role, phase), hold) for phase in reversed(PHASES)}
    try:
        (directory/name(number, role)).lstat()
        raw["source_present"] = True
    except FileNotFoundError:
        raw["source_present"] = False
    except OSError:
        raw["source_present"] = None
    return raw


def role_state(raw, pin, number, role, issuer_pin):
    fields(raw, "admitted ended source_present", "role receipt observations")
    check(raw["source_present"] is None or type(raw["source_present"]) is bool, "invalid source presence")
    start, start_ok = decode_observation(raw["admitted"])
    end, end_ok = decode_observation(raw["ended"])
    if start_ok and start is None and end_ok and end is None:
        if raw["source_present"] is False:
            return dict(state="unissued")
        return dict(state="unaccounted_source", source_present=raw["source_present"])
    row = dict(state="unusable_receipts")
    try:
        check(start_ok, "unusable admission receipt")
        fields(start, "schema plan_sha256 pair role session_id owner_sha256 previous_end_sha256 tick_ns", "live wait admission")
        check(start["schema"] == PREFIX+"_admission.v1" and start["plan_sha256"] == pin and
              uint(start["pair"]) == number and start["role"] == role, "foreign live wait admission")
        check(start["owner_sha256"] == owner_pin(identity(start["session_id"])), "wrong session owner for this admission")
        begin = decimal(start["tick_ns"])
        if start["previous_end_sha256"] is not None:
            digest(start["previous_end_sha256"])
        row.update(admission=start, admission_sha256=sha(encoded(start)))
        check(end_ok, "unusable completion receipt")
        if end is None:
            return dict(row, state="admitted")
        fields(end, "schema admission_sha256 tick_ns state session_sha256 start_win32 error", "live wait completion")
        check(end["schema"] == PREFIX+"_outcome.v1" and end["admission_sha256"] == row["admission_sha256"] and
              decimal(end["tick_ns"]) >= begin, "completion differs from admission")
        state = end["state"]
        if state in ("captured", "partial"):
            digest(end["session_sha256"])
            uint(end["start_win32"], 0xffffffff)
            check(end["error"] is None and (state != "captured" or end["start_win32"] == 0), "error on an acknowledged session")
        else:
            check(state == "failed" and end["session_sha256"] is end["start_win32"] is None, "invalid failed acquisition")
            error = end["error"]
            if isinstance(error, dict) and error.get("domain") == "issuer_sha256":
                fields(error, "domain expected_sha256 observed_sha256", "issuer hash mismatch")
                check(error["expected_sha256"] == issuer_pin and digest(error["observed_sha256"]) != issuer_pin,
                      "failed issuer matches the registered build")
            else:
                fields(error, "domain code", "capture error")
                check(error["domain"] in ("win32", "errno", "validation") and
                      (error["code"] is None or type(error["code"]) is int and -(1 << 31) <= error["code"] <= 0xffffffff) and
                      (error["domain"] != "validation" or error["code"] is None), "invalid capture error")
        row.update(state=state, end=end, end_sha256=sha(encoded(end)))
    except (ValueError, TypeError, KeyError, RecursionError):
        pass
    return row


def pair_states(plan, pin, number, raw):
    fields(raw, "baseline candidate", "registered pair receipts")
    rows = {r: role_state(raw[r], pin, number, r, plan["issuer_build_sha256"][r]) for r in ROLES}
    first, second = (rows[r] for r in plan["pairs"][number-1]["order"])
    if "admission" in first and first["admission"]["previous_end_sha256"] is not None:
        first["state"] = "unusable_receipts"
    if "admission" in second and (first["state"] not in ("captured", "partial", "failed") or
                                  second["admission"]["previous_end_sha256"] != first.get("end_sha256")):
        second["state"] = "unusable_receipts"
    return rows


def run_pair(directory, pin, args):
    from io_rename_trace_session import capture
    number = args.pair_number
    with directory_files(directory) as hold, ExitStack() as held:
        plan_file = held.enter_context(hold(directory/PLAN_FILE))
        plan = validate_plan(strict_object(read_bounded(plan_file, 64*1024)), pin)
        check(1 <= uint(number, len(plan["pairs"])), "pair outside registered roster")
        pair = plan["pairs"][number-1]
        observations = {r: observed_role(directory, number, r, hold) for r in ROLES}
        rows = pair_states(plan, pin, number, observations)
        check(all(row["state"] in ("unissued", "captured", "partial", "failed") for row in rows.values()) and
              any(row["state"] == "unissued" for row in rows.values()), "pair already admitted, complete or has unusable receipts")
        previous = None
        for role in pair["order"]:
            start_path, end_path = (receipt_path(directory, number, role, phase) for phase in PHASES)
            source = directory/name(number, role)
            if rows[role]["state"] == "unissued":
                check(not os.path.lexists(source) and not os.path.lexists(end_path), "registered capture path already occupied")
                uid = uuid.uuid4()
                start = dict(schema=PREFIX+"_admission.v1", plan_sha256=pin, pair=number, role=role,
                             session_id=uid.hex, owner_sha256=owner_pin(uid.hex), previous_end_sha256=previous,
                             tick_ns=str(time.perf_counter_ns()))
                start_pin = publish_new(start_path, lambda f: f.write(encoded(start)))
                stream = held.enter_context(hold(start_path))
                check(read_bounded(stream, 2048) == encoded(start), "admission changed before capture")
                config = SimpleNamespace(directory=source, exe=getattr(args, role+"_exe"), exe_sha256=plan["issuer_build_sha256"][role],
                                         notification_api=pair["notification_api"], terminal_source=pair["terminal_source"],
                                         slot=pair["selected_generation"], ready_stack=pair["ready_stack"], wait_objects=True,
                                         wait_ms=plan["wait_ms"], rename_delay_ms=plan["rename_delay_ms"])
                try:
                    result, _ = capture(config, session_id=uid)
                    check(result["owner_sha256"] == start["owner_sha256"], "capture acknowledged a different session")
                    state, session, win32, error = result["status"], result["session_sha256"], result["start_win32"], None
                except InputPinMismatch as exc:
                    state, session, win32 = "failed", None, None
                    error = dict(domain="issuer_sha256", expected_sha256=exc.expected, observed_sha256=exc.observed)
                except (OSError, ValueError) as exc:
                    win = getattr(exc, "winerror", None)
                    error = dict(domain="win32" if win is not None else "errno" if isinstance(exc, OSError) else "validation",
                                 code=win if win is not None else getattr(exc, "errno", None))
                    state, session, win32 = "failed", None, None
                end = dict(schema=PREFIX+"_outcome.v1", admission_sha256=start_pin, tick_ns=str(time.perf_counter_ns()),
                           state=state, session_sha256=session, start_win32=win32, error=error)
                end_pin = publish_new(end_path, lambda f: f.write(encoded(end)))
                observations[role] = observed_role(directory, number, role, hold)
                rows = pair_states(plan, pin, number, observations)
                check(rows[role]["state"] == state and rows[role].get("end_sha256") == end_pin, "published outcome differs from admission")
            else:
                stream = held.enter_context(hold(start_path))
                check(sha(read_bounded(stream, 2048)) == rows[role]["admission_sha256"], "previous admission changed")
            stream = held.enter_context(hold(end_path))
            previous = sha(read_bounded(stream, 2048))
            check(previous == rows[role]["end_sha256"], "previous role outcome changed")
    states = {role: rows[role]["state"] for role in ROLES}
    return dict(schema=PREFIX+"_pair_receipt.v1", plan_sha256=pin, pair=number, arm_states=states), int(any(s != "captured" for s in states.values()))


def check_output(directory, output):
    directory = directory.resolve(strict=True)
    output = output.parent.resolve(strict=True)/output.name
    check(not os.path.lexists(output) and output != directory and output not in directory.parents, "choose a new campaign output")
    if directory in output.parents:
        leaf = output.relative_to(directory).parts[0].casefold()
        check(leaf != PLAN_FILE and not re.fullmatch(r"pair-\d+-(baseline|candidate)(\.(admitted|ended)\.json)?", leaf),
              "output occupies a registered capture or receipt")


def freeze(directory, pin, output):
    with directory_files(directory) as hold, hold(directory/PLAN_FILE) as stream, directory_files(output.parent):
        check_output(directory, output)
        plan = validate_plan(strict_object(read_bounded(stream, 64*1024)), pin)
        def collect():
            return [{r: observed_role(directory, n, r, hold) for r in ROLES} for n in range(1, len(plan["pairs"])+1)]
        previous = collect()
        # Each role can add an admission, one source directory and a completion.
        for _ in range(6*len(previous)+1):
            current = collect()
            if previous == current:
                break
            previous = current
        else:
            raise ValueError("campaign receipts did not stabilize")
        snapshot = dict(schema=PREFIX+"_snapshot.v1", plan_sha256=pin, plan=plan, observations=current)
        _, rows = inspect_snapshot(snapshot, pin)
        raw = encoded(snapshot)
        check(len(raw) <= MIB, "campaign snapshot too large")
        snap_pin = publish_new(output, lambda f: f.write(raw))
    return dict(schema=PREFIX+"_snapshot_receipt.v1", plan_sha256=pin, snapshot_sha256=snap_pin,
                planned_pairs=len(rows), arm_state_counts=dict(Counter(r["state"] for pair in rows for r in pair.values()))), 0


def inspect_snapshot(snapshot, pin):
    fields(snapshot, "schema plan_sha256 plan observations", "live campaign snapshot")
    plan = validate_plan(snapshot["plan"], pin)
    raw = snapshot["observations"]
    check(snapshot["schema"] == PREFIX+"_snapshot.v1" and snapshot["plan_sha256"] == pin and
          type(raw) is list and len(raw) == len(plan["pairs"]), "snapshot changed the registered roster")
    rows = [pair_states(plan, pin, n, row) for n, row in enumerate(raw, 1)]
    admissions = [r for pair in rows for r in pair.values() if "admission" in r]
    counts = Counter(r["admission"]["session_id"] for r in admissions)
    for row in admissions:
        if counts[row["admission"]["session_id"]] > 1:
            row["state"] = "unusable_receipts"
    return plan, rows


def registered_side(directory, plan, number, role, row, read):
    state = row["state"]
    if state not in ("captured", "partial"):
        return dict(status=state, acquisition=row)
    pair, end = plan["pairs"][number-1], row["end"]
    delayed = plan["rename_delay_ms"] is not None
    schemas = (trace.DELAY_SESSION, trace.DELAY_READY_SESSION) if delayed else (trace.OBJECT_SESSION, trace.OBJECT_READY_SESSION)

    def verify(note, ctx):
        check(note["session_id"] == row["admission"]["session_id"] and note["owner_sha256"] == row["admission"]["owner_sha256"] and
              note["schema"] == schemas[pair["ready_stack"]] and
              note["exe_sha256"] == plan["issuer_build_sha256"][role] and note["start_win32"] == end["start_win32"] and
              note["notification_api"] == pair["notification_api"] and note["terminal_source"] == pair["terminal_source"] and
              (not delayed or note["rename_delay"]["requested_ms"] == plan["rename_delay_ms"]), "foreign registered session")
        if ctx is not None:
            check(ctx["selected_generation"] == pair["selected_generation"] and ctx["sampling_plan"]["wait_ms"] == plan["wait_ms"],
                  "original wait differs from the registered plan")
    try:
        side = read(directory/name(number, role), end["session_sha256"], verify)
        check(side["status"] != "measured" or state == "captured", "partial receipt supplied a measured wait")
    except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
        side = dict(status="replay_rejected", session_sha256=end["session_sha256"])
    return dict(side, acquisition=row)


def compare(directory, pin, args, reader, write):
    snapshot_path, snapshot_pin = local_path(args.snapshot), digest(args.snapshot_sha256.lower())
    with ExitStack() as dest, directory_files(directory), directory_files(snapshot_path.parent) as hold, hold(snapshot_path) as source:
        if args.output:
            output = local_path(args.output)
            dest.enter_context(directory_files(output.parent))
            check_output(directory, output)
        raw = read_bounded(source, MIB)
        check(sha(raw) == snapshot_pin, "campaign snapshot hash mismatch")
        plan, rows = inspect_snapshot(strict_object(raw), pin)
        config = SimpleNamespace(exe=args.exe, exe_sha256=plan["reader_sha256"], wait_latency=(args.adapter, plan["adapter_sha256"]),
                                 driver_terminals=False, stack_image=(), stack_pdb=(), stack_build_etl=None)
        with reader(config) as (reader_pin, adapter, read):
            pairs = [tuple(registered_side(directory, plan, n, role, row[role], read) for role in ROLES)
                     for n, row in enumerate(rows, 1)]
            report = summarize(pairs, builds=plan["issuer_build_sha256"])
            groups = {}
            for item, condition in zip(report["pairs"], plan["pairs"], strict=True):
                item["registered_condition"] = condition
                workload = {k: condition[k] for k in ("notification_api", "terminal_source", "selected_generation", "ready_stack")}
                group = groups.setdefault(tuple(workload.values()), dict(condition=workload, pair_numbers=[], planned_pairs=0, compared_pairs=0))
                group["pair_numbers"].append(item["pair"])
                group["planned_pairs"] += 1
                group["compared_pairs"] += int(item["status"] == "compared")
            report.update(schema=PREFIX+"_comparison.v1", plan_sha256=pin, snapshot_sha256=snapshot_pin,
                          reader_sha256=reader_pin, latency_adapter=adapter, issuer_build_sha256=plan["issuer_build_sha256"],
                          wait_ms=plan["wait_ms"], rename_delay_ms=plan["rename_delay_ms"],
                          registered_conditions=list(groups.values()),
                          arm_state_counts=dict(Counter(r["state"] for row in rows for r in row.values())))
            status, report_pin = write(args, report)
    return dict(schema=PREFIX+"_comparison_receipt.v1", plan_sha256=pin, snapshot_sha256=snapshot_pin, status=status,
                report_sha256=report_pin, planned_pairs=len(pairs), compared_pairs=report["compared_pairs"],
                arm_state_counts=report["arm_state_counts"]), int(status == "mismatch" or report["compared_pairs"] != len(pairs))


def safe_sinks(folders):
    if not any(stream is not None and stat.S_ISREG(os.fstat(stream.fileno()).st_mode) for stream in (sys.stdout, sys.stderr)):
        return True
    for directory in folders:
        if not directory.exists():
            continue
        with directory_files(directory):
            for path in directory.iterdir():
                if not outputs_safe([str(path)]):
                    return False
                if re.fullmatch(r"pair-\d{2}-(baseline|candidate)", path.name, re.I) and path.is_dir():
                    with directory_files(path):
                        if not all(outputs_safe([str(child)]) for child in path.iterdir()):
                            return False
    return True


def arguments(parser):
    modes = parser.add_subparsers(dest="operation", required=True)
    create_cmd, run, snap, report = [modes.add_parser(op, allow_abbrev=False) for op in ("create", "run", "snapshot", "compare")]
    for cmd in (create_cmd, run, snap, report):
        cmd.add_argument("--directory", required=True)
    create_cmd.add_argument("--issuer-build-pair", nargs=2, required=True, metavar=("BASE_SHA256", "CAND_SHA256"))
    create_cmd.add_argument("--reader-sha256", required=True)
    create_cmd.add_argument("--adapter-sha256", required=True)
    create_cmd.add_argument("--condition", nargs=4, action="append", required=True, metavar=("API", "TERMINAL", "SLOT", "STACK"),
                            help="one pair per occurrence: basic/extended, event/port, 1/2, on/off")
    create_cmd.add_argument("--wait-ms", type=int, default=4000)
    create_cmd.add_argument("--rename-delay-ms", type=int)
    for cmd in (run, snap, report):
        cmd.add_argument("--plan-sha256", required=True)
    run.add_argument("--pair-number", type=int, required=True)
    run.add_argument("--baseline-exe", required=True)
    run.add_argument("--candidate-exe", required=True)
    snap.add_argument("--output", required=True)
    report.add_argument("--snapshot", required=True)
    report.add_argument("--snapshot-sha256", required=True)
    report.add_argument("--exe", required=True, help="registered common replay reader")
    report.add_argument("--adapter", required=True, help="registered TraceProcessor CPU archive")
    dest = report.add_mutually_exclusive_group(required=True)
    dest.add_argument("--output")
    dest.add_argument("--check-report")


def execute(args, reader, write):
    directory = local_path(args.directory)
    if args.operation == "create":
        return create(directory, args)
    pin = digest(args.plan_sha256.lower())
    if args.operation == "run":
        return run_pair(directory, pin, args)
    if args.operation == "snapshot":
        return freeze(directory, pin, local_path(args.output))
    return compare(directory, pin, args, reader, write)
