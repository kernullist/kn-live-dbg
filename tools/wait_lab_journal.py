"""Check a local lab wait operation without starting a worker or changing an object."""
import base64
import json
from pathlib import Path
import re
import runpy

from owned_module_benchmark import check, decimal, encoded, fields, sha, uint
from saved_etl_comparison import digest
import wait_lab_signal as signal


READER = runpy.run_path(str(Path(__file__).with_name("replay-wait-objects.py")))
SCHEMA = "kn.lab_wait_checkpoint.v1"
PHASES = ("prepared", "admitted", "started", "dispatched", "engine_returned", "effect_checked")
LIMIT = 192 * 1024
ROLE = "one_wait_on_new_parent_objects"
WITNESS = "zero_timeout_probes_may_consume_remaining_signals_and_permits"


def operation_id(value):
    check(type(value) is str and re.fullmatch("[0-9a-f]{32}", value) and int(value, 16), "invalid operation")
    return value


def slot(text):
    check(type(text) is str and len(text) <= 16, "invalid object")
    if re.fullmatch("(auto|manual):[01]", text):
        kind, ready = text.split(":")
        return dict(manual_reset=kind == "manual", signaled=ready == "1")
    check(re.fullmatch(r"sem:(0|[1-9][0-9]?):[1-9][0-9]?", text), "invalid object")
    _, initial, maximum = text.split(":")
    check(int(initial) <= int(maximum) <= 16, "invalid semaphore")
    return dict(current_count=int(initial), maximum_count=int(maximum))


def predict(request):
    """Derive the planned result from the parent's initial conditions and approved action."""
    mode, objects = request["mode"], request["objects"]
    check(mode in ("any", "all") and type(objects) is list and 1 <= len(objects) <= 16, "invalid roster")
    uint(request["timeout_ms"], 30000)
    before = [slot(s) for s in objects]
    ready = [i for i, obj in enumerate(before) if obj.get("signaled", obj.get("current_count", 0))]
    selected = ready[:1] if mode == "any" else ready if len(ready) == len(before) else []
    after = [dict(obj) for obj in before]
    if "signal" in request:
        selected = signal.apply(request, ready, after)
    for i in selected:
        if "current_count" in after[i]:
            after[i]["current_count"] -= 1
        elif not after[i]["manual_reset"]:
            after[i]["signaled"] = False
    return dict(before=before, expected_selection=selected, expected_after=after,
                max_satisfied=1 if mode == "any" else len(objects))


def probes(state):
    # The parent observes its own objects after the only child exits.
    if "current_count" in state:
        return [0] * state["current_count"] + [258]
    if not state["signaled"]:
        return [258]
    return [0, 0] if state["manual_reset"] else [0, 258]


def generation(value, caller=False):
    if caller:
        signal.actor(value)
    else:
        fields(value, "pid process_created", "process identity")
    check(uint(value["pid"], 0xffffffff) > 4 and decimal(value["process_created"]), "invalid process identity")
    return value


def checkpoint_schema(request):
    return signal.SCHEMA if "signal" in request else SCHEMA


def validate_request(request):
    dynamic = "signal" in request
    fields(request, "role executable mode timeout_ms objects witness" + (" signal" if dynamic else ""), "wait request")
    check(request["role"] == (signal.ROLE if dynamic else ROLE) and request["witness"] == WITNESS,
          "unexpected approval scope")
    image = request["executable"]
    fields(image, "sha256 volume_serial file_id file_bytes opened_path_sha256", "approved image")
    digest(image["sha256"])
    digest(image["opened_path_sha256"])
    check(re.fullmatch("[0-9a-f]{16}", image["volume_serial"]) and operation_id(image["file_id"]) and
          uint(image["file_bytes"], 512 << 20), "invalid image identity")
    return predict(request)


def native_source(data):
    return dict(journal_sha256=sha(data), journal_base64=base64.b64encode(data).decode("ascii"))


def approval_frame(prefix):
    offer = READER["read"](prefix, sha(prefix))[0][-1]
    return ("approve " + offer["challenge"] + "\n").encode("ascii")


def read_native(payload, prefix):
    text = payload["journal_base64"]
    check(type(text) is str and text.isascii(), "invalid journal encoding")
    data = base64.b64decode(text, validate=True)
    check(data.startswith(prefix) and native_source(data)["journal_base64"] == text, "journal prefix or encoding differs")
    return data, READER["assess"](data, payload["journal_sha256"])


def confirm_offer(payload, request, expected, child):
    fields(payload, "journal_sha256 journal_base64", "dispatch")
    data, view = read_native(payload, b"")
    lab = view.get("lab")
    check(lab and lab["offer_line"] == 4 and view["committed_lines"] == 4 and not view["trailing_bytes"] and
          all(view["issuer"][k] == child[k] for k in child), "missing or foreign offer")
    check(view["mode"] == request["mode"] and view["wait"]["timeout_ms"] == request["timeout_ms"] and
          lab["max_satisfied"] == expected["max_satisfied"] and
          [s["state"] for s in view["snapshots"][0]["slots"]] == expected["before"],
          "offer differs from approved plan")
    return data, view


def evaluate(records, scope):
    """Recompute a result from a contiguous chain. Never infer a call from a dispatch."""
    check(1 <= len(records) <= len(PHASES), "invalid checkpoint count")
    last = original = actor = child = plan = expected = view = source = None
    ticks = 0
    times = []
    state = "prepared"
    witness = returned = observed = None
    for n, raw in enumerate(records):
        check(0 < len(raw) <= LIMIT and raw.endswith(b"\n"), "torn operation record")
        row = json.loads(raw.decode("ascii"))
        fields(row, "schema scope phase previous_sha256 unix_ns clock_ns payload", "checkpoint")
        if n == 0:
            schema = checkpoint_schema(row["payload"])
            dynamic = schema == signal.SCHEMA
        check(encoded(row) == raw and row["schema"] == schema and encoded(row["scope"]) == encoded(scope) and
              row["phase"] == PHASES[n] and row["previous_sha256"] == last, "checkpoint differs from operation")
        tick = decimal(row["clock_ns"])
        check(decimal(row["unix_ns"]) and tick and (n < 2 or tick >= ticks), "invalid checkpoint time")
        ticks = tick
        last = sha(raw)
        times.append(dict(phase=row["phase"], unix_ns=row["unix_ns"], clock_ns=row["clock_ns"]))
        data = row["payload"]
        if n == 0:
            original, plan = last, data
            expected = validate_request(plan)
        elif n == 1:
            fields(data, "approval_sha256 parent", "admission")
            check(data["approval_sha256"] == original, "approval does not bind this request")
            actor = generation(data["parent"], dynamic)
            state = "unknown_outcome"
        elif n == 2:
            fields(data, "child image_binding", "child launch")
            child = generation(data["child"])
            check(actor["pid"] != child["pid"] and data["image_binding"] == "matched", "unbound child image")
        elif n == 3:
            source, view = confirm_offer(data, plan, expected, child)
        elif n == 4:
            names = "exit_code approval_bytes approval_errno journal_sha256 journal_base64"
            fields(data, names + (" signal" if dynamic else ""), "engine return")
            code = uint(data["exit_code"], 0xffffffff)
            size = len(approval_frame(source))
            sent, error = data["approval_bytes"], uint(data["approval_errno"], 0xffffffff)
            if error:
                check(sent is None, "invalid approval delivery")
            else:
                uint(sent, size)
            source, view = read_native(data, source)
            decision = view["lab"]["decision"]
            check(not decision or decision["status"] != "approved" or sent == size, "approval delivery incomplete")
            if dynamic:
                observed = signal.evaluate(data["signal"], source, view, plan, actor)
            returned = dict(exit_code=code, approval_bytes=sent, approval_errno=error,
                             status=view["wait"]["status"], replay_status=view["status"],
                             selected=view["wait"]["native_satisfied_slots"])
            if view["wait"]["return_line"]:
                state = "effect_unverified"
            elif view["wait"]["status"] == "skipped":
                state = "wait_skipped"
        else:
            fields(data, "probe_results probe_win32 close_win32", "effect check")
            count = len(plan["objects"])
            results = data["probe_results"]
            errors = data["probe_win32"]
            check(type(results) is list and type(errors) is list and len(results) == len(errors) == count,
                  "missing independent observations")
            for r, error, obj in zip(results, errors, expected["before"]):
                limit = obj.get("maximum_count", 1) + 1
                check(type(r) is list and 1 <= len(r) <= limit and all(uint(v) == 0 for v in r[:-1]) and
                      uint(r[-1]) in (0, 258, 0xffffffff) and (r[-1] != 0 or len(r) == limit) and
                      (uint(error, 0xffffffff) != 0) == (r[-1] == 0xffffffff), "invalid independent probe sequence")
            closed = data["close_win32"]
            check(type(closed) is list and len(closed) == 2 * count, "invalid parent cleanup")
            cleanup = [uint(v, 0xffffffff) for v in closed]
            wanted = expected["expected_after"]
            matched = results == [probes(obj) for obj in wanted]
            witness = dict(probe_results=results, probe_win32=errors, matches_expected=matched, close_win32=cleanup)
            if returned["exit_code"] == 0 and view["status"] == "complete":
                actual = [obj["state"] for obj in view["snapshots"][-1]["slots"]]
                agrees = (returned["selected"] == expected["expected_selection"] and actual == wanted and
                          returned["status"] == ("satisfied" if expected["expected_selection"] else "timeout"))
                verified = matched and agrees and not any(cleanup) and (not dynamic or observed["qualified"])
                state = "verified" if verified else "verification_failed"
    report = dict(schema="kn.lab_wait_status.v1", scope=scope, request_sha256=original, head_sha256=last,
                  request=plan, expected=expected, checkpoints=times, parent=actor, child=child,
                  state=state, automatic_retry=False, effect_verified=state == "verified",
                  journal_sha256=sha(source) if source else None, engine_returned=returned, witness=witness)
    if dynamic:
        report.update(schema="kn.lab_wait_status.v2", parent_signal=observed)
    return report, source
