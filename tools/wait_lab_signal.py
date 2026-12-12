"""Replay one parent's bounded signal in an approved lab wait, without opening handles."""
import json
import re

from io_wait_study import DWORD, TIMEOUT, liveness, sample_status
from owned_module_benchmark import check, decimal, encoded, fields, sha, uint


ROLE = "one_wait_with_one_parent_signal"
SCHEMA = "kn.lab_wait_checkpoint.v2"
MAX_SAMPLES = 8
INTERVAL_MS = 8
WAITING = 5


def plan(slot, target):
    return dict(slot=uint(slot, 15), action="set_event" if "manual_reset" in target else "release_one",
                max_signals=1, max_thread_samples=MAX_SAMPLES, interval_wait_ms=INTERVAL_MS,
                consecutive_waiting=2,
                observers=["compare_inherited_duplicate", "retain_and_sample_issuing_thread", "check_thread_liveness"])


def apply(request, ready, states):
    """Only the chosen object can make this initially unsatisfied wait ready."""
    signal = request["signal"]
    fields(signal, "slot action max_signals max_thread_samples interval_wait_ms consecutive_waiting observers",
           "signal approval")
    index = uint(signal["slot"], len(states)-1)
    target = states[index]
    check(encoded(signal) == encoded(plan(index, target)), "different signal scope")
    check(request["timeout_ms"] and index not in ready and
          len(ready) == (0 if request["mode"] == "any" else len(states)-1), "wait must depend on this signal")
    if "manual_reset" in target:
        target["signaled"] = True
    else:
        target["current_count"] = 1
    return [index] if request["mode"] == "any" else list(range(len(states)))


def actor(value):
    fields(value, "pid process_created tid thread_created boot_id qpc_hz", "signaling thread")
    check(uint(value["tid"], DWORD) and decimal(value["thread_created"]) and decimal(value["qpc_hz"]),
          "missing parent thread or frequency")
    boot = value["boot_id"]
    check(boot is None or (type(boot) is str and re.fullmatch("[0-9a-f]{32}", boot) and int(boot, 16)),
          "invalid parent boot ID")
    return value


def intent(source, view, parent):
    if view["wait"]["intent_line"] != 6:
        return None
    prefix = b"".join(source.splitlines(keepends=True)[:6])
    issuer = view["issuer"]
    tick = json.loads(prefix.splitlines()[-1])["qpc"]
    if not (tick and decimal(tick) and parent["boot_id"] and
            all(parent[k] == issuer[k] for k in ("boot_id", "qpc_hz"))):
        return None
    return dict(intent_sha256=sha(prefix), intent_qpc=tick)


def timely(begin, anchor, hz, timeout):
    return 0 <= (decimal(begin) - decimal(anchor)) * 1000 < decimal(hz) * timeout


def bound(binding, issuer):
    status = binding["status"]
    if status not in ("bound", "generation_mismatch"):
        fields(binding, "status win32_error", "unavailable sampler")
        check(status in ("api_unavailable", "unsupported_layout", "open_failed", "identity_unavailable") and
              bool(uint(binding["win32_error"], DWORD)) == (status != "unsupported_layout"), "invalid sampler error")
        return False
    fields(binding, "status win32_error owner_pid thread_id thread_created", "issuer binding")
    check(not uint(binding["win32_error"]) and uint(binding["owner_pid"], DWORD) and
          uint(binding["thread_id"], DWORD) and decimal(binding["thread_created"]), "invalid retained thread")
    matched = (binding["owner_pid"], binding["thread_id"], binding["thread_created"]) == (
        issuer["pid"], issuer["tid"], issuer["thread_created"])
    check((status == "bound") == matched, "different issuing thread generation")
    return matched


def sample_state(row, number, binding, previous, prior):
    through, status = sample_status(row, number, binding, previous, False)
    if status == "observed":
        if row["thread_row"]["thread_state"] == WAITING:
            status = "waiting" if prior == "one_waiting" else "one_waiting"
        else:
            status = "not_waiting"
    return through, status


def needs_sample(status, number):
    return number < MAX_SAMPLES and status in ("not_waiting", "one_waiting")


def evaluate(data, source, view, request, parent):
    """Keep the parent's observed call independent of the child's return and snapshots."""
    signal = request["signal"]
    result = dict(slot=signal["slot"], action=signal["action"], outcome="no_clock_or_intent",
                  sample_count=0, call=None, applied=False, qualified=False, kernel_waker_identified=False,
                  wait_return_delta_ticks=None)
    anchor = intent(source, view, parent)
    if not anchor:
        check(data is None, "signal without comparable approved intent")
        return result
    fields(data, "intent_sha256 intent_qpc binding samples same_object last_live gate_qpc call thread_close_win32",
           "parent signal")
    check(all(data[k] == v for k, v in anchor.items()), "different approved intent")
    binding, samples = data["binding"], data["samples"]
    check(type(samples) is list and len(samples) <= MAX_SAMPLES, "invalid sample count")
    matched = bound(binding, view["issuer"])
    closed = data["thread_close_win32"]
    opened = binding["status"] in ("bound", "generation_mismatch", "identity_unavailable")
    check((closed is not None) == opened, "wrong thread cleanup scope")
    if opened:
        uint(closed, DWORD)
    result.update(**anchor, binding=binding, thread_close_win32=closed, sample_count=len(samples))
    same = data["same_object"]
    check((type(same) is bool if matched else same is None) and bool(samples) == bool(same),
          "sample without a matching duplicate")
    previous, end = 0, decimal(anchor["intent_qpc"])
    status = "object_unconfirmed" if matched else binding["status"]
    for number, item in enumerate(samples, 1):
        fields(item, "begin_qpc end_qpc sample interval_wait", "sample interval")
        begin, stop = decimal(item["begin_qpc"]), decimal(item["end_qpc"])
        check(end <= begin <= stop and (number == 1 or (needs_sample(status, number-1) and end < begin)),
              "misordered thread samples")
        previous, status = sample_state(item["sample"], number, binding, previous, status)
        if needs_sample(status, number):
            if liveness(item["interval_wait"]) != TIMEOUT:
                status = "lifetime_unqualified"
        else:
            check(item["interval_wait"] is None, "unexpected interval wait")
        end = stop
    check(not needs_sample(status, len(samples)), "incomplete sampling")
    call, live, gate = data["call"], data["last_live"], data["gate_qpc"]
    if status == "waiting":
        result["waiting_samples"] = samples[-2:]
        if liveness(live) != TIMEOUT:
            status = "lifetime_unqualified"
    else:
        check(live is None, "unexpected final thread check")
    if status == "waiting":
        check(decimal(gate) >= end, "signal predates sample")
        if not timely(gate, anchor["intent_qpc"], parent["qpc_hz"], request["timeout_ms"]):
            status = "deadline"
    else:
        check(gate is None, "unexpected signal gate")
    check((call is not None) == (status == "waiting"), "unexpected or missing call")
    result.update(outcome=status, same_object=same, last_live=live, gate_qpc=gate)
    if call is None:
        return result
    fields(call, "caller slot action begin_qpc end_qpc success win32 previous_count same_object_after", "signal call")
    check(encoded(call["caller"]) == encoded(parent), "signal from another controller generation")
    check(uint(call["slot"]) == signal["slot"] and call["action"] == signal["action"] and
          call["begin_qpc"] == gate and decimal(gate) <= decimal(call["end_qpc"]) and
          type(call["same_object_after"]) is bool and call["success"] is (not uint(call["win32"], DWORD)),
          "invalid signal call")
    prior = call["previous_count"]
    if call["success"] and call["action"] == "release_one":
        check(uint(prior, 15) == 0, "unexpected previous count")
    else:
        check(prior is None, "unexpected semaphore output")
    applied = call["success"] and call["same_object_after"] and not closed
    result.update(call=call, applied=applied, outcome="unconfirmed_call" if not applied else "outside_wait_or_unreturned")
    wait = view["wait"]
    # The waiter may return on another CPU before the signaling API returns.
    # Require the entire final sample within the wait, even if the earlier one straddled entry.
    if (applied and wait.get("begin_qpc") and wait.get("end_qpc") and
            decimal(wait["begin_qpc"]) < decimal(samples[-1]["begin_qpc"]) and
            decimal(gate) < decimal(wait["end_qpc"])):
        result["outcome"] = "wait_not_satisfied"
        if wait["status"] == "satisfied" and signal["slot"] in wait["native_satisfied_slots"]:
            returned = decimal(wait["end_qpc"])
            result.update(outcome="observed_parent_signal", qualified=True, wait_return_delta_ticks=dict(
                lower=str(max(0, returned-decimal(call["end_qpc"]))), upper=str(returned-decimal(gate))))
    return result
