"""Replay the evidence from one approved local three-token decision."""
import math
import re
import struct

from owned_module_benchmark import check, decimal, fields, identity, sha, uint


# ClaimReceipt in OfflineClaimReceipt.h includes the original KNC1 response.
FRAME = struct.Struct("<IIQQI3I3fIII64s64s64s")
KINDS = {"cpu": 1, "probe": 2}


def validate_roles(arms, roles):
    check(type(roles) is list and len(roles) == len(arms), "one worker role per arm required")
    approved = {}
    for arm, role in zip(arms, roles, strict=True):
        check(role in KINDS and approved.setdefault(arm["worker_sha256"], role) == role, "inconsistent worker roles")


def verify(record, request, admission, process, kind):
    """Compare the worker's binary reply to the broker's held process and the signed offer."""
    fields(record, "schema broker_pid worker frame_hex response", "worker receipt")
    broker = process["process_times"]
    check(record["schema"] == "kn.offline_choice_receipt.v1" and
          uint(record["broker_pid"], 0xffffffff) == broker["pid"], "different broker")
    worker = record["worker"]
    fields(worker, "pid created_100ns exited_100ns kernel_100ns user_100ns exit_code image_matched sandbox_verified",
           "worker lifetime")
    generation = identity([worker["pid"], worker["created_100ns"]])
    check(worker["pid"] != broker["pid"] and worker["image_matched"] is True and worker["sandbox_verified"] is True and
          uint(worker["exit_code"], 0xffffffff) == 0 and
          decimal(broker["created_100ns"]) <= decimal(worker["created_100ns"]) <=
          decimal(worker["exited_100ns"]) <= decimal(broker["exited_100ns"]), "unbound worker")
    decimal(worker["kernel_100ns"])
    decimal(worker["user_100ns"])
    check(re.fullmatch("[0-9a-f]{512}", record["frame_hex"]), "invalid worker output")
    raw = bytes.fromhex(record["frame_hex"])
    (magic, pid, created, size, source, a, b, c, support, refute, abstain, reply, tokens, choice,
     prompt_pin, model_pin, operation) = FRAME.unpack(raw)
    model = request["artifacts"]["model"]
    check(magic == 0x31524e4b and reply == 0x31434e4b and source == KINDS[kind] and
          (pid, str(created)) == generation and size == model["file_bytes"] and
          model_pin == model["sha256"].encode("ascii") and prompt_pin == request["prompt_sha256"].encode("ascii") and
          operation == admission.encode("ascii"), "worker received different inputs")
    check(len({a, b, c}) == 3 and max(a, b, c) <= 0x7fffffff and
          all(map(math.isfinite, (support, refute, abstain))), "invalid token evidence")
    # Use a separate reconstruction of the choice. A tie for the lead abstains.
    scores = (support, refute, abstain)
    highest = max(scores)
    expected = "ABC"[scores.index(highest)] if scores.count(highest) == 1 else "C"
    response = record["response"]
    check(choice == ord(expected) and response["choice"] == expected and
          0 < tokens == uint(response["prompt_tokens"], 1440), "worker decision mismatch")
    # The shared assessment independently checks the nested choice against
    # the exact approved worker, model, prompt and native claim policy.
    evidence = dict(kind=kind, process=worker, frame_sha256=sha(raw), model_bytes=size, token_ids=[a, b, c],
                    choice_replayed=True)
    return response, evidence, generation


def coverage(attempts, fraction):
    proofs = [trial["execution"] for trial in attempts]
    workers = [p["worker"] for p in proofs if p.get("worker") is not None]
    return dict(confirmed_workers=fraction(len(workers), len(proofs)),
                replayed_cpu_choices=fraction(sum(w["kind"] == "cpu" for w in workers), len(proofs)))
