"""Durable, independently pinned observations of a paired CLR capture in progress."""
import os

from owned_module_benchmark import check, decimal, encoded, fields, publish_new, uint
from saved_etl_comparison import local_path


MANIFEST = "kn.hunt_clr_checkpoint.v1"
RECEIPT = "kn.hunt_clr_checkpoint_receipt.v1"
REPORT = "kn.hunt_clr_checkpoint_replay.v1"
DISPATCH = "kn.hunt_clr_checkpoint_dispatch.v1"


def filename(index):
    return f"checkpoint-{uint(index):03}.json"


def open_log(path, directory, files, stack):
    log = local_path(path)
    check(not log.is_relative_to(directory) and not os.path.lexists(directory),
          "choose a new study directory and an external CLR checkpoint log")
    files.parents(stack, log.parent, set())
    return stack.enter_context(log.open("xb"))


def snapshot(pin, arms, worker):
    return encoded(dict(schema=MANIFEST, plan_sha256=pin, arms=arms, clr_ready_worker=worker))


def save(log, directory, pin, arms, worker=None):
    """An even index seals an arm boundary. The following odd index records a verified worker launch."""
    index = 2 * len(arms) + int(worker is not None)
    head = publish_new(directory / filename(index), lambda f: f.write(snapshot(pin, arms, worker)))
    receipt = encoded(dict(schema=RECEIPT, clr_checkpoint_index=index, plan_sha256=pin, clr_checkpoint_sha256=head))
    check(log.write(receipt) == len(receipt), "short CLR checkpoint receipt")
    log.flush()
    os.fsync(log.fileno())
    return head


def validate(snapshot, index, plan):
    fields(snapshot, "schema plan_sha256 arms clr_ready_worker", "CLR checkpoint")
    runs = plan["clr_pair_runs"]
    sealed, active = divmod(uint(index, 2 * len(runs)), 2)
    check(snapshot["schema"] == MANIFEST and type(snapshot["arms"]) is list and len(snapshot["arms"]) == sealed,
          "wrong CLR checkpoint or sealed prefix")
    worker = snapshot["clr_ready_worker"]
    if active:
        fields(worker, "run pid created", "CLR ready worker")
        check(worker["run"] == runs[sealed] and uint(worker["pid"], 0xffffffff) > 4 and decimal(worker["created"]) > 0,
              "unexpected CLR ready worker")
    else:
        check(worker is None, "unexpected open CLR arm")
    return sealed


def state(index, ordinal):
    if ordinal < index // 2:
        return "sealed"
    if ordinal == index // 2 and index % 2:
        return "worker_ready"
    return "not_started"


def prefix(plan, schedule, arms, index):
    """Return a full schedule with no fabricated measurements for the suffix."""
    check(uint(index, 2 * len(schedule)) // 2 == len(arms), "wrong number of verified CLR arms")
    result = [dict(row, clr_arm_state="sealed") for row in arms]
    for i in range(len(result), len(schedule)):
        pair, role = schedule[i]
        result.append(dict(pair=pair, arm=role, run=plan["clr_pair_runs"][i],
                           eligible=False, clr_arm_state=state(index, i)))
    return result


def counts(plan, index):
    per_arm = 2 + (plan["rounds"] - 1) * plan["per_gap"]
    sealed = uint(index, 4 * plan["pairs"]) // 2
    return dict(clr_checkpoint_index=index, clr_pair_plan_schema=plan["schema"],
                sealed_clr_arms=sealed, sealed_clr_requests=sealed * per_arm,
                unsealed_clr_requests=(2 * plan["pairs"] - sealed) * per_arm)
