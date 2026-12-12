"""Review one local model choice against a saved Windows Wait Chain Traversal capture."""
from pathlib import Path
import sys


sys.path.insert(0, str(Path(__file__).resolve().parent))
import reviewed_claim_model as model
from owned_module_benchmark import check
from wct_claim_review import FAMILY, POLICIES, QUESTIONS, READER, assess, review


def execute(stack):
    args, names = model.arguments(__doc__, QUESTIONS, (
        ("capture", "saved WCT capture"), ("sha256", "exact capture digest"),
        ("claim", "one historical hypothesis"), ("policy", "optional policy, one of " + ", ".join(POLICIES)),
        ("mutex-slot", "zero-based mutex selection, 0..15, switches to the mutex policy"),
        ("max-views", "recorded root view budget, 0..16 (default 16)"),
    ))
    check(names - {"policy", "mutex_slot", "max_views"} == {"capture", "sha256"}, "missing capture")
    check(args.policy is None or args.policy in POLICIES, "unknown policy")
    slot = None if args.mutex_slot is None else model.number(args.mutex_slot, READER["LIMIT"] - 1, 2)
    limit = READER["MAX_VIEWS"]
    budget = limit if args.max_views is None else model.number(args.max_views, limit, 2)
    inputs = model.Inputs(stack)
    raw, source = inputs.snapshot(args.capture, args.sha256, READER["OWNER_CAPTURE_LIMIT"], "capture")
    reviewed, reason = review(raw, source, inputs.artifacts(args), args.claim, budget, args.policy, slot)
    return inputs.decide(args, raw, assess, FAMILY, reviewed, reason)


if __name__ == "__main__":
    raise SystemExit(model.main(FAMILY, execute))
