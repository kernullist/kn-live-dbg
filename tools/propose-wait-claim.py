"""Review one offline model choice for an event or semaphore from a pinned journal."""
from pathlib import Path
import sys


sys.path.insert(0, str(Path(__file__).resolve().parent))
import reviewed_claim_model as model
from owned_module_benchmark import check
from saved_etl_comparison import digest
from wait_claim_review import FAMILY, QUESTIONS, assess, review
from wait_lab_journal import READER
from wait_lab_store import Operation, Store


def arguments():
    args, names = model.arguments(__doc__, QUESTIONS, (
        ("slot", "zero-based slot, 0..15"), ("claim", "one historical hypothesis"),
        ("max-lines", "committed line budget, 0..32 (default 32)"),
        ("journal", "saved native wait journal, requires --sha256"), ("sha256", "exact native journal digest"),
        ("store", "private lab directory, requires --operation and --head"),
        ("operation", "recorded operation ID"), ("head", "expected latest checkpoint digest"),
    ))
    required = {"slot"}
    required.update(("store", "operation", "head") if args.store else ("journal", "sha256"))
    names.discard("max_lines")
    check(names == required, "unexpected or missing argument")
    args.slot = model.number(args.slot, 15, 2)
    args.max_lines = READER["MAX_LINES"] if args.max_lines is None else model.number(args.max_lines, READER["MAX_LINES"], 2)
    return args


def execute(stack):
    args = arguments()
    inputs = model.Inputs(stack)
    recheck = None
    if args.store:
        store = Store(stack, args.store)
        report, raw = Operation(store, args.operation).load()
        check(raw and report["head_sha256"] == digest(args.head), "missing or stale operation")
        source = dict(kind="lab_operation", scope=report["scope"], head_sha256=args.head,
                      operation_state=report["state"], journal_sha256=report["journal_sha256"])

        def recheck():
            current, _ = Operation(store, args.operation).load()
            check(current["head_sha256"] == args.head, "operation changed during inference")
    else:
        raw, source = inputs.journal(args, READER["LIMIT"])
    reviewed, reason = review(raw, source, inputs.artifacts(args), args.claim, args.slot, args.max_lines)
    return inputs.decide(args, raw, assess, FAMILY, reviewed, reason, recheck)


if __name__ == "__main__":
    raise SystemExit(model.main(FAMILY, execute))
