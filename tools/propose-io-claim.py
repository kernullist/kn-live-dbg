"""Review a local model choice for one request in a saved directory notification journal."""
from pathlib import Path
import sys


sys.path.insert(0, str(Path(__file__).resolve().parent))
import reviewed_claim_model as model
from io_claim_review import FAMILY, QUESTIONS, READER, assess, review
from owned_module_benchmark import check


def execute(stack):
    args, names = model.arguments(__doc__, QUESTIONS, (
        ("journal", "saved directory notification journal"), ("sha256", "exact journal digest"),
        ("generation", "one-based request number, 1..8"), ("claim", "one historical hypothesis"),
        ("max-lines", "committed line budget, 0..128 (default 128)"),
    ), port=True)
    check(names - {"completion_port", "max_lines"} == {"journal", "sha256", "generation"},
          "unexpected or missing argument")
    generation = model.number(args.generation, 8, 1)
    check(generation, "missing generation")
    budget = 128 if args.max_lines is None else model.number(args.max_lines, 128, 3)
    inputs = model.Inputs(stack)
    raw, source = inputs.journal(args, READER["CHANGE_JOURNAL_LIMIT"], completion_port=bool(args.completion_port))
    reviewed, reason = review(raw, source, inputs.artifacts(args), args.claim, generation, budget)
    return inputs.decide(args, raw, assess, FAMILY, reviewed, reason)


if __name__ == "__main__":
    raise SystemExit(model.main(FAMILY, execute))
