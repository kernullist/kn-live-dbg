"""Seal or replay one private, predeclared set of offline claim reviews on Windows."""
from pathlib import Path
import sys


sys.path.insert(0, str(Path(__file__).resolve().parent))
import reviewed_claim_model as model
from claim_cohort import FAMILY, PACKAGE_LIMIT, collect, evaluate, read_file
from owned_module_benchmark import check, publish_new, sha
from saved_etl_comparison import digest, local_path


def arguments():
    parser = model.Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("seal", "replay"))
    for option, help_text in (
        ("plan-sha256", "independently retained SHA-256 of the labeled plan"),
        ("plan", "seal only, private kn.claim_cohort_plan.v1 JSON"),
        ("records", "seal only, closed directory of originals and per-arm preview/result files"),
        ("package", "new package for seal or saved package for replay"),
        ("package-sha256", "replay only, independently retained SHA-256 of the sealed package"),
    ):
        parser.add_argument("--" + option, action="append", help=help_text)
    args = parser.parse_args()
    required = {"plan_sha256", "package"}
    required.update(("plan", "records") if args.action == "seal" else ("package_sha256",))
    for key, value in vars(args).items():
        if key in required:
            check(value and len(value) == 1, "missing or duplicate option")
            setattr(args, key, value[0])
        else:
            check(key == "action" or value is None, "unexpected option")
    digest(args.plan_sha256)
    return args


def execute(stack):
    args = arguments()
    inputs = model.Inputs(stack)
    path = local_path(args.package)
    if args.action == "replay":
        pin = digest(args.package_sha256)
        data = read_file(inputs, path, PACKAGE_LIMIT)
        check(sha(data) == pin, "stale package")
        return evaluate(data, args.plan_sha256)
    # Windows needs directory write sharing for the final no-replace rename.
    # Keep the destination ancestors pinned against deletion throughout.
    inputs.files.parents(stack, path.parent, inputs.held)
    data = collect(inputs, args, path)
    report, status = evaluate(data, args.plan_sha256)
    pin = publish_new(path, lambda stream: stream.write(data))
    check(pin == report["package_sha256"] and read_file(inputs, path, PACKAGE_LIMIT) == data, "publication failed")
    return report, status


if __name__ == "__main__":
    raise SystemExit(model.main(FAMILY, execute))
