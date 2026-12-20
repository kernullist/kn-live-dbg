"""Register a study split, seal or replay private offline claim reviews on Windows."""
from pathlib import Path
import sys


sys.path.insert(0, str(Path(__file__).resolve().parent))
import claim_groups as groups
import reviewed_claim_model as model
from claim_cohort import (FAMILY, PACKAGE_LIMIT, PLAN_LIMIT, add_development_options, collect, development_sources,
                          evaluate, read_file, split_registration, validate_plan)
from owned_module_benchmark import check, publish_new, sha
from saved_etl_comparison import digest, local_path


def arguments():
    parser = model.Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("register-split", "seal", "replay"))
    add_development_options(parser)
    groups.add_option(parser)
    for option, help_text in (
        ("plan-sha256", "independently retained SHA-256 of the labeled plan"),
        ("plan", "register-split or seal, private kn.claim_cohort_plan.v1 JSON"),
        ("split-sha256", "seal or replay with development plans, digest retained from register-split"),
        ("records", "seal only, closed directory of originals and per-arm preview/result files"),
        ("package", "new package for seal or saved package for replay"),
        ("package-sha256", "replay only, independently retained SHA-256 of the sealed package"),
    ):
        parser.add_argument("--" + option, action="append", help=help_text)
    args = parser.parse_args()
    groups.validate_option(args)
    required = {"plan_sha256"}
    if args.action == "register-split":
        check(args.development_plan, "missing development plans")
        required.add("plan")
    else:
        required.add("package")
        required.update(("plan", "records") if args.action == "seal" else ("package_sha256",))
        if args.development_plan:
            required.add("split_sha256")
    if args.split_corpus is not None:
        required.add("split_corpus")
    for key, value in vars(args).items():
        if key in ("development_plan", "group_results"):
            continue
        if key in required:
            check(value and len(value) == 1, "missing or duplicate option")
            setattr(args, key, value[0])
        else:
            check(key == "action" or value is None, "unexpected option")
    digest(args.plan_sha256)
    if args.split_sha256 is not None:
        digest(args.split_sha256)
    return args


def execute(stack):
    args = arguments()
    inputs = model.Inputs(stack)
    if args.action == "register-split":
        plan = validate_plan(read_file(inputs, local_path(args.plan), PLAN_LIMIT), args.plan_sha256)
        development = development_sources(inputs, args.development_plan, args.split_corpus)
        return split_registration(plan, args.plan_sha256, development), 0
    path = local_path(args.package)
    if args.action == "seal":
        # Windows needs directory write sharing for the final no-replace rename.
        # Pin destination ancestors before opening any plans in that directory.
        inputs.files.parents(stack, path.parent, inputs.held)
    development = development_sources(inputs, args.development_plan, args.split_corpus)
    if args.action == "replay":
        pin = digest(args.package_sha256)
        data = read_file(inputs, path, PACKAGE_LIMIT)
        check(sha(data) == pin, "stale package")
    else:
        data = collect(inputs, args, path)
    report, status = evaluate(data, args.plan_sha256, development=development, split_pin=args.split_sha256)
    if args.action == "replay":
        return (groups.summarize(report, development) if args.group_results else report), status
    pin = publish_new(path, lambda stream: stream.write(data))
    check(pin == report["package_sha256"] and read_file(inputs, path, PACKAGE_LIMIT) == data, "publication failed")
    return report, status


if __name__ == "__main__":
    raise SystemExit(model.main(FAMILY, execute))
