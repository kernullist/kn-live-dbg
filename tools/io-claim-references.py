"""Check retained directory terminal evidence or rescore a signed claim cohort on Windows."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import claim_cohort as cohort
import claim_execution as proof
import io_claim_references as references
import reviewed_claim_model as model
from owned_module_benchmark import check, sha
from saved_etl_comparison import digest, local_path


OPTIONS = {
    "journal": "original two-directory --terminal-port or --terminal-event JSONL",
    "journal-sha256": "independently retained original digest",
    "package": "signed snapshot saved by record-claim-cohort.py seal",
    "package-sha256": "independently retained snapshot digest",
    "plan-sha256": "approved v1 claim cohort plan digest",
    "registration-sha256": "approved signed registration digest",
    "controller-sha256": "approved digest of the controller's raw Ed25519 public key",
    "challenge": "original 32-byte verifier challenge in lowercase hex",
}


def arguments():
    parser = model.Parser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)
    for name, flags in (("journal", "journal journal-sha256"),
                        ("adjudicate", "package package-sha256 plan-sha256 registration-sha256 controller-sha256 challenge")):
        sub = actions.add_parser(name, allow_abbrev=False)
        if name == "adjudicate":
            proof.add_split_options(sub)
        for flag in flags.split():
            sub.add_argument("--" + flag, action="append", required=True, help=OPTIONS[flag])
    args = parser.parse_args()
    for key, values in vars(args).items():
        if key not in ("action", "development_plan") and values is not None:
            check(len(values) == 1, "duplicate argument")
            value = values[0]
            if key.endswith("_sha256") or key == "challenge":
                digest(value)
            setattr(args, key, value)
    return args


def execute(stack):
    args = arguments()
    inputs = model.Inputs(stack)
    if args.action == "journal":
        raw = cohort.read_file(inputs, local_path(args.journal), cohort.LIMITS["io"])
        _, report = references.source(raw, args.journal_sha256)
    else:
        proof.read_split(inputs, args)
        raw = cohort.read_file(inputs, local_path(args.package), proof.PACKAGE_LIMIT)
        check(sha(raw) == args.package_sha256, "different signed snapshot")
        try:
            registration, execution, _ = proof.replay_with_originals(raw, args)
        except ImportError:
            raise ValueError("signed verification unavailable") from None
        report = references.adjudicate(registration, execution)
    return report, int(not report["complete"])


if __name__ == "__main__":
    raise SystemExit(model.main(references.FAMILY, execute))
