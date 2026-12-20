"""Compare saved Windows wait chains with the journals of two cooperating mutex owners."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import claim_cohort as cohort
import claim_execution as proof
import mutex_wait_evidence as mutex
import reviewed_claim_model as model
import wct_claim_references as references
from owned_module_benchmark import check, sha
from saved_etl_comparison import digest, local_path


SIGNED = {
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
    for name in ("check", "adjudicate"):
        sub = actions.add_parser(name, allow_abbrev=False)
        sub.add_argument("--capture", required=True, nargs=2, action="append", metavar=("FILE", "SHA256"),
                         help="measure-mutex-waits.py capture file and approved digest, repeat for up to 64 files")
        sub.add_argument("--collector-sha256", required=True, action="append", help="approved WCT collector digest")
        if name == "adjudicate":
            proof.add_split_options(sub)
            for flag, help_text in SIGNED.items():
                sub.add_argument("--" + flag, required=True, action="append", help=help_text)
    args = parser.parse_args()
    check(len(args.capture) <= 64, "too many captures")
    for _, pin in args.capture:
        digest(pin)
    for key, values in vars(args).items():
        if key not in ("action", "capture", "development_plan") and values is not None:
            check(len(values) == 1, "duplicate argument")
            value = values[0]
            if key.endswith("_sha256") or key == "challenge":
                digest(value)
            setattr(args, key, value)
    return args


def captures(inputs, paths):
    remaining = cohort.DATA_LIMIT
    for path, pin in paths:
        raw = cohort.read_file(inputs, local_path(path), min(remaining, mutex.PACKAGE_LIMIT))
        remaining -= len(raw)
        yield raw, pin


def execute(stack):
    args = arguments()
    inputs = model.Inputs(stack)
    registration = execution = None
    if args.action == "adjudicate":
        proof.read_split(inputs, args)
        raw = cohort.read_file(inputs, local_path(args.package), proof.PACKAGE_LIMIT)
        check(sha(raw) == args.package_sha256, "different signed snapshot")
        try:
            registration, execution, _ = proof.replay_with_originals(raw, args)
        except ImportError:
            raise ValueError("signed verification unavailable") from None
    report = references.evaluate(captures(inputs, args.capture), args.collector_sha256, registration, execution)
    return report, int(not report["complete"])


if __name__ == "__main__":
    raise SystemExit(model.main(references.FAMILY, execute))
