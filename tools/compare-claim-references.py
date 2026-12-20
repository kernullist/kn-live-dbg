"""Commit wait, directory I/O and WCT references before signing a mixed claim cohort on Windows."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import claim_cohort as cohort
import claim_execution as proof
import claim_references as references
import mutex_wait_evidence as mutex
import claim_groups as groups
import reviewed_claim_model as model
import wait_claim_references as owner
from owned_module_benchmark import check, sha
from saved_etl_comparison import digest, local_path
from wait_lab_store import open_store


OPTIONS = {
    "plan": "v1 claim cohort plan",
    "plan-sha256": "approved digest of the original plan",
    "controller-sha256": "approved digest of the controller's raw Ed25519 public key",
    "nonce": "fresh verifier value, 32 random bytes in lowercase hexadecimal",
    "out": "new private directory for the plan, sources and reference archive",
    "archive": "references.knclaims from prepare",
    "archive-sha256": "approved digest of the reference archive",
    "challenge": "original challenge from prepare and signed registration",
    "registration-sha256": "approved signed registration digest",
    "package": "snapshot from record-claim-cohort.py seal",
    "package-sha256": "approved digest of that snapshot",
}


def arguments():
    parser = model.Parser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)
    for action, flags in (
        ("prepare", "plan nonce out"),
        ("replay", "archive archive-sha256 challenge nonce"),
        ("adjudicate", "archive archive-sha256 challenge registration-sha256 package package-sha256"),
    ):
        sub = actions.add_parser(action, allow_abbrev=False)
        for key in ("plan-sha256", "controller-sha256", *flags.split()):
            sub.add_argument("--" + key, action="append", required=True, help=OPTIONS[key])
        if action == "adjudicate":
            proof.add_split_options(sub)
            groups.add_option(sub)
        if action == "prepare":
            sub.add_argument("--source", nargs=2, metavar=("FILE", "SHA256"), action="append", default=[],
                             help="directory journal or other additional registered original, repeatable")
            sub.add_argument("--wait-archive", nargs=3, metavar=("FILE", "SHA256", "MANIFEST_SHA256"), action="append",
                             help="wait-claim-references.py archive for this plan and its two approved digests")
            sub.add_argument("--wct-capture", nargs=2, metavar=("FILE", "SHA256"), action="append", default=[],
                             help="measure-mutex-waits.py capture and its approved digest, repeatable")
            sub.add_argument("--collector-sha256", action="append", help="approved collector digest for WCT captures")
    args = parser.parse_args()
    groups.validate_option(args)
    for key, values in vars(args).items():
        if key in ("action", "source", "wct_capture", "development_plan", "group_results") or values is None:
            continue
        check(len(values) == 1, "duplicate argument")
        value = values[0]
        if key.endswith("_sha256") or key in ("challenge", "nonce"):
            digest(value)
        setattr(args, key, value)
    return args


def prepare(inputs, args):
    plan = cohort.read_file(inputs, local_path(args.plan), cohort.PLAN_LIMIT)
    cases = cohort.validate_plan(plan, args.plan_sha256)["cases"]
    limits = {c["source_sha256"]: cohort.LIMITS[c["family"]] for c in cases}
    check(len(args.source) + len(args.wct_capture) <= len(limits), "excess sources")
    check(bool(args.wct_capture) == (args.collector_sha256 is not None), "expected collector pin with WCT captures")
    remaining = references.INPUT_LIMIT

    def read(path, pin, limit):
        nonlocal remaining
        raw = cohort.read_file(inputs, local_path(path), min(remaining, limit))
        check(raw and sha(raw) == digest(pin), "different input bytes")
        remaining -= len(raw)
        return raw

    wait = None
    if args.wait_archive:
        path, pin, manifest = args.wait_archive
        data = read(path, pin, owner.ARCHIVE_LIMIT)
        wait = dict(archive_sha256=pin, manifest_sha256=digest(manifest), archive_base64=owner.b64(data))
    sources = {}
    for path, pin in args.source:
        check(pin in limits and pin not in sources, "duplicate or unregistered source")
        sources[pin] = read(path, pin, limits[pin])
    captures = {}
    budget = cohort.DATA_LIMIT
    for path, pin in args.wct_capture:
        check(pin not in captures, "duplicate WCT input")
        captures[pin] = read(path, pin, min(budget, mutex.PACKAGE_LIMIT))
        budget -= len(captures[pin])
    return references.pack(plan, args, wait, sources, captures)


def publish(inputs, out, raw, plan, originals):
    protection, _ = open_store(inputs.files, inputs.stack, out, True, share_directory_writes=True)
    inputs.held.add(out)
    cohort.publish_file(inputs, out / "plan.json", protection, plan)
    for pin, data in originals.items():
        if data is not None:
            cohort.publish_file(inputs, out / (pin + ".source"), protection, data)
    # A partial directory cannot be mistaken for a completed reference archive.
    cohort.publish_file(inputs, out / "references.knclaims", protection, raw)


def execute(stack):
    args = arguments()
    inputs = model.Inputs(stack)
    if args.action == "prepare":
        raw = prepare(inputs, args)
    else:
        raw = cohort.read_file(inputs, local_path(args.archive), references.ARCHIVE_LIMIT)
        check(sha(raw) == args.archive_sha256, "different reference archive")
    report, plan, originals = references.review(raw, args)
    if args.action == "prepare":
        publish(inputs, local_path(args.out), raw, plan, originals)
    else:
        check(report["challenge"] == args.challenge, "different frozen references")
    if args.action == "adjudicate":
        proof.read_split(inputs, args)
        package = cohort.read_file(inputs, local_path(args.package), proof.PACKAGE_LIMIT)
        check(sha(package) == args.package_sha256, "different snapshot")
        try:
            registration, execution, _ = proof.replay_with_originals(package, args, allow_repeat=True)
        except ImportError:
            raise ValueError("signed verification unavailable") from None
        references.adjudicate(report, originals, registration, execution)
        if args.group_results:
            report = groups.summarize(report, args.development)
    return report, int(not report["complete"])


if __name__ == "__main__":
    raise SystemExit(model.main(references.FAMILY, execute))
