"""Retain owner probes, replay them or check a signed model cohort against their observed effects."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import claim_cohort as cohort
import claim_execution as proof
import reviewed_claim_model as model
import wait_claim_references as references
from owned_module_benchmark import check, sha
from saved_etl_comparison import digest, local_path
from wait_lab_store import Operation, Store, open_store
from windows_private_archive import publish_archive, verify_pending_file


OPTIONS = {
    "manifest-sha256": "independently retained digest of the manifest of lab operations",
    "manifest": "private manifest of original lab checkpoint and source digests",
    "plan": "original v1 claim cohort plan",
    "store": "private lab wait store to read",
    "out": "new private directory for the archive and retained journals",
    "archive": "references.knclaims saved by collect",
    "archive-sha256": "approved digest of the reference archive",
    "package": "signed snapshot saved by record-claim-cohort.py seal",
    "package-sha256": "approved digest of the signed snapshot",
    "registration-sha256": "approved digest of the signed registration",
    "controller-sha256": "approved digest of the controller's raw Ed25519 public key",
    "challenge": "original 32-byte verifier challenge in lowercase hex",
}


def arguments():
    parser = model.Parser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    for action, flags in (
        ("collect", "manifest plan store out"),
        ("replay", "archive archive-sha256"),
        ("adjudicate", "archive archive-sha256 package package-sha256 registration-sha256 controller-sha256 challenge"),
    ):
        sub = commands.add_parser(action, allow_abbrev=False)
        for name in ["manifest-sha256", *flags.split()]:
            sub.add_argument("--" + name, action="append", required=True, help=OPTIONS[name])
    args = parser.parse_args()
    for key, values in vars(args).items():
        if key != "action":
            check(len(values) == 1, "duplicate option")
            value = values[0]
            if key.endswith("_sha256") or key == "challenge":
                digest(value)
            setattr(args, key, value)
    return args


def retain(store, bindings):
    chains = []
    total = 0
    for binding in bindings:
        op = Operation(store, binding["operation"])
        for path in op.paths:
            try:
                path.lstat()
            except FileNotFoundError:
                continue
            op.load()
            total += sum(map(len, op.raw))
            check(total <= cohort.DATA_LIMIT, "checkpoint budget exhausted")
            chains.append(op.raw)
            break
        else:
            chains.append(None)
    return chains


def publish(inputs, path, protection, raw):
    def write(stream):
        check(stream.write(raw) == len(raw), "short archive write")
        return dict(archive_sha256=sha(raw))

    publish_archive(path, inputs.files, protection, write)
    stream, _ = inputs.open(path, len(raw))
    verify_pending_file(inputs.files, stream, protection)
    check(stream.read(len(raw) + 1) == raw, "archive readback differs")


def collect(inputs, args):
    manifest = cohort.read_file(inputs, local_path(args.manifest), references.MANIFEST_LIMIT)
    plan = cohort.read_file(inputs, local_path(args.plan), cohort.PLAN_LIMIT)
    _, bindings = references.roster(manifest, args.manifest_sha256, plan)
    store = Store(inputs.stack, args.store)
    out = local_path(args.out)
    check(not any(store.root.samefile(p) for p in out.parents), "output inside lab store")
    raw = references.pack(manifest, plan, retain(store, bindings))
    report, journals = references.evaluate(raw, args.manifest_sha256)
    protection, _ = open_store(inputs.files, inputs.stack, out, True, share_directory_writes=True)
    inputs.held.add(out)
    for pin, journal in journals.items():
        publish(inputs, out / (pin + ".source"), protection, journal)
    # Publish the completion marker only once each source is durable and pinned.
    publish(inputs, out / "references.knclaims", protection, raw)
    return report


def execute(stack):
    args = arguments()
    inputs = model.Inputs(stack)
    if args.action == "collect":
        report = collect(inputs, args)
    else:
        raw = cohort.read_file(inputs, local_path(args.archive), references.ARCHIVE_LIMIT)
        check(sha(raw) == args.archive_sha256, "wrong archive")
        snapshot = None
        if args.action == "adjudicate":
            snapshot = cohort.read_file(inputs, local_path(args.package), proof.PACKAGE_LIMIT)
        try:
            report, _ = references.evaluate(raw, args.manifest_sha256, args, snapshot)
        except ImportError:
            raise ValueError("signed verification unavailable") from None
    return report, int(not report["complete"])


if __name__ == "__main__":
    raise SystemExit(model.main(references.FAMILY, execute))
