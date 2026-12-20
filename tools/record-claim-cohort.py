"""Register, approve, record and replay individual local broker calls on Windows."""
import base64
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace


sys.path.insert(0, str(Path(__file__).resolve().parent))
import claim_cohort as cohort
import claim_costs as costs
import claim_execution as proof
import claim_repeat as repeat
import claim_worker as worker
import claim_groups as groups
import reviewed_claim_model as model
from owned_module_benchmark import check, encoded, sha
from saved_etl_comparison import digest, local_path
from wait_lab_store import open_store
from windows_private_archive import private_archive_stream, publish_archive, verify_pending_file


OPTIONS = {
    "plan-sha256": "independent SHA-256 of the v1 cohort plan",
    "controller-sha256": "approved SHA-256 of the controller's raw Ed25519 public key",
    "challenge": "fresh 32-byte verifier challenge in lowercase hex",
    "store": "private trial directory, new for register",
    "plan": "private v1 claim cohort plan",
    "sources": "directory of original <sha256>.source files",
    "signing-key": "private controller Ed25519 PEM file",
    "registration-sha256": "approved signed registration digest",
    "case": "one-based question number",
    "arm": "one-based configuration number",
    "exe": "trusted broker beside KnOfflineModel.exe",
    "model": "approved local GGUF file",
    "approve": "exact approval_sha256 from preview",
    "package": "new snapshot for seal or retained snapshot for replay",
    "package-sha256": "independently retained snapshot digest",
}
SELECT = "store registration_sha256 case arm exe model"
ACTIONS = {
    "register": "store plan sources signing_key",
    "preview": SELECT,
    "run": SELECT + " approve signing_key",
    "status": "store",
    "seal": "store registration_sha256 signing_key package",
    "replay": "registration_sha256 package package_sha256",
}


def arguments():
    parser = model.Parser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)
    for name, options in ACTIONS.items():
        sub = actions.add_parser(name, allow_abbrev=False)
        proof.add_split_options(sub)
        if name == "replay":
            groups.add_option(sub)
        for key in ("plan_sha256", "controller_sha256", "challenge", *options.split()):
            flag = key.replace("_", "-")
            sub.add_argument("--" + flag, action="append", required=True, help=OPTIONS[flag])
        if name == "register":
            sub.add_argument("--worker-receipt", action="append", choices=("cpu", "probe"),
                             help="require a worker receipt for every trial, repeat once per arm in plan order")
            sub.add_argument("--cost-first-arm", action="append", choices=("1", "2"),
                             help="measure dispatch jobs in alternating arm order, requires worker receipts")
            sub.add_argument("--reverse-repeat", action="count", default=0,
                             help="measure both model orders per question, requires --cost-first-arm and two arms")
        if name in ("preview", "run"):
            sub.add_argument("--round", action="append", choices=("1", "2"),
                             help="required only with --reverse-repeat, 2 reverses the first round")
    args = parser.parse_args()
    groups.validate_option(args)
    check(getattr(args, "reverse_repeat", 0) <= 1, "duplicate repeat option")
    for key, values in vars(args).items():
        if key in ("action", "worker_receipt", "reverse_repeat", "development_plan", "group_results") or values is None:
            continue
        check(len(values) == 1, "duplicate argument")
        value = values[0]
        if key.endswith("_sha256") or key in ("approve", "challenge"):
            digest(value)
        setattr(args, key, value)
    if not hasattr(args, "registration_sha256"):
        args.registration_sha256 = None
    return args


class Store:
    def __init__(self, inputs, args):
        self.inputs = inputs
        self.root = local_path(args.store)
        # Keep every ancestor pinned, allow publication by no-replace rename,
        # and serialize dispatch and snapshots using a temporary exclusive file.
        self.protection, self.scope = open_store(inputs.files, inputs.stack, self.root, args.action == "register",
                                                 share_directory_writes=True)
        inputs.held.add(self.root)
        lease = private_archive_stream(inputs.files, self.root / "active.knclaims", self.protection, temporary=True)
        inputs.stack.enter_context(lease)

    def path(self, name):
        return self.root / (name + ".knclaims")

    def read(self, path, limit):
        stream, _ = self.inputs.open(path, limit)
        verify_pending_file(self.inputs.files, stream, self.protection)
        return proof.decode(stream.read(limit + 1), limit)

    def publish(self, path, envelope, limit):
        data = encoded(envelope)
        check(len(data) <= limit, "oversized record")

        def write(out):
            check(out.write(data) == len(data), "short receipt write")
            return dict(archive_sha256=sha(data))

        publish_archive(path, self.inputs.files, self.protection, write)
        check(encoded(self.read(path, limit)) == data, "receipt changed")
        return data

    def trials(self, registration):
        rows = []
        names = (registration.slot_name(r, i, j) for r in registration.rounds for i, j in registration.slots())
        for name in names:
            row = {}
            for phase in ("admission", "returned"):
                path = self.path(f"{name}.{phase}")
                try:
                    path.lstat()
                except FileNotFoundError:
                    row[phase] = None
                else:
                    row[phase] = self.read(path, registration.slot_limit)
            rows.append(row)
        return rows


def register(inputs, args, key, key_file):
    plan_raw = cohort.read_file(inputs, local_path(args.plan), cohort.PLAN_LIMIT)
    plan = cohort.validate_plan(plan_raw, args.plan_sha256)
    split = proof.check_split(plan, args)
    folder = local_path(args.sources)
    inputs.files.parents(inputs.stack, folder, inputs.held, share_directory_writes=False)
    originals = {}
    total = 0
    for case in plan["cases"]:
        pin = case["source_sha256"]
        if pin in originals:
            continue
        path = folder / (pin + ".source")
        try:
            path.lstat()
        except FileNotFoundError:
            originals[pin] = None
            continue
        stream, info = inputs.open(path, cohort.LIMITS[case["family"]])
        check(inputs.files.file_key(stream) != inputs.files.file_key(key_file), "signing key aliases an original")
        data = stream.read(info["file_bytes"] + 1)
        total += len(data)
        check(total <= cohort.DATA_LIMIT and len(data) == info["file_bytes"] and sha(data) == pin, "original mismatch")
        originals[pin] = dict(file=info, original_base64=base64.b64encode(data).decode("ascii"))
    if args.worker_receipt:
        worker.validate_roles(plan["arms"], args.worker_receipt)
    if args.cost_first_arm:
        from claim_cost_capture import environment
        check(args.worker_receipt, "costs require worker receipts")
        cost_plan = dict(first_arm=int(args.cost_first_arm), environment=environment(args.challenge))
        costs.validate(cost_plan, plan["arms"])
    if args.reverse_repeat:
        check(args.cost_first_arm, "repetition requires dispatch accounting")
        repeat.validate(plan["arms"], args.worker_receipt)
    store = Store(inputs, args)
    body = dict(scope=store.scope, challenge=args.challenge, plan_base64=base64.b64encode(plan_raw).decode("ascii"),
                originals=originals)
    if args.worker_receipt:
        body.update(worker_receipts=args.worker_receipt)
    schema = proof.WORKER_REGISTRATION if args.worker_receipt else proof.REGISTRATION
    if args.cost_first_arm:
        body.update(cost_plan=cost_plan)
        schema = proof.COST_REGISTRATION
    if args.reverse_repeat:
        body.update(repeat_order=repeat.ORDER)
        schema = proof.REPEAT_REGISTRATION
    if split is not None:
        body.update(trial_schema=schema, split_sha256=split["split_sha256"])
        schema = proof.SPLIT_REGISTRATION
    envelope = proof.signed(key, schema, body)
    registration = proof.Registration(envelope, args, store.scope)
    store.publish(store.path("registration"), envelope, proof.REGISTER_LIMIT)
    missing = sum(item is None for item in originals.values())
    result = dict(schema=proof.FAMILY + "_registered.v1", registration_sha256=registration.pin,
                  questions=len(plan["cases"]), arms=len(plan["arms"]), missing_originals=missing)
    if args.worker_receipt:
        result.update(worker_receipts=args.worker_receipt)
    if args.cost_first_arm:
        result.update(cost_plan=cost_plan)
    if args.reverse_repeat:
        result.update(repeat_order=repeat.ORDER, slots=4*len(plan["cases"]))
    if split is not None:
        result["split"] = split
    return result, int(bool(missing))


def available(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    return False


def trial(store, registration, args, key):
    i = model.number(args.case, len(registration.cases), 2)
    j = model.number(args.arm, len(registration.arms), 1)
    check(i and j, "invalid trial number")
    check(registration.repeated == (args.round is not None), "wrong round selection")
    r = int(args.round or 1)
    name = registration.slot_name(r, i, j)
    admitted = store.path(name + ".admission")
    returned = store.path(name + ".returned")
    check(available(admitted) and available(returned), "already reserved")
    inputs = store.inputs
    step = None
    if registration.cost_plan:
        from claim_cost_capture import environment
        check(environment(args.challenge) == registration.cost_plan["environment"], "measurement environment changed")
        slots = store.trials(registration)
        registration.replay(slots)
        steps, occupied = costs.schedule(registration, slots)
        step = steps[r][i, j]
        check(step["position"] > occupied, "cannot backfill earlier slots")
    artifacts = inputs.artifacts(SimpleNamespace(exe=args.exe, model=args.model, **registration.arms[j-1]))
    approval, reason = registration.offer(i, j, artifacts, step)
    if reason is not None:
        return dict(schema=proof.FAMILY + "_deferred.v1", reason=reason, model_calls=0), 1
    if args.action == "preview":
        return dict(schema=proof.FAMILY + "_review.v1", **approval), 0
    check(args.approve == approval["approval_sha256"], "different offer")
    admission = proof.signed(key, proof.ADMISSION, approval)
    review = registration.replay_admission(i, j, admission, step)
    admission_pin = sha(store.publish(admitted, admission, registration.slot_limit))
    # From this point even a lost reply leaves the slot occupied.
    process = {}
    measurement = {} if registration.cost_plan else None
    try:
        inputs.ask(review["request"], receipt=process, admission_sha256=admission_pin if registration.workers else None,
                   costs=measurement)
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        if not process:
            raise
    _, raw = proof.check_process(process, set())
    assessment, _, _ = registration.interpret(i, j, review, admission_pin, process, raw)
    assessment_pin = sha(encoded(assessment)) if assessment is not None else None
    body = dict(admission_sha256=admission_pin, process=process, assessment_sha256=assessment_pin)
    if registration.cost_plan:
        body.update(cost=measurement)
    receipt = proof.signed(key, proof.COST_RETURN if registration.cost_plan else proof.RETURN, body)
    execution, assessment = registration.check_return(i, j, review, admission_pin, receipt, set())
    store.publish(returned, receipt, registration.slot_limit)
    verified = assessment is not None and assessment["model_claims_verified"]
    if registration.cost_plan:
        execution.update(order=step)
        verified = verified and execution["cost"]["state"] == "measured"
    return dict(schema=proof.FAMILY + "_result.v1", registration_sha256=registration.pin,
                case=i, arm=j, execution=execution, assessment=assessment), int(not verified)


def execute(stack):
    args = arguments()
    try:
        from file_read_scope import signing_key
    except ImportError:
        raise ValueError("controller signature support unavailable") from None

    inputs = model.Inputs(stack)
    if args.action == "seal":
        path = local_path(args.package)
        inputs.files.parents(stack, path.parent, inputs.held)
    proof.read_split(inputs, args)
    if args.action == "replay":
        raw = cohort.read_file(inputs, local_path(args.package), proof.PACKAGE_LIMIT)
        check(sha(raw) == args.package_sha256, "package digest mismatch")
        report, status = proof.replay_package(raw, args, allow_repeat=True)
        return (groups.summarize(report, args.development) if args.group_results else report), status
    key = None
    if hasattr(args, "signing_key"):
        stream, _ = inputs.open(local_path(args.signing_key), 8192)
        key = signing_key(stream)
        check(sha(key.public_key().public_bytes_raw()) == args.controller_sha256, "wrong controller")
    if args.action == "register":
        return register(inputs, args, key, stream)

    store = Store(inputs, args)
    envelope = store.read(store.path("registration"), proof.REGISTER_LIMIT)
    registration = proof.Registration(envelope, args, store.scope)
    if args.action in ("preview", "run"):
        return trial(store, registration, args, key)
    trials = store.trials(registration)
    report, status = registration.replay(trials)
    if args.action == "status":
        return report, status

    check(not any(store.root.samefile(parent) for parent in path.parents), "output inside trial store")
    package = proof.signed(key, proof.PACKAGE, dict(registration=envelope, trials=trials))
    data = encoded(package)
    replay, replay_status = proof.replay_package(data, args, allow_repeat=True)
    check(replay == dict(report, package_sha256=sha(data)) and replay_status == status, "snapshot mismatch")
    store.publish(path, package, proof.PACKAGE_LIMIT)
    return replay, status


if __name__ == "__main__":
    raise SystemExit(model.main(proof.FAMILY, execute))
