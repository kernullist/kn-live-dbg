"""Record evaluator decisions and run private timed evidence reviews on Windows."""
import os
from pathlib import Path
import stat
import sys
import time
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import claim_cohort as cohort
import claim_execution as proof
import claim_references as references
import claim_review_contrast as contrast
import claim_review_investigation as investigation
import claim_review_observations as observations
import claim_review_packet as packet
import claim_review_pair as pair
import claim_review_rubric as rubrics
import claim_review_work as work
import reviewed_claim_model as model
from owned_module_benchmark import check, encoded, sha
from saved_etl_comparison import digest, local_path
from wait_lab_store import open_store


OPTIONS = {
    "controller-sha256": "approved public key digest of the execution controller",
    "plan-sha256": "approved digest of the original cohort plan",
    "challenge": "challenge from the frozen mixed references",
    "registration-sha256": "approved signed registration digest",
    "package": "sealed trial snapshot",
    "package-sha256": "approved snapshot digest",
    "archive": "references.knclaims from compare-claim-references.py prepare",
    "archive-sha256": "approved reference archive digest",
    "reviewer-sha256": "independent digest of the reviewer's raw Ed25519 public key",
    "unaided-reviewer-sha256": "accepted public key digest for evidence alone",
    "assisted-reviewer-sha256": "accepted public key digest for evidence with recorded advice",
    "review-session": "fresh verifier nonce, 32 random bytes in lowercase hexadecimal",
    "evaluator-sha256": "independent digest of the evaluator's raw Ed25519 public key",
    "signing-key": "private Ed25519 evaluator or reviewer key in PEM format",
    "out": "new private directory for a sealed rubric, assignment or cumulative checkpoints",
    "receipt": "one cumulative checkpoint file from capture",
    "receipt-sha256": "independently retained digest of that checkpoint",
}


def arguments():
    parser = model.Parser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)
    frozen = ("controller-sha256", "plan-sha256", "challenge", "archive", "archive-sha256")
    common = (*frozen, "registration-sha256", "package", "package-sha256")
    reviewer = ("reviewer-sha256", "review-session")
    for action, flags in (
        ("seal-followups", (*frozen, "evaluator-sha256", "signing-key", "out")),
        ("capture", (*reviewer, "signing-key", "out")),
        ("respond", (*reviewer, "signing-key", "out")),
        ("investigate", (*reviewer, "receipt", "receipt-sha256", "signing-key", "out")),
        ("observations", (*reviewer, "receipt", "receipt-sha256", "out")),
        ("replay", (*reviewer, "receipt", "receipt-sha256")),
        ("assign", ("unaided-reviewer-sha256", "assisted-reviewer-sha256", "out")),
        ("assign-contrast", ("out",)),
        ("release-observations", ("out",)),
        ("contrast", ()),
        ("compare", ()),
    ):
        sub = actions.add_parser(action, allow_abbrev=False)
        if action in ("respond", "investigate"):
            sub.add_argument("--packet", nargs=2, action="append", required=True, metavar=("PATH", "SHA256"),
                             help="assigned screens and independently accepted packet digest")
        elif action == "seal-followups":
            sub.add_argument("--followup-draft", nargs=2, action="append", required=True,
                             metavar=("PATH", "SHA256"), help="private explanations and approved draft digest")
        else:
            proof.add_split_options(sub)
            flags = (*common, *flags)
        for flag in flags:
            sub.add_argument("--" + flag, required=True, action="append", help=OPTIONS[flag])
        if action == "seal-followups":
            continue
        if action in ("assign", "assign-contrast", "compare", "contrast", "release-observations"):
            sub.add_argument("--evaluator-sha256", action="append", help=OPTIONS["evaluator-sha256"])
            sub.add_argument("--followup-rubric", nargs=2, action="append", metavar=("PATH", "SHA256"),
                             help="private acceptable next steps and separately retained digest, required at both stages if used")
        if action == "investigate":
            sub.add_argument("--observations", nargs=2, action="append", metavar=("PATH", "SHA256"),
                             help="additional measurements and approved digest for this first-pass checkpoint")
            sub.add_argument("--review-set-sha256", action="append",
                             help="approved digest of all four first passes for joint observations")
        if action == "assign":
            sub.add_argument("--isolated", action="append_const", const=True,
                             help="issue separate packets for review without the reference archive")
        if action == "assign-contrast":
            sub.add_argument("--joint-release", action="append_const", const=True,
                             help="require all four completed first passes before releasing observations")
            for group in contrast.GROUPS:
                for role in pair.ROLES:
                    name = role + "-reviewer-sha256"
                    sub.add_argument("--" + group + "-" + name, required=True, action="append", help=OPTIONS[name])
        if action not in ("assign", "assign-contrast", "respond", "investigate"):
            required = action in ("compare", "contrast", "observations", "release-observations")
            sub.add_argument("--assignment", nargs=2, action="append", required=required,
                             metavar=("PATH", "SHA256"), help="private assignment and independently retained digest")
        if action in ("compare", "contrast", "release-observations"):
            if action == "compare":
                sub.add_argument("--check-observations", action="append_const", const=True,
                                 help="rebuild the observation packets and check both reviewers' signed readings")
            roles = pair.ROLES if action == "compare" else [
                group + "-" + role for group in contrast.GROUPS for role in pair.ROLES]
            for role in roles:
                group = sub.add_mutually_exclusive_group(required=True)
                group.add_argument("--" + role + "-receipt", nargs=2, action="append", metavar=("PATH", "SHA256"),
                                   help="signed checkpoint and independently retained digest")
                if action == "release-observations":
                    continue
                group.add_argument("--missing-" + role, action="append_const", const=True,
                                   help="explicitly declare no checkpoint for this assigned reviewer")
                followup = sub.add_mutually_exclusive_group(required=action == "contrast")
                followup.add_argument("--" + role + "-investigation", nargs=2, action="append",
                                      metavar=("PATH", "SHA256"), help="signed follow-up checkpoint and retained digest")
                followup.add_argument("--missing-" + role + "-investigation", action="append_const", const=True,
                                      help="declare missing follow-up work for this role")
        else:
            views = ("arm-1", "arm-2") if action in ("assign", "assign-contrast") else ("unaided", "arm-1", "arm-2")
            sub.add_argument("--view", choices=views, required=True, action="append",
                             help="show evidence alone or include the specified arm's recorded choices")
            modes = ("console", "scripted") if action == "capture" else ("console", "scripted", work.READBACK)
            sub.add_argument("--review-mode", choices=modes, required=True, action="append",
                             help="console-readback requires isolation, scripted is for piped test inputs")
    args = parser.parse_args()
    for name, values in vars(args).items():
        if name in ("action", "development_plan") or values is None:
            continue
        check(len(values) == 1, "duplicate argument")
        value = values[0]
        if name.endswith("_sha256") or name in ("challenge", "review_session"):
            digest(value)
        if isinstance(value, list):  # PATH SHA256 options, including all four reviewers.
            digest(value[1])
        setattr(args, name, value)
    if args.action == "compare":
        selected = [bool(getattr(args, r + "_investigation") or getattr(args, "missing_" + r + "_investigation"))
                    for r in pair.ROLES]
        check(selected[0] == selected[1], "declare both follow-up checkpoints")
        args.investigations = all(selected)
        check(not args.check_observations or args.investigations, "expected follow-up checkpoints")
    if getattr(args, "evaluator_sha256", None) is not None and args.action != "seal-followups":
        check(args.followup_rubric, "an evaluator pin requires a signed rubric")
    if getattr(args, "review_mode", None) == work.READBACK:
        if args.action == "assign":
            check(args.isolated, "screen readback requires isolation")
        elif args.action == "replay":
            check(args.assignment, "screen readback requires an assignment")
    if args.action in ("capture", "replay", "observations"):
        check(args.controller_sha256 != args.reviewer_sha256, "review requires a separate key")
    if args.action in ("capture", "replay", "respond", "observations", "investigate"):
        check(args.review_session != "0"*64, "missing review nonce")
    return args


def console(stream):
    import ctypes
    import msvcrt

    mode = ctypes.c_ulong()
    handle = ctypes.c_void_p(msvcrt.get_osfhandle(stream.fileno()))
    return ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(mode))


def show(data):
    check(sys.stderr.buffer.write(data) == len(data), "short display write")
    sys.stderr.buffer.flush()


def destination(inputs, out):
    root = local_path(out)
    policy, _ = open_store(inputs.files, inputs.stack, root, True, share_directory_writes=True)
    inputs.held.add(root)
    return root, policy


def capture(inputs, study, args):
    from file_read_scope import signing_key

    check(sys.stdin is not None, "missing review input")
    terminal = None
    if args.review_mode in ("console", work.READBACK):
        check(console(sys.stdin) and console(sys.stderr), "expected console")
        if args.review_mode == work.READBACK:
            from claim_review_console import Console
            terminal = Console(inputs.stack)
    else:
        check(stat.S_ISFIFO(os.fstat(sys.stdin.fileno()).st_mode), "expected scripted pipe")
    stream, _ = inputs.open(local_path(args.signing_key), 8192)
    key = signing_key(stream)
    check(sha(key.public_key().public_bytes_raw()) == args.reviewer_sha256, "wrong reviewer")
    root, policy = destination(inputs, args.out)
    events = []
    second = isinstance(study, investigation.Session)
    stem = "investigation" if second else "review"
    limit = study.line_limit if second else 9

    def publish():
        data = encoded(proof.signed(key, study.receipt_schema, dict(binding=study.receipt_binding, events=events)))
        report = study.replay(data)
        name = f"{stem}-{len(events):02d}.knclaims"
        cohort.publish_file(inputs, root / name, policy, data)
        if second:
            marker = dict(schema=investigation.MARKER, file=name, investigation_sha256=sha(data))
        else:
            marker = dict(schema=work.FAMILY + "_checkpoint.v1", file=name, review_receipt_sha256=sha(data))
        show((b"\n" if events else b"") + encoded(marker))
        return report

    report = publish()
    origin = time.perf_counter_ns()
    for i, text in study.displays.items():
        begin = time.perf_counter_ns() - origin
        if terminal is None:
            show(text)
        else:
            terminal.present(text, show)
            ready = time.perf_counter_ns() - origin
        try:
            line = terminal.answer(limit) if terminal is not None else sys.stdin.buffer.readline(limit)
            if second:
                state, answer = study.answer(i, line)
            else:
                state, choice, detail = work.response(line)
        except KeyboardInterrupt:
            state, choice, detail = "interrupted", None, None
            if second:
                _, answer = study.answer(i, b"")
        end = time.perf_counter_ns() - origin
        if not second:
            answer = dict(review_choice=choice, review_followup=detail)
        events.append(dict(case=i, state=state, **answer, review_started_ns=str(begin), review_finished_ns=str(end)))
        if terminal is not None:
            events[-1]["review_ready_ns"] = str(ready)
        report = publish()
        if state in work.STOP:
            break
    return report


def execute(stack):
    args = arguments()
    inputs = model.Inputs(stack)

    def read(path, pin, limit):
        raw = cohort.read_file(inputs, local_path(path), limit)
        check(sha(raw) == pin, "different review input")
        return raw

    if args.action in ("respond", "investigate"):
        session = packet.Session(read(*args.packet, packet.LIMIT))
        session.check_scope(args)
        try:
            if args.action == "investigate":
                review = read(args.receipt, args.receipt_sha256, work.LIMIT)
                supplement = read(*args.observations, observations.LIMIT) if args.observations else None
                session = investigation.Session(session, review, supplement=supplement,
                                                review_set=args.review_set_sha256)
            result = capture(inputs, session, args)
        except ImportError:
            raise ValueError("signature support unavailable") from None
        return result, int(not result["complete"])

    if args.action != "seal-followups":
        proof.read_split(inputs, args)
    archive = read(args.archive, args.archive_sha256, references.ARCHIVE_LIMIT)
    # Rebuild the reference challenge before accepting an evaluator decision.
    # The evaluator never needs a trial package, split or reviewer checkpoint.
    scope = SimpleNamespace(action="adjudicate", plan_sha256=args.plan_sha256,
                            controller_sha256=args.controller_sha256)
    report, _, originals, sources = references.review_with_sources(archive, scope)
    check(report["challenge"] == args.challenge, "different frozen references")
    try:
        if args.action == "seal-followups":
            from file_read_scope import signing_key

            draft = read(*args.followup_draft, rubrics.DRAFT_LIMIT)
            stream, _ = inputs.open(local_path(args.signing_key), 8192)
            count = len(report["questions"])
            raw, attestation = rubrics.seal(draft, rubrics.context(report), count,
                                            args.evaluator_sha256, signing_key(stream))
            root, policy = destination(inputs, args.out)
            cohort.publish_file(inputs, root / "followups.knclaims", policy, raw)
            result = dict(schema=work.FAMILY + "_followup_recorded.v1", archive_sha256=sha(archive),
                          followup_rubric_sha256=sha(raw), followup_attestation=attestation,
                          registered=count, reference_complete=report["reference_complete"])
            return result, int(not result["reference_complete"])

        package = read(args.package, args.package_sha256, proof.PACKAGE_LIMIT)
        registration, execution, _ = proof.replay_with_originals(package, args, allow_repeat=True)
        references.adjudicate(report, originals, registration, execution)
        rubric = None
        if getattr(args, "followup_rubric", None):
            limit = rubrics.SEALED_LIMIT if args.evaluator_sha256 else rubrics.LEGACY_LIMIT
            rubric = read(*args.followup_rubric, limit)
        if args.action == "assign-contrast":
            raw, assignment = contrast.issue(report, registration, args, rubric)
            root, policy = destination(inputs, args.out)
            pins = {}
            for group, studies in assignment.groups.items():
                for role, study in studies.items():
                    name = group + "-" + role
                    cohort.publish_file(inputs, root / (name + ".knclaims"), policy, study.packet)
                    pins[name] = sha(study.packet)
            schema = contrast.JOINT_ASSIGNED if assignment.joint_release else contrast.ASSIGNED
            result = dict(schema=schema, complete=report["complete"], review_packets=pins,
                          review_assignment_sha256=sha(raw), assignment=proof.decode(raw, contrast.LIMIT))
            cohort.publish_file(inputs, root / "assignment.knclaims", policy, raw)
        elif args.action in ("contrast", "release-observations"):
            assignment = contrast.load(read(*args.assignment, contrast.LIMIT), report, registration)

            def checkpoints(kind, limit):
                values = {}
                for group in contrast.GROUPS:
                    values[group] = {}
                    for role in pair.ROLES:
                        source = getattr(args, f"{group}_{role}_{kind}")
                        values[group][role] = read(*source, limit) if source else None
                return values

            first = checkpoints("receipt", work.LIMIT)
            if args.action == "release-observations":
                result, packets = contrast.release(assignment, first, rubric, args.evaluator_sha256, sources)
                root, policy = destination(inputs, args.out)
                for role, raw in packets.items():
                    cohort.publish_file(inputs, root / (role + "-observations.knclaims"), policy, raw)
            else:
                result = contrast.compare(assignment, first, checkpoints("investigation", investigation.LIMIT),
                                          rubric, args.evaluator_sha256, sources)
        elif args.action == "assign":
            raw, studies = pair.issue(report, registration, args, rubric)
            root, policy = destination(inputs, args.out)
            version = "_assigned.v1" if rubric is None else "_assigned.v2"
            result = dict(schema=work.FAMILY + version, complete=report["complete"],
                          review_assignment_sha256=sha(raw), assignment=proof.decode(raw, pair.LIMIT))
            if args.isolated:
                pins = {}
                for role, study in studies.items():
                    cohort.publish_file(inputs, root / (role + ".knclaims"), policy, study.packet)
                    pins[role] = sha(study.packet)
                result.update(schema=work.FAMILY + "_assigned.v3", review_packets=pins)
            # Publish the assignment last. An interrupted export is not a roster.
            cohort.publish_file(inputs, root / "assignment.knclaims", policy, raw)
        elif args.action == "compare":
            studies = pair.load(read(*args.assignment, pair.LIMIT), report, registration)
            receipts = {}
            for role in pair.ROLES:
                source = getattr(args, role + "_receipt")
                receipts[role] = read(*source, work.LIMIT) if source else None
            result = pair.compare(studies, receipts, rubric, evaluator=args.evaluator_sha256)
            if args.investigations:
                records = {}
                for role in pair.ROLES:
                    source = getattr(args, role + "_investigation")
                    records[role] = read(*source, investigation.LIMIT) if source else None
                investigation.compare(result, studies, receipts, records,
                                      sources=sources if args.check_observations else None)
        else:
            if args.assignment:
                study = contrast.select(read(*args.assignment, contrast.LIMIT), report, registration, args)
            else:
                study = work.Study(report, registration, args)
            if args.action == "observations":
                review = read(args.receipt, args.receipt_sha256, work.LIMIT)
                follow = investigation.Session(study, review, sources=sources)
                available = sum(expected is not None for _, expected in follow.screens.values())
                requested = len(follow.screens)
                result = dict(schema=observations.ISSUED, **follow.receipt_binding,
                              requested=requested, available=available,
                              complete=available == requested and study.replay(review)["complete"])
                root, policy = destination(inputs, args.out)
                cohort.publish_file(inputs, root / "observations.knclaims", policy, follow.observation_packet)
            elif args.action == "capture":
                check(study.receipt_schema not in (packet.RECEIPT, packet.READBACK_RECEIPT),
                      "use the isolated reviewer packet")
                result = capture(inputs, study, args)
            else:
                result = study.replay(read(args.receipt, args.receipt_sha256, work.LIMIT))
    except ImportError:
        raise ValueError("signature support unavailable") from None
    return result, int(not result["complete"])


if __name__ == "__main__":
    raise SystemExit(model.main(work.FAMILY, execute))
