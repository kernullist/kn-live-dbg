"""Review and replay one restored wait-object or directory request journal."""
import argparse
from contextlib import ExitStack
import io
import json
import os
from pathlib import Path
import runpy
import stat
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import io_lifecycle_claims
import journal_followup
import wait_object_claims
from etl_reader_process import WindowsFiles
from owned_module_benchmark import check, encoded, fields, publish_new, sha
from saved_etl_comparison import digest, local_path, outputs_safe, write_result


RECEIPT_LIMIT = 128 * 1024
PROPOSAL_LIMIT = 32 * 1024


def unique(pairs):
    result = dict(pairs)
    check(len(result) == len(pairs), "duplicate proposal key")
    return result


class Inputs:
    def __init__(self, stack):
        self.stack = stack
        self.files = WindowsFiles() if os.name == "nt" else None
        self.parents = set()
        self.streams = []

    def path(self, name):
        path = local_path(name)
        if self.files:
            self.files.parents(self.stack, path.parent, self.parents)
        else:
            check(not any(p.is_symlink() for p in path.parents), "expected a regular parent directory")
        return path

    def read(self, name, limit):
        path = self.path(name)
        if self.files:
            stream = self.stack.enter_context(self.files.hold(path))
        else:
            check(stat.S_ISREG(path.lstat().st_mode), "regular input required")
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            stream = self.stack.enter_context(os.fdopen(os.open(path, flags), "rb"))
        info = os.fstat(stream.fileno())
        check(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, "invalid input size or type")
        check(outputs_safe(sys.argv[1:], stream), "input and output alias")
        self.streams.append(stream)
        raw = stream.read(limit + 1)
        check(len(raw) == info.st_size, "input changed during read")
        return raw


def investigate(reader, args, raw, pin, proposal=None):
    stream = io.BytesIO(proposal) if proposal is not None else None
    if args.slot is not None:
        return reader["investigate"](raw, pin, args.slot, reader["MAX_LINES"], stream)
    lines = []
    journal = reader["read_journal_stream"](io.BytesIO(raw), pin, port=args.completion_port, event_lines=lines, cite_all=True)
    return reader["investigate"](journal, lines, pin, args.generation, 128, stream, port=args.completion_port)


def review(args, inputs, reader):
    objects = args.slot is not None
    limit = reader["LIMIT"] if objects else reader["CHANGE_JOURNAL_LIMIT"]
    original = inputs.read(args.original, limit)
    proposal = inputs.read(args.proposal, PROPOSAL_LIMIT) if args.proposal is not None else None
    before = investigate(reader, args, original, digest(args.sha256.lower()), proposal)
    step = before["plan"]["next_observation"]
    check(step and step["kind"] == "restore_same_journal", "no restoration proposed for the selected claims")
    restored = inputs.read(args.restored, step["max_restored_bytes"])
    projection = journal_followup.projection(original, restored, step)
    target = {"slot": args.slot} if objects else {"generation": args.generation}
    request = dict(schema="kn.journal_followup_request.v1", policy=before["policy"], issuer=before["issuer"],
                   **target, mode=before["mode"], source=before["plan"]["allowed_source"],
                   original_proposal_sha256=before["proposal_sha256"], investigation_sha256=sha(encoded(before)),
                   observation=step, restored_sha256=sha(restored), projection=projection,
                   max_original_replays=1, max_restored_replays=1, max_receipt_bytes=RECEIPT_LIMIT)
    return before, restored, request


def decision_ids(hypothesis):
    return hypothesis["supporting_facts"] + hypothesis["counterevidence"]


def receipt_for(request, approval, before, after):
    coverage = after["coverage"]
    check(coverage["journal_complete"] and not coverage["missing_sequences"] and not coverage["trailing_bytes"]
          and after["plan"]["evaluated_lines"] == request["projection"]["restored_lines"],
          "restored journal is incomplete")
    check(before["issuer"] == after["issuer"] and before["policy"] == after["policy"]
          and before["mode"] == after["mode"], "restored target differs")
    old = {h["claim"]: h for h in before["hypotheses"]}
    checks = {p["claim"]: p for p in before["proposal_checks"]}
    affected = request["observation"]["affected_claims"]
    updates, changed, citations = [], [], set()
    for h in after["hypotheses"]:
        name = h["claim"]
        previous = old[name]
        if name in affected:
            check(previous["verdict"] == "inconclusive", "unexpected prior decision")
            prior = checks.get(name)
            agrees = prior["proposed_verdict"] == h["verdict"] if prior and h["verdict"] != "inconclusive" else None
            updates.append(dict(**h, previous_verdict=previous["verdict"], original_check=prior, agrees_with_update=agrees))
        elif (name in before["plan"]["selected_claims"] and previous["verdict"] != "inconclusive"
              and previous["verdict"] != h["verdict"]):
            # Later records can, for example, change which wait was last.
            changed.append(dict(claim=name, previous_verdict=previous["verdict"], previous_evidence_ids=decision_ids(previous),
                                restored_verdict=h["verdict"], restored_evidence_ids=decision_ids(h)))
        else:
            continue
        citations.update(decision_ids(h))
    check([u["claim"] for u in updates] == affected, "restored policy did not reproduce the selected claims")
    facts = [f for f in after["facts"] if f["id"] in citations]
    check(len(facts) == len(citations), "missing fact for a restored decision")
    lines = {n for f in facts for n in f["evidence_lines"]}
    missing = [m for m in after["missing_observations"] if m["claim"] in affected]
    return dict(schema="kn.journal_followup_receipt.v1", request=request, review_sha256=approval,
                restored_investigation_sha256=sha(encoded(after)), replay_status=after["replay_status"],
                updates=updates, changed_prior_verdicts=changed, facts=facts,
                sources=[s for s in after["sources"] if s["line"] in lines], missing_observations=missing,
                stop_reason="evidence_exhausted" if missing else "updated_claims_decided",
                provider_authenticated=False, new_collection=False, cross_capture_joins=False)


def revisions(raw, request, receipt, receipt_pin):
    packet = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    fields(packet, "schema review_sha256 receipt_sha256 claims", "revised proposal")
    check(packet["schema"] == "kn.journal_followup_claim_proposal.v1"
          and packet["review_sha256"] == receipt["review_sha256"] and packet["receipt_sha256"] == receipt_pin,
          "revision does not match the review and receipt")
    # Reuse the original policy's typed claim grammar and citation rules, restricted
    # to the regenerated updates. No proposal can broaden the approved scope.
    pin, issuer = request["restored_sha256"], request["issuer"]
    claims = request["observation"]["affected_claims"]
    bound = dict(receipt_sha256=pin, issuer=issuer, policy=request["policy"], claims=packet["claims"])
    if "slot" in request:
        bound.update(schema="kn.wait_object_claim_proposal.v1", slot=request["slot"])
        proposed = wait_object_claims.validate_proposal(bound, pin, issuer, request["slot"], claims)
        return wait_object_claims.check_proposals(proposed, receipt["updates"])
    bound.update(schema="kn.io_lifetime_claim_proposal.v1", generation=request["generation"])
    proposed = io_lifecycle_claims.validate(bound, pin, issuer, request["generation"], claims)
    return io_lifecycle_claims.verify(proposed, receipt["updates"])

def follow(args, inputs):
    script = "replay-wait-objects.py" if args.slot is not None else "replay-io-lifecycle.py"
    reader = runpy.run_path(str(HERE / script))
    before, restored, request = review(args, inputs, reader)
    approval = sha(encoded(request))
    if args.action == "preview":
        return dict(schema="kn.journal_followup_review.v1", request=request, review_sha256=approval,
                    restored_claims_evaluated=False), 0
    check(digest(args.approval.lower()) == approval, "review does not match these inputs")
    if args.action == "run":
        output = inputs.path(args.receipt)
        check(not os.path.lexists(output), "receipt destination must be new")
    else:
        supplied = inputs.read(args.receipt, RECEIPT_LIMIT)

    after = investigate(reader, args, restored, request["restored_sha256"])
    receipt = receipt_for(request, approval, before, after)
    payload = encoded(receipt)
    check(len(payload) <= RECEIPT_LIMIT, "receipt exceeds size limit")
    pin = sha(payload)
    if args.action == "run":
        check(publish_new(output, lambda stream: stream.write(payload)) == pin, "unexpected receipt digest")
        return dict(schema="kn.journal_followup_publication.v1", review_sha256=approval, receipt_sha256=pin,
                    replay_status=receipt["replay_status"], stop_reason=receipt["stop_reason"]), 0
    matched = payload == supplied
    if not matched or args.action == "verify":
        return dict(schema="kn.journal_followup_verification.v1", review_sha256=approval, receipt_sha256=sha(supplied),
                    verified=matched), int(not matched)

    revision = inputs.read(args.revision, PROPOSAL_LIMIT) if args.revision is not None else None
    checked = revisions(revision, request, receipt, pin) if revision is not None else []
    accepted = all(p["result"] == "verified" for p in checked) if checked else None
    result = dict(schema="kn.journal_followup_resolution.v1", review_sha256=approval, receipt_sha256=pin,
                  receipt_verified=True, investigation_sha256=request["investigation_sha256"],
                  restored_sha256=request["restored_sha256"], original_proposal_sha256=request["original_proposal_sha256"],
                  replay_status=receipt["replay_status"], updates=receipt["updates"],
                  changed_prior_verdicts=receipt["changed_prior_verdicts"], missing_observations=receipt["missing_observations"],
                  revision_sha256=sha(revision) if revision is not None else None, proposal_checks=checked,
                  all_revisions_verified=accepted, stop_reason=receipt["stop_reason"])
    return result, int(accepted is False or bool(receipt["missing_observations"]))


def arguments():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("preview", "run", "verify", "resolve"))
    parser.add_argument("--original", required=True, help="incomplete original JSONL")
    parser.add_argument("--sha256", required=True, help="SHA-256 of the original bytes")
    parser.add_argument("--proposal", help="original claim proposal, if used")
    parser.add_argument("--restored", required=True, help="complete copy of the same journal")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--slot", type=int, help="zero-based event or semaphore slot")
    target.add_argument("--generation", type=int, help="one-based directory request")
    parser.add_argument("--completion-port", action="store_true", help="use the directory completion-port reader")
    parser.add_argument("--approval", help="review SHA-256 retained separately after preview")
    parser.add_argument("--receipt", help="new path for run, existing receipt for verify or resolve")
    parser.add_argument("--revision", help="revised claim proposal for resolve only")
    args = parser.parse_args()
    names = [s.split("=", 1)[0] for s in sys.argv[1:] if s.startswith("--")]
    check(len(set(names)) == len(names), "repeated argument")
    check(not args.completion_port or args.generation is not None, "completion-port requires a generation")
    check((args.approval is None) == (args.receipt is None) == (args.action == "preview"),
          "approval and receipt are required after preview only")
    check(args.revision is None or args.action == "resolve", "a revised proposal requires resolve")
    return args


def main():
    try:
        if sys.stdout is None or not outputs_safe(sys.argv[1:]):
            return 2
        args = arguments()
        with ExitStack() as stack:
            inputs = Inputs(stack)
            report, code = follow(args, inputs)
            if not all(outputs_safe(sys.argv[1:], stream) for stream in inputs.streams):
                return 2
            return write_result(encoded(report)) or code
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        if sys.stderr is not None and outputs_safe(sys.argv[1:]):
            print(f"Journal follow-up failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
