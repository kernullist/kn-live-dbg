"""Exercise operator-reviewed recovery using Windows journals from owned fixtures."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
FOLLOW = [sys.executable, "-I", "-B", str(HERE / "follow-journal-claims.py")]
WAITS = runpy.run_path(str(HERE / "test-wait-objects.py"))
IO = runpy.run_path(str(HERE / "test-io-lifecycle.py"))


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(obj):
    return (json.dumps(obj, separators=(",", ":")) + "\n").encode()


def capture(exe, folder):
    case = WAITS["WaitObjects"]()
    case.folder, case.exe = folder, exe
    try:
        sem, name = case.make("semaphore", 2, 3)
        _, event = case.make("auto", True)
        selectors = ["--semaphore", name, "--event", event]
        records = dict(wait=case.run_capture(["all", 0, *selectors]), timeout=case.run_capture(["all", 10, *selectors]),
                       skipped=case.run_capture(["any", 0, "--semaphore", name, "--inherited-semaphore", sem], passed=[sem], code=1),
                       sample=case.run_capture(["sample", 3, 5, "--semaphore", name]))
        h = case.query_copy(sem)
        records["collect"] = case.run_capture(["sample", 2, 0, "--allow-capture", "--max-observations", 2,
                                               "--inherited-semaphore", h], passed=[h], collect=True)
        fixture, _ = case.make("auto", True, named=False)
        target = case.query_copy(fixture, 0x100001)
        records["lab"] = case.lab("any", 1, [("event", target)])
        assert WAITS["single"](fixture, 0) == 258
    finally:
        case.doCleanups()
    quiet = folder / "quiet"
    quiet.mkdir()
    for name, flags in (("event", ["--event-witness", "--wait-all"]), ("port", ["--completion-port"])):
        records[name] = IO["command"]([exe, "--io-lifecycle", *flags, 200, quiet, quiet])
    records["shared"] = IO["shared_change"](exe, folder / "shared")
    records["race"] = IO["completion_during_cancel"](exe, quiet)
    return records


class FollowupTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.original, self.restored, self.receipt = [self.folder / n for n in ("prefix.jsonl", "copy.jsonl", "receipt.json")]
        self.packet, self.revision = self.folder / "proposal.json", self.folder / "revision.json"

    def select(self, kind, prefix, *, n=None, data=None):
        raw = self.records[kind] if data is None else data
        self.restored.write_bytes(raw)
        self.original.write_bytes(prefix if type(prefix) is bytes else b"".join(raw.splitlines(keepends=True)[:prefix]))
        self.objects = kind in ("wait", "timeout", "sample", "skipped", "collect", "lab")
        self.selector = "--slot" if self.objects else "--generation"
        self.target = n if n is not None else (0 if self.objects else 1)
        self.options = [self.selector, str(self.target)] + (["--completion-port"] if kind == "port" else [])
        self.args = ["--original", str(self.original), "--sha256", sha(self.original.read_bytes()),
                     "--restored", str(self.restored), *self.options]

    def invoke(self, command, code, data=None):
        originals = {p: p.read_bytes() for p in (self.original, self.restored, self.packet, self.receipt, self.revision) if p.exists()}
        p = subprocess.run(command, input=data, capture_output=True, timeout=30)
        self.assertEqual(p.returncode, code, (command[3:5], p.stderr[-400:], p.stdout[:240]))
        for path, before in originals.items():
            self.assertEqual(path.read_bytes(), before)
        if code == 2:
            self.assertFalse(p.stdout)
            self.assertNotIn(b"Traceback", p.stderr)
            return
        self.assertFalse(p.stderr)
        return json.loads(p.stdout)

    def inspect(self, *, restored=False, proposal=None, extra=(), code=1):
        script = "replay-wait-objects.py" if self.objects else "replay-io-lifecycle.py"
        path = self.restored if restored else self.original
        args = [sys.executable, "-B", str(HERE / script), str(path), "--sha256", sha(path.read_bytes()), *self.options]
        return self.invoke([*args, "--check-claims" if proposal else "--investigate", *extra], code, proposal)

    def propose(self, *names):
        before = self.inspect()
        packet = dict(schema="kn.wait_object_claim_proposal.v1" if self.objects else "kn.io_lifetime_claim_proposal.v1",
                      **{k: before[k] for k in ("policy", "receipt_sha256", "issuer", self.selector[2:])},
                      claims=[dict(claim=n, verdict="supported", evidence_ids=["a"*64]) for n in names])
        self.packet.write_bytes(encode(packet))
        self.args += ["--proposal", str(self.packet)]
        return self.inspect(proposal=encode(packet))

    def preview(self, before=None):
        review = self.invoke([*FOLLOW, "preview", *self.args], 0)
        request = review["request"]
        self.assertFalse(review["restored_claims_evaluated"])
        self.assertFalse(self.receipt.exists())
        self.assertEqual(review["review_sha256"], sha(encode(request)))
        self.assertEqual(request["restored_sha256"], sha(self.restored.read_bytes()))
        if before:
            self.assertEqual(request["investigation_sha256"], sha(encode(before)))
            self.assertEqual(request["observation"], before["plan"]["next_observation"])
        self.approved = [*self.args, "--receipt", str(self.receipt), "--approval", review["review_sha256"]]
        return request

    def publish(self):
        written = self.invoke([*FOLLOW, "run", *self.approved], 0)
        self.assertEqual(written["receipt_sha256"], sha(self.receipt.read_bytes()))
        self.assertTrue(self.invoke([*FOLLOW, "verify", *self.approved], 0)["verified"])
        return json.loads(self.receipt.read_bytes())

    def test_restore_approval_and_native_return(self):
        self.select("lab", 4)
        before = self.propose("lab_wait_approved", "wait_consumed_signal_or_permit")
        self.assertIsNone(before["lab"]["decision"])
        observation = self.preview(before)["observation"]
        self.assertFalse(observation["automatic_execution"] or observation["new_collection"])
        self.assertCountEqual(observation["affected_claims"], ["lab_wait_approved", "wait_consumed_signal_or_permit"])
        receipt = self.publish()
        complete = self.inspect(restored=True, code=0)
        self.assertEqual(complete["lab"]["decision"]["status"], "approved")
        self.assertEqual(receipt["restored_investigation_sha256"], sha(encode(complete)))
        self.assertEqual([u["verdict"] for u in receipt["updates"]], ["supported", "supported"])
        self.check_revision(receipt)
        self.assertNotIn(b'"challenge"', self.receipt.read_bytes())

    def test_restore_collect_charges_without_new_capture(self):
        self.select("collect", 3)
        before = self.inspect()
        self.assertFalse(before["collection"]["totals_confirmed"])
        self.assertEqual(before["collection"]["recorded_observations"], 1)
        self.assertFalse(self.preview(before)["observation"]["new_collection"])
        receipt = self.publish()
        restored = self.inspect(restored=True, code=0)
        self.assertEqual(receipt["restored_investigation_sha256"], sha(encode(restored)))
        self.assertTrue(restored["collection"]["totals_confirmed"])
        self.assertEqual(restored["collection"]["recorded_observations"], 2)

    def test_missing_return_and_revised_wait_effect(self):
        records = self.records["wait"].splitlines(keepends=True)
        self.select("wait", b"".join(records[:4]+records[5:]))
        order = ["wait_satisfied", "wait_consumed_signal_or_permit"]
        before = self.propose(*reversed(order))
        request = self.preview(before)
        self.assertEqual(request["projection"]["added_sequences"], [4])
        self.assertEqual(request["observation"]["affected_claims"], order)
        self.assertFalse(request["observation"]["automatic_execution"] or request["observation"]["new_collection"])
        receipt = self.publish()
        complete = self.inspect(restored=True, code=0)
        self.assertEqual(receipt["restored_investigation_sha256"], sha(encode(complete)))
        self.assertEqual([u["claim"] for u in receipt["updates"]], order)
        for update in receipt["updates"]:
            self.assertEqual((update["previous_verdict"], update["original_check"]["result"], update["verdict"]),
                             ("inconclusive", "verdict_not_established", "supported"))
            self.assertTrue(update["agrees_with_update"])
        self.check_revision(receipt)
        self.assertNotIn(b"name_utf16le", self.receipt.read_bytes())

    def check_revision(self, receipt):
        claims = [dict(claim=u["claim"], verdict=u["verdict"], evidence_ids=[g[0] for g in u["required_evidence_groups"]])
                  for u in receipt["updates"]]
        packet = dict(schema="kn.journal_followup_claim_proposal.v1", receipt_sha256=sha(self.receipt.read_bytes()),
                      review_sha256=receipt["review_sha256"], claims=claims)
        command = [*FOLLOW, "resolve", *self.approved, "--revision", str(self.revision)]
        self.revision.write_bytes(encode(packet))
        result = self.invoke(command, 0)
        self.assertTrue(result["all_revisions_verified"])
        self.assertEqual(result["updates"], receipt["updates"])
        for change in (dict(review_sha256="a"*64), dict(receipt_sha256="b"*64), dict(command="unexpected"),
                       dict(claims=[dict(claims[0], claim="first_snapshot_ready" if self.objects else "request_admitted")])):
            self.revision.write_bytes(encode(dict(packet, **change)))
            self.invoke(command, 2)
        last = claims[-1]
        self.assertGreater(len(last["evidence_ids"]), 1)
        for change, reason in ((dict(evidence_ids=last["evidence_ids"][:-1]), "missing_required_witness"),
                               (dict(evidence_ids=["a"*64]), "citation_outside_decisive_evidence"),
                               (dict(verdict="supported" if last["verdict"] == "refuted" else "refuted"), "verdict_not_established")):
            self.revision.write_bytes(encode(dict(packet, claims=[dict(last, **change)])))
            failed = self.invoke(command, 1)
            self.assertFalse(failed["all_revisions_verified"])
            self.assertEqual(failed["proposal_checks"][0]["result"], reason)

    def test_approved_io_and_cancellation_disagreement(self):
        lines = self.records["race"].splitlines(keepends=True)
        result = next(i for i, line in enumerate(lines) if json.loads(line)["kind"] == "result")
        self.select("race", b"".join(lines[:result])+lines[result][:29])
        before = self.propose("final_io_aborted", "final_io_succeeded")
        request = self.preview(before)
        self.assertEqual(request["projection"]["preserved_tail_bytes"], 29)
        receipt = self.publish()
        self.assertEqual([(u["verdict"], u["agrees_with_update"]) for u in receipt["updates"]],
                         [("supported", True), ("refuted", False)])
        self.check_revision(receipt)
        for ref in receipt["sources"]:
            offset = ref["byte_offset"]
            self.assertEqual(sha(self.restored.read_bytes()[offset:offset+ref["byte_length"]]), ref["line_sha256"])

    def test_shared_event_qualification_outlives_first_release(self):
        lines = self.records["event"].splitlines(keepends=True)
        release = next(i for i, line in enumerate(lines) if json.loads(line)["kind"] == "release")
        self.select("event", release+1)
        before = self.inspect()
        self.assertEqual(self.preview(before)["observation"]["affected_claims"],
                         ["selected_on_last_wait", "pending_at_post_wait_probe"])
        self.assertEqual([u["verdict"] for u in self.publish()["updates"]], ["refuted", "supported"])

    def test_new_wait_changes_the_last_return_without_overwriting_it(self):
        lines = self.records["shared"].splitlines(keepends=True)
        index = next(i for i, line in enumerate(lines) if json.loads(line)["kind"] == "wait")
        wait = json.loads(lines[index])
        other = wait["generations"][1-wait["result"]]
        self.select("shared", index+1, n=other)
        self.preview()
        receipt = self.publish()
        changed, = receipt["changed_prior_verdicts"]
        self.assertEqual((changed["claim"], changed["previous_verdict"], changed["restored_verdict"]),
                         ("selected_on_last_wait", "refuted", "supported"))
        self.assertTrue(changed["previous_evidence_ids"] and changed["restored_evidence_ids"])
        self.assertNotIn(changed["claim"], [u["claim"] for u in receipt["updates"]])

    def test_completion_port_and_exhausted_observations(self):
        self.select("port", 2)
        self.preview(self.propose("packet_dequeued_during_monitor", "final_io_aborted"))
        receipt = self.publish()
        self.assertEqual([u["verdict"] for u in receipt["updates"]], ["supported", "refuted"])
        self.assertIn("dequeue", [f["kind"] for f in receipt["facts"]])
        self.receipt.unlink()
        self.select("timeout", 4)
        self.preview(self.propose("slot_selected_by_wait"))
        receipt = self.publish()
        self.assertEqual(receipt["stop_reason"], "evidence_exhausted")
        report = self.invoke([*FOLLOW, "resolve", *self.approved], 1)
        self.assertTrue(report["receipt_verified"])
        self.assertEqual(report["updates"][0]["verdict"], "inconclusive")
        self.assertIsNone(report["updates"][0]["agrees_with_update"])

    def test_no_followup_on_closed_or_unrecoverable_questions(self):
        for kind, end in (("wait", 8), ("skipped", 4), ("sample", 5), ("race", -1)):
            self.select(kind, end)
            self.assertIsNone(self.inspect(code=0 if kind == "wait" else 1)["plan"]["next_observation"])
            self.invoke([*FOLLOW, "preview", *self.args], 2)
        self.select("wait", 3)
        self.assertIsNone(self.inspect(extra=["--max-lines", "0"])["plan"]["next_observation"])
        report = self.propose("first_snapshot_ready")
        self.assertEqual(report["proposal_checks"][0]["result"], "citation_outside_decisive_evidence")
        self.assertEqual(report["plan"]["followup_status"], "selected_claims_decided")
        self.invoke([*FOLLOW, "preview", *self.args], 2)
        self.assertFalse(self.receipt.exists())

    def test_rejected_request_can_only_supply_missing_close_results(self):
        records = [json.loads(line) for line in self.records["race"].splitlines()]
        calls = {r["kind"]: r for r in records}
        rejected = dict(calls["submit"], ok=False, error=5)
        release = dict(calls["release"], quiesce_result=None)
        monitor = dict(calls["monitor"], tick=release["tick"])
        sequence = [*records[:3], rejected, release, monitor, calls["end"]]
        full = b"".join(encode(dict(row, seq=i)) for i, row in enumerate(sequence))
        self.select("race", 4, data=full)
        self.assertEqual(self.preview()["observation"]["affected_claims"], ["both_closes_succeeded"])
        self.select("race", 5, data=full)
        self.assertIsNone(self.inspect()["plan"]["next_observation"])
        self.invoke([*FOLLOW, "preview", *self.args], 2)

    def test_irrecoverable_conflict_and_empty_drain(self):
        series = [json.loads(line) for line in self.records["sample"].splitlines()]
        series[3]["objects"][0]["state"]["maximum_count"] += 1
        self.select("sample", b"".join(encode(r) for r in series[:4]))
        self.assertIsNone(self.inspect()["plan"]["next_observation"])
        port = [json.loads(line) for line in self.records["port"].splitlines()]
        drain = next(i for i, r in enumerate(port) if r["kind"] == "drain")
        port[drain+1].update(ok=False, error=258, bytes=None, completion_key=None,
                             overlapped=None, selected_generation=None)
        self.select("port", b"".join(encode(r) for r in port[:drain+2]))
        self.assertEqual(self.inspect()["plan"]["next_observation"]["affected_claims"], ["both_closes_succeeded"])

    def test_exact_record_correspondence_and_incomplete_restoration(self):
        full = b"\xef\xbb\xbf" + b"".join(line+b"\r\n" for line in self.records["wait"].splitlines())
        lines = full.splitlines(keepends=True)
        kept = lines[:3] + lines[4:6]
        tail = lines[6][:15]
        self.select("wait", b"".join(kept)+tail, data=full)
        self.preview()
        for change in (full.replace(b"\r\n", b"\n"), full[3:], b"".join(lines[:5]+lines[6:]),
                       full.replace(lines[4], lines[4][:-2]+b" \r\n"), full.replace(tail, b" "+tail),
                       full[:-1], self.records["timeout"], full.ljust(131073, b"\n")):
            self.restored.write_bytes(change)
            self.invoke([*FOLLOW, "preview", *self.args], 2)
        # These copies preserve the clipped bytes and rows. Only a full replay can reject them.
        for change in (b"".join(lines[:-1]), full.replace(lines[3], b"{}\r\n"), full+b"{}\n"):
            self.restored.write_bytes(change)
            self.preview()
            self.invoke([*FOLLOW, "run", *self.approved], 2)
            self.assertFalse(self.receipt.exists())
        self.restored.write_bytes(full)
        request = self.preview()
        self.assertEqual(request["projection"]["retained_sequences"], [0, 1, 2, 4, 5])
        self.assertEqual(self.publish()["request"], request)

    def test_review_is_bound_to_operands_and_proposal(self):
        self.select("wait", 4)
        self.propose("wait_satisfied")
        self.preview()
        command = [*FOLLOW, "run", *self.approved]
        for path in (self.original, self.restored, self.packet):
            original = path.read_bytes()
            if path == self.restored:
                changed = original.splitlines(keepends=True)
                changed[4] = changed[4].rstrip()+b" \n"
                path.write_bytes(b"".join(changed))
            else:
                path.write_bytes(original+b" ")
            self.invoke(command, 2)
            self.assertFalse(self.receipt.exists())
            path.write_bytes(original)
        self.invoke(command[:-1]+["0"*64], 2)
        self.invoke(command+["--approval", self.approved[-1]], 2)
        self.invoke([*FOLLOW, "preview", *self.args, "--receipt", str(self.receipt)], 2)
        self.invoke([*FOLLOW, "preview", *self.args, "--completion-port"], 2)
        self.packet.write_bytes(b'{"claims":[],"claims":[]}')
        self.invoke([*FOLLOW, "preview", *self.args], 2)
        self.select("wait", 4)
        self.preview()
        swapped = self.approved.copy()
        swapped[swapped.index("--slot")+1] = "1"
        self.invoke([*FOLLOW, "run", *swapped], 2)
        self.assertFalse(self.receipt.exists())
        self.publish()

    def test_receipt_bytes_are_required_before_resolution(self):
        self.select("sample", 3)
        self.preview(self.propose("ready_at_every_planned_snapshot"))
        receipt = self.publish()
        self.assertEqual(receipt["updates"][0]["verdict"], "supported")
        raw = self.receipt.read_bytes()
        for altered in (raw+b"\n", raw[:-1], b"{}", encode(dict(receipt, sources=[])), encode(dict(receipt, updates=[]))):
            self.receipt.write_bytes(altered)
            for action in ("verify", "resolve"):
                result = self.invoke([*FOLLOW, action, *self.approved], 1)
                self.assertFalse(result["verified"])
                self.assertNotIn("updates", result)
        self.receipt.write_bytes(raw)
        self.assertTrue(self.invoke([*FOLLOW, "resolve", *self.approved], 0)["receipt_verified"])

    def test_publication_failure_and_lost_output(self):
        self.select("wait", 4)
        self.preview(self.propose("wait_satisfied"))
        command = [*FOLLOW, "run", *self.approved]
        # Fail before the new name is visible, then fail the notification
        # after publication. Only the latter leaves a verifiable receipt.
        entry = runpy.run_path(FOLLOW[-1])["main"]
        with (patch.object(sys, "argv", command[3:]), patch.object(sys, "stderr", None),
              patch.object(os, "fsync", side_effect=OSError("fixture flush failure")) as sync):
            self.assertEqual(entry(), 2)
            sync.assert_called_once()
        self.assertFalse(self.receipt.exists())
        self.assertFalse(list(self.folder.glob(".knbench-*")))
        read_end, write_end = os.pipe()
        os.close(read_end)
        with os.fdopen(write_end, "wb") as closed:
            self.assertEqual(subprocess.run(command, stdout=closed, stderr=subprocess.PIPE, timeout=30).returncode, 2)
        self.assertTrue(self.receipt.exists())
        self.invoke(command, 2)
        self.assertTrue(self.invoke([*FOLLOW, "verify", *self.approved], 0)["verified"])
        self.assertEqual(self.invoke([*FOLLOW, "resolve", *self.approved], 0)["updates"][0]["verdict"], "supported")

    def test_no_clobber_aliases_and_concurrent_publication(self):
        self.select("wait", 4)
        self.propose("wait_satisfied")
        self.preview()
        command = [*FOLLOW, "run", *self.approved]
        with self.restored.open("ab") as writer:
            self.invoke(command, 2)
            self.assertFalse(self.receipt.exists())
        self.receipt.write_bytes(b"sentinel")
        self.invoke(command, 2)
        self.assertEqual(self.receipt.read_bytes(), b"sentinel")
        self.receipt.unlink()
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as first:
            second = subprocess.run(command, capture_output=True, timeout=30)
            first.communicate(timeout=30)
            self.assertEqual(sorted([first.returncode, second.returncode]), [0, 2])
        self.assertFalse(list(self.folder.glob(".knbench-*")))
        self.assertTrue(self.invoke([*FOLLOW, "verify", *self.approved], 0)["verified"])
        self.revision.write_bytes(b"{}")
        check = [*FOLLOW, "resolve", *self.approved, "--revision", str(self.revision)]
        for path in (self.original, self.restored, self.packet, self.receipt, self.revision):
            saved = path.read_bytes()
            alias = self.folder / "alias"
            os.link(path, alias)
            for channel, flags in (("stdout", ["--help"]), ("stderr", ["--bad"]), ("stdout", [])):
                with alias.open("ab") as out:
                    handles = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    handles[channel] = out
                    self.assertEqual(subprocess.run([*check, *flags], **handles, timeout=30).returncode, 2)
            self.assertEqual(path.read_bytes(), saved)
            alias.unlink()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kn-follow-") as directory:
        FollowupTests.root = Path(directory)
        FollowupTests.records = capture(args.exe.resolve(strict=True), FollowupTests.root)
        tests = unittest.defaultTestLoader.loadTestsFromTestCase(FollowupTests)
        raise SystemExit(0 if unittest.TextTestRunner(verbosity=2).run(tests).wasSuccessful() else 1)
