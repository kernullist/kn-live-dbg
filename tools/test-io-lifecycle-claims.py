"""Check historical directory I/O claims with private, test-owned Windows directories."""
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


HERE = Path(__file__).resolve().parent
CLI = [sys.executable, "-I", "-B", str(HERE / "replay-io-lifecycle.py")]
PORT = runpy.run_path(str(HERE / "test-io-completion-port.py"))
BASE = PORT["LEGACY"]
S, R, U = "supported", "refuted", "inconclusive"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def rows(data):
    return [json.loads(line) for line in data.splitlines()]


def row(records, kind, generation=1):
    return next(r for r in records if r["kind"] == kind and r["generation"] == generation)


def proposal(report, *names):
    packet = {k: report[k] for k in ("policy", "receipt_sha256", "generation", "issuer")}
    packet.update(schema="kn.io_lifetime_claim_proposal.v1", claims=[])
    for h in report["hypotheses"]:
        if (not names or h["claim"] in names) and h["verdict"] != U:
            ids = [group[0] for group in h["required_evidence_groups"]]
            packet["claims"].append(dict(claim=h["claim"], verdict=h["verdict"], evidence_ids=ids))
    return packet


def capture(exe, folder):
    dirs = [folder / name for name in ("first", "second", "quiet")]
    for d in dirs:
        d.mkdir()
    quiet = [dirs[2], dirs[2]]
    originals = {}
    for mode, flags in {
        "any": "", "all": "--wait-all", "event": "--event-witness", "event_all": "--event-witness --wait-all",
        "extended": "--change-witness", "extended_all": "--change-witness --wait-all",
        "timed": "--timed-change-witness", "basic": "--basic-change-witness", "basic_all": "--basic-change-witness --wait-all",
        "basic_event": "--basic-change-witness --terminal-event", "extended_port": "--timed-change-witness --terminal-port",
    }.items():
        originals[mode] = BASE["command"]([exe, "--io-lifecycle", *flags.split(), "80", *quiet])
    originals["declined"] = BASE["command"]([exe, "--io-lifecycle", 20, folder / "absent"])
    originals["shared"] = BASE["shared_change"](exe, folder / "shared")
    originals["port"] = PORT["changes"](exe, dirs)
    originals["race"] = BASE["completion_during_cancel"](exe, dirs[2])
    return originals


class ClaimTests(unittest.TestCase):
    def invoke(self, raw, generation=1, *, code=0, packet=None, extra=(), pin=None, flags=None):
        path = self.folder / "review.jsonl"
        path.write_bytes(raw)
        data = packet if type(packet) is bytes else json.dumps(packet).encode() if packet is not None else None
        if flags is None:
            flags = ["--generation", str(generation), "--investigate" if packet is None else "--check-claims"]
            if b"kn.io_lifetime_port.v1" in raw:
                flags.append("--completion-port")
        args = [*CLI, str(path), "--sha256", pin or sha(raw), *flags, *extra]
        done = subprocess.run(args, input=data, capture_output=True, timeout=20)
        self.assertEqual(done.returncode, code, (done.stderr[-450:], done.stdout[:250]))
        self.assertEqual(path.read_bytes(), raw)
        if code == 2:
            self.assertFalse(done.stdout)
            self.assertNotIn(b"Traceback", done.stderr)
            return
        self.assertFalse(done.stderr)
        report = json.loads(done.stdout)
        self.assertEqual(report["schema"], "kn.io_lifetime_investigation.v1")
        self.assertEqual(report["receipt_sha256"], sha(raw))
        self.assertEqual(report["proposal_sha256"], sha(data) if data is not None else None)
        self.assertEqual(report["generation"], generation)
        self.assertFalse(report["provider_authenticated"] or report["kernel_irp_generation_bound"]
                         or report["cross_capture_joins"] or report["cancellation_cause_established"])
        for private in (b"directory_handle", b"file_id", b"overlapped", b"operation_event", b"notification_buffer_hex"):
            self.assertNotIn(private, done.stdout)
        return report

    def verdicts(self, report, **expected):
        found = {h["claim"]: h["verdict"] for h in report["hypotheses"]}
        self.assertEqual(set(found), set(report["plan"]["hypotheses"]))
        self.assertEqual({k: found[k] for k in expected}, expected)

    def test_quiet_native_schemas_and_effects(self):
        schemas = set()
        for name, raw in self.raw.items():
            if name in ("declined", "shared", "race", "port"):
                continue
            with self.subTest(name=name):
                records = rows(raw)
                schemas.add(records[0]["schema"])
                self.assertEqual(row(records, "wait", 0)["result"], 258)
                self.assertEqual(row(records, "result")["error"], 995)
                report = self.invoke(raw)
                self.verdicts(report, request_admitted=S, submission_accepted=S, pending_at_initial_probe=S,
                              selected_on_last_wait=R, cancellation_accepted=S, final_io_succeeded=R, final_io_aborted=S,
                              both_closes_succeeded=S)
                if "all" in name:
                    self.verdicts(report, pending_at_post_wait_probe=S)
                checked = self.invoke(raw, packet=proposal(report))
                self.assertEqual(checked["facts"], report["facts"])
                self.assertEqual([item["result"] for item in checked["proposal_checks"]], ["verified"] * len(report["hypotheses"]))
        self.assertEqual(len(schemas), 11)

    def test_late_success_and_missing_final(self):
        raw = self.raw["race"]
        records = rows(raw)
        self.assertTrue(row(records, "result")["ok"])
        self.assertEqual(row(records, "wait", 0)["result"], 258)
        self.verdicts(self.invoke(raw), selected_on_last_wait=R, final_io_succeeded=S, final_io_aborted=R,
                      cancellation_accepted=S if row(records, "cancel")["ok"] else R)
        row(records, "cancel").update(ok=True, error=None)
        self.verdicts(self.invoke(BASE["encode"](records)), cancellation_accepted=S, final_io_succeeded=S, final_io_aborted=R)
        stop = records.index(row(records, "result"))
        self.verdicts(self.invoke(BASE["encode"](records[:stop]), code=1), cancellation_accepted=S,
                      final_io_succeeded=U, final_io_aborted=U, both_closes_succeeded=U)
        row(records, "probe").update(ok=True, error=None, bytes=8, event_result=0)
        self.verdicts(self.invoke(BASE["encode"](records[:stop-2]), code=1), pending_at_initial_probe=R,
                      final_io_succeeded=U, final_io_aborted=U)

    def test_same_directory_waits_and_generation_scope(self):
        raw = self.raw["shared"]
        first, second = (self.invoke(raw, g) for g in (1, 2))
        for report in (first, second):
            self.verdicts(report, selected_on_last_wait=S, final_io_succeeded=S, cancellation_accepted=U)
        self.assertFalse({f["id"] for f in first["facts"]}.intersection(f["id"] for f in second["facts"]))
        packet = proposal(first, "selected_on_last_wait")
        self.invoke(raw, 2, packet=packet, code=2)
        packet["generation"] = 2
        mismatch = self.invoke(raw, 2, packet=packet, code=1)
        self.assertEqual(mismatch["proposal_checks"][0]["result"], "citation_outside_decisive_evidence")
        records = rows(raw)
        wait = row(records, "wait", 0)
        other = wait["generations"][1 - wait["result"]]
        prefix = BASE["encode"](records[:records.index(wait)+1])
        self.verdicts(self.invoke(prefix, other, code=1), selected_on_last_wait=R, final_io_succeeded=U)
        row(records, "probe", other)["event_result"] = 0
        wait["result"] = 1
        row(records, "probe")["event_result"] = 0
        self.verdicts(self.invoke(BASE["encode"](records[:records.index(wait)+1]), 2, code=1), selected_on_last_wait=U)

    def test_wait_all_and_event_qualification(self):
        records = rows(self.raw["all"])
        for g in (1, 2):
            row(records, "probe", g)["event_result"] = 0
        end = records.index(row(records, "wait", 0))+1
        self.verdicts(self.invoke(BASE["encode"](records[:end]), code=1), selected_on_last_wait=U)
        row(records, "wait", 0)["result"] = 0
        for g in (1, 2):
            self.verdicts(self.invoke(BASE["encode"](records[:end]), g, code=1), selected_on_last_wait=S,
                          pending_at_post_wait_probe=U)
        self.verdicts(self.invoke(BASE["encode"](records[:end+1]), code=1),
                      selected_on_last_wait=U, pending_at_post_wait_probe=U)
        self.invoke(BASE["encode"](records), code=2)  # cancellation after a selected return is invalid
        records = rows(self.raw["event_all"])
        slots = row(records, "wait", 0)["event_witness"]["slots"]
        slots[0]["wait_input"] = slots[1]["wait_input"]
        self.verdicts(self.invoke(BASE["encode"](records), code=1), selected_on_last_wait=U, final_io_aborted=S)
        records = rows(self.raw["event"])
        row(records, "result")["checked_event"] = row(records, "admit", 2)["created_event"]
        self.verdicts(self.invoke(BASE["encode"](records), code=1), selected_on_last_wait=U, final_io_aborted=U,
                      submission_accepted=U, cancellation_accepted=U)
        records = rows(self.raw["event"])
        row(records, "submit")["overlapped"] = row(records, "submit", 2)["overlapped"]
        self.verdicts(self.invoke(BASE["encode"](records), 2, code=1), final_io_aborted=U, selected_on_last_wait=U)

    def test_port_packets_and_disagreements(self):
        raw = self.raw["port"]
        for g in (1, 2, 3):
            report = self.invoke(raw, g)
            self.verdicts(report, final_io_succeeded=S if g < 3 else R, final_io_aborted=R if g < 3 else S,
                          packet_dequeued_during_monitor=S if g < 3 else R)
            verified = self.invoke(raw, g, packet=proposal(report))
            self.assertTrue(all(p["result"] == "verified" for p in verified["proposal_checks"]))
        for kind in ("completion_key", "overlapped", "port_handle", "bytes"):
            records = rows(raw)
            packet = next(r for r in records if r["kind"] == "dequeue" and r["selected_generation"] == 2)
            packet[kind] = packet[kind]+1 if kind == "bytes" else str(int(packet[kind])+100003)
            self.verdicts(self.invoke(BASE["encode"](records), 2, code=1), final_io_succeeded=U,
                          final_io_aborted=U, packet_dequeued_during_monitor=U)
        records = rows(raw)
        row(records, "cancel", 3)["overlapped"] = row(records, "submit", 1)["overlapped"]
        self.verdicts(self.invoke(BASE["encode"](records), 3, code=1), final_io_aborted=S, cancellation_accepted=U)
        end = records.index(row(records, "result", 2))
        self.verdicts(self.invoke(BASE["encode"](records[:end]), 2, code=1), final_io_succeeded=U, packet_dequeued_during_monitor=U)

    def test_declined_submission_errors_and_release(self):
        declined = self.invoke(self.raw["declined"], code=1)
        self.verdicts(declined, request_admitted=R, submission_accepted=U, final_io_aborted=U, both_closes_succeeded=U)
        records = rows(self.raw["any"])
        row(records, "result").update(error=5)
        row(records, "release").update(directory_error=6)
        self.verdicts(self.invoke(BASE["encode"](records), code=1), final_io_aborted=U, final_io_succeeded=U,
                      both_closes_succeeded=R)
        row(records, "result").update(error=1022)
        self.verdicts(self.invoke(BASE["encode"](records), code=1), final_io_aborted=R, final_io_succeeded=R)
        records = records[:4]
        row(records, "submit").update(ok=False, error=5)
        self.verdicts(self.invoke(BASE["encode"](records), code=1), submission_accepted=R, cancellation_accepted=U,
                      final_io_succeeded=U, both_closes_succeeded=U)

    def test_gaps_tails_and_budget(self):
        raw = self.raw["any"]
        chunks = raw.splitlines(keepends=True)
        cost = len(chunks)
        normal = self.invoke(raw, extra=["--max-lines", str(cost)])
        packet = proposal(normal, "submission_accepted")
        cut = self.invoke(b"".join(chunks[:5])+chunks[5][:-2], 2, code=1)
        self.assertGreater(cut["coverage"]["trailing_bytes"], 0)
        self.assertEqual(cut["coverage"]["planned"], 2)
        self.verdicts(cut, request_admitted=U, submission_accepted=U, selected_on_last_wait=U)
        gap = b"".join(chunks[:5]+chunks[6:])
        report = self.invoke(gap, code=1)
        self.verdicts(report, pending_at_initial_probe=S, selected_on_last_wait=U, final_io_aborted=U)
        self.assertEqual([s["line"] for s in report["sources"]], [1, 2, 3, 4, 5])
        self.assertEqual(report["plan"]["evaluated_lines"], 5)
        checked = self.invoke(gap, packet=proposal(report, "pending_at_initial_probe"), code=1)
        self.assertEqual((checked["status"], checked["proposal_checks"][0]["result"]), ("evaluated", "verified"))
        # Valid record shapes but no probe after submit. Only replay sees the bad transition.
        short = rows(raw)[:4]
        short.append(dict(row(rows(raw), "monitor", 0), seq=4))
        self.invoke(BASE["encode"](short), code=2)
        self.assertEqual(self.invoke(BASE["encode"](short), extra=["--max-lines=0"], code=1)["status"], "deferred")
        for source, limit, submit in ((raw, 0, None), (raw, cost-1, packet), (gap, 5, None)):
            result = self.invoke(source, packet=submit, extra=["--max-lines", str(limit)], code=1)
            self.assertEqual((result["status"], result["stop_reason"], result["plan"]["evaluated_lines"]),
                             ("deferred", "line_budget_exceeded", 0))
            for key in ("issuer", "hypotheses", "sources", "facts", "coverage", "proposal_checks"):
                self.assertFalse(result[key])

    def test_line_and_proposal_integrity(self):
        original = self.raw["all"]
        raw = b"\xef\xbb\xbf" + b"".join(line + b"\r\n" for line in original.splitlines())
        report = self.invoke(raw)
        offset = 0
        for i, (item, line) in enumerate(zip(report["sources"], raw.splitlines(keepends=True), strict=True), 1):
            self.assertEqual((item["line"], item["line_sha256"], item["byte_offset"], item["byte_length"]),
                             (i, sha(line), offset, len(line)))
            offset += len(line)
        facts = {}
        for fact in report["facts"]:
            data = {k: v for k, v in fact.items() if k != "id"}
            key = sha(json.dumps(["kn.io_lifetime_fact.v1", sha(raw), data], separators=(",", ":"), sort_keys=True).encode())
            self.assertEqual(key, fact["id"])
            self.assertTrue(set(fact["evidence_lines"]) <= set(range(1, len(report["sources"])+1)))
            facts[key] = fact["kind"]
        packet = proposal(report, "pending_at_post_wait_probe")
        claim, = packet["claims"]
        self.assertIn("wait", [facts[i] for i in claim["evidence_ids"]])
        for bad in claim["evidence_ids"]:
            missing = dict(claim, evidence_ids=[i for i in claim["evidence_ids"] if i != bad])
            failed = self.invoke(raw, packet=dict(packet, claims=[missing]), code=1)
            self.assertEqual(failed["proposal_checks"][0]["result"], "missing_required_witness")
        packet = proposal(report, "request_admitted", "submission_accepted", "cancellation_accepted", "final_io_aborted")
        packet["claims"][1]["evidence_ids"].pop()
        packet["claims"][2]["verdict"] = R
        packet["claims"][3]["evidence_ids"].append("1"*64)
        rejected = self.invoke(raw, packet=packet, code=1)
        self.assertEqual(rejected["status"], "rejected")
        self.assertEqual([p["result"] for p in rejected["proposal_checks"]],
                         ["verified", "missing_required_witness", "verdict_not_established", "citation_outside_decisive_evidence"])
        self.invoke(original, packet=packet, code=2)
        packet["receipt_sha256"] = sha(original)
        rejected = self.invoke(original, packet=packet, code=1)
        self.assertEqual(rejected["proposal_checks"][0]["result"], "citation_outside_decisive_evidence")

    def test_strict_proposal_and_cli(self):
        raw = self.raw["any"]
        packet = proposal(self.invoke(raw), "request_admitted")
        claim, = packet["claims"]
        data = json.dumps(packet).encode()
        self.invoke(raw, packet=b"\xef\xbb\xbf" + data + b" " * (32768 - 3 - len(data)))
        for bad in (b"", b"{", b"null", b"\xff", b'{"schema":null,' + data[1:], data.ljust(32769), dict(packet, claims=[]),
                    dict(packet, command="unused"), dict(packet, issuer=dict(packet["issuer"], pid=True)), dict(packet, generation=True),
                    dict(packet, issuer=dict(packet["issuer"], thread_created="1")), dict(packet, policy="another"),
                    dict(packet, claims=[claim]*2), dict(packet, claims=[dict(claim, verdict=U)]),
                    dict(packet, claims=[dict(claim, claim="packet_dequeued_during_monitor")])):
            self.invoke(raw, packet=bad, code=2)
        for ids in ([], [None], ["A"*64], ["0"*64]*2, [f"{i:064x}" for i in range(33)]):
            self.invoke(raw, packet=dict(packet, claims=[dict(claim, evidence_ids=ids)]), code=2)
        self.invoke(raw, pin="f"*64, code=2)
        for extra in (["--max-lines", "129"], ["--max-lines", "-1"], ["--max-lines", "1", "--max-lines=2"],
                      ["--timing"], ["--investigate"], ["--check-claims"], ["--generation", "2"],
                      ["--sha256", sha(raw)], ["--completion-port"]):
            self.invoke(raw, extra=extra, code=2)
        for flags in (["--generation", "1"], ["--max-lines=5"], ["--investigate"], ["--generation=0", "--investigate"],
                      ["--investigate", "--generation=3"]):
            self.invoke(raw, flags=flags, code=2)

    def test_stream_aliases_and_recovery(self):
        raw = self.raw["any"]
        path = self.folder / "review.jsonl"
        data = json.dumps(proposal(self.invoke(raw))).encode()
        proposal_path = self.folder / "claims.json"
        proposal_path.write_bytes(data)
        args = [*CLI, str(path), "--sha256", sha(raw), "--generation=1", "--check-claims"]
        for src in (proposal_path, path):
            alias = src.with_suffix(".link")
            os.link(src, alias)
            for channel, extra in (("stdout", []), ("stderr", ["--invalid"]), ("stdout", ["--help"])):
                with proposal_path.open("rb") as inp, alias.open("ab") as out:
                    streams = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    streams[channel] = out
                    p = subprocess.run([*args, *extra], stdin=inp, timeout=20, **streams)
                self.assertEqual(p.returncode, 2)
                self.assertEqual((proposal_path.read_bytes(), path.read_bytes()), (data, raw))
        with proposal_path.open("rb") as protected:
            self.assertEqual(subprocess.run(args, input=data, stdout=protected, stderr=subprocess.PIPE, timeout=20).returncode, 2)
        read_end, write_end = os.pipe()
        os.close(read_end)
        with os.fdopen(write_end, "wb") as closed_pipe:
            failed = subprocess.run(args, input=data, stdout=closed_pipe, stderr=subprocess.PIPE, timeout=20)
        self.assertEqual(failed.returncode, 2)
        self.assertIn(b"I/O lifecycle replay failed", failed.stderr)
        self.assertEqual(proposal_path.read_bytes(), data)
        self.assertEqual(self.invoke(raw, packet=data)["status"], "evaluated")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kn-io-claims-") as temp:
        ClaimTests.folder = Path(temp)
        ClaimTests.raw = capture(options.exe.resolve(strict=True), ClaimTests.folder)
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(ClaimTests)
        raise SystemExit(0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1)
