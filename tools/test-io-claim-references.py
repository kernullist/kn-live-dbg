"""Exercise two-channel directory outcome checks on retained Windows I/O and signed local answers."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import threading
import unittest


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import io_claim_references as references


CLI = HERE / "io-claim-references.py"
EXECUTION = runpy.run_path(str(HERE / "test-claim-execution.py"))
PY, sha, pin, inspect = (EXECUTION[k] for k in ("PY", "sha", "pin", "inspect"))
SUCCESS, ABORT = "final_io_succeeded", "final_io_aborted"
YES, NO, UNKNOWN = "supported", "refuted", "unknown"


def capture(exe, mode="basic", terminal="port", selected=1):
    with tempfile.TemporaryDirectory() as root:
        dirs = [Path(root) / name for name in ("left", "right")]
        for d in dirs:
            d.mkdir()
        cmd = [exe, "--io-lifecycle", "--" + mode + "-change-witness", "--terminal-" + terminal,
               "2600" if selected else "130", *dirs]
        with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            watchdog = threading.Timer(30, child.kill)
            watchdog.start()
            try:
                prefix = bytearray()
                for line in child.stdout:
                    prefix.extend(line)
                    if json.loads(line)["kind"] == "monitor":
                        if selected:
                            (dirs[selected - 1] / "watched.txt").write_bytes(b"owned")
                        break
                else:
                    raise AssertionError("monitor not witnessed")
                rest, error = child.communicate(timeout=25)
                if child.returncode or error:
                    raise AssertionError((child.returncode, error[:180]))
                return bytes(prefix) + rest
            finally:
                watchdog.cancel()
                watchdog.join()
                if child.poll() is None:
                    child.kill()
                    child.wait()


def rows(raw):
    return list(map(json.loads, raw.splitlines()))


def record(data, kind, generation=1):
    return next(r for r in data if (r["kind"], r["generation"]) == (kind, generation))


def encode(data):
    return b"".join(json.dumps(r, separators=(",", ":")).encode() + b"\n" for r in data)


def replay(data):
    raw = encode(data)
    return references.source(raw, sha(raw))[1]


def packet(data, generation=1):
    return next(p for p in data[-1]["terminal_port"]["packets"] if p["key"] == str(generation))


def changed(raw, error=995):
    data = rows(raw)
    record(data, "result").update(ok=False, error=error, bytes=None, notification_buffer_hex=None)
    return encode(data)


class References(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.basic = capture(cls.args.exe)
        cls.extended = capture(cls.args.exe, "timed", selected=2)
        cls.quiet = capture(cls.args.exe, selected=0)
        cls.event = capture(cls.args.exe, terminal="event", selected=0)

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name) / "수집 자료.jsonl"

    def call(self, *args, code=0):
        proc = subprocess.run([*PY, CLI, *args], capture_output=True, input=b"ignored", timeout=60)
        self.assertEqual((proc.returncode, proc.stderr), (code, b""), (args[0], proc.stderr[-160:], proc.stdout[:110]))
        obj = json.loads(proc.stdout)
        if code == 2:
            self.assertEqual(obj, dict(schema="kn.io_reference_error.v1", outcome="unavailable"))
        else:
            self.assertTrue(inspect("renamed.txt", proc.stdout))
            for private in (b"watched.txt", b"notification_buffer_hex", b"overlapped", b"directory_handle", b"words_hex"):
                self.assertNotIn(private, proc.stdout)
        return obj

    def journal(self, raw, code=0):
        self.path.write_bytes(raw)
        self.options = ["journal", "--journal", self.path, "--journal-sha256", sha(raw)]
        report = self.call(*self.options, code=code)
        self.assertEqual(raw, self.path.read_bytes())
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        return report

    def test_native_receipts(self):
        for raw, expected in ((self.basic, [SUCCESS, ABORT]), (self.extended, [ABORT, SUCCESS]), (self.quiet, [ABORT, ABORT])):
            report = self.journal(raw)
            self.assertEqual(report["coverage"], dict(numerator=2, denominator=2, value=1))
            self.assertTrue(report["complete"])
            self.assertEqual([r["terminal_outcome"] for r in report["requests"]], expected)
            lines = raw.splitlines(keepends=True)
            for g, r in enumerate(report["requests"], 1):
                self.assertTrue(r["win32_matches"])
                for ref in (r["submit"], r["result"], r["packet"]["end"]):
                    line = lines[ref["line"]-1]
                    offset = ref["byte_offset"]
                    self.assertEqual(line, raw[offset:offset + ref["byte_length"]])
                    self.assertEqual(ref["line_sha256"], sha(line))
                p = rows(raw)[-1]["terminal_port"]["packets"][r["packet"]["index"]]
                self.assertEqual(p["key"], str(g))
                self.assertEqual(r["block_status"], 0 if expected[g-1] == SUCCESS else 0xc0000120)
                self.assertEqual(r["block_information"], p["information"])
        event = self.journal(self.event, 1)
        self.assertEqual([r["block_status"] for r in event["requests"]], [0xc0000120] * 2)
        self.assertTrue(all(r["reason"] == "event_only" and not r["terminal_outcome"] for r in event["requests"]))

    def test_independent_of_normalization(self):
        for raw, expected in ((changed(self.basic), SUCCESS), (changed(self.quiet, 1022), ABORT)):
            report = self.journal(raw, 1)
            self.assertEqual(report["state"], "win32_conflict")
            self.assertEqual(report["requests"][0]["terminal_outcome"], expected)
            self.assertFalse(report["requests"][0]["win32_matches"])
        data = rows(self.basic)
        record(data, "result").update(bytes=0, notification_buffer_hex="")
        self.assertEqual(replay(data)["state"], "win32_conflict")
        # A cancellation attempt and a timeout do not establish the terminal result.
        data = rows(self.quiet)
        block = record(data, "result")["terminal_block"]
        block["words_hex"] = "0" * len(block["words_hex"])
        packet(data).update(status=0, information="0")
        self.assertEqual(replay(data)["requests"][0]["terminal_outcome"], SUCCESS)

    def test_partial(self):
        data = rows(self.basic)
        for raw in (encode(data[:-1]), encode(data[:-1]) + b'{"kind"', encode(data[:3] + data[4:])):
            report = self.journal(raw, 1)
            self.assertEqual((report["state"], report["coverage"]["numerator"]), ("incomplete_journal", 0))
        for key, value in (("status", 0xc0000120), ("information", "0")):
            data = rows(self.basic)
            packet(data)[key] = value
            a, b = replay(data)["requests"]
            self.assertEqual((a["reason"], a["terminal_outcome"]), ("channels_disagree", None))
            self.assertEqual(b["terminal_outcome"], ABORT)

    def test_unbound(self):
        for edit in (
            lambda d: record(d, "wait", 0)["event_witness"]["slots"][0].update(
                wait_input=record(d, "admit", 2)["created_event"]),
            lambda d: record(d, "wait", 0)["event_witness"]["slots"][1].update(
                operation_event=record(d, "admit")["created_event"]),
            lambda d: record(d, "submit").update(directory_handle="1"),
            lambda d: record(d, "result").update(checked_event="2"),
            lambda d: record(d, "probe").update(overlapped="1"),
            lambda d: record(d, "release").update(event_error=5),
            lambda d: record(d, "submit")["terminal_association"].update(returned="0"),
            lambda d: record(d, "submit")["terminal_association"].update(key="2"),
            lambda d: record(d, "result")["terminal_block"].update(qpc="1"),
            lambda d: d[0].update(event_qpc_frequency=None),
            lambda d: packet(d).update(context=packet(d, 2)["context"]),
            lambda d: packet(d).update(key="2"),
            lambda d: packet(d).update(begin_qpc="1", end_qpc="2"),
            lambda d: d[-1]["terminal_port"].update(overflow=True),
            lambda d: d[-1]["terminal_port"].update(receiver_tid=d[0]["tid"]),
            lambda d: d[-1]["terminal_port"].update(last_remove_status=0),
            lambda d: d[-1]["terminal_port"]["packets"].pop(),
            lambda d: d[-1]["terminal_port"]["packets"].reverse(),
        ):
            with self.subTest(line=edit.__code__.co_firstlineno):
                data = rows(self.basic)
                edit(data)
                self.assertEqual(replay(data)["coverage"]["numerator"], 0)

    def test_other_protocols(self):
        for options in ([], ["--completion-port"]):
            with tempfile.TemporaryDirectory() as directory:
                proc = subprocess.run([self.args.exe, "--io-lifecycle", *options, "90", directory],
                                      check=True, capture_output=True, timeout=25)
            report = self.journal(proc.stdout, 1)
            self.assertEqual((report["state"], report["requests"]), ("unsupported_journal", []))

    def test_words(self):
        for width, word, info, expected in (
                (4, 0xc0000120, 7, ABORT), (8, 0xffffffffc0000120, 0, ABORT),
                (8, 0x00000001c0000120, 0, None), (8, 0xffffffff00000000, 0, None),
                (8, 0, 4096, SUCCESS), (8, 0, 4097, None), (8, 0x103, 0, None)):
            data = rows(self.quiet)
            data[0]["terminal_word_bytes"] = width
            for row in data:
                if "overlapped" in row:
                    row["overlapped"] = str(1024 * row["generation"])
            for g in (1, 2):
                packet(data, g)["context"] = str(1024 * g)
            block = record(data, "result")["terminal_block"]
            block["words_hex"] = (word.to_bytes(width, "little") + info.to_bytes(width, "little")).hex()
            packet(data).update(status=word & 0xffffffff, information=str(info))
            self.assertEqual(replay(data)["requests"][0]["terminal_outcome"], expected)
            if width == 4:
                self.assertEqual(replay(data)["requests"][1]["reason"], "word_width_mismatch")
        data = rows(self.quiet)
        record(data, "result")["terminal_block"] = None
        self.assertEqual(replay(data)["requests"][0]["reason"], "block_unavailable")

    def test_invalid_input_and_output(self):
        self.journal(self.basic)
        self.call(*self.options[:-1], "0"*64, code=2)
        self.call(*self.options, *self.options[1:3], code=2)
        self.call(*self.options, "--out", self.path, code=2)
        with tempfile.TemporaryFile(dir=self.path.parent) as stream:
            proc = subprocess.run([*PY, CLI, *self.options], stdout=stream, stderr=subprocess.PIPE, timeout=30)
            self.assertEqual((proc.returncode, proc.stderr, stream.tell()), (3, b"", 0))
        data = rows(self.basic)
        packet(data)["status"] = False
        for raw in (encode(data), self.basic + b"x", self.basic.replace(b'{"schema"', b'{"schema":1,"schema"', 1),
                    self.basic + bytes(references.cohort.LIMITS["io"])):
            self.journal(raw, 2)

    def signed(self, cases, labels=("A",), run=False, code=1, registration=0):
        s = EXECUTION["Recorded"]()
        self.addCleanup(s.doCleanups)
        s.args, s.raw = self.args, {}
        s.setUp()
        s.configure(labels, ())
        for raw, g, claim, ref, budget in cases:
            digest = sha(raw) if raw else "7"*64
            if raw:
                s.raw[digest] = raw
                (s.f.records / (digest + ".source")).write_bytes(raw)
            s.f.plan["cases"].append(dict(family="io", source_sha256=digest, claim=claim, generation=g,
                                          reference=ref, basis="Controlled fixture.", max_lines=budget, completion_port=False))
        s.f.freeze()
        s.register(code=registration)
        if run:
            for j in range(1, len(labels) + 1):
                for i in range(1, len(cases) + 1):
                    s.invoke("run", *s.approval(i, j), code=(0, 1))
        original = s.snapshot(code=int(not run))
        self.package = s.f.package
        self.joined = ["adjudicate", *s.common(), *s.replay_options()]
        report = self.call(*self.joined, code=code)
        self.assertEqual(report["execution"], original)
        self.assertEqual(report, self.call(*self.joined, code=code))
        self.assertEqual(pin(self.package), self.joined[-1])
        return report

    def test_paired(self):
        cases = [(self.basic, 1, SUCCESS, NO, 128), (self.basic, 1, ABORT, YES, 128),
                 (self.extended, 1, ABORT, UNKNOWN, 128)]
        result = self.signed(cases, ("A", "B"), True)
        self.assertEqual(result["submitted_conflicts"], 2)
        self.assertEqual(result["native_conflicts"], 0)
        self.assertEqual(result["corroborated_io_sources"], dict(numerator=2, denominator=2, value=1))
        self.assertEqual([q["terminal_reference"] for q in result["questions"]], [YES, NO, YES])
        self.assertEqual(len({q["terminal_evidence_id"] for q in result["questions"]}), 2)
        self.assertEqual(result["paired_terminal_correct"], dict(both=0, first_only=2, second_only=1, neither=0, unknown=0))
        self.assertEqual([a["verified_over_registered"]["numerator"] for a in result["terminal_scores"]], [2, 1])
        for i, key in enumerate(self.joined):
            if isinstance(key, str) and (key.endswith("-sha256") or key == "--challenge"):
                args = self.joined.copy()
                args[i+1] = "0"*64
                self.call(*args, code=2)
        data = json.loads(self.package.read_bytes())
        data["body"]["trials"][0]["returned"] = None
        self.package.write_bytes(EXECUTION["encoded"](data))
        self.call(*self.joined[:-1], pin(self.package), code=2)

    def test_unknowns_and_conflict(self):
        result = self.signed([(changed(self.basic), 1, SUCCESS, NO, 128), (self.event, 1, ABORT, YES, 128),
                              (self.extended, 1, "request_admitted", YES, 128), (self.quiet, 1, ABORT, YES, 0),
                              (None, 1, ABORT, YES, 128)], registration=1)
        self.assertEqual([q["terminal_reference"] for q in result["questions"]], [YES, UNKNOWN, UNKNOWN, YES, UNKNOWN])
        self.assertEqual((result["native_conflicts"], result["submitted_conflicts"]), (1, 1))
        score, = result["terminal_scores"]
        self.assertEqual(score["verified_over_registered"], dict(numerator=0, denominator=5, value=0))
        self.assertEqual((score["registered"], score["unknown"]), (5, 3))
        self.assertIsNone(score["known_answer_accuracy"]["value"])
        self.assertTrue(all(q["matches_terminal"] == [None] for q in result["questions"]))

    def test_duplicate_run(self):
        other = self.basic.replace(b"\n", b" \n")
        result = self.signed([(self.basic, 1, ABORT, NO, 128), (other, 2, SUCCESS, NO, 128)])
        self.assertEqual(result["adjudicated_claims"]["numerator"], 0)
        self.assertEqual([s["state"] for s in result["sources"]], ["repeated_run"] * 2)

    def test_real(self):
        if not self.args.worker:
            self.skipTest("provide the optional local inference files")
        cases = [(raw, g, claim, UNKNOWN, 128) for raw, g in ((self.basic, 1), (self.extended, 1), (self.quiet, 2))
                 for claim in (SUCCESS, ABORT)]
        result = self.signed(cases, ("real",), True, code=0)
        report = result["execution"]
        self.assertEqual(report["scores"][0]["unknown"], 6)
        self.assertEqual(report["confirmed_brokers"]["numerator"], 6)
        choices = "".join(q["attempts"][0]["choice"] for q in report["questions"])
        correct = sum(a == b for a, b in zip(choices, "ABBABA", strict=True))
        score, = result["terminal_scores"]
        self.assertEqual(score["verified_correct_yield"]["numerator"], correct)
        self.assertEqual(score["known_correct_yield"]["denominator"], 6)
        print("I/O references", choices, correct, "/ 6", score["statuses"], flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "probe", "worker", "model"):
        parser.add_argument("--" + name, type=Path, required=name in ("exe", "probe"))
    parser.add_argument("--worker-sha256")
    args = parser.parse_args()
    if len({bool(args.worker), bool(args.model), bool(args.worker_sha256)}) != 1:
        parser.error("provide --worker, --worker-sha256 and --model together")
    for key, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, key, value.resolve(strict=True))
    References.args = args
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(References)
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
