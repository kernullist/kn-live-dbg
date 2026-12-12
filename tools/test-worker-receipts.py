"""Verify recorded worker processes and three-token CPU decisions on approved local trials."""
import argparse
import copy
import json
import math
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
EXECUTION = runpy.run_path(str(HERE / "test-claim-execution.py"))
PY, sha, pin, encoded, inspect = (EXECUTION[k] for k in ("PY", "sha", "pin", "encoded", "inspect"))
SIGN = EXECUTION["sign"]


def register(s, roles, code=0):
    flags = [v for kind in roles for v in ("--worker-receipt", kind)]
    response = s.invoke("register", *s.folder, *s.signing, "--plan", s.f.path, "--sources", s.f.records, *flags, code=code)
    if code == 2:
        s.assertFalse(s.store.exists())
        return
    registration = s.store / "registration.knclaims"
    s.reg = ["--registration-sha256", pin(registration)]
    s.assertEqual(response["registration_sha256"], s.reg[1])
    s.assertEqual(response["worker_receipts"], roles)
    data = json.loads(registration.read_bytes())
    s.verify(data)
    s.assertEqual(data["schema"], "kn.claim_execution_registration.v2")
    s.assertEqual(data["body"]["worker_receipts"], roles)


class Receipts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as root:
            cls.journal = subprocess.check_output([cls.args.exe, "--io-lifecycle", "100", root], timeout=20)

    def setUp(self):
        self.s = EXECUTION["Recorded"]()
        self.addCleanup(self.s.doCleanups)
        self.s.args = self.args
        self.s.raw = {"quiet": self.journal}
        self.s.setUp()

    def begin(self, labels=("A",), cases=(1,), roles=None):
        self.s.configure(labels, cases)
        register(self.s, roles or ["cpu" if a == "real" else "probe" for a in labels])

    def recorded(self, i=1, j=1):
        s = self.s
        approval = s.approval(i, j)
        result = s.invoke("run", *approval, code=(0, 1))
        trial = result["execution"]
        admitted = s.store / f"{i}-{j}.admission.knclaims"
        returned = s.store / f"{i}-{j}.returned.knclaims"
        offer = json.loads(admitted.read_bytes())["body"]["offer"]
        self.assertEqual(offer["schema"], "kn.claim_execution_offer.v2")
        self.assertEqual(offer["worker_receipt"], trial["worker"]["kind"])
        self.assertTrue(trial["broker_confirmed"])
        s.verify(json.loads(returned.read_bytes()))
        process = json.loads(returned.read_bytes())["body"]["process"]
        raw = bytes.fromhex(process["stdout_hex"])
        self.assertTrue(inspect("renamed.txt", raw))
        receipt = json.loads(raw)
        self.assertEqual(receipt["response"], result["assessment"]["response"])
        self.assertEqual(receipt["broker_pid"], process["process_times"]["pid"])
        worker = receipt["worker"]
        self.assertEqual(worker, trial["worker"]["process"])
        self.assertTrue(worker["sandbox_verified"] and worker["image_matched"])
        self.assertEqual(worker["exit_code"], 0)
        self.assertNotEqual(worker["pid"], receipt["broker_pid"])
        self.assertLessEqual(int(process["process_times"]["created_100ns"]), int(worker["created_100ns"]))
        self.assertLessEqual(int(worker["created_100ns"]), int(worker["exited_100ns"]))
        self.assertLessEqual(int(worker["exited_100ns"]), int(process["process_times"]["exited_100ns"]))
        # Decode at explicit protocol offsets independently of the production reader.
        data = bytes.fromhex(receipt["frame_hex"])
        self.assertEqual((len(data), data[:4], data[52:56]), (256, b"KNR1", b"KNC1"))
        self.assertEqual(sha(data), trial["worker"]["frame_sha256"])
        self.assertEqual(struct.unpack_from("<IQ", data, 4), (worker["pid"], int(worker["created_100ns"])))
        model = approval[approval.index("--model")+1]
        self.assertEqual(struct.unpack_from("<Q", data, 16)[0], model.stat().st_size)
        self.assertEqual(struct.unpack_from("<I", data, 24)[0], 1 if s.f.labels[j-1] == "real" else 2)
        tokens = struct.unpack_from("<III", data, 28)
        self.assertEqual(len(set(tokens)), 3)
        scores = struct.unpack_from("<fff", data, 40)
        self.assertTrue(all(map(math.isfinite, scores)))
        answer = "A" if scores[0] > max(scores[1:]) else "B" if scores[1] > max(scores[0], scores[2]) else "C"
        self.assertEqual(answer, receipt["response"]["choice"])
        self.assertEqual(struct.unpack_from("<II", data, 56), (receipt["response"]["prompt_tokens"], ord(answer)))
        request = offer["review"]["request"]
        self.assertEqual(data[64:128].decode(), sha(request["prompt"].encode("ascii")))
        self.assertEqual(data[128:192].decode(), pin(model))
        self.assertEqual(data[192:].decode(), pin(admitted))
        self.assertNotIn(request["prompt"].encode(), raw)
        self.assertNotIn("frame_hex", trial)
        return result

    def test_pair(self):
        self.begin(("A", "B"), (1, 5))
        workers = set()
        for i in (1, 2):
            for j in (1, 2):
                result = self.recorded(i, j)
                process = result["execution"]["worker"]["process"]
                workers.add((process["pid"], process["created_100ns"]))
                self.assertEqual(result["assessment"]["response"]["choice"], "AB"[j-1])
        self.assertEqual(len(workers), 4)
        report = self.s.snapshot()
        self.assertEqual(report["execution_scope"], "local_broker")
        self.assertTrue(report["worker_execution_authenticated"])
        self.assertEqual(report["confirmed_workers"], dict(numerator=4, denominator=4, value=1))
        self.assertEqual(report["replayed_cpu_choices"], dict(numerator=0, denominator=4, value=0))
        self.assertEqual(report["paired_correct"], dict(both=0, first_only=1, second_only=1, neither=0, unknown=0))

    def test_tie_and_absent(self):
        self.begin(("C", "A"))
        tied = self.recorded()
        self.assertEqual(tied["assessment"]["outcome"], "abstained")
        report = self.s.snapshot(1)
        self.assertFalse(report["worker_execution_authenticated"])
        self.assertEqual(report["confirmed_workers"], dict(numerator=1, denominator=2, value=0.5))
        self.assertIsNone(report["questions"][0]["attempts"][1]["execution"]["worker"])

    def test_roles(self):
        s = self.s
        s.configure(("A", "B"), (1,))
        for invalid in (["cpu"], ["cpu", "probe"], ["unknown", "probe"], ["probe"]*3):
            register(s, invalid, code=2)
        register(s, ["cpu", "cpu"])
        result = s.invoke("run", *s.approval(), code=1)
        self.assertEqual(result["execution"]["state"], "invalid_response")
        self.assertIsNone(result["assessment"])
        self.assertIsNone(result["execution"]["worker"])
        self.assertTrue(result["execution"]["broker_confirmed"])
        s.invoke("preview", *s.target(), code=2)
        s.invoke("run", *s.approval(1, 2), code=1)
        report = s.snapshot(1)
        self.assertTrue(report["execution_authenticated"])
        self.assertEqual(report["execution_scope"], "local_broker")
        self.assertFalse(report["worker_execution_authenticated"])
        self.assertEqual(report["confirmed_workers"]["numerator"], 0)
        self.assertEqual(report["replayed_cpu_choices"]["numerator"], 0)

    def test_native_inputs(self):
        s = self.s
        s.configure(("A",), (1,))
        prompt = b"Assess one historical claim. Test input."
        admission = "1"*64
        folder = s.f.batch
        for code in "ABCDEFGHIJKLMNSTOPXZU":
            model = folder / "input.gguf"
            model.write_bytes(b"GGUF" + code.encode())
            command = [s.f.exe, "--offline", "ai", "propose", "choice-receipt", model, pin(model),
                       pin(s.f.worker), sha(prompt), admission]
            p = subprocess.run(command, input=prompt, capture_output=True, timeout=85)
            if code in "ABC":
                self.assertEqual((p.returncode, p.stderr), (0, b""), (code, p.stderr[:128]))
                self.assertEqual(json.loads(p.stdout)["response"]["choice"], code)
                if code == "A":
                    for args in (command[:-1], [*command[:-1], "bad"], [*command, admission],
                                 [*command[:-2], "0"*64, admission]):
                        bad = subprocess.run(args, input=prompt, capture_output=True, timeout=30)
                        self.assertNotEqual(bad.returncode, 0)
                        self.assertFalse(bad.stdout)
                    with tempfile.TemporaryFile() as sink:
                        bad = subprocess.run(command, input=prompt, stdout=sink, stderr=subprocess.PIPE, timeout=30)
                        self.assertNotEqual(bad.returncode, 0)
                        self.assertEqual(sink.tell(), 0)
            else:
                self.assertNotEqual(p.returncode, 0, code)
                self.assertFalse(p.stdout)

    def test_legacy(self):
        s = self.s
        s.configure(("A",), (1,))
        s.register()
        result = s.invoke("run", *s.approval(), code=1)
        self.assertNotIn("worker", result["execution"])
        report = s.snapshot()
        self.assertTrue(report["execution_authenticated"])
        self.assertFalse(report["worker_execution_authenticated"])
        self.assertNotIn("confirmed_workers", report)

    def test_lost_return(self):
        s = self.s
        self.begin()
        # End the controller after the child replied, before it can sign a return.
        cmd = s.command("run", *s.approval())
        hook = EXECUTION["INTERRUPT"].replace("response['choice']", "response['response']['choice']")
        self.assertFalse(EXECUTION["BASE"]["launch"]([*PY, "-c", hook, *cmd[len(PY):]], (86,)))
        s.invoke("preview", *s.target(), code=2)
        report = s.snapshot(1)
        proof = report["questions"][0]["attempts"][0]["execution"]
        self.assertEqual(proof["state"], "unknown")
        self.assertIsNone(proof["worker"])
        self.assertEqual(report["confirmed_workers"]["numerator"], 0)

    def test_changed_receipt(self):
        s = self.s
        self.begin(("A",), (1, 5))
        self.recorded(1)
        self.recorded(2)
        report = s.snapshot()
        path = s.f.package
        saved = path.read_bytes()
        package = json.loads(saved)
        first = package["body"]["trials"][0]["returned"]["body"]["process"]
        original = json.loads(bytes.fromhex(first["stdout_hex"]))
        original_frame = bytes.fromhex(original["frame_hex"])
        # Re-sign controlled contradictions with the fixture's original controller.
        # The reader must still check the witness, including when the answer agrees.
        def changed(edit, trial=0):
            altered = copy.deepcopy(package)
            receipt = altered["body"]["trials"][trial]["returned"]
            process = receipt["body"]["process"]
            obj = json.loads(bytes.fromhex(process["stdout_hex"]))
            frame = bytearray.fromhex(obj["frame_hex"])
            edit(obj, frame, process)
            obj["frame_hex"] = frame.hex()
            process["stdout_hex"] = encoded(obj).hex()
            SIGN(s.key, receipt)
            SIGN(s.key, altered)
            path.write_bytes(encoded(altered))
            s.invoke("replay", *s.replay_options(), code=2)

        def flip(offset):
            def mutate(obj, frame, process):
                frame[offset] ^= 1
            return mutate

        for offset in (0, 4, 8, 16, 24, 52, 56, 60, 64, 128, 192):
            changed(flip(offset))
        for key, value in (("exit_code", 1), ("image_matched", False), ("sandbox_verified", 1),
                           ("exited_100ns", "0"), ("user_100ns", None), ("kernel_100ns", "-3")):
            changed(lambda r, f, p: r["worker"].update({key: value}))
        changed(lambda r, f, p: r.update(broker_pid=5))
        changed(lambda r, f, p: f.pop())
        changed(lambda r, f, p: struct.pack_into("<f", f, 40, math.nan))
        changed(lambda r, f, p: struct.pack_into("<f", f, 44, 2.0))
        changed(lambda r, f, p: f.__setitem__(slice(28, 32), f[32:36]))
        changed(lambda r, f, p: f.__setitem__(slice(192, 256), original_frame[192:]), 1)

        def reused(obj, frame, process):
            # Keep a valid choice and the second admission, but substitute the
            # first worker's PID and generation inside both reported lifetimes.
            process["process_times"]["created_100ns"] = first["process_times"]["created_100ns"]
            obj["worker"] = original["worker"]
            frame[4:16] = original_frame[4:16]

        changed(reused, 1)
        path.write_bytes(saved)
        self.assertEqual(s.invoke("replay", *s.replay_options()), report)

    def test_real_mixed(self):
        if not self.args.worker:
            self.skipTest("provide the optional local inference files")
        fixture = runpy.run_path(str(HERE / "test-claim-references.py"))["References"]
        fixture.args = self.args
        fixture.setUpClass()
        r = fixture()
        self.addCleanup(r.doCleanups)
        r.setUp()
        r.mixed(("real", "A"))
        r.freeze()
        s = r.s
        register(s, ["cpu", "probe"])
        self.s = s
        answers, workers = [], set()
        for j in (1, 2):
            for i in range(1, 7):
                result = self.recorded(i, j)
                worker = result["execution"]["worker"]
                p = worker["process"]
                workers.add((p["pid"], p["created_100ns"]))
                if j == 1:
                    answers.append(result["assessment"]["response"]["choice"])
        self.assertEqual(len(workers), 12)
        signed = s.snapshot()
        self.assertTrue(signed["worker_execution_authenticated"])
        self.assertEqual(signed["confirmed_workers"], dict(numerator=12, denominator=12, value=1))
        self.assertEqual(signed["replayed_cpu_choices"], dict(numerator=6, denominator=12, value=0.5))
        comparison = r.call("adjudicate", *s.common(), *r.flags, *s.replay_options())
        self.assertEqual(comparison["execution"], signed)
        scores = comparison["overall"]["independent_scores"]
        verified = sum(a == b for a, b in zip(answers, "AAABBB", strict=True))
        self.assertEqual(scores[0]["replayed_cpu_verified_over_registered"]["numerator"], verified)
        self.assertEqual(scores[1]["replayed_cpu_verified_over_registered"]["numerator"], 0)
        for name, n in (("io", 3), ("wait", 2), ("wct", 1)):
            a, b = comparison["by_family"][name]["independent_scores"]
            self.assertEqual(a["replayed_cpu_choices"], dict(numerator=n, denominator=n, value=1))
            self.assertEqual(b["replayed_cpu_choices"], dict(numerator=0, denominator=n, value=0))
        print("Witnessed choices", "".join(answers), verified, "/ 6 verified, 12 distinct workers")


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
    Receipts.args = args
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Receipts)
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
