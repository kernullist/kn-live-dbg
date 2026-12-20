"""Exercise signed local broker trials and portable replay with owned Windows fixtures."""
import argparse
import base64
import copy
import ctypes as c
from ctypes import wintypes as w
import json
from pathlib import Path
import runpy
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat


HERE = Path(__file__).resolve().parent
BASE = runpy.run_path(str(HERE / "test-claim-cohort.py"))
PY, pin, sha, encoded, inspect = (BASE[k] for k in ("PY", "pin", "sha", "encoded", "PUBLIC"))
CLI = HERE / "record-claim-cohort.py"
ERROR = dict(schema="kn.claim_execution_error.v1", outcome="unavailable")


def generate(path):
    key = Ed25519PrivateKey.generate()
    path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    return key


def signature_input(value):
    return value["schema"].encode() + b"\0" + encoded(value["body"])


def sign(key, value):
    value["signature"] = key.sign(signature_input(value)).hex()


# Exercise competing commands with the lease and admission already held.
# Starting two interpreters during the broker's five-second input window
# can expire a valid prompt. Keep a second barrier for the actual PID.
OBSERVE = """
import runpy, subprocess, sys
class Observed(subprocess.Popen):
    def __init__(self, *args, **kwargs):
        print("admitted", flush=True)
        assert sys.stdin.buffer.read(1) == b'+'
        super().__init__(*args, **kwargs)

    def __enter__(self):
        print(self.pid, flush=True)
        assert sys.stdin.buffer.read(1) == b'!'
        return super().__enter__()
subprocess.Popen = Observed
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name='__main__')
"""
# End the controller after a real reply, before it can publish the result.
INTERRUPT = """
import os, runpy, sys
from pathlib import Path
sys.argv = sys.argv[1:]
sys.path.insert(0, str(Path(sys.argv[0]).parent))
import reviewed_claim_model as m
ask = m.Inputs.ask
def lost(self, request, **options):
    response = ask(self, request, **options)
    assert response['choice'] == 'A'
    os._exit(86)
m.Inputs.ask = lost
runpy.run_path(sys.argv[0], run_name='__main__')
"""

# Expire the watchdog before image lookup. Leave the real broker alive
# until cleanup so its image still matches and the pipe remains writable.
EXPIRE = """
import sys, runpy
from pathlib import Path
sys.argv = sys.argv[1:]
sys.path.insert(0, str(Path(sys.argv[0]).parent))
import reviewed_claim_model as m
class Expired:
    def __init__(self, seconds, callback): self.callback = callback
    def start(self): self.callback()
    def cancel(self): pass
    def join(self): pass
terminate = m.subprocess.Popen.kill
def delayed(child):
    child.kill = terminate.__get__(child)
m.subprocess.Popen.kill = delayed
m.threading.Timer = Expired
runpy.run_path(sys.argv[0], run_name='__main__')
"""


class Recorded(unittest.TestCase):
    def setUp(self):
        fixture = BASE["ClaimCohort"]()
        self.addCleanup(fixture.doCleanups)
        fixture.args, fixture.raw = self.args, self.raw
        fixture.setUp()
        self.f = fixture
        self.secret = fixture.batch / "controller.pem"
        self.key = generate(self.secret)
        self.public = self.key.public_key().public_bytes_raw()
        self.store = fixture.batch / "기록"
        self.challenge = secrets.token_hex(32)

    def configure(self, labels=("A",), indices=(0,)):
        self.f.register(labels, indices)
        self.folder = ["--store", self.store]
        self.signing = ["--signing-key", self.secret]

    def common(self):
        return ["--plan-sha256", self.f.plan_pin, "--controller-sha256", sha(self.public),
                "--challenge", self.challenge, *getattr(self, "screening", ())]

    def command(self, action, *options):
        return [*PY, CLI, action, *self.common(), *options]

    def invoke(self, action, *options, code=0):
        codes = (code,) if type(code) is int else code
        raw = BASE["launch"](self.command(action, *options), codes)
        obj = json.loads(raw)
        if code == 2:
            self.assertEqual(obj, ERROR)
        else:
            self.assertTrue(inspect("renamed.txt", raw))
        return obj

    def verify(self, envelope):
        self.assertEqual(bytes.fromhex(envelope["public_key"]), self.public)
        Ed25519PublicKey.from_public_bytes(self.public).verify(bytes.fromhex(envelope["signature"]), signature_input(envelope))

    def register(self, code=0, extra=()):
        reply = self.invoke("register", *self.folder, *self.signing, "--plan", self.f.path,
                            "--sources", self.f.records, *extra, code=code)
        if code == 2:
            return
        registration = self.store / "registration.knclaims"
        self.reg = ["--registration-sha256", pin(registration)]
        self.assertEqual(reply["registration_sha256"], self.reg[1])
        self.verify(json.loads(registration.read_bytes()))
        self.assertFalse((self.store / "active.knclaims").exists())
        return reply

    def target(self, i=1, j=1):
        label = self.f.labels[j-1]
        worker = self.args.worker if label in ("real", "second") else self.args.probe
        if pin(self.f.worker) != pin(worker):
            shutil.copyfile(worker, self.f.worker)
        model = self.f.model_file(label)
        return [*self.folder, *self.reg, "--case", str(i), "--arm", str(j), "--exe", self.f.exe, "--model", model]

    def approval(self, i=1, j=1):
        options = self.target(i, j)
        row = self.invoke("preview", *options)
        offer = row["offer"]
        self.assertEqual((offer["case"], offer["arm"], offer["registration_sha256"]), (i, j, self.reg[1]))
        self.assertEqual(sha(encoded(offer)), row["approval_sha256"])
        question = self.f.plan["cases"][i-1]
        request = offer["review"]["request"]
        self.assertEqual(request["claim"], question["claim"])
        self.assertEqual(request["prompt_sha256"], sha(request["prompt"].encode("ascii")))
        self.assertNotIn(question["basis"], request["prompt"])
        return [*options, *self.signing, "--approve", row["approval_sha256"]]

    def replay_options(self):
        return [*self.reg, "--package", self.f.package, "--package-sha256", pin(self.f.package)]

    def snapshot(self, code=0, *, keep_inputs=False):
        status = self.invoke("status", *self.folder, code=code)
        args = [*self.folder, *self.reg, *self.signing, "--package", self.f.package]
        saved = self.invoke("seal", *args, code=code)
        self.assertEqual(saved, dict(status, package_sha256=pin(self.f.package)))
        data = self.f.package.read_bytes()
        self.assertTrue(inspect("renamed.txt", data))
        self.assertNotIn(self.secret.read_bytes().splitlines()[1], data)
        envelope = json.loads(data)
        self.verify(envelope)
        body = envelope["body"]
        self.assertEqual(encoded(body["registration"]), (self.store / "registration.knclaims").read_bytes())
        registration = body["registration"]["body"]
        self.assertEqual(base64.b64decode(registration["plan_base64"]), encoded(self.f.plan))
        for digest, item in registration["originals"].items():
            if item is not None:
                original = base64.b64decode(item["original_base64"], validate=True)
                self.assertEqual(sha(original), digest)
                self.assertIn(original, self.raw.values())
        count = len(self.f.plan["cases"]) * len(self.f.labels)
        schema = body["registration"]["schema"]
        if schema == "kn.claim_execution_registration.v5":
            schema = registration["trial_schema"]
        repeats = schema == "kn.claim_execution_registration.v4"
        self.assertEqual(len(body["trials"]), count * (2 if repeats else 1))
        for index, row in enumerate(body["trials"]):
            r, slot = divmod(index, count)
            i, j = divmod(slot, len(self.f.labels))
            suffix = f"-r{r+1}" if repeats else ""
            for name, entry in row.items():
                if entry is None:
                    continue
                self.verify(entry)
                self.assertEqual((self.store / f"{i+1}-{j+1}{suffix}.{name}.knclaims").read_bytes(), encoded(entry))
                if name == "returned":
                    self.assertEqual(entry["body"]["admission_sha256"], sha(encoded(row["admission"])))
        self.invoke("seal", *args, code=2)
        self.assertEqual(self.f.package.read_bytes(), data)
        if not keep_inputs:
            shutil.rmtree(self.f.batch)
        self.assertEqual(saved, self.invoke("replay", *self.replay_options(), code=code))
        return saved

    def screen(self, *, grouped=False):
        prior = self.f.development("prior plan", dict(self.f.plan["cases"][0], source_sha256=sha(b"development")))
        if grouped:
            corpus = self.f.corpus(json.loads(prior[1].read_bytes()))
            prior.extend(self.f.corpus_args(corpus))
        split = json.loads(BASE["launch"]([*self.f.register_args(), *prior]))
        self.screening = [*prior, "--split-sha256", split["split_sha256"]]
        return split

    def test_corpus_bound_before_approval(self):
        self.configure()
        split = self.screen(grouped=True)
        self.assertEqual(split["schema"], "kn.claim_cohort_split.v2")
        original = self.screening
        path = original[4]
        raw = path.read_bytes()
        roster = json.loads(raw)
        roster["cases"][0]["independence_group"] = roster["cases"][1]["independence_group"]
        self.screening = [*original[:3], *self.f.corpus_args(roster), *original[-2:]]
        self.register(code=2)
        self.assertFalse(self.store.exists())
        path.write_bytes(raw)
        self.screening = original
        self.register(code=2, extra=["--group-results"])
        self.assertFalse(self.store.exists())
        self.assertEqual(self.register()["split"], split)
        signed = json.loads((self.store / "registration.knclaims").read_bytes())
        self.assertEqual(signed["body"]["split_sha256"], split["split_sha256"])
        args = self.approval()
        without_corpus = original[:3] + original[-2:]
        self.screening = without_corpus
        self.invoke("preview", *self.target(), code=2)
        self.invoke("run", *args, code=2)
        self.invoke("status", *self.folder, code=2)
        self.assertEqual([p.name for p in self.store.iterdir()], ["registration.knclaims"])
        self.screening = original
        self.invoke("run", *args)
        self.assertEqual(self.invoke("status", *self.folder)["split"], split)
        path.write_bytes(encoded(dict(json.loads(raw), cohort_id="another")))
        self.invoke("seal", *self.folder, *self.reg, *self.signing, "--package", self.f.package, code=2)
        self.assertFalse(self.f.package.exists())
        path.write_bytes(raw)
        saved = self.snapshot()
        self.assertEqual(saved["split"], split)
        self.assertTrue(saved["execution_authenticated"])
        summary = self.invoke("replay", *self.replay_options(), "--group-results")
        self.assertEqual(summary["claim_report_sha256"], sha(encoded(saved)))
        self.assertEqual(summary["split"], split)
        self.assertTrue(summary["execution_authenticated"])
        score, = summary["claim_independence_groups"]["scores"]
        self.assertEqual(score["fully_verified"]["numerator"], 1)
        self.assertEqual(score["fully_cpu_verified"]["numerator"], 0)
        self.invoke("replay", *self.replay_options(), "--group-results", "--group-results", code=2)
        self.screening = without_corpus
        self.invoke("replay", *self.replay_options(), "--group-results", code=2)
        self.invoke("replay", *self.replay_options(), code=2)
        path.write_bytes(encoded(dict(json.loads(raw), cohort_id="another")))
        self.screening = [*original[:5], pin(path), *original[-2:]]
        self.invoke("replay", *self.replay_options(), code=2)

    def test_split_binds_approval(self):
        self.configure()
        split = self.screen()
        result = self.register()
        self.assertEqual(result["split"], split)
        envelope = json.loads((self.store / "registration.knclaims").read_bytes())
        self.assertEqual(envelope["schema"], "kn.claim_execution_registration.v5")
        self.assertEqual(envelope["body"]["trial_schema"], "kn.claim_execution_registration.v1")
        self.assertEqual(envelope["body"]["split_sha256"], split["split_sha256"])
        args = self.approval()
        original = self.screening
        for invalid in ([], original[:3], original[3:], [*original, *original[3:]],
                        [*original[:-1], "f"*64]):
            self.screening = invalid
            self.invoke("preview", *self.target(), code=2)
            self.invoke("run", *args, code=2)
            self.assertEqual([p.name for p in self.store.iterdir()], ["registration.knclaims"])
        self.screening = original
        self.invoke("run", *args)
        self.invoke("run", *args, code=2)
        self.screening = []
        self.invoke("status", *self.folder, code=2)
        self.invoke("seal", *self.folder, *self.reg, *self.signing, "--package", self.f.package, code=2)
        self.assertFalse(self.f.package.exists())
        self.screening = original
        saved = self.snapshot()
        self.assertEqual(saved["split"], split)
        self.assertEqual(saved["confirmed_brokers"]["numerator"], 1)
        self.assertTrue(saved["execution_authenticated"])
        self.screening = []
        self.invoke("replay", *self.replay_options(), code=2)
        self.screening = original
        original[1].write_bytes(b"changed")
        self.invoke("replay", *self.replay_options(), code=2)

    def test_split_missing_source(self):
        self.configure()
        case, = self.f.plan["cases"]
        case["reference"] = "unknown"
        self.f.freeze()
        (self.f.records / (case["source_sha256"] + ".source")).unlink()
        # Supply the expected digest ourselves so this reaches registration
        # even though register-split would refuse the overlapping plans.
        prior = self.f.development("prior", dict(case, slot=1, max_lines=0))
        shared = self.f.expected_split([prior[-1]], 1, 1)
        self.screening = [*prior, "--split-sha256", shared["split_sha256"]]
        self.register(code=2)
        self.assertFalse(self.store.exists())
        split = self.screen()
        self.assertEqual(self.register(code=1)["missing_originals"], 1)
        saved = self.snapshot(1)
        self.assertEqual(saved["split"], split)
        self.assertEqual(saved["scores"][0]["unknown"], 1)
        self.assertEqual(saved["scores"][0]["statuses"], dict(source_missing=1))
        original = self.f.package.read_bytes()
        for fault in ("overlap", "different_split", "different_mode", "legacy"):
            package = json.loads(original)
            reg = package["body"]["registration"]
            body = reg["body"]
            options = self.screening
            if fault == "overlap":
                body["split_sha256"] = shared["split_sha256"]
                self.screening = [*prior, "--split-sha256", shared["split_sha256"]]
            elif fault == "different_split":
                body["split_sha256"] = "f"*64
            elif fault == "different_mode":
                body["trial_schema"] = "kn.claim_execution_registration.v2"
            else:
                reg["schema"] = body.pop("trial_schema")
                del body["split_sha256"]
            sign(self.key, reg)
            sign(self.key, package)
            self.f.package.write_bytes(encoded(package))
            self.reg[1] = sha(encoded(reg))
            self.invoke("replay", *self.replay_options(), code=2)
            self.screening = options

    def test_split_measurement_modes(self):
        self.configure(("A", "B"))
        split = self.screen()
        flags = ["--worker-receipt", "probe"] * 2
        for version in (2, 3, 4):
            if version == 3:
                flags.extend(("--cost-first-arm", "1"))
            if version == 4:
                flags.append("--reverse-repeat")
            self.store = self.f.batch / f"store-{version}"
            self.folder = ["--store", self.store]
            result = self.register(extra=flags)
            self.assertEqual(result["split"], split)
            envelope = json.loads((self.store / "registration.knclaims").read_bytes())
            self.assertEqual(envelope["body"]["trial_schema"], f"kn.claim_execution_registration.v{version}")
            options = self.target()
            if version == 4:
                options += ["--round", "1"]
            review = self.invoke("preview", *options)
            self.assertEqual(review["offer"]["schema"], f"kn.claim_execution_offer.v{version}")
            self.assertNotIn("split_sha256", encoded(review).decode())
            self.invoke("run", *options, *self.signing, "--approve", review["approval_sha256"])
            self.f.package = self.f.root / f"snapshot-{version}.knclaims"
            saved = self.snapshot(1, keep_inputs=version < 4)
            self.assertEqual(saved["split"], split)
            self.assertEqual(saved["confirmed_workers"]["numerator"], 1)
            self.assertEqual(saved["confirmed_workers"]["denominator"], 4 if version == 4 else 2)
            self.assertEqual("rounds" in saved, version == 4)
            self.assertEqual("costs" in saved.get("rounds", [saved])[0], version >= 3)

    def test_paired(self):
        self.configure(("A", "B"), (0, 1, 2, 3, 4))
        self.register()
        shutil.rmtree(self.f.records)
        self.f.path.unlink()
        generations = set()
        for j in (1, 2):
            for i, expected in enumerate(("A", "B", "A", "B", "A"), 1):
                args = self.approval(i, j)
                answer = self.f.labels[j-1]
                result = self.invoke("run", *args, code=int(answer != expected))
                receipt = json.loads((self.store / f"{i}-{j}.returned.knclaims").read_bytes())["body"]
                process = receipt["process"]
                self.assertEqual(json.loads(bytes.fromhex(process["stdout_hex"])), result["assessment"]["response"])
                self.assertEqual(result["assessment"]["model_claims_verified"], answer == expected)
                self.assertEqual(receipt["assessment_sha256"], sha(encoded(result["assessment"])))
                times = process["process_times"]
                generations.add((times["pid"], times["created_100ns"]))
        self.assertEqual(len(generations), 10)
        report = self.snapshot()
        self.assertTrue(report["execution_authenticated"])
        self.assertFalse(report["worker_execution_authenticated"] or report["references_authenticated"])
        self.assertEqual(report["paired_correct"], dict(both=0, first_only=2, second_only=2, neither=0, unknown=1))
        self.assertEqual(report["confirmed_brokers"]["numerator"], 10)

    def test_lost_reply(self):
        self.configure()
        self.register()
        args = self.approval()
        cmd = self.command("run", *args)
        self.assertFalse(BASE["launch"]([*PY, "-c", INTERRUPT, *cmd[len(PY):]], (86,)))
        admission = self.store / "1-1.admission.knclaims"
        before = pin(admission)
        self.invoke("run", *args, code=2)
        self.invoke("preview", *self.target(), code=2)
        self.assertEqual(pin(admission), before)
        self.assertFalse((self.store / "1-1.returned.knclaims").exists())
        report = self.snapshot(1)
        trial = report["questions"][0]["attempts"][0]
        self.assertEqual(trial["execution"]["state"], "unknown")
        self.assertIsNone(trial["choice"])
        self.assertFalse(report["execution_authenticated"])
        self.assertEqual(report["scores"][0]["positive_recall"]["value"], 0)

    def test_process_lifetime_and_duplicate(self):
        self.configure()
        self.register()
        args = self.approval()
        cmd = self.command("run", *args)
        kernel = c.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes, kernel.OpenProcess.restype = [w.DWORD, w.BOOL, w.DWORD], w.HANDLE
        kernel.GetProcessTimes.argtypes = [w.HANDLE] + [c.POINTER(c.c_ulonglong)]*4
        kernel.CloseHandle.argtypes = [w.HANDLE]
        with subprocess.Popen([*PY, "-c", OBSERVE, *cmd[len(PY):]], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            timer = threading.Timer(75, child.kill)
            timer.start()
            handle = None
            try:
                self.assertEqual(child.stdout.readline().strip(), b"admitted")
                self.assertTrue((self.store / "1-1.admission.knclaims").is_file())
                self.assertFalse((self.store / "1-1.returned.knclaims").exists())
                self.invoke("run", *args, code=2)
                self.invoke("status", *self.folder, code=2)
                child.stdin.write(b"+")
                child.stdin.flush()
                pid = int(child.stdout.readline())
                handle = kernel.OpenProcess(0x1000, False, pid)
                self.assertTrue(handle)
                self.assertFalse((self.store / "1-1.returned.knclaims").exists())
                with self.assertRaises(PermissionError):
                    (self.store / "active.knclaims").read_bytes()
                for path in (self.f.exe, self.f.worker, args[args.index("--model")+1],
                             self.store / "registration.knclaims", self.store / "1-1.admission.knclaims"):
                    with self.assertRaises(PermissionError):
                        with path.open("ab"):
                            pass
                out, err = child.communicate(b"!", timeout=60)
                self.assertEqual((child.returncode, err), (0, b""))
                observed = [c.c_ulonglong() for _ in range(4)]
                self.assertTrue(kernel.GetProcessTimes(handle, *(c.byref(v) for v in observed)))
                actual = json.loads(out)["execution"]["process"]["process_times"]
                self.assertEqual(actual["pid"], pid)
                self.assertEqual([actual[k+"_100ns"] for k in ("created", "exited", "kernel", "user")],
                                 [str(v.value) for v in observed])
            finally:
                timer.cancel()
                if handle:
                    kernel.CloseHandle(handle)
                if child.poll() is None:
                    child.kill()
        self.invoke("run", *args, code=2)
        self.snapshot()

    def test_scope_and_registration(self):
        self.configure(("A", "B"), (0, 1))
        (self.f.records / (sha(self.raw["event"]) + ".source")).write_bytes(b"changed")
        self.register(code=2)
        self.assertFalse(self.store.exists())
        self.f.register(self.f.labels, [0, 1])
        self.register()
        self.register(code=2)
        old = self.approval()
        before = self.secret.read_bytes()
        generate(self.secret)
        self.invoke("run", *old, code=2)
        self.secret.write_bytes(before)
        self.invoke("run", *self.target(2), *self.signing, *old[-2:], code=2)
        self.invoke("run", *self.target(1, 2), *self.signing, *old[-2:], code=2)
        self.invoke("run", *old, "--approve", old[-1], code=2)
        self.invoke("run", *old[:-1], "0"*64, code=2)
        self.invoke("run", *old[:-2], code=2)
        self.invoke("preview", *old, code=2)
        self.invoke("preview", *[v if v != "--case" else "--ca" for v in self.target()], code=2)
        self.invoke("preview", *[v if v != self.reg[1] else "0"*64 for v in self.target()], code=2)
        for path in (self.f.exe, self.f.worker, self.f.batch / "A.gguf"):
            cloned = path.with_suffix(".backup")
            path.rename(cloned)
            shutil.copyfile(cloned, path)
            self.invoke("run", *old, code=2)
            path.unlink()
            cloned.rename(path)
        self.assertEqual([p.name for p in self.store.iterdir()], ["registration.knclaims"])
        self.invoke("run", *old)
        status = self.invoke("status", *self.folder, code=1)
        self.assertEqual(status["confirmed_brokers"], dict(numerator=1, denominator=4, value=0.25))
        self.assertEqual(status["paired_correct"], dict(first_only=1, both=0, second_only=0, neither=1, unknown=0))
        self.assertEqual(status["questions"][1]["attempts"][1]["execution"]["state"], "not_recorded")
        copied = self.f.root / "other"
        shutil.copytree(self.store, copied)
        self.invoke("status", "--store", copied, code=2)

    def test_deferral_and_unavailable(self):
        self.configure(("X",), (0, 1, 2))
        self.f.plan["cases"][0]["max_lines"] = 0
        self.f.freeze()
        (self.f.records / (sha(self.raw["cycle"]) + ".source")).unlink()
        self.register(code=1)
        self.assertEqual(self.invoke("preview", *self.target(), code=1)["model_calls"], 0)
        self.invoke("preview", *self.target(3), code=2)
        self.assertFalse(list(self.store.glob("*.admission.knclaims")))
        result = self.invoke("run", *self.approval(2), code=1)
        self.assertIsNone(result["assessment"])
        self.assertTrue(result["execution"]["broker_confirmed"])
        report = self.snapshot(1)
        self.assertEqual(report["original_retention"]["numerator"], 2)
        self.assertEqual(report["scores"][0]["known_correct_yield"], dict(numerator=0, denominator=3, value=0))
        self.assertEqual(report["scores"][0]["choices"], {})
        self.assertEqual([r["replay"] for r in report["questions"]], ["deferred", "complete", "source_missing"])

    def test_abstention_and_partial(self):
        self.configure(("A", "C"), (6,))
        self.register()
        for j, status in ((1, "incomplete"), (2, "abstained")):
            result = self.invoke("run", *self.approval(1, j), code=1)
            self.assertEqual(result["assessment"]["outcome"], status)
        report = self.snapshot(1)
        self.assertTrue(report["execution_authenticated"])
        self.assertFalse(report["complete"])
        self.assertEqual(report["scores"][0]["known_correct_yield"]["value"], 1)
        self.assertEqual(report["scores"][0]["verified_correct_yield"]["value"], 0)
        self.assertIsNone(report["scores"][1]["known_answer_accuracy"]["value"])

    def test_launch_error(self):
        # Keep the test's hash and file identity approved, but give Windows
        # a plain text file so it cannot create a broker process.
        self.f.exe.write_bytes(b"fixture without an executable image")
        self.configure()
        self.register()
        args = self.approval()
        result = self.invoke("run", *args, code=1)
        self.assertEqual(result["execution"]["state"], "launch_error")
        self.assertFalse(result["execution"]["broker_confirmed"])
        self.assertIsNone(result["assessment"])
        self.invoke("run", *args, code=2)
        report = self.snapshot(1)
        self.assertEqual(report["confirmed_brokers"]["numerator"], 0)
        self.assertEqual(report["scores"][0]["positive_recall"]["denominator"], 1)

    def test_expired_before_delivery(self):
        self.configure()
        self.register()
        args = self.approval()
        cmd = self.command("run", *args)
        raw = BASE["launch"]([*PY, "-c", EXPIRE, *cmd[len(PY):]], (1,))
        observed = json.loads(raw)["execution"]
        self.assertEqual(observed["state"], "timeout")
        self.assertTrue(observed["broker_confirmed"])
        self.assertFalse(observed["process"]["prompt_delivered"])
        self.assertEqual(observed["process"]["stdout_bytes"], 0)
        self.invoke("run", *args, code=2)
        self.assertEqual(self.snapshot(1)["scores"][0]["choices"], {})

    def test_immediate_stop_waits_for_process_exit(self):
        self.configure()
        self.register()
        args = self.approval()
        cmd = self.command("run", *args)
        immediate = EXPIRE.replace("m.subprocess.Popen.kill = delayed", "")
        raw = BASE["launch"]([*PY, "-c", immediate, *cmd[len(PY):]], (1,))
        observed = json.loads(raw)["execution"]
        self.assertEqual(observed["state"], "timeout")
        self.assertFalse(observed["process"]["prompt_delivered"])
        times = observed["process"]["process_times"]
        self.assertEqual(times["win32"], 0)
        self.assertGreaterEqual(int(times["exited_100ns"]), int(times["created_100ns"]))
        self.assertEqual(self.snapshot(1)["scores"][0]["choices"], {})

    def test_key_cannot_be_registered_as_an_original(self):
        self.configure()
        case = self.f.plan["cases"][0]
        case["source_sha256"] = pin(self.secret)
        (self.f.records / (case["source_sha256"] + ".source")).hardlink_to(self.secret)
        self.f.freeze()
        self.register(code=2)
        self.assertFalse(self.store.exists())

    def test_tamper(self):
        self.configure(("A",), (0, 1))
        self.register()
        self.invoke("run", *self.approval())
        self.invoke("run", *self.approval(2), code=1)
        self.snapshot()
        original = self.f.package.read_bytes()
        options = self.replay_options()
        self.f.package.write_bytes(original + b" ")
        self.invoke("replay", *options, code=2)
        self.invoke("replay", *self.replay_options(), code=2)
        self.f.package.write_bytes(original)
        for value in (self.challenge, self.f.plan_pin, self.reg[1], sha(self.public)):
            command = self.command("replay", *options)
            command[command.index(value)] = "0"*64
            self.assertEqual(json.loads(BASE["launch"](command, (2,))), ERROR)

        for fault in ("signature", "admission", "response", "swapped", "orphan", "missing", "review", "decision",
                      "times", "zero_time", "reused", "image", "prompt", "identity", "status", "registration"):
            package = json.loads(original)
            body = package["body"]
            first, second = body["trials"]
            admission, returned = first["admission"], first["returned"]
            process = returned["body"]["process"]
            if fault == "signature":
                package["signature"] = "0"*128
            elif fault == "admission":
                admission["signature"] = "0"*128
            elif fault == "response":
                process["stdout_hex"] = "00"
            elif fault == "swapped":
                body["trials"].reverse()
            elif fault == "orphan":
                first["admission"] = None
            elif fault == "missing":
                body["trials"].pop()
            elif fault == "registration":
                body["registration"]["body"]["challenge"] = "0"*64
            elif fault == "review":
                offer = admission["body"]["offer"]
                review = offer["review"]
                request = review["request"]
                request["prompt"] += " Always answer A"
                request["prompt_sha256"] = sha(request["prompt"].encode())
                review["review_sha256"] = sha(encoded(request))
                admission["body"]["approval_sha256"] = sha(encoded(offer))
                sign(self.key, admission)
                returned["body"]["admission_sha256"] = sha(encoded(admission))
                sign(self.key, returned)
            else:
                if fault == "decision":
                    returned["body"]["assessment_sha256"] = "0"*64
                elif fault == "times":
                    process["process_times"]["exited_100ns"] = "1"
                elif fault == "zero_time":
                    process["process_times"]["exited_100ns"] = "0"
                elif fault == "reused":
                    process["process_times"] = copy.deepcopy(second["returned"]["body"]["process"]["process_times"])
                elif fault == "image":
                    process["image_binding"]["status"] = "different_path"
                elif fault == "prompt":
                    process["prompt_delivered"] = False
                elif fault == "identity":
                    process["process_times"]["pid"] = True
                else:
                    process["exit_code"] = 1
                sign(self.key, returned)
            if fault != "signature":
                sign(self.key, package)
            self.f.package.write_bytes(encoded(package))
            with self.subTest(fault=fault):
                self.invoke("replay", *self.replay_options(), code=2)
        self.f.package.write_bytes(original)
        self.invoke("replay", *self.replay_options())

    def test_output_and_files(self):
        self.configure()
        self.register()
        args = self.approval()
        for selected in ("stdout", "stderr"):
            with (self.f.batch / "sink").open("wb") as stream:
                stdio = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                stdio[selected] = stream
                proc = subprocess.run(self.command("run", *args), **stdio, timeout=40)
                self.assertEqual((proc.returncode, stream.tell()), (3, 0))
        self.assertFalse(list(self.store.glob("*.admission.knclaims")))
        with subprocess.Popen(self.command("run", *args), stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            child.stdout.close()
            self.assertEqual(child.wait(timeout=115), 3)
            self.assertFalse(child.stderr.read())
        report = self.invoke("status", *self.folder)
        self.assertTrue(report["execution_authenticated"])
        self.invoke("run", *args, code=2)
        receipt = self.store / "1-1.returned.knclaims"
        original = receipt.read_bytes()
        receipt.write_bytes(original[:45])
        self.invoke("status", *self.folder, code=2)
        self.invoke("run", *args, code=2)
        receipt.write_bytes(original)
        self.invoke("seal", *self.folder, *self.reg, *self.signing, "--package", self.store / "bad.knclaims", code=2)
        self.assertFalse((self.store / "bad.knclaims").exists())
        self.snapshot()

    def test_real(self):
        if not self.args.worker:
            self.skipTest("requires a real GGUF and worker")
        self.configure(("real",), (0, 1, 2, 3, 4, 5))
        self.register()
        choices = []
        for i in range(1, 7):
            result = self.invoke("run", *self.approval(i), code=(0, 1))
            self.assertTrue(result["execution"]["broker_confirmed"])
            choices.append(result["assessment"]["response"]["choice"])
        report = self.snapshot()
        self.assertEqual(report["confirmed_brokers"]["numerator"], 6)
        score, = report["scores"]
        correct = sum(choice == truth for choice, truth in zip(choices, "ABAB?A"))
        self.assertEqual(score["verified_correct_yield"]["numerator"], correct)
        self.assertEqual(score["verified_correct_yield"]["denominator"], 5)
        self.assertEqual(pin(self.args.model), BASE["MODEL"])
        print("Signed real choices", "".join(choices), "known matches", correct, "/ 5", score["statuses"], flush=True)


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
    Recorded.args = args
    # The Windows venv redirector has its own PID. Start the owned actors
    # through the base interpreter so the fixture can check the actual PID.
    with tempfile.TemporaryDirectory(prefix="kn-recorded-actors-") as folder, patch.object(sys, "executable", sys._base_executable):
        Recorded.raw = BASE["acquire"](args.exe, Path(folder))
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Recorded)
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
