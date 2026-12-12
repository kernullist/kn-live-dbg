"""Run both model orders on the same signed questions using the local Windows controller."""
import argparse
from fractions import Fraction
import json
from pathlib import Path
import runpy
import shutil
from statistics import median
import subprocess
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
EXEC = runpy.run_path(str(HERE / "test-claim-execution.py"))
PY, pin, sha, encoded, inspect, sign = (EXEC[k] for k in ("PY", "pin", "sha", "encoded", "inspect", "sign"))
launch = EXEC["BASE"]["launch"]


def register(s, first=1, *, code=0, extra=()):
    roles = ["cpu" if name in ("real", "second") else "probe" for name in s.f.labels]
    options = [item for role in roles for item in ("--worker-receipt", role)]
    if first:
        options += ["--cost-first-arm", str(first)]
    result = s.invoke("register", *s.folder, *s.signing, "--plan", s.f.path, "--sources", s.f.records,
                      *options, "--reverse-repeat", *extra, code=code)
    if code == 2:
        s.assertFalse(s.store.exists())
        return
    path = s.store / "registration.knclaims"
    s.reg = ["--registration-sha256", pin(path)]
    s.assertEqual(result["registration_sha256"], s.reg[1])
    s.assertEqual(result["slots"], 4*len(s.f.plan["cases"]))
    s.assertEqual(result["repeat_order"], "reverse_within_question")
    envelope = json.loads(path.read_bytes())
    s.verify(envelope)
    s.assertEqual(envelope["schema"], "kn.claim_execution_registration.v4")
    s.assertEqual(envelope["body"]["worker_receipts"], roles)


def approval(s, i, r, j, position):
    options = [*s.target(i, j), "--round", str(r)]
    answer = s.invoke("preview", *options)
    offer = answer["offer"]
    s.assertEqual(offer["schema"], "kn.claim_execution_offer.v4")
    s.assertEqual((offer["case"], offer["arm"]), (i, j))
    s.assertEqual((offer["order"]["round"], offer["order"]["position"]), (r, position))
    s.assertEqual(offer["registration_sha256"], s.reg[1])
    s.assertEqual(answer["approval_sha256"], sha(encoded(offer)))
    return [*options, *s.signing, "--approve", answer["approval_sha256"]]


def run_all(s, first):
    prefix = s.reg[1]
    generations = set()
    end = 0
    for i in range(1, len(s.f.plan["cases"])+1):
        order = (1, 2, 2, 1) if i % 2 == first % 2 else (2, 1, 1, 2)
        prompts = set()
        for offset, j in enumerate(order):
            r = 1 if offset < 2 else 2
            position = 4*(i-1)+offset+1
            args = approval(s, i, r, j, position)
            trial = s.invoke("run", *args, code=(0, 1))["execution"]
            s.assertEqual(trial["state"], "answered")
            s.assertEqual(trial["order"], dict(position=position, prefix_sha256=prefix, skipped=0, lost=0, round=r))
            base = f"{i}-{j}-r{r}"
            slot = {k: json.loads((s.store / f"{base}.{k}.knclaims").read_bytes()) for k in ("admission", "returned")}
            prefix = sha(encoded([prefix, i, r, j, slot]))
            request = slot["admission"]["body"]["offer"]["review"]["request"]
            prompts.add(sha(request["prompt"].encode("ascii")))
            model = s.f.model_file(s.f.labels[j-1])
            s.assertEqual(request["artifacts"]["model"]["sha256"], pin(model))
            s.assertEqual(trial["worker"]["model_bytes"], model.stat().st_size)
            cost = trial["cost"]
            s.assertEqual(cost["state"], "measured")
            seen = cost["observation"]
            s.assertGreaterEqual(int(seen["begin_ns"]), end)
            end = int(seen["end_ns"])
            generations.add(tuple(seen["controller"]))
            for proc in (trial["worker"]["process"], trial["process"]["process_times"]):
                generations.add((proc["pid"], proc["created_100ns"]))
        s.assertEqual(len(prompts), 1)
        s.assertEqual(len(generations), 12*i)


def rational(value):
    return Fraction(int(value["numerator"]), int(value["denominator"]))


def verify_costs(s, report):
    rounds = report["rounds"]
    s.assertEqual(report["package_sha256"], pin(s.f.package))
    s.assertTrue(all("package_sha256" not in r for r in rounds))
    s.assertEqual([r["round"] for r in rounds], [1, 2])
    overall = report["repeated"]["overall"]
    group = overall["paired_costs"]
    s.assertTrue(inspect("renamed.txt", encoded(group)))
    s.assertEqual(group["both_orders"], dict(numerator=overall["claims"], denominator=overall["claims"], value=1))
    diffs = []
    for x, y in zip(rounds[0]["questions"], rounds[1]["questions"], strict=True):
        a, b = x["attempts"]
        c, d = y["attempts"]
        observation = []
        for t in (a, b, c, d):
            p = t["execution"]
            data = p["cost"]["observation"]
            values = dict(peak_job_bytes=int(data["peak_job_bytes"]), elapsed_ns=int(p["process"]["elapsed_ns"]),
                          window_ns=int(data["end_ns"])-int(data["begin_ns"]))
            for k in ("user_100ns", "kernel_100ns", "read_operations", "write_operations", "other_operations",
                      "read_bytes", "written_bytes", "other_bytes"):
                values[k] = int(data["after"][k]) - int(data["before"][k])
            observation.append(values)
        diffs.append({k: Fraction(sum(v[k] for v in observation[1::2]), 2) -
                         Fraction(sum(v[k] for v in observation[::2]), 2) for k in values})
    s.assertEqual(group["arm2_minus_arm1"].keys(), diffs[0].keys())
    for k, pair in group["arm2_minus_arm1"].items():
        expected = [v[k] for v in diffs]
        s.assertEqual(rational(pair["mean"]), sum(expected)/len(expected))
        s.assertEqual(rational(pair["median"]), median(expected))


class Repeats(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as folder:
            cls.quiet = subprocess.check_output([cls.args.exe, "--io-lifecycle", "100", folder], timeout=20)

    def setUp(self):
        self.s = EXEC["Recorded"]()
        self.addCleanup(self.s.doCleanups)
        self.s.args = self.args
        self.s.raw = {"quiet": self.quiet}
        self.s.setUp()

    def test_two_cpu_models(self):
        if not self.args.second_model:
            self.skipTest("provide two local model files and the worker")
        fixture = runpy.run_path(str(HERE / "test-claim-references.py"))["References"]
        fixture.args = self.args
        fixture.setUpClass()
        r = fixture()
        self.addCleanup(r.doCleanups)
        r.setUp()
        r.mixed(("real", "second"))
        r.freeze()
        s = r.s
        register(s)
        run_all(s, 1)
        signed = s.snapshot()
        verify_costs(s, signed)
        self.assertEqual(signed["replayed_cpu_choices"], dict(numerator=24, denominator=24, value=1))
        self.assertEqual(signed["repeated"]["reference"], "reference")
        self.assertEqual(signed["repeated"]["overall"]["known_claims"]["numerator"], 0)
        for path in r.out.iterdir():
            if path != r.archive:
                path.unlink()
        compared = r.call("adjudicate", *s.common(), *r.flags, *s.replay_options())
        self.assertEqual(compared["schema"], "kn.claim_references_report.v2")
        self.assertEqual(compared["execution"], signed)
        repeated = compared["repeated"]
        self.assertEqual(repeated["reference"], "independent_reference")
        result = repeated["overall"]
        self.assertEqual((result["claims"], result["distinct_sources"]), (6, 3))
        self.assertEqual(result["known_claims"], dict(numerator=6, denominator=6, value=1))
        self.assertEqual(result["paired_costs"], signed["repeated"]["overall"]["paired_costs"])
        self.assertEqual({k: v["claims"] for k, v in repeated["by_family"].items()}, {"io": 3, "wait": 2, "wct": 1})
        for j, arm in enumerate(result["arms"]):
            self.assertEqual(arm["role"], "cpu")
            self.assertTrue(inspect("renamed.txt", encoded(arm)))
            choices = ["".join(row["attempts"][j]["choice"] for row in order["questions"]) for order in signed["rounds"]]
            expected = [x == y == ref for x, y, ref in zip(*choices, "AAABBB", strict=True)]
            same = sum(x == y for x, y in zip(*choices, strict=True))
            full = int(expected[0] and expected[4]) + int(expected[1] and expected[3] and expected[5]) + int(expected[2])
            self.assertEqual(arm["same_choice"]["numerator"], same)
            self.assertEqual(arm["both_correct_known"]["numerator"], sum(expected))
            self.assertEqual(arm["both_verified"]["numerator"], sum(expected))
            self.assertEqual(arm["all_claims_verified_twice"], dict(numerator=full, denominator=3, value=full/3))
            print("CPU arm", j+1, *choices, sum(expected), "/ 6 verified twice,", full, "/ 3 sources")
        print("CPU paired differences", json.dumps(result["paired_costs"]["arm2_minus_arm1"], separators=(",", ":")))

    def test_both_orders_and_abstention(self):
        s = self.s
        s.configure(("A", "C"), (1, 5))
        register(s, 2)
        run_all(s, 2)
        signed = s.snapshot()
        self.assertEqual(signed["schema"], "kn.claim_execution_report.v2")
        self.assertEqual([r["costs"]["plan"]["first_arm"] for r in signed["rounds"]], [2, 1])
        self.assertEqual(signed["replayed_cpu_choices"], dict(numerator=0, denominator=8, value=0))
        overall = signed["repeated"]["overall"]
        self.assertEqual(signed["repeated"]["by_family"], dict(io=overall))
        self.assertEqual((overall["claims"], overall["distinct_sources"]), (2, 1))
        self.assertEqual([a["both_verified"]["numerator"] for a in overall["arms"]], [1, 0])
        for arm in overall["arms"]:
            self.assertEqual(arm["same_choice"], dict(numerator=2, denominator=2, value=1))
            self.assertEqual(arm["all_claims_verified_twice"], dict(numerator=0, denominator=1, value=0))
            self.assertEqual(arm["changed_choice"]["numerator"], 0)
        verify_costs(s, signed)

    def test_invalid_registration_and_selection(self):
        s = self.s
        s.configure(("A",), (1,))
        register(s, code=2)
        s.configure(("A", "B"), (1,))
        register(s, None, code=2)
        register(s, code=2, extra=("--reverse-repeat",))
        for name in ("worker_sha256", "exe_sha256"):
            arm = s.f.plan["arms"][1]
            old = arm[name]
            arm[name] = "d"*64
            s.f.freeze()
            register(s, code=2)
            arm[name] = old
        s.f.freeze()
        register(s)
        s.invoke("preview", *s.target(), code=2)
        for args in (["--round", "3"], ["--round", "1", "--round", "1"]):
            s.invoke("preview", *s.target(), *args, code=2)
        pending = approval(s, 1, 1, 1, 1)
        pending[pending.index("--round")+1] = "2"
        s.invoke("run", *pending, code=2)
        self.assertFalse(list(s.store.glob("*.admission.knclaims")))
        empty = s.snapshot(1)["repeated"]["overall"]
        self.assertEqual(empty["arms"][1]["missing_pair"], 1)
        self.assertIsNone(empty["paired_costs"]["arm2_minus_arm1"]["user_100ns"])

    def test_no_second_round_on_old_registration(self):
        s = self.s
        s.configure(("A", "B"), (1,))
        runpy.run_path(str(HERE / "test-claim-costs.py"))["register"](s, 1)
        s.invoke("preview", *s.target(), "--round", "1", code=2)
        s.invoke("run", *s.approval(), code=(0, 1))
        self.assertNotIn("repeated", s.snapshot(1))

    def test_interruption_and_gap(self):
        s = self.s
        s.configure(("A", "B"), (1,))
        register(s)
        stale = approval(s, 1, 2, 1, 4)
        script = EXEC["INTERRUPT"].replace("response['choice']", "response['response']['choice']")
        cmd = s.command("run", *approval(s, 1, 1, 1, 1))
        self.assertFalse(launch([*PY, "-c", script, *cmd[len(PY):]], (86,)))
        s.invoke("run", *stale, code=2)
        result = s.invoke("run", *approval(s, 1, 2, 2, 3), code=(0, 1))
        order = result["execution"]["order"]
        self.assertEqual((order["lost"], order["skipped"]), (1, 1))
        for j in (1, 2):
            s.invoke("preview", *s.target(1, j), "--round", "1", code=2)
        s.invoke("run", *approval(s, 1, 2, 1, 4), code=(0, 1))
        report = s.snapshot(1)
        self.assertEqual(report["confirmed_workers"], dict(numerator=2, denominator=4, value=0.5))
        self.assertFalse(report["rounds"][0]["complete"])
        self.assertTrue(report["rounds"][1]["complete"])
        overall = report["repeated"]["overall"]
        self.assertEqual(overall["arms"][1]["both_verified"], dict(numerator=0, denominator=1, value=0))
        self.assertEqual(overall["paired_costs"]["both_orders"], dict(numerator=0, denominator=1, value=0))
        self.assertIsNone(overall["paired_costs"]["arm2_minus_arm1"]["read_bytes"])

    def test_signed_reuse_and_cross_round_overlap(self):
        s = self.s
        s.configure(("A", "B"), (1,))
        register(s)
        # Each round has only one observed window, so their internal order
        # alone cannot catch reuse of a controller or a cross-round overlap.
        for r, position in ((1, 1), (2, 4)):
            s.invoke("run", *approval(s, 1, r, 1, position), code=(0, 1))
        previous = s.snapshot(1)
        package = s.f.package
        raw = package.read_bytes()

        def changed(change):
            value = json.loads(raw)
            rows = value["body"]["trials"]
            change(rows)
            sign(s.key, value)
            package.write_bytes(encoded(value))
            s.invoke("replay", *s.replay_options(), code=2)

        def reuse(rows, key):
            returned = rows[2]["returned"]
            returned["body"]["cost"][key] = rows[0]["returned"]["body"]["cost"][key]
            sign(s.key, returned)

        changed(lambda rows: reuse(rows, "controller"))
        changed(lambda rows: reuse(rows, "begin_ns"))
        changed(lambda rows: rows[0].update(returned=None))
        changed(lambda rows: rows.__setitem__(2, rows[0]))
        changed(lambda rows: rows.pop())
        package.write_bytes(raw)
        self.assertEqual(s.invoke("replay", *s.replay_options(), code=1), previous)

    def test_missing_peak_excludes_only_cost_comparison(self):
        s = self.s
        s.configure(("A", "B"), (1,))
        register(s)
        run_all(s, 1)
        old = s.snapshot()
        package = s.f.package
        data = json.loads(package.read_bytes())
        returned = data["body"]["trials"][2]["returned"]
        returned["body"]["cost"].update(peak_win32=5, peak_job_bytes=None)
        sign(s.key, returned)
        sign(s.key, data)
        package.write_bytes(encoded(data))
        partial = s.invoke("replay", *s.replay_options(), code=1)
        self.assertFalse(partial["complete"])
        self.assertTrue(partial["worker_execution_authenticated"])
        result = partial["repeated"]["overall"]
        self.assertEqual(result["arms"], old["repeated"]["overall"]["arms"])
        self.assertEqual(result["paired_costs"]["both_orders"]["numerator"], 0)
        self.assertEqual(result["arms"][1]["both_verified"]["numerator"], 1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "probe", "worker", "model", "second-model"):
        parser.add_argument("--" + name, type=Path, required=name in ("exe", "probe"))
    parser.add_argument("--worker-sha256")
    parser.add_argument("--second-model-sha256")
    args = parser.parse_args()
    if len(set(map(bool, (args.worker, args.worker_sha256, args.model, args.second_model, args.second_model_sha256)))) != 1:
        parser.error("provide --worker, --worker-sha256, --model, --second-model and --second-model-sha256 together")
    for key, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, key, value.resolve(strict=True))
    Repeats.args = args
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Repeats)
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
