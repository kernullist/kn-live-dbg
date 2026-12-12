"""Exercise WCT reference checks against real mutex participants and portable signed trials."""
import argparse
import copy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import wct_claim_references as references


CLI = HERE / "wct-claim-references.py"
EXECUTION = runpy.run_path(str(HERE / "test-claim-execution.py"))
MEASURE = runpy.run_path(str(HERE / "test-mutex-waits.py"))
PY, sha, pin, inspect = (EXECUTION[k] for k in ("PY", "sha", "pin", "inspect"))
decode, encode, retain, transcript = (MEASURE[k] for k in ("decode", "encoded", "retain", "transcript"))
PRIMARY = "primary_wait_path_to_selected_peer"
RECIPROCAL = "reciprocal_wait_paths_in_overlapping_calls"
REPEATED = "reciprocal_wait_paths_in_consecutive_rounds"
CLAIMS = (PRIMARY, RECIPROCAL, REPEATED)
YES, NO, UNKNOWN = "supported", "refuted", "unknown"


def acquire(exe, folder, scenario, launch=False):
    target = folder / ("study-" + scenario + ".json")
    args = ["capture", "--exe", exe, "--exe-sha256", pin(exe), "--scenario", scenario, "--output", target]
    if launch:
        args.append("--scheduler-witness")
    receipt = json.loads(MEASURE["measure"](*args, expected=int(scenario == "interrupted")))
    raw = target.read_bytes()
    assert sha(raw) == receipt["capture_sha256"]
    return raw


def originals(raw):
    package = json.loads(raw)
    return json.loads(decode(package["wct"])), json.loads(decode(package["journal"]))


def repack(wct, journal):
    raw = encode(wct)
    journal["wct_sha256"] = sha(raw)
    return encode(dict(schema="kn.mutex_wait_capture.v1", wct=retain(raw), journal=retain(encode(journal))))


def labels(row):
    return [row["references"][claim]["actor_reference"] for claim in CLAIMS]


def expected_pairs(cap, journal):
    """Compute the two-reader overlap and adjacency directly from the controlled calls and Windows timings."""
    attempts = []
    for actor in journal["actors"]:
        lines = transcript(actor)
        starts = {r["attempt"]: int(r["qpc"]) for r in lines if r["event"] == "wait_begin"}
        attempts.append([(r["attempt"], starts[r["attempt"]], int(r["qpc"]))
                         for r in lines if r["event"] == "wait_end"])
    paired, repeated = [], []
    for i, row in enumerate(cap["rounds"]):
        calls, times = [], []
        for slot, view in enumerate(row["views"]):
            query = view["receipt"]["query"]
            if not query or not query["ok"] or [n["type"] for n in query["nodes"]] != [8, 3, 8]:
                break
            if [n["status"] for n in query["nodes"]] != [3, 6, 3]:
                break
            a, b = map(int, (view["timing"]["begin"], view["timing"]["end"]))
            times.append((a, b))
            calls.extend(n for n, x, y in attempts[slot] if x + 2 <= a and b + 2 <= y)
        if len(calls) != 2 or row["dispatch"] != "parallel":
            continue
        (a, b), (c, d) = times
        if min(b, d) < max(a, c) + 3:
            continue
        if paired and paired[-1][0] == i and paired[-1][1] == calls:
            ticks = min(a, c) - paired[-1][2]
            if ticks >= 1 + (cap["pause_ms"] * int(cap["qpc_hz"]) + 999) // 1000:
                repeated.append(i+1)
        paired.append((i+1, calls, max(b, d)))
    return [pair[0] for pair in paired], repeated


class References(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.collector = pin(cls.args.exe)
        with tempfile.TemporaryDirectory() as folder:
            cls.data = {name: acquire(cls.args.exe, Path(folder), name, launch=name == "retry")
                        for name in ("one-way", "reciprocal", "abandoned", "interrupted", "retry")}
        if cls.collector != pin(cls.args.exe):
            raise AssertionError("collector changed during acquisition")

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name)
        self.trust = ["--collector-sha256", self.collector]

    def options(self, *studies):
        flags = []
        for i, study in enumerate(studies):
            raw = self.data[study] if isinstance(study, str) else study
            path = self.folder / f"연구 {i}.json"
            path.write_bytes(raw)
            flags.extend(["--capture", path, sha(raw)])
        return flags

    def call(self, *args, code=0):
        def files():
            return {p.name: pin(p) for p in self.folder.iterdir()}

        before = files()
        proc = subprocess.run([*PY, CLI, *args], capture_output=True, input=b"untrusted", timeout=65)
        self.assertEqual(files(), before)
        self.assertEqual((proc.returncode, proc.stderr), (code, b""), (args[0], proc.stderr[-200:], proc.stdout[:160]))
        obj = json.loads(proc.stdout)
        if code == 2:
            self.assertEqual(obj, dict(schema="kn.wct_reference_error.v1", outcome="unavailable"))
        else:
            self.assertTrue(inspect("renamed.txt", proc.stdout))
            for private in (b"witness_id", b"boot_id", b"name_utf16le", b"thread_created", b"process_created", b"base64"):
                self.assertNotIn(private, proc.stdout)
        return obj

    def check(self, *studies, code=0):
        return self.call("check", *self.trust, *self.options(*studies), code=code)

    def test_originals(self):
        result = self.check(*self.data, code=1)
        one, mutual, abandoned, stopped, retry = result["sources"]
        self.assertEqual(labels(one), [YES, NO, NO])
        self.assertEqual(labels(abandoned), [YES, UNKNOWN, UNKNOWN])
        self.assertEqual(labels(stopped), [UNKNOWN]*3)
        self.assertIn("participant_incomplete", stopped["scope_gaps"])
        for name, source in (("reciprocal", mutual), ("retry", retry)):
            raw = self.data[name]
            wct, journal = originals(raw)
            self.assertEqual(source["source_sha256"], journal["wct_sha256"])
            self.assertEqual(source["journal_sha256"], sha(decode(json.loads(raw)["journal"])))
            self.assertEqual(source["actor_transcripts"], [sha(decode(a["stdout"])) for a in journal["actors"]])
            pairs, repeated = expected_pairs(wct, journal)
            self.assertEqual(labels(source), [YES, YES if pairs else UNKNOWN, YES if repeated else UNKNOWN])
            self.assertEqual([r["round"] for r in source["rounds"] if r["reciprocal"]], pairs)
            self.assertEqual([r["round"] for r in source["rounds"] if r["repeated"]], repeated)
            observed = set()
            for row in source["rounds"]:
                for slot, d in enumerate(row["directions"]):
                    if d["state"] != "direct":
                        continue
                    observed.add((slot, d["attempt"]))
                    actor = transcript(journal["actors"][slot])
                    owner = transcript(journal["actors"][1-slot])
                    self.assertEqual([actor[i-1]["event"] for i in d["wait_lines"]], ["wait_begin", "wait_end"])
                    self.assertEqual([owner[i-1]["event"] for i in d["owner_lines"]], ["acquire", "release"])
            self.assertEqual(observed, {(0, 1), (1, 1)} | ({(0, 2)} if name == "retry" else set()))
        self.assertFalse(result["complete"])

    def test_not_the_scenario_or_diagnosis(self):
        wct, journal = originals(self.data["one-way"])
        journal["scenario"] = "reciprocal"
        self.assertEqual(labels(self.check(repack(wct, journal))["sources"][0]), [YES, NO, NO])
        for row in wct["rounds"]:
            for name in row["views"][0]["mutex_names"]:
                name.update(slot=None, comparison="different_name", name_utf16le=None)
        raw = repack(wct, journal)
        original = decode(json.loads(raw)["wct"])
        native = references.cohort.wct.investigate(original, sha(original), 16, "kn.wait_process_claim_policy.v1", None)
        self.assertEqual(next(h["verdict"] for h in native["hypotheses"] if h["claim"] == PRIMARY), YES)
        result = self.check(raw, code=1)["sources"][0]
        self.assertEqual(labels(result), [UNKNOWN, NO, NO])
        self.assertIn("object_unconfirmed", {r["directions"][0]["state"] for r in result["rounds"]})

    def test_incomplete_and_conflicted_evidence(self):
        for slot in (0, 1):
            cap, journal = originals(self.data["one-way"])
            journal["objects"][slot]["native_name"]["utf16le"] = "unrelated local mutex".encode("utf-16-le").hex()
            result = self.check(repack(cap, journal), code=1)["sources"][0]
            self.assertEqual(result["scope_gaps"], ["retained_name_mismatch"])
            self.assertEqual(labels(result), [UNKNOWN]*3)
        wct, j = originals(self.data["one-way"])
        wct["rounds"][3]["views"][1]["timing"]["begin"] = None
        self.assertEqual(labels(self.check(repack(wct, j), code=1)["sources"][0]), [YES, UNKNOWN, UNKNOWN])
        for key in ("boot_id", "qpc_hz"):
            cap, journal = originals(self.data["one-way"])
            cap[key] = None
            result = self.check(repack(cap, journal), code=1)["sources"][0]
            self.assertEqual(labels(result), [UNKNOWN]*3)
        cap, journal = originals(self.data["reciprocal"])
        entry = journal["actors"][1]
        lines = transcript(entry)
        lines[0]["same_objects"][0] = False
        entry["stdout"] = retain(b"".join(map(encode, lines)))
        self.assertEqual(labels(self.check(repack(cap, journal), code=1)["sources"][0]), [UNKNOWN]*3)
        wct, journal = originals(self.data["one-way"])
        journal["actors"][0] = originals(self.data["reciprocal"])[1]["actors"][0]
        self.check(repack(wct, journal), code=2)

    def test_trust_and_bounds(self):
        raw = self.data["one-way"]
        self.check(raw, raw, code=2)
        self.check(raw, repack(*originals(raw)), code=2)
        self.check(raw + b"\n" + b"x", code=2)
        self.check(b" "*((1 << 20)+1), code=2)
        args = self.options(raw)
        self.call("check", *self.trust, *args[:-1], "0"*64, code=2)
        self.call("check", self.trust[0], "e"*64, *args, code=2)
        self.call("check", *self.trust, *self.trust, *args, code=2)
        self.call("check", *self.trust, *(args * 65), code=2)
        self.call("check", *self.trust, *args, "--out", args[1], code=2)
        with tempfile.TemporaryFile() as output:
            proc = subprocess.run([*PY, CLI, "check", *self.trust, *args], stdout=output, stderr=subprocess.PIPE, timeout=35)
            self.assertEqual((proc.returncode, proc.stderr, output.tell()), (3, b"", 0))

    def test_attempt_and_overlap_boundaries(self):
        cap, journal = originals(self.data["retry"])
        actors = [references.mutex.read_actor(r, i, launched=True) for i, r in enumerate(journal["actors"])]
        primary = transcript(journal["actors"][0])
        end = next(int(r["qpc"]) for r in primary if r["event"] == "wait_end")
        active = [row for row in cap["rounds"] if all(v["mutex_names"] for v in row["views"])]
        earlier = [r for r in active if int(r["end_qpc"]) < end]
        later = [r for r in active if int(r["begin_qpc"]) > end]
        for sample, expected in (([earlier[0], earlier[-1]], True), ([earlier[0], later[-1]], False)):
            selected = copy.deepcopy(sample)
            for row in selected:
                tick = int(row["begin_qpc"]) + 2
                row["dispatch"] = "parallel"
                for v in row["views"]:
                    v["timing"].update(begin=str(tick), end=str(tick + 3))
            pair = dict(cap, rounds=selected)
            first, second = references.rounds(pair, journal, actors)
            self.assertTrue(first["reciprocal"] and second["reciprocal"])
            self.assertEqual(second["repeated"], expected)
            selected[1]["views"][0]["timing"]["end"] = str(tick + 2)
            last = references.rounds(pair, journal, actors)[1]
            self.assertFalse(last["reciprocal"] or last["repeated"])

    def signed(self, cases, studies, *, arms=("A",), run=True, seal=0, code=1, missing=None):
        s = EXECUTION["Recorded"]()
        self.addCleanup(s.doCleanups)
        s.args, s.raw = self.args, {}
        s.setUp()
        s.configure(arms, ())
        for name, claim, label, budget in cases:
            source = decode(json.loads(self.data[name])["wct"])
            digest = sha(source)
            if name != missing:
                s.raw[digest] = source
                (s.f.records / (digest + ".source")).write_bytes(source)
            s.f.plan["cases"].append(dict(family="wct", source_sha256=digest, claim=claim, reference=label,
                                          basis="Controlled fixture.", max_views=budget, mutex_slot=None,
                                          policy="kn.wait_process_claim_policy.v1"))
        s.f.freeze()
        s.register(code=int(missing is not None))
        if run:
            for j in range(1, len(arms)+1):
                for i in range(1, len(cases)+1):
                    s.invoke("run", *s.approval(i, j), code=(0, 1))
        signed = s.snapshot(seal)
        self.package = s.f.package
        self.signed_args = ["adjudicate", *self.trust, *s.common(), *s.replay_options()]
        self.joined = [*self.signed_args, *self.options(*studies)]
        result = self.call(*self.joined, code=code)
        self.assertEqual(result["execution"], signed)
        self.assertEqual(self.call(*self.joined, code=code), result)
        return result

    def test_signed_pair(self):
        cases = [("one-way", claim, label, 16) for claim, label in zip(CLAIMS, (NO, YES, UNKNOWN))]
        result = self.signed(cases, ["one-way"], arms=("A", "B"))
        self.assertEqual(result["submitted_conflicts"], 2)
        self.assertEqual(result["native_conflicts"], 0)
        self.assertEqual([r["actor_reference"] for r in result["questions"]], [YES, NO, NO])
        self.assertEqual([r["native_conflict"] for r in result["questions"]], [False, None, None])
        self.assertEqual(result["paired_actor_correct"], dict(both=0, first_only=1, second_only=2, neither=0, unknown=0))
        first, second = result["actor_scores"]
        self.assertEqual([s["known_correct_yield"]["numerator"] for s in (first, second)], [1, 2])
        self.assertEqual([s["verified_over_registered"]["numerator"] for s in (first, second)], [1, 0])
        for i, key in enumerate(self.joined):
            if isinstance(key, str) and (key.endswith("-sha256") or key == "--challenge"):
                altered = self.joined.copy()
                altered[i+1] = "0"*64
                self.call(*altered, code=2)
        self.call(*self.signed_args, *self.options("abandoned"), code=2)
        package = json.loads(self.package.read_bytes())
        package["body"]["trials"][0]["returned"] = None
        self.package.write_bytes(EXECUTION["encoded"](package))
        self.call(*self.signed_args[:-1], pin(self.package), *self.options("one-way"), code=2)

    def test_missing_and_partial(self):
        cases = [(name, PRIMARY, UNKNOWN, 0 if name == "one-way" else 16)
                 for name in ("one-way", "reciprocal", "interrupted", "abandoned")]
        result = self.signed(cases, ["one-way", "interrupted", "abandoned"], run=False, seal=1, missing="abandoned")
        self.assertEqual([r["actor_reference"] for r in result["questions"]], [YES, UNKNOWN, UNKNOWN, UNKNOWN])
        self.assertEqual([r["reason"] for r in result["questions"][1:]], ["capture_missing", "scope_gap", "source_missing"])
        self.assertEqual(result["matched_wct_sources"], dict(numerator=2, denominator=4, value=0.5))
        self.assertEqual(result["adjudicated_claims"], dict(numerator=1, denominator=4, value=0.25))
        score, = result["actor_scores"]
        self.assertEqual(score["verified_over_registered"], dict(numerator=0, denominator=4, value=0))
        self.assertIsNone(score["known_answer_accuracy"]["value"])

    def test_verified(self):
        result = self.signed([("one-way", PRIMARY, UNKNOWN, 16)], ["one-way"], code=0)
        self.assertTrue(result["complete"])
        self.assertEqual(result["questions"][0]["matches_actor"], [True])
        self.assertEqual(result["execution"]["scores"][0]["unknown"], 1)

    def test_real(self):
        if not self.args.worker:
            self.skipTest("provide the optional local inference files")
        names = ["one-way", "reciprocal", "retry", "abandoned"]
        cases = [(name, PRIMARY, UNKNOWN, 16) for name in names]
        cases.extend([("one-way", claim, UNKNOWN, 16) for claim in (RECIPROCAL, REPEATED)])
        result = self.signed(cases, names, arms=("real",))
        execution = result["execution"]
        self.assertEqual(execution["scores"][0]["unknown"], 6)
        self.assertEqual(execution["confirmed_brokers"]["numerator"], 6)
        attempts = [q["attempts"][0] for q in execution["questions"]]
        choices = "".join(t["choice"] for t in attempts)
        matches = [a == b for a, b in zip(choices, "AAAABB", strict=True)]
        verified = sum(match and t["status"] == "verified" for match, t in zip(matches, attempts))
        score, = result["actor_scores"]
        self.assertEqual(score["known_correct_yield"]["numerator"], sum(matches))
        self.assertEqual(score["verified_correct_yield"]["numerator"], verified)
        print("Actor references", choices, sum(matches), "/ 6, verified", verified, score["statuses"], flush=True)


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
