"""Counterexamples for the grouped view of validated claim replays."""
import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import claim_groups as groups
from owned_module_benchmark import encoded, sha


def receipt(choice, status="verified", kind="cpu"):
    return dict(arm=1, choice=choice, status=status, execution=dict(worker=dict(kind=kind) if kind else None))


class GroupResults(unittest.TestCase):
    def setUp(self):
        # A source can have several questions. Groups can span sample families and vice versa.
        roster = {k: dict(partition="heldout", task="io", independence_group=g, family=f) for k, g, f in
                  (("a", "Run", "one"), ("b", "Run", "two"), ("c", "run", "one"), ("d", "other", "two"))}
        self.development = ([], {}, ("pin", roster))
        split = dict(claim_corpus_sha256="pin", plan_sha256="plan", evaluation_independence_groups=3,
                     evaluation_sample_families=2)
        questions = [dict(case=i, family="io", source_sha256=k, claim="success", selection=dict(generation=i),
                          reference="unknown" if i == 5 else "supported", policy_verdict="supported",
                          attempts=[receipt("A"), dict(receipt("A", kind="probe"), arm=2)])
                     for i, k in enumerate("aabcd", 1)]
        first = dict(round=1, questions=questions, scores=[dict(artifacts=i) for i in [1, 2]])
        second = copy.deepcopy(first)
        second["round"] = 2
        self.rows = second["questions"]
        self.execution = dict(schema="kn.claim_execution_report.v2", complete=True, execution_authenticated=True,
                              plan_sha256="plan", package_sha256="package", split=split, rounds=[first, second])

    def test_overlapping_axes(self):
        self.rows[2]["attempts"][0] = receipt(None, "missing_result", None)
        self.execution.update(complete=False, execution_authenticated=False)
        self.rows[3]["attempts"][1].update(choice="C", status="abstained")
        original = encoded(self.execution)
        report = groups.summarize(self.execution, self.development)
        self.assertEqual(encoded(self.execution), original)
        self.assertEqual(report["claim_report_sha256"], sha(original))
        view = report["claim_independence_groups"]
        self.assertEqual(view["fully_known"], dict(numerator=2, denominator=3, value=2/3))
        self.assertEqual([g["cases"] for g in view["groups"]], [[1, 2, 3], [4], [5]])
        first, second = view["scores"]
        self.assertEqual(view["groups"][0]["distinct_sources"], 2)
        self.assertEqual(view["groups"][0]["arms"][0]["missing_choice"], 1)
        self.assertEqual(view["groups"][1]["arms"][1]["abstained"], 1)
        for score in (first, second):
            self.assertEqual(score["fully_verified"], dict(numerator=1, denominator=3, value=1/3))
            self.assertEqual(score["fully_verified_known"], dict(numerator=1, denominator=2, value=0.5))
        self.assertEqual(first["fully_cpu_verified"]["numerator"], 1)
        self.assertEqual(second["fully_cpu_verified"]["numerator"], 0)
        families = report["claim_sample_families"]
        self.assertEqual([g["cases"] for g in families["groups"]], [[1, 2, 4], [3, 5]])
        self.assertEqual([s["fully_verified"]["numerator"] for s in families["scores"]], [1, 0])

    def test_independent_truth(self):
        questions = [dict(q, submitted_reference=q["reference"], independent_reference="supported")
                     for q in self.rows]
        questions[0].update(independent_reference="refuted")
        report = dict(execution=self.execution, questions=questions, schema="kn.claim_references_report.v2",
                      archive_sha256="archive", complete=False, submitted_conflicts=1)
        summary = groups.summarize(report, self.development)
        self.assertFalse(summary["complete"])
        self.assertEqual(summary["submitted_conflicts"], 1)
        view = summary["claim_independence_groups"]
        self.assertEqual(view["fully_known"]["numerator"], 3)
        self.assertEqual([g["native_conflicts"] for g in view["groups"]], [1, 0, 0])
        self.assertEqual(view["groups"][0]["arms"][0]["verified"], 2)
        self.assertEqual(view["scores"][0]["fully_verified"]["numerator"], 2)

    def test_order_pairs(self):
        # Index 0 alone is CPU-verified, 0 and 1 are verified, 0 through 2 are correct.
        states = [receipt("B"), receipt("B", kind="probe"), receipt("B", "not_verified"),
                  receipt("A", "not_verified"), receipt("C", "abstained"), receipt(None, "unavailable", None)]
        for i, left in enumerate(states):
            for j, right in enumerate(states):
                with self.subTest(first=i, second=j):
                    value = groups.decision((left, right), "refuted")
                    self.assertEqual(value, dict(answered=max(i, j) <= 3, abstained=4 in (i, j),
                                                 missing_choice=5 in (i, j), correct=max(i, j) <= 2,
                                                 verified=max(i, j) <= 1, cpu_verified=max(i, j) == 0))

    def test_roster_drift(self):
        for mutate in (
            lambda r: r.update(round=1),
            lambda r: r["questions"].pop(),
            lambda r: r["questions"].reverse(),
            lambda r: r["questions"][0].update(source_sha256="b"),
            lambda r: r["questions"][0].update(reference="refuted"),
            lambda r: r["questions"][0]["attempts"].pop(),
            lambda r: r["questions"][0]["attempts"].reverse(),
            lambda r: r["scores"].reverse(),
        ):
            execution = copy.deepcopy(self.execution)
            mutate(execution["rounds"][1])
            with self.assertRaises(ValueError):
                groups.summarize(execution, self.development)


if __name__ == "__main__":
    unittest.main()
