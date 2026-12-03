"""Check pre-registered build comparisons, including loss of an owned Windows supervisor."""
import argparse
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import saved_etl_builds as builds
import saved_etl_campaign as campaign
import saved_etl_comparison as pair


HERE = Path(__file__).resolve().parent
FIXTURE = runpy.run_path(str(HERE / "test-saved-etl-comparison.py"))
EVAL = FIXTURE["EVALUATOR"]
SOURCE_PIN = FIXTURE["PIN"]
PINS = {role: pair.sha(role.encode()) for role in ("baseline", "candidate", "tracerpt")}


def cli(tool, *args, **streams):
    return subprocess.run([sys.executable, "-B", str(HERE / tool), *map(str, args)],
                          **{"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, **streams}, timeout=300)


def fixture_plan(directory, sources, *, pins=PINS, pairs=2, disk=False, timeout=3000, study=None):
    receipt = campaign.create(directory, sources, pins["candidate"], pins["tracerpt"], timeout, disk,
                              study=study, baseline_pin=pins["baseline"], pairs=pairs)
    plan = json.loads((directory / campaign.PLAN_FILE).read_bytes())
    assert receipt["plan_sha256"] == pair.sha(pair.encoded(plan))
    assert receipt["planned_pairs"] == pairs * len(sources)
    return plan, receipt["plan_sha256"]


def package(directory, plan, pin, slot, *, pairs=2, edit=None, acknowledge=True):
    admission = campaign.reserve(directory, plan, pin, slot)
    reg = admission["registration"]
    start = int(admission["tick_ns"])
    manifest = FIXTURE["build_manifest"](pairs)
    manifest.update(schema=builds.REGISTERED, registration=copy.deepcopy(reg))
    for item in manifest["attempts"]:
        row = item["reader"]
        for field in ("started_ns", "ended_ns"):
            row[field] = str(start + int(row[field]))
    end_tick = int(manifest["attempts"][-1]["reader"]["ended_ns"]) + 1
    if edit is not None:
        edit(manifest)
    path = campaign.package_path(directory, reg["ticket"])
    archive_pin = pair.write_package(path, manifest, io.BytesIO(FIXTURE["SOURCE"]), build_comparison=True)
    if acknowledge:
        end = dict(schema=campaign.OUTCOME, admission_sha256=pair.sha(pair.encoded(admission)), tick_ns=str(end_tick),
                   outcome="published", package_sha256=archive_pin, error=None)
        pair.publish_new(campaign.receipt_path(directory, reg["ticket"], "ended"), lambda f: f.write(pair.encoded(end)))
    return path


def snapshot(directory, pin, name="observed.knruns"):
    path = directory / name
    receipt = campaign.freeze(directory, pin, path)
    return path, receipt["snapshot_sha256"]


def replay(path, sp, pin, **options):
    return campaign.evaluate(path, sp, pin, EVAL["decode_document"], EVAL["ratio"], **options)


class RegisteredBuildTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name).resolve()
        self.directory = self.folder / "campaign"

    def test_admission_options_and_unissued_plan_pins(self):
        for base, count in ((None, 1), (PINS["candidate"], 2), (PINS["tracerpt"], 2), ("bad", 2),
                            (PINS["baseline"], False), (PINS["baseline"], 0), (PINS["baseline"], 9)):
            with self.subTest(base=base, count=count), self.assertRaises(ValueError):
                campaign.create(self.directory, [SOURCE_PIN], PINS["candidate"], PINS["tracerpt"], 3000, False,
                                baseline_pin=base, pairs=count)
            self.assertFalse(self.directory.exists())
        receipt = campaign.create(self.directory, [SOURCE_PIN]*32, PINS["candidate"], PINS["tracerpt"], 1, True,
                                  baseline_pin=PINS["baseline"], pairs=8)
        self.assertEqual(receipt["planned_pairs"], 256)
        pin = receipt["plan_sha256"]
        plan = json.loads((self.directory / campaign.PLAN_FILE).read_bytes())
        self.assertEqual(plan["reader_order"], ["baseline", "candidate", "candidate", "baseline"]*4 + ["tracerpt"])
        plan["reader_order"][0:2] = ["candidate", "baseline"]
        with self.assertRaises(ValueError):
            campaign.validate_plan(plan, pair.sha(pair.encoded(plan)))
        path, sp = snapshot(self.directory, pin)
        report = replay(path, sp, pin, build_pins=[PINS["baseline"], PINS["candidate"]])
        self.assertEqual(report["pair_status_counts"]["no_verified_package"], 256)
        self.assertEqual(report["measured_per_planned"]["elapsed"], EVAL["ratio"](0, 256))
        self.assertEqual(report["verified_packages_per_published"], EVAL["ratio"](0, 0))
        for bad in ([PINS["candidate"], PINS["baseline"]], [PINS["baseline"], "x"]):
            with self.assertRaises(ValueError):
                replay(path, sp, pin, build_pins=bad)
        if os.name == "nt":
            with self.assertRaises(ValueError):
                campaign.run_slot(self.directory, pin, 1, "source.etl", "candidate.exe")
            self.assertEqual(snapshot(self.directory, pin, "unchanged.knruns")[1], sp)
        legacy = self.folder / "legacy"
        old = campaign.create(legacy, [SOURCE_PIN], SOURCE_PIN, SOURCE_PIN, 3000, False)["plan_sha256"]
        snap, frozen = snapshot(legacy, old)
        with self.assertRaises(ValueError):
            replay(snap, frozen, old, build_pins=[PINS["baseline"], PINS["candidate"]])

    def test_missing_partial_and_recovered_evidence(self):
        root = self.directory
        plan, pin = fixture_plan(root, [SOURCE_PIN]*6)
        package(root, plan, pin, 1)
        def partial(m):
            m["attempts"][0]["reader"].update(state="timed_out", exit_code=None)
            m["attempts"][2]["process_times"].update(win32=5, created_100ns=None, exited_100ns=None, user_100ns=None, kernel_100ns=None)
        package(root, plan, pin, 2, edit=partial)
        failed = package(root, plan, pin, 3, edit=lambda m: m.update(summary=None))
        package(root, plan, pin, 4, acknowledge=False)
        campaign.reserve(root, plan, pin, 5)
        path, sp = snapshot(root, pin)
        original = replay(path, sp, pin)
        self.assertEqual([r["acquisition"] for r in original["attempts"]], ["published"]*3 + ["unresolved"]*2 + ["unadmitted"])
        self.assertEqual(original["pair_status_counts"], dict(compared=3, reader_results_unqualified=1,
                                                              windows_reader_unavailable=2, no_verified_package=6))
        self.assertEqual(original["measured_per_planned"]["elapsed"], EVAL["ratio"](3, 12))
        self.assertEqual(original["measured_per_planned"]["user_cpu"], EVAL["ratio"](2, 12))
        self.assertNotIn("changes", original)
        raw = failed.read_bytes()
        failed.unlink()
        missing = replay(path, sp, pin)
        self.assertEqual(missing["compared_pairs_per_planned"], original["compared_pairs_per_planned"])
        self.assertEqual(missing["evidence_counts"]["missing"], 1)
        failed.write_bytes(raw[:-1] + bytes((raw[-1] ^ 1,)))
        self.assertEqual(replay(path, sp, pin)["evidence_counts"]["pin_mismatch"], 1)
        failed.write_bytes(raw)
        self.assertEqual(replay(path, sp, pin), original)
        for slot in (1, 4, 5):
            with self.assertRaises(FileExistsError):
                campaign.reserve(root, plan, pin, slot)

    def test_only_the_registered_work_matches(self):
        def standalone(manifest):
            manifest["schema"] = builds.SCHEMA
            del manifest["registration"]
        cases = [
            ("source", {"sources": ["a"*64]}, {}),
            ("timeout", {"timeout": 1}, {}), ("families", {"disk": True}, {}),
            ("repetitions", {}, {"pairs": 3}), ("standalone", {}, {"edit": standalone}),
            ("optional-oracle-pin", {}, {"edit": lambda m: m["tools"]["tracerpt"].update(expected_sha256=None)}),
            ("start", {}, {"edit": lambda m: m["attempts"][0]["reader"].update(started_ns="1")}),
            ("end", {}, {"edit": lambda m: m["attempts"][-1]["reader"].update(ended_ns=str(2**63))}),
        ]
        for role in PINS:
            cases.append((role, {"pins": {**PINS, role: "a"*64}}, {}))
        for key, value in (("plan_sha256", "b"*64), ("slot", 2), ("ticket", "b"*32), ("admission_id", "b"*32)):
            cases.append((key, {}, {"edit": lambda m, k=key, v=value: m["registration"].update({k: v})}))
        for name, options, changes in cases:
            with self.subTest(name=name):
                root = self.folder / name
                plan, pin = fixture_plan(root, **{"sources": [SOURCE_PIN], **options})
                package(root, plan, pin, 1, **changes)
                path, sp = snapshot(root, pin)
                report = replay(path, sp, pin)
                expected = "invalid_package" if name == "optional-oracle-pin" else "binding_mismatch"
                self.assertEqual(report["attempts"][0]["evidence"], expected)
                self.assertEqual(report["compared_pairs_per_planned"], EVAL["ratio"](0, 2))

    def test_copied_package_and_broken_receipt_do_not_remove_slots(self):
        root = self.directory
        plan, pin = fixture_plan(root, [SOURCE_PIN]*3)
        first = package(root, plan, pin, 1)
        second = package(root, plan, pin, 2)
        second.write_bytes(first.read_bytes())
        receipt = campaign.receipt_path(root, plan["tickets"][1], "ended")
        end = json.loads(receipt.read_bytes())
        end["package_sha256"] = pair.sha(first.read_bytes())
        receipt.write_bytes(pair.encoded(end))
        campaign.reserve(root, plan, pin, 3)
        campaign.receipt_path(root, plan["tickets"][2], "ended").write_bytes(b"unfinished receipt")
        path, sp = snapshot(root, pin)
        report = replay(path, sp, pin)
        self.assertEqual([r["evidence"] for r in report["attempts"]], ["verified", "binding_mismatch", "unusable_receipts"])
        self.assertIsNotNone(report["attempts"][2]["admitted"])
        self.assertEqual(report["compared_pairs_per_planned"], EVAL["ratio"](2, 6))

    def test_cli_checks_role_pins_and_protects_the_baseline_input(self):
        root = self.directory
        plan, pin = fixture_plan(root, [SOURCE_PIN]*2)
        archive = package(root, plan, pin, 1)
        path, sp = snapshot(root, pin)
        pins = [PINS["baseline"], PINS["candidate"]]
        isolated = success("evaluate-corpus.py", "--saved-etl-comparison", archive, "--sha256", file_pin(archive),
                           "--build-sha256", *pins)
        self.assertFalse(isolated["campaign_plan_checked"])
        self.assertEqual(isolated["registration"]["plan_sha256"], pin)
        args = ["--etl-reader-campaign", path, "--sha256", sp, "--plan-sha256", pin, "--build-sha256"]
        wrong = cli("evaluate-corpus.py", *args, *reversed(pins))
        self.assertEqual((wrong.returncode, wrong.stdout), (2, b""))
        self.assertTrue(success("evaluate-corpus.py", *args, *pins)["campaign_plan_checked"])
        base = self.folder / "baseline.exe"
        base.write_bytes(b"protected input")
        alias = self.folder / "sink"
        os.link(base, alias)
        run = ["run", "--directory", root, "--plan-sha256", pin, "--slot", 2, "--etl", "test.etl", "--exe", "test.exe",
               "--baseline-exe", base]
        for channel, extra in (("stdout", []), ("stderr", ["--bad"])):
            with alias.open("ab", buffering=0) as sink:
                self.assertEqual(cli("saved_etl_campaign.py", *run, *extra, **{channel: sink}).returncode, 2)
            self.assertEqual(base.read_bytes(), b"protected input")
            self.assertEqual(snapshot(root, pin, channel + ".knruns")[1], sp)

    def test_study_repeats_and_unselected_partitions(self):
        cases = [dict(id=k, artifact_sha256=source, family=k, independence_group=k, partition=partition,
                      layer="independent_comparison", task="saved_etl_descriptor_counts", unit="case",
                      holes_sha256=campaign.EMPTY_HOLES, truth="unknown", truth_ref_sha256=None)
                 for k, source, partition in (("control", SOURCE_PIN, "development"), ("other", "a"*64, "heldout"))]
        corpus = dict(schema="kn.benchmark_corpus.v1", corpus_id="test", cohort_id="series", cases=cases,
                      environment=dict(target_id="reader", snapshot_id="local", os_build=None, architecture="unknown",
                                       hvci=None, vbs=None, verifier=None))
        roster = self.folder / "study.json"
        raw = pair.encoded(corpus)
        roster.write_bytes(raw)
        study_pin = pair.sha(raw)
        for selection in (["control", "control", "other"], ["control"]):
            root = self.folder / str(len(selection))
            binding, sources = campaign.load_study(roster, study_pin, selection)
            plan, pin = fixture_plan(root, sources, study=binding)
            package(root, plan, pin, 1)
            path, sp = snapshot(root, pin)
            report = replay(path, sp, pin, study_pin=study_pin, build_pins=[PINS["baseline"], PINS["candidate"]])
            dev, held = (report["partitions"][k] for k in ("development", "heldout"))
            self.assertNotIn("compared_pairs_per_planned", report)
            self.assertEqual(dev["compared_pairs_per_planned"], EVAL["ratio"](2, selection.count("control")*2))
            self.assertEqual(dev["fully_compared_groups_per_planned"], EVAL["ratio"](int(len(selection) == 1), 1))
            self.assertEqual(held["measured_per_planned"]["elapsed"], EVAL["ratio"](0, selection.count("other")*2))
            self.assertEqual(held["unselected_eligible_case_ids"], [] if "other" in selection else ["other"])
            self.assertEqual(held["selected_independence_groups"], selection.count("other"))
            with self.assertRaises(ValueError):
                replay(path, sp, pin, study_pin="f"*64)


def paused_supervisor(stage, marker, root, pin, slot, etl, exe, baseline):
    # Stop at a known boundary after a real call returns. No reader is alive at either boundary.
    tool = campaign.capture_tool()
    acquire = tool["acquire"]
    def wait_here(observation):
        pair.publish_new(marker, lambda f: f.write(pair.encoded(observation)))
        sys.stdin.buffer.read(1)
        raise RuntimeError("supervisor barrier released without termination")

    if stage == "reader":
        original = acquire.__globals__["run_reader"]
        def after_reader(*args, **kwargs):
            row = original(*args, **kwargs)
            wait_here(dict(image=str(args[0]), state=row["state"], binding=row["image_binding"],
                           exit_code=row["exit_code"], times=row["process_times"]))
        barrier = patch.dict(acquire.__globals__, run_reader=after_reader)
    else:
        def after_archive(args, registration):
            receipt = acquire(args, registration)
            wait_here(dict(registration=registration, archive=receipt["package_sha256"]))
        barrier = patch.dict(tool, acquire=after_archive)
    with barrier:
        campaign.run_slot(root, pin, slot, etl, exe, baseline)


def interrupt_slot(root, plan, pin, slot, stage, etl, exe, baseline):
    marker = root.parent / (stage + ".knruns")
    args = [sys.executable, "-B", __file__, "_pause", stage, marker, root, pin, str(slot), etl, exe, baseline]
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            deadline = time.monotonic() + 120
            while not marker.is_file():
                if child.poll() is not None:
                    raise AssertionError(child.stderr.read())
                if time.monotonic() >= deadline:
                    raise TimeoutError("owned supervisor did not reach its barrier")
                time.sleep(.025)
            observed = json.loads(marker.read_bytes())
            ticket = plan["tickets"][slot-1]
            archive = campaign.package_path(root, ticket)
            admitted = json.loads(campaign.receipt_path(root, ticket, "admitted").read_bytes())
            assert admitted["registration"]["plan_sha256"] == pin
            if stage == "reader":
                assert Path(observed["image"]).samefile(baseline) and observed["state"] == "exited"
                assert observed["exit_code"] in (0, 1) and observed["binding"]["status"] == "matched"
                assert observed["times"]["win32"] == 0 and int(observed["times"]["exited_100ns"]) > 0
                assert not archive.exists()
            else:
                assert observed["registration"] == admitted["registration"] and file_pin(archive) == observed["archive"]
            _, during = snapshot(root, pin, stage + "-during.knruns")
            assert not campaign.receipt_path(root, ticket, "ended").exists()
            assert child.poll() is None
            child.kill()
            assert child.wait(timeout=30) != 0
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=30)
    frozen, after = snapshot(root, pin, stage + "-after.knruns")
    assert during == after
    row = replay(frozen, after, pin)["attempts"][slot-1]
    assert (row["acquisition"], row["evidence"], row["comparison"]) == ("unresolved", "no_publication_receipt", None)


def file_pin(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def success(tool, *args):
    proc = cli(tool, *args)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def live(output, baseline, exe, control, other, partial):
    """Retain two complete traces, one coverage control and seven interrupted, failed or unused slots."""
    baseline, exe, control, other, partial = (p.resolve(strict=True) for p in (baseline, exe, control, other, partial))
    system = Path(os.environ["SystemRoot"]) / "System32" / "tracerpt.exe"
    base_pin, exe_pin, oracle = map(file_pin, (baseline, exe, system))
    first_pin, other_pin, partial_pin = map(file_pin, (control, other, partial))
    assert len({first_pin, other_pin, partial_pin}) == 3
    output.mkdir()
    root = output / "series"
    sources = [first_pin, other_pin, partial_pin, *([first_pin]*7)]
    opts = ["--exe-sha256", exe_pin, "--baseline-sha256", base_pin, "--tracerpt-sha256", oracle, "--build-pairs", "2"]
    receipt = success("saved_etl_campaign.py", "create", "--directory", root, *opts,
                      *(arg for src in sources for arg in ("--source-sha256", src)))
    pin = receipt["plan_sha256"]
    plan = json.loads((root / campaign.PLAN_FILE).read_bytes())
    assert receipt["planned_pairs"] == 20 and sources == plan["sources"]
    assert plan["tools"] == dict(baseline=base_pin, candidate=exe_pin, tracerpt=oracle)
    def run(slot, trace, base=baseline, candidate=exe):
        return cli("saved_etl_campaign.py", "run", "--directory", root, "--plan-sha256", pin, "--slot", slot,
                   "--etl", trace, "--exe", candidate, "--baseline-exe", base)
    for slot, src in enumerate((control, other, partial), 1):
        result = run(slot, src)
        assert result.returncode == 0 and json.loads(result.stdout)["result"]["outcome"] == "published", result.stderr
    wrong = output / "pin-control.exe"
    wrong.write_bytes(b"registered build admission mismatch control")
    for slot, role, src, base, candidate, expected, actual in (
        (4, "baseline", control, wrong, exe, base_pin, file_pin(wrong)),
        (5, "candidate", control, baseline, wrong, exe_pin, file_pin(wrong)),
        (6, "etl", other, baseline, exe, first_pin, other_pin),
    ):
        result = run(slot, src, base, candidate)
        assert result.returncode == 1, result.stderr
        end = json.loads(result.stdout)["result"]
        assert end["outcome"] == "pin_mismatch" and end["error"] == dict(
            domain="admission", code=None, role=role, expected_sha256=expected, observed_sha256=actual)
    missing = run(7, output / "absent.etl")
    assert missing.returncode == 1 and json.loads(missing.stdout)["result"]["error"] == dict(domain="win32", code=2, role=None)
    for slot, stage in ((8, "reader"), (9, "sealed")):
        interrupt_slot(root, plan, pin, slot, stage, control, exe, baseline)
    snap = root / "final.knruns"
    frozen = success("saved_etl_campaign.py", "snapshot", "--directory", root, "--plan-sha256", pin, "--out", snap)
    sp = frozen["snapshot_sha256"]
    for slot in (1, 4, 8, 9):
        duplicate = run(slot, control)
        assert duplicate.returncode == 2 and not duplicate.stdout
    assert snapshot(root, pin, "after-retries.knruns")[1] == sp
    flags = ["--sha256", sp, "--plan-sha256", pin, "--build-sha256", base_pin, exe_pin]
    report = success("evaluate-corpus.py", "--etl-reader-campaign", snap, *flags)
    assert [r["acquisition"] for r in report["attempts"]] == (
        ["published"]*3 + ["pin_mismatch"]*3 + ["os_error", "unresolved", "unresolved", "unadmitted"])
    assert report["schema"] == campaign.BUILD_EVALUATION and report["distinct_source_hashes"] == 3
    assert report["compared_pairs_per_planned"] == EVAL["ratio"](4, 20)
    assert report["pair_status_counts"]["no_verified_package"] == 14
    assert [r["comparison"]["compared_pairs"] for r in report["attempts"][:3]] == [2, 2, 0]
    portable = output / "portable"
    portable.mkdir()
    copied = portable / "observed.knruns"
    shutil.copyfile(snap, copied)
    for ticket in plan["tickets"][:3]:
        src = campaign.package_path(root, ticket)
        shutil.copyfile(src, portable / src.name)
    assert success("evaluate-corpus.py", "--etl-reader-campaign", copied, *flags) == report
    failed = campaign.package_path(portable, plan["tickets"][2])
    failed.unlink()
    lost = success("evaluate-corpus.py", "--etl-reader-campaign", copied, *flags)
    assert lost["evidence_counts"]["missing"] == 1 and lost["compared_pairs_per_planned"] == report["compared_pairs_per_planned"]
    shutil.copyfile(campaign.package_path(root, plan["tickets"][2]), failed)
    assert success("evaluate-corpus.py", "--etl-reader-campaign", copied, *flags) == report
    (output / "report.json").write_bytes(pair.encoded(report))
    (output / "snapshot-receipt.json").write_bytes(pair.encoded(frozen))
    print("Verified 10 slots and 20 planned pairs on Windows, including both supervisor exits, four rejected retries, "
          "three role or source mismatches, one missing input, one unused slot and portable recovery of the original report.")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        unittest.main()
    elif sys.argv[1] == "_pause":
        _, _, stage, marker, root, pin, slot, etl, exe, base = sys.argv
        paused_supervisor(stage, Path(marker), Path(root), pin, int(slot), etl, exe, base)
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        for name in ("--directory", "--baseline-exe", "--exe", "--etl", "--other-etl", "--partial-etl"):
            parser.add_argument(name, required=True, type=Path)
        args = parser.parse_args()
        live(args.directory.resolve(), args.baseline_exe, args.exe, args.etl, args.other_etl, args.partial_etl)
