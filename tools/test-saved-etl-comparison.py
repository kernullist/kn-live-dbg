"""Regression controls for paired saved ETL acquisition and offline adjudication."""
import argparse
import copy
from concurrent.futures import ThreadPoolExecutor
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
from threading import Barrier
import unittest

import saved_etl_comparison as pair


HERE = Path(__file__).resolve().parent
EVALUATOR = runpy.run_path(str(HERE / "evaluate-corpus.py"))
SOURCE = b"synthetic framing control"
PIN = pair.sha(SOURCE)
PROFILE = "ce1dbfb4-137e-4da6-87b0-3f59aa102cbc"
THREAD = "3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c"
DISK = "3d6fa8d4-fe05-11d0-9dda-00c04fd7ba7c"
OTHER = "00000000-0000-0000-0000-000000000001"


def retained(data, limit=pair.MIB):
    return pair.record_bytes(io.BytesIO(data), limit)


def external(rows, *, loss=0, buffers=1):
    total = sum(r[0] for r in rows)
    lines = ["Files Processed:", "\tsource.etl", f"Total Buffers Processed {buffers}", f"Total Events Processed {total}",
             f"Total Events Lost {loss}", "Start Time x", "End Time y", "Elapsed Time z"]
    border = "+" + "-" * 82 + "+"
    lines += [border, "|Event Count Event Name Task Opcode Version Guid|", border]
    groups = {}
    for count, name, op, version, provider in rows:
        lines.append(f"|{count:11}   {name:20} {0:<15} {op:15} {version:<15} {{{provider}}}|")
        key = name, version, provider
        groups[key] = groups.get(key, 0) + count
    lines += [border, border, "|Event Count Event Name Event ID Version Guid|", border]
    for (name, version, provider), count in groups.items():
        lines.append(f"|{count:11}   {name:20} {0:<15} {version:<15} {{{provider}}}|")
    return ("\r\n".join([*lines, border, ""])).encode("ascii")


ROWS = [(2, "PerfInfo", "SampleProf", 2, PROFILE), (1, "Other", "CSwitch", 2, OTHER)]


def native():
    coverage = dict(records_seen=3, buffers_written=1, buffers_processed=1, buffer_comparison="matched",
                    events_lost=0, buffers_lost=0, loss_marker_records=0)
    probe = dict(schema="kn.etl_capability_probe.v1", expected_sha256=PIN, source_sha256=PIN, source_bytes=len(SOURCE),
                 status="read", source_revalidated=True, trace_opened=True, win32_status=0, coverage=coverage)
    rows = []
    for op, n in (("cpu_profile", 2), ("context_switch", 0)):
        evidence = dict(observation="decoded_records" if n else "no_matching_records_observed", decoded=n, unsupported=0,
                        first_decoded_record=1 if n else None, first_payload_bytes=12 if n else None,
                        first_payload_sha256=pair.sha(b"sample") if n else None)
        rows.append(dict(domain="execution", operation=op, backend="etl", availability_scope="supplied_etl_record_family",
                         availability="available" if n else "partial", record_evidence=evidence))
    return dict(schema="kn.capabilities.v1", scope="saved_etl_probe", target_probed=False, probe=probe, capabilities=rows)


def manifest(include_disk_io=False):
    cfg = pair.config(PIN, 3000, include_disk_io)
    binaries = {r: dict(before_sha256=PIN, after_sha256=PIN, expected_sha256=PIN) for r in pair.ROLES}
    attempts = {r: dict(state="exited", os_error=None, exit_code=0, image_binding=dict(status="matched", win32_status=0),
                        started_ns=str(i * 3), ended_ns=str(i * 3 + 2),
                        stdout=retained(pair.encoded(native()) if i == 0 else b""), stderr=retained(b""))
                for i, r in enumerate(pair.ROLES)}
    schema = "kn.etl_reader_comparison.v2" if include_disk_io else "kn.etl_reader_comparison.v1"
    return dict(schema=schema, source_sha256=PIN, source_bytes=len(SOURCE), config=cfg,
                config_sha256=pair.sha(pair.encoded(cfg)), os_build="10.0.1", tools=binaries, attempts=attempts,
                summary=retained(external(ROWS)))


def frame(m, *, metadata=None, source=SOURCE):
    raw = pair.encoded(m) if metadata is None else metadata
    return pair.HEADER.pack(pair.MAGIC, len(raw), len(source)) + raw + source


def replay(raw, pin=None):
    return pair.replay(io.BytesIO(raw), pin or pair.sha(raw), EVALUATOR["decode_document"], EVALUATOR["ratio"])


def evaluate(m):
    return replay(frame(m))


def invoke(script, *args, **sinks):
    return subprocess.run([sys.executable, "-B", str(HERE / script), *map(str, args)],
                          stdout=sinks.get("stdout", subprocess.PIPE), stderr=sinks.get("stderr", subprocess.PIPE), timeout=300)


class ReplayTests(unittest.TestCase):
    def test_independent_counts_and_denominators(self):
        m = manifest()
        for rows, cpu, switches, agreed, comparable in (
            (ROWS, "agreed_observed", "agreed_empty", 2, 2),
            ([(1, "PerfInfo", "46", 2, PROFILE), (2, "Thread", "36", 4, THREAD)], "count_disagreement", "count_disagreement", 0, 2),
            ([(2, "PerfInfo", "SampleProf", 1, PROFILE), ROWS[1]], "coverage_limited", "agreed_empty", 1, 1),
            ([(2, "PerfInfo", "", 2, PROFILE), ROWS[1]], "coverage_limited", "agreed_empty", 1, 1),
            ([(2, "PerfInfo", "UnknownName", 2, PROFILE), ROWS[1]], "coverage_limited", "agreed_empty", 1, 1),
            ([(1, "Thread", "ReadyThread", 2, THREAD)], "traversal_disagreement", "traversal_disagreement", 0, 0),
        ):
            with self.subTest(cpu=cpu, rows=rows):
                m["summary"] = retained(external(rows))
                q = evaluate(m)
                self.assertEqual([q["families"][k]["verdict"] for k in pair.FAMILIES], [cpu, switches])
                self.assertEqual(q["agreement_per_planned_family"], EVALUATOR["ratio"](agreed, 2))
                self.assertEqual(q["agreement_per_comparable_family"], EVALUATOR["ratio"](agreed, comparable))
                self.assertFalse(q["ground_truth_authenticated"] or q["independent_detection_validation"] or q["target_probed"])

    def test_registered_disk_descriptors(self):
        labels = ("Read", "Write", "ReadInit", "WriteInit", "FlushBuffers", "FlushInit")
        positive = [(1, "DiskIo", label, version, DISK) for code, name in enumerate(labels, 10)
                    for label, version in ((name, 2), (str(code), 3))]
        rows = ROWS + positive + [(1, "DiskIo", "Read", 3, OTHER), (1, "DiskIo", "16", 3, DISK)]
        m = manifest(include_disk_io=True)
        n = native()
        n["probe"]["coverage"]["records_seen"] = sum(r[0] for r in rows)
        disk = copy.deepcopy(n["capabilities"][0])
        disk.update(domain="io", operation="disk_io")
        disk["record_evidence"].update(decoded=len(positive), first_decoded_record=4, first_payload_bytes=48)
        n["capabilities"].append(disk)
        m["attempts"]["native"]["stdout"] = retained(pair.encoded(n))
        for replacement, verdict, comparable, supported, other, unresolved in (
                (rows[-1], "agreed_observed", 3, 12, 0, 0),
                ((1, "DiskIo", "Read", 3, DISK), "count_disagreement", 3, 13, 0, 0),
                ((1, "DiskIo", "FlushInit", 1, DISK), "coverage_limited", 2, 12, 1, 0),
                ((1, "DiskIo", "Unknown", 3, DISK), "coverage_limited", 2, 12, 0, 1)):
            with self.subTest(verdict=verdict, replacement=replacement):
                m["summary"] = retained(external([*rows[:-1], replacement]))
                q = evaluate(m)
                self.assertEqual(q["schema"], "kn.etl_reader_evaluation.v2")
                expected = dict(supported_descriptors=supported, other_versions=other, unresolved_opcode_names=unresolved)
                self.assertEqual(q["families"]["disk_io"], dict(verdict=verdict, native=dict(decoded=12, unsupported=0), tracerpt=expected))
                self.assertEqual(q["agreement_per_planned_family"], EVALUATOR["ratio"](2 + (verdict == "agreed_observed"), 3))
                self.assertEqual(q["agreement_per_comparable_family"]["denominator"], comparable)
        m["summary"] = retained(external(rows))
        disk["availability"] = "partial"
        disk["record_evidence"]["unsupported"] = 1
        m["attempts"]["native"]["stdout"] = retained(pair.encoded(n))
        self.assertEqual(evaluate(m)["families"]["disk_io"]["verdict"], "coverage_limited")
        n["capabilities"].append(disk)
        m["attempts"]["native"]["stdout"] = retained(pair.encoded(n))
        self.assertEqual(evaluate(m)["readers"]["native"]["status"], "unqualified_output")

    def test_disk_registration_and_missing_native_family(self):
        m = manifest(include_disk_io=True)
        q = evaluate(m)
        self.assertEqual(q["families"]["disk_io"]["verdict"], "native_family_unavailable")
        self.assertIsNone(q["families"]["disk_io"]["native"])
        self.assertEqual(q["families"]["disk_io"]["tracerpt"]["supported_descriptors"], 0)
        self.assertEqual(q["observed_readers"], 2)
        self.assertEqual(q["agreement_per_planned_family"], EVALUATOR["ratio"](2, 3))
        self.assertEqual(q["agreement_per_comparable_family"], EVALUATOR["ratio"](2, 2))
        m["summary"] = retained(external([ROWS[0], (1, "DiskIo", "Read", 3, DISK)]))
        missing = evaluate(m)["families"]["disk_io"]
        self.assertEqual((missing["verdict"], missing["native"], missing["tracerpt"]["supported_descriptors"]),
                         ("native_family_unavailable", None, 1))
        m["summary"] = retained(external(ROWS))
        n = native()
        empty = dict(n["capabilities"][1], operation="disk_io", domain="other")
        n["capabilities"].append(empty)
        m["attempts"]["native"]["stdout"] = retained(pair.encoded(n))
        self.assertEqual(evaluate(m)["families"]["disk_io"]["verdict"], "native_family_unavailable")
        empty["domain"] = "io"
        m["attempts"]["native"]["stdout"] = retained(pair.encoded(n))
        self.assertEqual(evaluate(m)["families"]["disk_io"]["verdict"], "agreed_empty")
        # The registered configuration fixes the denominator, even with a valid new package pin.
        m["schema"] = "kn.etl_reader_comparison.v1"
        with self.assertRaises(ValueError):
            evaluate(m)
        old = manifest()
        n["capabilities"].append(dict(domain="another_backend", backend="etl", operation=[]))
        old["attempts"]["native"]["stdout"] = retained(pair.encoded(n))
        q = evaluate(old)
        self.assertNotIn("disk_io", q["families"])
        self.assertEqual(q["agreement_per_planned_family"], EVALUATOR["ratio"](2, 2))

    def test_loss_and_incomplete_native_layout(self):
        m = manifest()
        for summary, verdict in ((external(ROWS, loss=1), "coverage_limited"), (external(ROWS, buffers=2), "traversal_disagreement")):
            m["summary"] = retained(summary)
            self.assertTrue(all(v["verdict"] == verdict for v in evaluate(m)["families"].values()))
        m["summary"] = retained(external(ROWS))
        n = native()
        n["probe"]["status"] = "partial"
        n["probe"]["coverage"].update(buffer_comparison="not_comparable", buffers_written=0)
        n["capabilities"][0]["availability"] = "partial"
        m["attempts"]["native"].update(exit_code=1, stdout=retained(pair.encoded(n)))
        q = evaluate(m)
        self.assertTrue(all(v["verdict"] == "coverage_limited" for v in q["families"].values()))
        self.assertEqual(q["readers"]["native"]["native_probe"]["status"], "partial")
        n = native()
        n["capabilities"][0]["availability"] = "partial"
        n["capabilities"][0]["record_evidence"]["unsupported"] = 1
        m["attempts"]["native"].update(exit_code=0, stdout=retained(pair.encoded(n)))
        q = evaluate(m)
        self.assertEqual(q["families"]["cpu_profile"]["verdict"], "coverage_limited")
        self.assertEqual(q["families"]["context_switch"]["verdict"], "agreed_empty")

    def test_rotating_file_keeps_unknown_session_coverage(self):
        m, n = manifest(), native()
        p = n["probe"]
        member = dict(scope="supplied_file", log_mode=9, ordinal=None, set_size=None, session_complete=None)
        p.update(status="partial", rotation_member=member)
        p["coverage"]["buffer_comparison"] = "not_comparable"
        n["capabilities"][0]["availability"] = "partial"

        def measured(exit_code=1):
            m["attempts"]["native"].update(exit_code=exit_code, stdout=retained(pair.encoded(n)))
            return evaluate(m)

        result = measured()
        self.assertEqual(result["readers"]["native"]["native_probe"]["rotation_member"], member)
        self.assertTrue(all(v["verdict"] == "coverage_limited" for v in result["families"].values()))
        self.assertEqual(result["agreement_per_comparable_family"]["denominator"], 0)
        for invalid in (dict(ordinal=1), dict(set_size=3), dict(session_complete=False), dict(session_complete=True),
                        dict(log_mode=1), dict(log_mode=True), dict(scope="session"), dict(extra=None)):
            p["rotation_member"] = dict(member, **invalid)
            self.assertEqual(measured()["readers"]["native"]["status"], "unqualified_output")
        p["rotation_member"] = member
        p.update(status="read")
        p["coverage"]["buffer_comparison"] = "matched"
        n["capabilities"][0]["availability"] = "available"
        self.assertEqual(measured(0)["readers"]["native"]["status"], "unqualified_output")
        p.update(status="process_trace_failed", win32_status=13, coverage=None)
        self.assertEqual(measured()["readers"]["native"]["status"], "unqualified_output")

    def test_unqualified_summaries_preserve_two_planned_families(self):
        raw = external(ROWS)
        before, after = raw.split(b"Event ID")
        bad = [raw.replace(b"source.etl", b"other.etl"), raw.replace(b"Files Processed:", b"Dateien:"),
               raw.replace(b"Processed 3", b"Processed 4"), raw.replace(b"SampleProf", b"x" * 2300),
               raw[:-50], raw + b"unexpected row", before + b"Event ID" + after.replace(PROFILE.encode(), THREAD.encode()),
               raw.replace(b"|          2   PerfInfo", b"|          0   PerfInfo", 1)]
        for item in bad:
            m = manifest()
            m["summary"] = retained(item)
            q = evaluate(m)
            self.assertEqual(q["readers"]["tracerpt"]["status"], "unqualified_output")
            self.assertEqual(q["agreement_per_comparable_family"]["value"], None)
            self.assertEqual(q["agreement_per_planned_family"]["denominator"], 2)
        self.assertEqual(pair.tracerpt_counts(raw.decode("ascii").encode("utf-16")), pair.tracerpt_counts(raw))
        end = raw.index(b"\r\n+", raw.index(b"Other")) + 2
        single = raw[:raw.index(b"\r\n", end) + 2]
        self.assertEqual(pair.tracerpt_counts(single)["summary_tables"], "opcode_only")

    def test_process_failures_and_output_retention(self):
        for state, code, error, status in (("timed_out", None, None, "timed_out"), ("launch_error", None, 193, "launch_error"),
                                           ("exited", 13, None, "reader_error")):
            m = manifest()
            m["attempts"]["native"].update(state=state, exit_code=code, os_error=error)
            if state == "launch_error":
                m["attempts"]["native"]["image_binding"] = None
            r = evaluate(m)
            self.assertEqual(r["readers"]["native"]["status"], status)
            self.assertEqual(r["observed_readers"], 1)
            self.assertTrue(all(v["verdict"] == "reader_unavailable" for v in r["families"].values()))
        m = manifest()
        m["summary"] = None
        self.assertEqual(evaluate(m)["readers"]["tracerpt"]["status"], "summary_unavailable")
        m["summary"] = retained(bytes(pair.MIB + 1))
        q = evaluate(m)["readers"]["tracerpt"]
        self.assertEqual((q["summary"]["byte_count"], q["status"]), (pair.MIB + 1, "retained_output_truncated"))
        self.assertEqual(q["summary"]["original_sha256"], pair.sha(bytes(pair.MIB + 1)))
        self.assertEqual(q["summary"]["retained_sha256"], pair.sha(bytes(pair.MIB)))
        m = manifest()
        m["tools"]["native"]["after_sha256"] = pair.sha(b"other")
        self.assertEqual(evaluate(m)["readers"]["native"]["status"], "binary_changed")
        for status, error in (("different_path", 0), ("unavailable", 5)):
            m = manifest()
            m["attempts"]["native"]["image_binding"].update(status=status, win32_status=error)
            self.assertEqual(evaluate(m)["readers"]["native"]["status"], "reader_image_unverified")
        n = native()
        n["probe"].update(status="open_trace_failed", win32_status=13, coverage=None, trace_opened=False, source_revalidated=None)
        m = manifest()
        m["attempts"]["native"].update(exit_code=1, stdout=retained(pair.encoded(n)))
        q = evaluate(m)["readers"]["native"]
        self.assertEqual((q["status"], q["native_probe"]["win32_status"]), ("source_unavailable", 13))

    def test_integrity_and_immutable_publication(self):
        m = manifest()
        raw = frame(m)
        for data in (raw[:-1], raw + b"x", frame(m, source=b"x" * len(SOURCE)), frame(m, metadata=b'{"k":1,"k":2}')):
            with self.assertRaises(ValueError):
                replay(data)
        with self.assertRaises(ValueError):
            replay(raw, pair.sha(b"wrong"))
        for section, key, value in (("config", "timeout_ms", True), ("config", "native", ["other"]),
                                    ("summary", "retained_sha256", PIN), ("summary", "original_sha256", PIN), ("summary", "base64", "AAAA")):
            changed = copy.deepcopy(m)
            changed[section][key] = value
            with self.assertRaises(ValueError):
                evaluate(changed)
        m["attempts"]["tracerpt"]["started_ns"] = "1"
        with self.assertRaises(ValueError):
            evaluate(m)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "renamed.data"
            self.assertEqual(pair.write_package(path, manifest(), io.BytesIO(SOURCE)), pair.sha(raw))
            with self.assertRaises(FileExistsError):
                pair.write_package(path, manifest(), io.BytesIO(SOURCE))
            with self.assertRaises(ValueError):
                pair.write_package(path.with_suffix(".other"), manifest(), io.BytesIO(bytes(len(SOURCE))))
            self.assertEqual(list(path.parent.iterdir()), [path])
            self.assertEqual(path.read_bytes(), raw)

    def test_cli_hardlinks_preserve_input_on_success_and_bad_arguments(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "sample.bin"
            raw = frame(manifest())
            path.write_bytes(raw)
            alias = path.with_suffix(".link")
            os.link(path, alias)
            sel = "--saved-etl-comparison=" + str(path)
            for cmd, args, channel in (
                    ("evaluate-corpus.py", [sel, "--sha256", pair.sha(raw)], "stdout"),
                    ("evaluate-corpus.py", [sel, "--sha256"], "stderr"),
                    ("evaluate-corpus.py", ["--help", sel], "stdout"),
                    ("capture-etl-comparison.py", ["--etl", path, "--etl=unused", "--bad"], "stderr"),
                    ("capture-etl-comparison.py", ["--help", "--output=" + str(path)], "stdout")):
                with alias.open("ab", buffering=0) as sink:
                    r = invoke(cmd, *args, **{channel: sink})
                self.assertEqual(r.returncode, 2)
                self.assertEqual(path.read_bytes(), raw)
            result = invoke("evaluate-corpus.py", sel, "--sha256", pair.sha(raw))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), replay(raw))
            wrong = invoke("evaluate-corpus.py", sel, "--sha256", PIN)
            self.assertEqual((wrong.returncode, wrong.stdout), (2, b""))

    def test_competing_archives_have_one_immutable_winner(self):
        barrier = Barrier(2, timeout=10)

        class Source(io.BytesIO):
            def read(self, size=-1):
                if self.tell() == 0:
                    barrier.wait()
                return super().read(size)

        def publish(path, build):
            m = manifest()
            m["os_build"] = build
            try:
                return pair.write_package(path, m, Source(SOURCE))
            except FileExistsError:
                return None

        with tempfile.TemporaryDirectory() as temp, ThreadPoolExecutor(max_workers=2) as workers:
            path = Path(temp) / "pair.knbench"
            results = [workers.submit(publish, path, build) for build in ("10.0.1", "10.0.2")]
            winners = [pin for result in results if (pin := result.result()) is not None]
            raw = path.read_bytes()
            self.assertEqual(winners, [pair.sha(raw)])
            self.assertIn(replay(raw)["reader_os_build"], ("10.0.1", "10.0.2"))
            self.assertEqual(list(path.parent.iterdir()), [path])


class BuildComparisonTests(unittest.TestCase):
    def acquisition(self, pairs=2):
        import saved_etl_builds as builds
        m = manifest()
        pins = {r: pair.sha(r.encode()) for r in ("baseline", "candidate", "tracerpt")}
        plan = builds.plan(PIN, m["config_sha256"], pairs, pins)
        rows = []
        for i, role in enumerate(plan["order"]):
            row = copy.deepcopy(m["attempts"]["tracerpt" if role == "tracerpt" else "native"])
            start = 1000*i + 11
            length = (100, 104, 98, 101)[i % 4]
            row.update(started_ns=str(start), ended_ns=str(start+length))
            times = dict(pid=700+i, win32=0, created_100ns=str(20+i), exited_100ns=str(21+i), kernel_100ns="0", user_100ns=str(i))
            rows.append(dict(role=role, binary_sha256=pins[role], reader=row, process_times=times))
        m.update(schema=builds.SCHEMA, plan=plan, plan_sha256=pair.sha(pair.encoded(plan)), attempts=rows,
                 tools={r: dict(before_sha256=p, after_sha256=p, expected_sha256=p) for r, p in pins.items()})
        return m

    def result(self, m, pins=None):
        raw = pair.BUILD_MAGIC + frame(m)[8:]
        return pair.replay(io.BytesIO(raw), pair.sha(raw), EVALUATOR["decode_document"], EVALUATOR["ratio"], build_pins=pins)

    def test_alternating_order_signed_medians_and_counter_units(self):
        m = self.acquisition()
        report = self.result(m, [m["plan"]["binaries"][role] for role in ("baseline", "candidate")])
        self.assertEqual([p["first"] for p in report["pairs"]], ["baseline", "candidate"])
        self.assertEqual([p["candidate_minus_baseline_ns"]["elapsed"] for p in report["pairs"]], ["4", "-3"])
        self.assertEqual(report["changes"]["elapsed"], dict(measured_pairs=2, longer=1, shorter=1, equal=0,
                                                           median_ns=dict(numerator="1", denominator="2")))
        self.assertEqual([p["candidate_minus_baseline_ns"]["user_cpu"] for p in report["pairs"]], ["100", "-100"])
        self.assertEqual(report["changes"]["kernel_cpu"]["equal"], 2)
        self.assertEqual(report["attempts"][0]["families"]["cpu_profile"]["verdict"], "agreed_observed")
        self.assertEqual(self.result(self.acquisition(8))["compared_pairs"], 8)

    def test_failures_stay_in_the_denominator(self):
        for change in ("bad_count", "timeout", "image", "binary", "unavailable_cpu", "oracle_loss"):
            with self.subTest(change=change):
                m = self.acquisition()
                first = m["attempts"][0]
                if change == "bad_count":
                    doc = native()
                    doc["capabilities"][0]["record_evidence"]["decoded"] = 1
                    first["reader"]["stdout"] = retained(pair.encoded(doc))
                elif change == "timeout":
                    first["reader"].update(state="timed_out", exit_code=None)
                elif change == "image":
                    first["reader"]["image_binding"]["status"] = "different_path"
                elif change == "binary":
                    m["tools"]["candidate"]["after_sha256"] = "0"*64
                elif change == "unavailable_cpu":
                    first["process_times"].update(win32=5, created_100ns=None, exited_100ns=None, kernel_100ns=None, user_100ns=None)
                else:
                    m["summary"] = retained(external(ROWS, loss=1))
                result = self.result(m)
                self.assertEqual(result["planned_pairs"], 2)
                if change == "unavailable_cpu":
                    self.assertEqual(result["compared_pairs"], 2)
                    self.assertEqual(result["changes"]["user_cpu"]["measured_pairs"], 1)
                    self.assertIsNone(result["pairs"][0]["candidate_minus_baseline_ns"]["kernel_cpu"])
                else:
                    self.assertEqual(result["compared_pairs"], 0 if change in ("binary", "oracle_loss") else 1)
                    self.assertIsNone(result["pairs"][0]["candidate_minus_baseline_ns"])

    def test_reject_reordered_overlapping_reused_or_unbound_attempts(self):
        for change in ("swapped", "pin", "overlap", "lifetime", "plan", "missing", "same_builds", "framing"):
            with self.subTest(change=change), self.assertRaises(ValueError):
                m = self.acquisition()
                items = m["attempts"]
                if change == "swapped":
                    items[0], items[1] = items[1], items[0]
                elif change == "pin":
                    items[0]["binary_sha256"] = items[1]["binary_sha256"]
                elif change == "overlap":
                    items[1]["reader"]["started_ns"] = items[0]["reader"]["started_ns"]
                elif change == "lifetime":
                    items[1]["process_times"] = items[0]["process_times"]
                elif change == "plan":
                    m["plan"]["order"].reverse()
                    m["plan_sha256"] = pair.sha(pair.encoded(m["plan"]))
                elif change == "missing":
                    items.pop()
                elif change == "same_builds":
                    m["tools"]["candidate"] = m["tools"]["baseline"]
                else:
                    replay(frame(m))
                    continue
                self.result(m)
        m = self.acquisition()
        with self.assertRaises(ValueError):
            self.result(m, [m["plan"]["binaries"][r] for r in ("candidate", "baseline")])
        legacy = frame(manifest())
        with self.assertRaises(ValueError):
            pair.replay(io.BytesIO(legacy), pair.sha(legacy), EVALUATOR["decode_document"], EVALUATOR["ratio"],
                        build_pins=[m["plan"]["binaries"][r] for r in ("baseline", "candidate")])
        for count in (0, 9):
            with self.assertRaises(ValueError):
                self.acquisition(count)

    def test_separate_archive_bounds_and_truncated_output(self):
        m = self.acquisition()
        truncated = retained(b"x"*(pair.MIB+1))
        for item in m["attempts"][:-1]:
            item["reader"]["stdout"] = truncated
        self.assertGreater(len(pair.encoded(m)), pair.MAX_METADATA)
        result = self.result(m)
        self.assertEqual(result["compared_pairs"], 0)
        self.assertTrue(all(r["status"] == "retained_output_truncated" for r in result["attempts"][:-1]))
        with self.assertRaises(ValueError):
            replay(frame(m))
        for magic, limit in ((pair.MAGIC, pair.MAX_METADATA), (pair.BUILD_MAGIC, pair.MAX_BUILD_METADATA)):
            with self.assertRaises(ValueError):
                replay(pair.HEADER.pack(magic, limit+1, 1))


def file_pin(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def live_builds(args):
    import ctypes
    from ctypes import wintypes
    paths = [args.baseline_exe[0], args.exe]
    pins = [args.baseline_exe[1], args.exe_sha256]
    paths = [Path(p).resolve(strict=True) for p in paths]
    assert list(map(file_pin, paths)) == pins and pins[0] != pins[1] and file_pin(args.etl) == args.sha256
    short_name = ctypes.WinDLL("kernel32", use_last_error=True).GetShortPathNameW
    short_name.argtypes, short_name.restype = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD], wintypes.DWORD
    short_paths = []
    for p in paths:
        buf = ctypes.create_unicode_buffer(32768)
        n = short_name(str(p), buf, len(buf))
        if 0 < n < len(buf):
            short_paths.append(Path(buf.value))
    spellings = [paths]
    if len(short_paths) == 2 and short_paths != paths:
        spellings.append(short_paths)
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        source = folder/"original.etl"
        shutil.copyfile(args.etl, source)
        selections = []
        for i, (baseline, candidate) in enumerate(spellings):
            archive = folder/f"builds-{i}.knbench"
            capture = invoke("capture-etl-comparison.py", "--etl", source, "--sha256", args.sha256,
                             "--exe", candidate, "--exe-sha256", pins[1], "--baseline-exe", baseline, pins[0], "--output", archive)
            assert capture.returncode == 0, capture.stderr
            selection = ["--saved-etl-comparison", archive, "--sha256", file_pin(archive)]
            assert selection[-1] == json.loads(capture.stdout)["package_sha256"]
            selections.append(selection)
        source.unlink()
        for selection in selections:
            result = invoke("evaluate-corpus.py", *selection, "--build-sha256", *pins)
            assert result.returncode == 0, result.stderr
            report = json.loads(result.stdout)
            assert report["compared_pairs"] == report["planned_pairs"] == 2
            for r in report["attempts"]:
                assert r["image_binding"]["status"] == "matched" and r["counts"]["records"] == args.expected_records
                assert r["process_times"]["win32"] == 0
                if r["role"] != "tracerpt":
                    assert r["counts"]["families"]["cpu_profile"]["decoded"] == args.expected_cpu
                    assert r["counts"]["families"]["context_switch"]["decoded"] == args.expected_switches
            wrong = invoke("evaluate-corpus.py", *selection, "--build-sha256", *reversed(pins))
            assert wrong.returncode == 2 and not wrong.stdout
    print("Two-build replay passed with", len(spellings), "verified path spelling(s) after removing the original ETL copy.")


def live(args):
    """Use the real Windows programs and repeat offline after removing the test's source copy."""
    assert file_pin(args.etl) == args.sha256 and file_pin(args.exe) == args.exe_sha256
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        source, package = folder / "original saved.etl", folder / "comparison.knbench"
        shutil.copyfile(args.etl, source)
        flags = ["--include-disk-io"] if args.expected_disk is not None else []
        def capture(src, pin, exe, exe_pin, dest, *extra):
            return invoke("capture-etl-comparison.py", "--etl", src, "--sha256", pin, "--exe", exe,
                          "--exe-sha256", exe_pin, "--output", dest, *flags, *extra)
        for source_pin, exe_pin in ((PIN, args.exe_sha256), (args.sha256, PIN)):
            r = capture(source, source_pin, args.exe, exe_pin, package)
            assert (r.returncode, r.stdout, package.exists()) == (2, b"", False)
        r = capture(source, args.sha256, args.exe, args.exe_sha256, package, "--tracerpt-sha256", PIN)
        assert (r.returncode, r.stdout, package.exists()) == (2, b"", False)
        with source.open("r+b"):
            contested = capture(source, args.sha256, args.exe, args.exe_sha256, package)
        assert (contested.returncode, contested.stdout, package.exists(), file_pin(source)) == (2, b"", False, args.sha256)
        good = capture(source, args.sha256, args.exe, args.exe_sha256, package)
        assert good.returncode == 0, good.stderr
        pin = json.loads(good.stdout)["package_sha256"]
        assert file_pin(package) == pin and file_pin(source) == args.sha256
        collision = capture(source, args.sha256, args.exe, args.exe_sha256, package)
        assert (collision.returncode, file_pin(package)) == (2, pin)
        with package.open("rb") as stream:
            _, size, _ = pair.HEADER.unpack(stream.read(pair.HEADER.size))
            metadata = json.loads(stream.read(size))
            assert hashlib.file_digest(stream, "sha256").hexdigest() == args.sha256
        assert metadata["tools"]["native"]["before_sha256"] == args.exe_sha256
        assert metadata["tools"]["tracerpt"]["before_sha256"] == metadata["tools"]["tracerpt"]["after_sha256"]
        source.unlink()
        moved = package.rename(folder / "moved.data")
        r = invoke("evaluate-corpus.py", "--saved-etl-comparison", moved, "--sha256", pin)
        assert r.returncode == 0, r.stderr
        q = json.loads(r.stdout)
        counts = dict(cpu_profile=args.expected_cpu, context_switch=args.expected_switches)
        if args.expected_disk is not None:
            counts["disk_io"] = args.expected_disk
        assert q["agreement_per_planned_family"]["numerator"] == q["agreement_per_planned_family"]["denominator"] == len(counts)
        for name, expected in counts.items():
            assert q["families"][name]["native"]["decoded"] == expected == q["families"][name]["tracerpt"]["supported_descriptors"]
        assert all(q["readers"][role]["counts"]["records"] == args.expected_records for role in pair.ROLES)
        invalid = folder / "invalid.exe"
        invalid.write_bytes(b"not an executable")
        try:
            subprocess.run([str(invalid)], check=True, creationflags=subprocess.CREATE_NO_WINDOW)
        except OSError as exc:
            original_error = exc.winerror
        else:
            raise AssertionError("invalid executable unexpectedly launched")
        failed = capture(args.etl, args.sha256, invalid, file_pin(invalid), package)
        assert failed.returncode == 0, failed.stderr
        r = invoke("evaluate-corpus.py", "--saved-etl-comparison", package, "--sha256", json.loads(failed.stdout)["package_sha256"])
        q = json.loads(r.stdout)
        assert (q["readers"]["native"]["os_error"], q["readers"]["tracerpt"]["status"]) == (original_error, "observed")
        assert q["agreement_per_comparable_family"]["denominator"] == 0 and q["planned_readers"] == 2
        print("Saved ETL comparison passed at", args.expected_records, "records, including failed native launch.")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        unittest.main()
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        for key in ("--etl", "--exe"):
            parser.add_argument(key, type=Path, required=True)
        for key in ("--sha256", "--exe-sha256"):
            parser.add_argument(key, required=True)
        for key in ("--expected-records", "--expected-cpu", "--expected-switches"):
            parser.add_argument(key, type=int, required=True)
        parser.add_argument("--expected-disk", type=int, help="exercise the registered three-family comparison")
        parser.add_argument("--baseline-exe", nargs=2, metavar=("EXE", "SHA256"), help="test both native builds on the same ETL")
        args = parser.parse_args()
        if args.baseline_exe:
            if args.expected_disk is not None:
                parser.error("--baseline-exe uses the two classic families for this regression")
            live_builds(args)
        else:
            live(args)
