"""Closed recording controls called by test-candidate-gaps.py."""

from copy import deepcopy
import hashlib
import io
import json


def image_controls(run, source, api, reject):
    def log(rows):
        for i, row in enumerate(rows, 1):
            row["seq"] = i
        return b"".join(json.dumps(row).encode() + b"\n" for row in rows)

    def read(rows, code):
        data = log(rows)
        return run(data, code, recording=hashlib.sha256(data).hexdigest(), images=True)["image_progress"]

    def sample(size=2):
        rows = deepcopy(source)
        f = rows[-3]["evidence"]
        f.update(interval_end_ms="100", image_work_capacity="2048", image_work_items=str(size),
                 image_scheduled_items=str(size), image_traversed_items=str(size), image_remaining_pages="0",
                 image_last_complete_ms="40" if size else "0", image_admission_deferred_attempts="0",
                 image_first_background_turns=str(size), image_repeat_background_turns="0",
                 image_first_watched_turns="0", image_repeat_watched_turns="0", image_bulk_progress_turns="0",
                 image_completion_priority_turns="0", image_borrowed_background_turns="0")
        details = []
        for n in range(size):
            base, episode = str((n + 1) * 65536), str(n + 30)
            debt = dict(first_seen_ms="10", last_seen_ms="15", pending_since_ms=None, last_attempt_ms="40",
                        last_successful_slice_ms="44", last_success_episode=episode, first_parser_attempt_ms="41",
                        first_exact_read_ms="42", first_traversal_ms="44", last_traversal_ms="44",
                        first_gap_free_traversal_ms="44", last_gap_free_traversal_ms="44", last_gap_free_episode=episode,
                        observation_debt_ms="56", outcome="fully_compared_slice")
            d = dict(boot_id=f["boot_id"], pid="10", create_time="60", base=base, path="sample-image",
                     retention_episode=episode, reference_loaded=True, remaining_pages="0", observation=debt)
            details.append(d)
            p = dict(boot_id=f["boot_id"], process_create_time=d["create_time"], image_base=base,
                     reference_loaded="true", total_pages="2", cursor="2", cycle="1", completed_cycles="1",
                     remaining_pages="0", observed_tick_ms="101", last_completion_ms="40", last_sweep_ms="40",
                     scheduling_turns="1", completion_priority_turns="0", bulk_progress_turns="0",
                     coverage_reason="cycle_complete", coverage_status="complete", source="executable_page_sweep",
                     coverage_denominator="declared_byte_count", observation_schema="kmon.observation.v1",
                     compared_ranges=f"{base}:4150", failed_ranges="", skipped_ranges="", lost_events="0",
                     ranges_truncated="false", unique_compared_bytes="4150", observation_debt_json=json.dumps(debt))
            for prefix in ("", "last_cycle_"):
                for name, count in (("requested", 4150), ("compared", 4150), ("failed", 0), ("skipped", 0),
                                    ("function_override_compared", 0)):
                    p[prefix + name + "_bytes"] = str(count)
            rows.insert(-3, dict(kind="coverage.image_progress", pid=10, image=d["path"], evidence=p))
        schedule = dict(schema="kn.image_scheduling.v1", scope="resident_image_work_entries",
                        clock_domain="GetTickCount64_ms", snapshot_ms="100", parser_attempt_is_native_read=False,
                        success_scope="qualified_comparison_not_execution_or_durable_publication",
                        debt_origin="last_gap_free_traversal_or_first_discovery", resident=str(size), loaded=str(size),
                        pending="0", debt_known=str(size), max_resident_observation_debt_ms="56" if size else "0",
                        evicted="0", deferred_admission_attempts="0", detail_capacity="64", detail_utf16_capacity="65536",
                        details_omitted=str(max(0, size - 64)), details=details[:64], snapshot_invalid_clocks="0")
        f["image_scheduling_json"] = json.dumps(schedule)
        return rows

    rows = sample()
    raw = log(rows)
    run(raw, 2, images=True)
    assert "image_progress" not in run(raw, 0, recording=hashlib.sha256(raw).hexdigest())
    passed = read(rows, 0)
    assert passed["matched"] and passed["passed"] and passed["current_gap_free"] == 2
    assert passed["current"]["compared_bytes"] == 8300 and passed["total_pages"] == 4
    assert "sample-image" not in json.dumps(passed)
    lines = raw.splitlines(keepends=True)
    a, b = b"".join(lines[:-4]), b"".join(lines[-4:])
    split = run(a, 0, images=True, recording=hashlib.sha256(a).hexdigest(),
                next_logs=[(b, hashlib.sha256(b).hexdigest())])
    assert split["image_progress"] == passed
    assert not read(deepcopy(source), 3)["matched"]
    assert read(sample(0), 3)["resident"] == 0
    assert read(sample(64), 0)["current_gap_free"] == 64
    omitted = read(sample(65), 3)
    assert not omitted["matched"] and omitted["details_omitted"] == 1 and omitted["resident"] == 65

    def pending_case(state):
        rows = sample(1)
        f = rows[-3]["evidence"]
        s = json.loads(f["image_scheduling_json"])
        p = rows[-4]["evidence"]
        d = s["details"][0]
        debt = d["observation"]
        s["pending"] = "1"
        debt.update(pending_since_ms="50", last_attempt_ms="50")
        p.update(coverage_status="partial", coverage_reason="time_budget", last_sweep_ms="50", cycle="2",
                 cursor="1", remaining_pages="1", compared_bytes="4096", unique_compared_bytes="4096",
                 compared_ranges="65536:4096")
        f["image_remaining_pages"] = d["remaining_pages"] = "1"
        if state == "rejected":
            p.update(cycle="3", coverage_reason="reference_changed_during_compare", cursor="0", remaining_pages="2",
                     compared_bytes="0", unique_compared_bytes="0", compared_ranges="", failed_bytes="4150")
            f["image_remaining_pages"] = d["remaining_pages"] = "2"
            debt["outcome"] = "comparison_gaps"
        elif state == "unloaded":
            p.update(reference_loaded="false", coverage_status="unknown", coverage_reason="not_measured",
                     total_pages="0", cursor="0", remaining_pages="0", completed_cycles="0", last_completion_ms="0",
                     cycle="1", requested_bytes="0", compared_bytes="0", unique_compared_bytes="0", compared_ranges="",
                     last_cycle_requested_bytes="0", last_cycle_compared_bytes="0")
            debt["outcome"] = "reference_unavailable"
            d.update(retention_episode="31", reference_loaded=False, remaining_pages=None)
            s["loaded"] = f["image_remaining_pages"] = f["image_scheduled_items"] = f["image_traversed_items"] = "0"
            f["image_last_complete_ms"] = "0"
        elif state == "gaps":
            p.update(coverage_reason="cycle_complete_with_gaps", cursor="2", remaining_pages="0",
                     last_completion_ms="50", completed_cycles="2", failed_bytes="50", skipped_bytes="4",
                     failed_ranges="69632:50", skipped_ranges="69682:4", last_cycle_compared_bytes="4096",
                     last_cycle_failed_bytes="50", last_cycle_skipped_bytes="4")
            f["image_remaining_pages"] = d["remaining_pages"] = "0"
            f["image_last_complete_ms"] = "50"
            debt.update(outcome="comparison_gaps", last_traversal_ms="51")
        else:
            debt.update(outcome="fully_compared_slice", last_successful_slice_ms="51")
        p["observation_debt_json"] = json.dumps(debt)
        f["image_scheduling_json"] = json.dumps(s)
        return rows

    for state in ("advance", "rejected", "unloaded", "gaps"):
        partial = read(pending_case(state), 3)
        assert partial["matched"] and partial["pending"] == 1 and not partial["current_gap_free"]
        assert partial["traversed"] == int(state != "unloaded")
        assert partial["last_cycle_with_gaps"] == int(state == "gaps")

    def variants():
        for name, value in (("pid", True), ("pid", 0), ("image", "different")):
            copy = deepcopy(rows)
            copy[-5][name] = value
            yield copy
        for name, value in (("image_scheduled_items", "3"), ("image_work_items", "1"),
                            ("image_remaining_pages", "1"), ("image_work_capacity", "2049"),
                            ("image_traversed_items", "1"), ("image_first_background_turns", "3"),
                            ("image_last_complete_ms", "39"), ("image_admission_deferred_attempts", "1")):
            copy = deepcopy(rows)
            copy[-3]["evidence"][name] = value
            yield copy
        for name, value in (("process_create_time", "0"), ("image_base", "65537"), ("boot_id", "cd" * 16),
                            ("cycle", "0"), ("completed_cycles", "2"), ("coverage_status", "partial"),
                            ("coverage_reason", "cycle_complete_with_gaps"), ("cursor", "1"), ("lost_events", "1"),
                            ("scheduling_turns", "0"), ("last_sweep_ms", "39"), ("last_completion_ms", "39"),
                            ("total_pages", "02"), ("requested_bytes", 4150), ("ranges_truncated", "true"),
                            ("compared_ranges", "65536:4000,69535:150"), ("compared_ranges", "65535:4150"),
                            ("unique_compared_bytes", "4149"), ("function_override_compared_bytes", "4151"),
                            ("last_cycle_compared_bytes", "4149"), ("last_cycle_failed_bytes", "1"),
                            ("skipped_ranges", "65536:1"), ("remaining_pages", str(2**64)),
                            ("reference_loaded", "false"), ("observation_debt_json", '{"x":1,"x":2}')):
            copy = deepcopy(rows)
            copy[-5]["evidence"][name] = value
            yield copy
        for level, name, value in (("summary", "loaded", "1"), ("summary", "pending", "1"),
                                   ("summary", "snapshot_ms", "101"), ("summary", "details_omitted", "1"),
                                   ("summary", "max_resident_observation_debt_ms", "55"),
                                   ("summary", "parser_attempt_is_native_read", 0),
                                   ("item", "retention_episode", "31"), ("item", "reference_loaded", 1),
                                   ("item", "remaining_pages", "1"), ("item", "path", "other"),
                                   ("observation", "observation_debt_ms", "55"), ("observation", "first_exact_read_ms", None),
                                   ("observation", "last_gap_free_episode", "29"), ("observation", "last_attempt_ms", "45"),
                                   ("observation", "first_traversal_ms", "120"), ("observation", "pending_since_ms", "10"),
                                   ("observation", "last_seen_ms", "09"), ("observation", "last_success_episode", 30)):
            copy = deepcopy(rows)
            f = copy[-3]["evidence"]
            s = json.loads(f["image_scheduling_json"])
            d = s["details"][0]
            target = {"summary": s, "item": d, "observation": d["observation"]}[level]
            target[name] = value
            f["image_scheduling_json"] = json.dumps(s)
            copy[-5]["evidence"]["observation_debt_json"] = json.dumps(d["observation"])
            yield copy
        for kind in ("duplicate", "late", "absent", "order", "intermediate"):
            copy = deepcopy(rows)
            if kind == "duplicate":
                copy[-5] = deepcopy(copy[-4])
            elif kind == "late":
                copy[-4], copy[-3] = copy[-3], copy[-4]
            elif kind == "absent":
                del copy[-4]
            elif kind == "order":
                f = copy[-3]["evidence"]
                s = json.loads(f["image_scheduling_json"])
                s["details"].reverse()
                f["image_scheduling_json"] = json.dumps(s)
            else:
                mid = deepcopy(copy[-3])
                mid["evidence"]["final_drain"] = "false"
                copy.insert(-3, mid)
            yield copy
        copy = pending_case("gaps")
        copy[-4]["evidence"]["skipped_ranges"] = "69681:4"
        yield copy
        copy = pending_case("advance")
        copy[-4]["evidence"].update(compared_bytes="4097", compared_ranges="65536:4097", unique_compared_bytes="4097")
        yield copy
        copy = pending_case("advance")
        copy[-4]["evidence"]["compared_ranges"] = "65537:4096"
        yield copy
        copy = deepcopy(rows)
        copy.insert(0, copy.pop(-4))
        yield copy
        copy = deepcopy(rows)
        f = copy[-3]["evidence"]
        s = json.loads(f["image_scheduling_json"])
        s["details"][0]["path"] = copy[-5]["image"] = "x" * 65535
        f["image_scheduling_json"] = json.dumps(s)
        yield copy

    total = 0
    for case in variants():
        raw = log(case)
        reject(lambda: api["read_parts"]([(io.BytesIO(raw), len(raw), hashlib.sha256(raw).hexdigest())],
                                         None, False, False, False, require_image_progress=True))
        total += 1
    raw = log(pending_case("gaps"))
    raw = raw.replace(b"69682:4", b"69681:4")
    run(raw, 1, recording=hashlib.sha256(raw).hexdigest(), images=True)
    print(f"Simulated resident image progress passed, {total} rehashed changes rejected")
