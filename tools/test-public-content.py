"""Regression tests for publication checks; all secret-shaped data is synthetic."""
import base64
from contextlib import closing
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("public_content", Path(__file__).with_name("validate-public-content.py"))
AUDIT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUDIT)


class PublicContentTests(unittest.TestCase):
    def test_pool_age_fragments(self):
        records = [dict(schema="kn.pool_lifetime_age"+kind+".v1") for kind in ("", "_rows", "_receipt", "_oracle")]
        records.extend({key: 1} for key in ("pool_age_ms", "age_by_birth_round", "age_exposure_byte_ns", "age_censored",
                                           "freed_by_age", "freed_after_age", "unfreed_at_age", "pool_age_comparison",
                                           "survivors_at_age", "exposure_lower_byte_ns", "exposure_upper_byte_ns",
                                           "age_support", "age_counterevidence", "age_unknown", "age_oracle"))
        records.append(dict(candidate="allocation_live_at_age_in_each_steady_round", state="unresolved"))
        records.append(dict(reason="trace_loss", by_birth_round=[], steady=None, hypothesis=None, attributed_cause=None))
        for record in records:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                sample = "log\n" + json.dumps({"result": [record]})[:-2]
                with self.subTest(record=record, encoding=encoding):
                    self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("copy.txt", sample.encode(encoding))})
        self.assertFalse(AUDIT.inspect("other.json", b'{"age":10,"count":2,"bytes":3}'))

    def test_pool_lifetime_studies(self):
        records = [dict(schema="kn.pool_lifetime_" + kind + ".v1") for kind in
                   ("rows", "study", "receipt", "oracle", "diagnosis", "diagnosis_rows", "diagnosis_receipt", "diagnosis_oracle")]
        records.extend([dict(releases_by_birth_round=[]), dict(birth_ns=1, free_ns=None, matching_rows=1),
                        dict(byBirth=[], pool_type=0)])
        records.extend({field: []} for field in ("pool_projection", "pool_row_counts", "outstanding_at_round_end",
                                                 "no_observed_free_by_birth_round", "round_end_qpc", "round_end_ns",
                                                 "pool_groups", "pool_clock_rows", "actor_lifecycle_rows", "open_by_birth"))
        for record in records:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                blob = json.dumps(record).encode(encoding)
                with self.subTest(record=record, encoding=encoding):
                    self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("copy.txt", blob)})

    def test_directory_event_witness(self):
        schemas = ("wait_any", "wait_all", "wait_assessment", "wait_timing", "thread_any_capture", "thread_all_capture",
                   "thread_capture_receipt", "thread_study", "thread_receipt")
        examples = [dict(schema="kn.io_event_"+name+".v1") for name in schemas]
        examples.extend([dict(same_as_wait_inputs=[True, False]), dict(comparison_win32=[0, 1656]), dict(wait_begin_qpc="1", wait_return_qpc="2"),
                         dict(first_clear=None, last_clear=None), dict(begin_qpc="1", end_qpc="2", wait_result=258, win32=0),
                         dict(interior_clear_probe="last_clear", prior_signal_probe=None),
                         dict(sole_signaled_at_return=1, signaled_during_wait=[1]),
                         dict(waiting_with_in_call_signals=[], waiting_with_last_signal_generation=None)])
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            for row in examples:
                excerpt = ("excerpt\n"+json.dumps({"rows": [row]})[:-2]).encode(encoding)
                with self.subTest(row=row, encoding=encoding):
                    self.assertIn("private-evidence-bundle", {r["rule"] for r in AUDIT.inspect("copy.txt", excerpt)})
            for name in ("operation_event", "created_event", "checked_event", "wait_input", "witness_handle"):
                clipped = ('excerpt\n  "'+name+'": "123').encode(encoding)
                with self.subTest(name=name, encoding=encoding):
                    self.assertIn("private-evidence-bundle", {r["rule"] for r in AUDIT.inspect("copy.txt", clipped)})
        self.assertFalse(AUDIT.inspect("guide.md", b"The wait_input field identifies the original handle."))

    def test_private_ready_thread_stacks(self):
        rows = (dict(schema="kn.etl_ready_stack.v1"), dict(schema="kn.traceevent_ready_stack.v1"),
                dict(schema="kn.traceevent_ready_inline_frames.v1"), dict(inline_frame_count=3, indexed_frame_count=9),
                dict(schema="kn.traceevent_ready_stack_records.v1"), dict(schema="kn.traceevent_directory_stack.v1"),
                dict(schema="kn.traceevent_directory_driver.v1"), dict(schema="kn.traceevent_directory_driver.v2"),
                dict(schema="kn.traceevent_directory_driver_terminals.v1"), dict(schema="kn.traceevent_directory_ready_records.v1"),
                dict(trigger_record=8, same_tick_trigger_records=1), dict(matching_stack_records=1, unplaced_inline_records=0),
                dict(stack_payload_sha256="ab"*32, stack_payload_bytes=24), dict(stack_payload_sha256="ab"*32, frames=[]),
                dict(frame_index=0, payload_offset=16), dict(image_before_record=3, image_after_record=12),
                dict(before_rsds=4, after_rsds=13), dict(rva=16, guid=None, age=1, function="sample"))
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                excerpt = ("excerpt\n" + json.dumps({"rows": [row]})[:-2]).encode(encoding)
                with self.subTest(row=row, encoding=encoding):
                    self.assertIn("private-evidence-bundle", {r["rule"] for r in AUDIT.inspect("renamed.txt", excerpt)})
        self.assertFalse(AUDIT.inspect("guide.md", b"The stack_payload_sha256 field identifies the StackWalk payload."))

    def test_completion_port_thread_evidence(self):
        rows = (dict(schema="kn.io_thread_port_capture.v1"), dict(schema="kn.io_thread_port_study.v1"),
                dict(schema="kn.io_thread_port_capture_receipt.v1"), dict(schema="kn.io_thread_port_receipt.v1"),
                dict(schema="kn.io_thread_port_witness.v1"), dict(pending_flag_le="01000000"),
                dict(nt_pending_before=1, nt_pending_after=0), dict(pending_before=None, pending_after=None),
                dict(dequeue_line=5, pending=True), dict(before_io_flag=None, after_io_flag=None),
                dict(pending_flag_pair="clear_at_both", sample_slot=1), dict(paired_flag_samples=[], waiting_with_pending_samples=[]),
                dict(waiting_then_returned_generation=3), dict(dequeues_with_flag_pair=1),
                dict(line_sha256="ab"*32, generation=0, byte_offset=7),
                dict(causing_request_generation=None, scheduler_wait_object=None))
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                clipped = ("excerpt\n" + json.dumps({"rows": [row]})[:-2]).encode(encoding)
                with self.subTest(row=row, encoding=encoding):
                    self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", clipped)})

    def test_private_etl_file_lifetime(self):
        rows = (dict(schema="kn.etl_file_lifetime.v1"), dict(schema="kn.etl_file_lifetime_replay.v1"),
                dict(schema="kn.etl_file_disk_lifetime.v1"), dict(schema="kn.etl_file_disk_lifetime_replay.v1"),
                dict(file_disk_lifetime={}), dict(file_disk_candidate=None), dict(disk_packet_status="completed"),
                dict(same_value_previous_end={}), dict(same_value_next_init=None), dict(requested_disk_init=5),
                dict(file_key_to_disk_object="equal"), dict(first_disk_conflict=99),
                dict(open_path_utf16le="6100"), dict(open_path_sha256="ab"*32), dict(lifetime_witness="io"),
                dict(packet_status="completed", candidate_end=None), dict(matching_boundaries=2, boundary_records=[]),
                dict(lifetime_passes=[], requested_file_start=4), dict(record_ordinal=3, payload_sha256="ab"*32),
                dict(create_record=5, close_record=10), dict(lifetime_status="bracketed", page_sha256="ab"*32))
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                partial = ("excerpt\n" + json.dumps({"rows": [row]})[:-2]).encode(encoding)
                with self.subTest(row=row, encoding=encoding):
                    self.assertIn("private-evidence-bundle", {item["rule"] for item in AUDIT.inspect("renamed.txt", partial)})
        self.assertFalse(AUDIT.inspect("guide.md", b"The open_path_utf16le field preserves bytes at Create."))

    def test_private_etl_directory_request(self):
        rows = (dict(schema="kn.etl_directory_request.v1"), dict(schema="kn.etl_directory_request_replay.v1"),
                dict(schema="kn.etl_typed_directory_request.v1"), dict(schema="kn.etl_typed_directory_request_replay.v1"),
                dict(schema="kn.etl_manifest_directory_request.v1"), dict(schema="kn.etl_manifest_directory_request_replay.v1"),
                dict(pattern_utf16le="6100"), dict(pattern_sha256="ab"*32),
                dict(completion_header_tid=7, completion_header_pid=8), dict(issuer_dispatch={}, request_completion_observed=True),
                dict(completion_extra_info="1", request_elapsed_qpc="10"), dict(ready_header_tid=7, ready_header_pid=8),
                dict(recorded_tid_interval="off_cpu", switch_out={}))
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                partial = ("excerpt\n" + json.dumps({"rows": [row]})[:-2]).encode(encoding)
                with self.subTest(row=row, encoding=encoding):
                    self.assertIn("private-evidence-bundle", {item["rule"] for item in AUDIT.inspect("renamed.txt", partial)})
        self.assertFalse(AUDIT.inspect("guide.md", b"The pattern_utf16le field holds the query pattern."))

    def test_private_directory_change_evidence(self):
        schemas = ("kn.io_change_wait_any.v1", "kn.io_change_wait_all.v1", "kn.io_change_wait_timing.v1",
                   "kn.io_change_wait_assessment.v1", "kn.io_change_thread_any_capture.v1", "kn.io_change_thread_all_capture.v1",
                   "kn.io_change_thread_study.v1", "kn.io_change_thread_capture_receipt.v1", "kn.io_change_thread_receipt.v1",
                   "kn.io_rename_actor.v1", "kn.io_rename_capture.v1", "kn.io_rename_comparison.v1", "kn.io_rename_receipt.v1")
        sensitive = ("notification_buffer_hex", "rename_info_hex", "file_id_info_hex", "final_name_utf16le", "changed_file_id_info_hex",
                     "parent_id_info_hex", "file_id_le", "parent_file_id_le", "normalized_name_sha256", "rename_actor_sha256", "wait_event_handle")
        rows = [dict(schema=s) for s in schemas] + [{key: "abcd"} for key in sensitive]
        rows.extend(dict(schema="kn.io_basic_change_" + suffix + ".v1") for suffix in (
            "wait_any", "wait_all", "wait_timing", "wait_assessment", "thread_any_capture", "thread_all_capture",
            "thread_study", "thread_capture_receipt", "thread_receipt"))
        rows.extend((dict(schema="kn.io_basic_rename_capture.v1"), dict(schema="kn.io_basic_rename_comparison.v1"),
                     dict(schema="kn.io_rename_trace_driver_session.v2"), dict(schema="kn.io_rename_trace_driver_comparison.v1"),
                     dict(schema="kn.etl_directory_driver.v1"), dict(schema="kn.io_timed_change_wait_any.v1"),
                     dict(schema="kn.io_timed_change_thread_any_capture.v1"), dict(schema="kn.io_timed_rename_capture.v1"),
                     dict(driver_records=[]), dict(driver_stack_win32=0), dict(dispatch_group_record=1), dict(driver_notifications={}),
                     dict(driver_event_counts=[]), dict(driver_match_id=1), dict(common_submission_offset_bounds=[]), dict(dispatch_context={}),
                     dict(packet_identity_record=1),
                     dict(schema="kn.io_rename_trace_driver_terminals.v1"), dict(schema="kn.etl_directory_driver_terminals.v1"),
                     dict(schema="kn.io_rename_trace_directory_results_session.v1"), dict(schema="kn.io_rename_trace_directory_results.v1"),
                     dict(schema="kn.io_rename_trace_held_objects_session.v1"), dict(schema="kn.io_rename_trace_held_objects.v1"),
                     dict(schema="kn.io_rename_trace_held_ready_session.v1"), dict(schema="kn.io_rename_trace_held_ready.v1"),
                     dict(schema="kn.io_rename_trace_held_wait_latency.v1"), dict(wait_latency={}), dict(latency_adapter={}),
                     dict(wait_latency_status="measured"), dict(native_wait_qpc=["2", "15"]), dict(outside_selected_span_ticks="2"),
                     dict(blocked_before_rename_ticks=["3", "4"]), dict(rename_to_ready_ticks=["2", "3"]),
                     dict(ready_queue_ticks="1"), dict(wait_call_ticks="8"), dict(native_page=None, sdk_query=None, interval=None),
                     dict(outside_selected_span_tick_bounds=["8", "10"]),
                     dict(schema="kn.io_rename_trace_wait_comparison.v1"), dict(schema="kn.io_rename_trace_wait_comparison_receipt.v1"),
                     dict(schema="kn.io_rename_trace_issuer_build_comparison.v1"), dict(schema="kn.io_rename_trace_issuer_build_comparison_receipt.v1"),
                     dict(issuer_build_sha256=dict(baseline="a", candidate="b")),
                     *(dict(schema="kn.io_rename_trace_campaign_"+kind+".v1") for kind in
                       ("plan", "plan_receipt", "admission", "outcome", "pair_receipt", "snapshot", "snapshot_receipt", "comparison", "comparison_receipt")),
                     dict(arm_state_counts={}), dict(previous_end_sha256=None), dict(registered_condition={}), dict(registered_conditions=[]),
                     dict(admitted=None, ended=None, source_present=False),
                     dict(pair_status_counts={}), dict(condition_groups=[]), dict(sdk_requested_keys=[]), dict(replay_report_sha256=None),
                     dict(planned_pairs=2, compared_pairs=0), dict(watched_volumes=[], selected_generation=2),
                     dict(schema="kn.io_rename_trace_rename_delay_session.v1"), dict(schema="kn.io_rename_trace_rename_delay_ready_session.v1"),
                     dict(schema="kn.io_rename_trace_rename_delay.v1"), dict(schema="kn.io_rename_trace_rename_delay_comparison.v1"),
                     dict(schema="kn.io_rename_trace_rename_delay_comparison_receipt.v1"),
                     dict(rename_delay=None), dict(rename_delay_pair_ms=[0, 200]), dict(rename_delay_status="markers_matched"),
                     dict(requested_ms=0, before_marker=None, after_marker=None), dict(requested_ms=0, call_qpc=[], markers=None),
                     dict(rename_delay_call_ticks="1"), dict(delay_marker_span_ticks="2"), dict(blocked_outside_delay_ticks="1"),
                     dict(schema="kn.io_rename_trace_held_ready_functions.v1"), dict(event_ready_stack={}), dict(event_ready_functions={}),
                     dict(event_ready_stack_observed=True), dict(ke_set_event_frames=[]), dict(readying_actor=None), dict(signal_event_argument=None),
                     dict(ready_minus_entry_qpc="2"), dict(ready_inside_rename_for_all_marker_offsets=False),
                     dict(ready_minus_return_qpc="12"), dict(driver_completion_entry=3), dict(driver_completion_return=9),
                     dict(kernel_frames_named=2), dict(named_frames=[]), dict(frame_index=5, image="ntoskrnl.exe", name="KeSetEvent"),
                     dict(schema="kn.io_live_wait_inputs.v1"), dict(schema="kn.io_held_wait_objects.v1"), dict(schema="kn.io_directory_object_comparison.v1"),
                     dict(schema="kn.io_basic_object_rename_capture.v1"), dict(schema="kn.io_extended_object_rename_capture.v1"),
                     dict(held_wait_objects={}), dict(held_source_sha256="a"*64), dict(roster_line_sha256="a"*64), dict(event_name_hex=None),
                     dict(alias_probes=[]), dict(retained="16", access=1), dict(retained="4", win32=0, qpc="21"), dict(basic_hex="00", ntstatus=0),
                     dict(witness="20", original="28", same=True, win32=0), dict(clear_sample_qpc=[]), dict(after_issuer_exit=1),
                     dict(schema="kn.io_basic_result_wait_any.v1"), dict(schema="kn.io_extended_result_wait_any.v1"),
                     dict(schema="kn.io_basic_result_thread_capture.v1"), dict(schema="kn.io_extended_result_thread_capture.v1"),
                     dict(schema="kn.io_basic_result_rename_capture.v1"), dict(schema="kn.io_extended_result_rename_capture.v1"),
                     dict(terminal_association={}), dict(terminal_block={}), dict(terminal_port={}), dict(dispatch_result_pairs=[]), dict(directory_results={}),
                     dict(matching_file_ends=[]), dict(file_end_counts=[]), dict(driver_terminal_status=None), dict(driver_terminals={}),
                     dict(bounded_information=1), dict(fileEnds=[]),
                     dict(schema="kn.io_basic_rename_trace_comparison.v1"),
                     dict(submit_begin_qpc="11"), dict(submit_return_qpc="19"), dict(basic_submissions={}), dict(native_outcomes=[]),
                     dict(manifest_directory_packet={}), dict(kernel_manifest_request={}),
                     dict(rename_reference={}, notify_information_class=2), dict(thread_reference="12", file_reference="16")))
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                partial = ("extra\n" + json.dumps({"rows": [row]})[:-2]).encode(encoding)
                with self.subTest(row=row, encoding=encoding):
                    self.assertIn("private-evidence-bundle", {item["rule"] for item in AUDIT.inspect("excerpt.txt", partial)})
        self.assertFalse(AUDIT.inspect("guide.md", b"Read the notification_buffer_hex field in a private report."))

    def test_private_ntfs_kernel_trace(self):
        schemas = ["kn.etl_directory_threads.v1"] + ["kn.io_rename_trace_"+s+".v1" for s in
                    ("owner", "started", "cleanup", "receipt", "session", "comparison", "replay", "ready_stack_session", "ready_stack_comparison", "stack_functions", "driver_session")]
        rows = [dict(schema=s) for s in schemas] + [dict(open_marker={}, close_marker={}),
                dict(directory_names={}, actor_tid=8), dict(completion_and_ready_context={}), dict(kernel_dispatcher_object=None),
                dict(clock_offset_bounds=[0, 1]), dict(directory_notifications=[]), dict(scheduler_readers=[]),
                dict(index_coverage={}, directory_readers=[]), dict(file_path_sha256="ab"*32),
                dict(ready_stack_win32=0), dict(wait_stack_reader={}), dict(stack_context_matches_rename_caller=True),
                dict(merged_etl_sha256="ab"*32), dict(stack_functions={}), dict(runtime_begin_rva=8), dict(merged_rsds=[2, 3]), dict(stack_references={}),
                dict(stack_function_status="bounded_function_names"), dict(merged_image_ids=[3, 8]), dict(original_image=[1, 5], merged_image=[2, 7]),
                dict(watched_directories=[]), dict(issuerCalls=8),
                dict(ready_minus_completion_qpc="1"),
                dict(manifest_records=[]), dict(kernel_rename={})]
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                clipped = ("trace\n" + json.dumps(row)[:-1]).encode(encoding)
                self.assertIn("private-evidence-bundle", {r["rule"] for r in AUDIT.inspect("cut.txt", clipped)})

    def test_private_handoff_path_comparison(self):
        rows = (dict(schema="kn.etl_handoff_study.v8"), dict(schema="kn.etl_handoff_study_receipt.v8"),
                dict(critical_path_changes={}), dict(critical_path_basis="recorded_join_wall_time"),
                dict(path_phase_order=[]), dict(path_pairs=1), dict(path_blocks=1), dict(path_sources=[]),
                dict(path_slot=1, coefficient=-1), dict(path_slot=2, path_gap="timer_bounds_unavailable"),
                dict(missing_paths=[], path_comparison=None), dict(path_change_ns={}), dict(max_offset_ns={}),
                dict(offset_witness=[]), dict(partition_ticks=["3", "5"]), dict(path_exit_qpc="25"),
                dict(path_set_qpc="5", path_signal_qpc="15"), dict(phase_leads=[]),
                dict(tested_phase="timer_pending", against_phase="return_to_stop", lead_ns={}),
                dict(largest_change=None), dict(largest_by_phase={}), dict(supporting=[], contrary=[], unresolved=[]))
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                text = "excerpt\n" + json.dumps({"rows": [row]})[:-2]
                with self.subTest(row=row, encoding=encoding):
                    self.assertIn("private-evidence-bundle", {i["rule"] for i in AUDIT.inspect("copy.log", text.encode(encoding))})
        self.assertFalse(AUDIT.inspect("other.json", b'{"pair":1,"coefficient":2,"elapsed":17,"supporting":[]}'))

    def test_private_handoff_caller_comparison(self):
        rows = (dict(schema="kn.etl_handoff_plan.v5"), dict(schema="kn.etl_handoff_plan_receipt.v5"),
                dict(schema="kn.etl_handoff_study.v7"), dict(schema="kn.etl_handoff_study_receipt.v7"),
                dict(caller_contrast={}), dict(caller_blocks=2, compared_blocks=1), dict(long_caller_ms=110),
                dict(caller_slot=1, gap="source_unavailable"), dict(caller_level="short", caller_delay_ms=4),
                dict(first_caller="short", first_worker="candidate"), dict(short_worker_pair=1, long_worker_pair=2),
                dict(short_minus_long_ns=None), dict(exposure_evidence="control", exposure_reason="same_worker_setting"),
                dict(exposure_blocks={}), dict(measured_blocks=3, interaction_ns={}), dict(by_first_caller={}),
                dict(by_first_worker={}))
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                partial = ("excerpt\n" + json.dumps({"rows": [row]})[:-2]).encode(encoding)
                with self.subTest(row=row, encoding=encoding):
                    self.assertIn("private-evidence-bundle", {item["rule"] for item in AUDIT.inspect("log.txt", partial)})
        self.assertFalse(AUDIT.inspect("ordinary.json", b'{"short":1,"long":2,"slot":3,"gap":"offline"}'))

    def test_private_handoff_timer_residency(self):
        rows = (dict(schema="kn.etl_handoff_study.v6"), dict(schema="kn.etl_handoff_study_receipt.v6"),
                dict(timer_residency_summary={}), dict(timer_residency_change_ns={}), dict(timer_residency_pairs=2),
                dict(caller_dispatch_record=3), dict(timer_arm_records=[4, 5]), dict(overlap_support="possible_only"),
                dict(timer_causality_established=False), dict(last_timeout_record=7, first_signal_record=9),
                dict(timer_return_record=11), dict(pending_in_join_ticks={}), dict(off_cpu_while_pending={}),
                dict(off_cpu_while_pending_ticks={}), dict(off_cpu_outside_pending_ticks={}))
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                partial = ("excerpt\n" + json.dumps({"rows": [row]})[:-2]).encode(encoding)
                with self.subTest(row=row, encoding=encoding):
                    self.assertIn("private-evidence-bundle", {item["rule"] for item in AUDIT.inspect("renamed.txt", partial)})
        self.assertFalse(AUDIT.inspect("guide.md", b"Compare off_cpu_while_pending with the caller's total."))

    def test_private_etl_file_name_history(self):
        rows = (dict(schema="kn.etl_file_name_records.v1"), dict(schema="kn.etl_activity_waits.v6"),
                dict(schema="kn.etl_activity_waits_receipt.v6"), dict(name_utf16le="6100"), dict(file_names_status="compared"),
                dict(key_label=5, record_ordinal=17), dict(name_records_seen=4, unresolved_keys=0),
                dict(name_record=3, matches_file_key=True), dict(name_page=1, key_relation="equal"),
                dict(file_name_scope="sample", path_at_io=None), dict(name_key_index=3, operand_index=4), dict(name_spelling_sha256="ab"*32))
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                partial = ("excerpt\n" + json.dumps({"rows": [row]})[:-2]).encode(encoding)
                with self.subTest(row=row, encoding=encoding):
                    self.assertIn("private-evidence-bundle", {item["rule"] for item in AUDIT.inspect("renamed.txt", partial)})
        self.assertFalse(AUDIT.inspect("guide.md", b"The name_utf16le field preserves the recorded spelling."))

    def test_private_request_wait_comparisons(self):
        rows = (dict(schema="kn.etl_activity_waits.v7"), dict(schema="kn.etl_activity_waits_receipt.v7"),
                dict(file_disk_lifetimes={}), dict(file_disk_lifetimes_status="partial"), dict(request_wait_scope="sample"),
                dict(request_wait_order="observed"), dict(request_wait_ticks={"observed":"55"}),
                dict(disk_rows_without_wait_overlap=[3]), dict(disk_init_to_switch_out="7"), dict(switch_in_to_file_end="8"),
                dict(request_wait_records=None), dict(file_start=1, disk_init=2, switch_out=3),
                dict(disk_end=4, ready=5, switch_in=6, file_end=7))
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                with self.subTest(row=row, encoding=encoding):
                    data = ("log\n" + json.dumps({"rows": [row]})[:-2]).encode(encoding)
                    self.assertIn("private-evidence-bundle", {item["rule"] for item in AUDIT.inspect("renamed.txt", data)})
        self.assertFalse(AUDIT.inspect("guide.md", b"The request_wait_order field describes temporal ordering."))

    def test_private_wake_completions(self):
        rows = (dict(schema="kn.etl_activity_waits.v8"), dict(schema="kn.etl_activity_waits_receipt.v8"),
                dict(wake_completions={}), dict(wake_completions_status="partial"), dict(wake_completion_scope="sample"),
                dict(dpc_completions=[]), dict(waiting_completions=[3]), dict(completion_count_status="one_observed"),
                dict(ordered_file_pairs=[]), dict(ordered_pair_indices=[0]), dict(uncertain_marker_order=1),
                dict(dpc_relation="same_dpc", completion_record=42), dict(reported_tid_matches=False),
                dict(completion_counts={}, matched_stacks=1), dict(dpc_boundary=0, dpc_interior=2),
                dict(completion_to_ready_ticks="3"), dict(several_observed=2, one_observed=1))
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                with self.subTest(row=row, encoding=encoding):
                    data = ("log\n" + json.dumps({"rows": [row]})[:-2]).encode(encoding)
                    self.assertIn("private-evidence-bundle", {item["rule"] for item in AUDIT.inspect("renamed.txt", data)})
        self.assertFalse(AUDIT.inspect("guide.md", b"Read wake_completions to compare disk completions."))
        self.assertFalse(AUDIT.inspect("summary.json", b'{"completion_counts": 3}'))
        self.assertFalse(AUDIT.inspect("ordinary.json", b'{"disk_init":3,"disk_end":5}'))

    def test_archived_windows_signature_assessment(self):
        for field in (dict(schema="kn.timeline_windows_signature.v1"), dict(signature_verified_stream_edge=None),
                      dict(signature_scope="authenticode_pe_image"), dict(trust_evaluated_at="replay")):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                fragment = json.dumps(field)[:-1].encode(encoding)
                self.assertIn("private-evidence-bundle", {item["rule"] for item in AUDIT.inspect("renamed.txt", fragment)})

    def test_archived_deployment_rule_and_assessment(self):
        rows = (dict(schema="kn.timeline_deployment_assessment.v1"), dict(schema="kn.image_deployment_rule.v1"),
                dict(kn_image_deployment={}), dict(deployment_authority={}), dict(signed_deployment_rule={}),
                dict(policy_covered_stream_edge=None), dict(authority_expiry_filetime={}), dict(minimum_deployment_epoch="8"),
                dict(policy_availability_at_event="not_established"))
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                fragment = json.dumps(row)[:-1].encode(encoding)
                self.assertIn("private-evidence-bundle", {item["rule"] for item in AUDIT.inspect("excerpt.txt", fragment)})
        self.assertFalse(AUDIT.inspect("guide.md", b"The policy_covered_stream_edge field contains the verified edge."))

    def test_archived_publisher_assessment(self):
        for record in (dict(schema="kn.timeline_publisher_assessment.v1"), dict(signed_target_stream_edge=None),
                       dict(reference_sha512="c" * 128), dict(capture_store_policy_sha256="d" * 64),
                       dict(target_comparison={})):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                fragment = json.dumps(record)[:-1].encode(encoding)
                self.assertIn("private-evidence-bundle", {item["rule"] for item in AUDIT.inspect("renamed.txt", fragment)})
        self.assertFalse(AUDIT.inspect("guide.md", b"The signed_target_stream_edge field identifies a stream."))

    def test_timeline_image_archive(self):
        for name in ("load.KNTIMELINE", "load.kntimeline.pending-12"):
            self.assertEqual(AUDIT.path_rule(name), "private-container-or-capture")
        raw = b"KNTLIMG1" + bytes(2 << 20)
        size, findings = AUDIT.inspect_stream("renamed.bin", io.BytesIO(raw))
        self.assertEqual(size, len(raw))
        self.assertEqual([item["rule"] for item in findings], ["private-evidence-bundle"])
        for record in (dict(schema="kn.timeline_image_archive.v1"), dict(source_timeline_membership="locally_attested_at_pack"),
                       dict(current_store_policy_sha256="a" * 64), dict(package_requires_efs=True)):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                fragment = json.dumps(record)[:-1].encode(encoding)
                self.assertIn("private-evidence-bundle", {item["rule"] for item in AUDIT.inspect("fragment.txt", fragment)})
        self.assertFalse(AUDIT.inspect("guide.md", b"Read the case.kntimeline file in a private store."))

    def test_timeline_retained_blob_paths(self):
        for name in ("case.KNSTREAMREF", "sample.knstreamref.pending-123-4-5"):
            self.assertEqual(AUDIT.path_rule(name), "private-container-or-capture")

    def test_kmon_comparison_archive(self):
        for name in ("case.KNQUERYARCHIVE", ".knqueryarchive.pending-owned", "owner.KNQUERYWORK"):
            self.assertEqual(AUDIT.path_rule(name), "private-container-or-capture")
        self.assertEqual(AUDIT.path_rule(".knquery-replay-owned/bytes"), "local-state-directory")
        for name, data, rule in (("renamed.bin", b"KNKQARC1", "private-evidence-bundle"),
                                 ("renamed.bin", b"KNKQARC2", "private-evidence-bundle"),
                                 ("renamed.bin", b"KNKQARC3", "private-evidence-bundle"),
                                 ("renamed.dat", b"KNKQWRK1", "private-evidence-bundle"),
                                 (".knqueryarchive.pending-owned", b"partial", "private-container-or-capture")):
            with io.BytesIO(data + bytes(2 << 20)) as stream:
                size, findings = AUDIT.inspect_stream(name, stream)
                self.assertEqual(size, len(data) + (2 << 20))
                self.assertEqual([item["rule"] for item in findings], [rule])
        for row in (dict(schema="kn.kmon_query_archive.v1"), dict(recipe_file_sha256="a"*64),
                    dict(schema="kn.kmon_query_input_reads.v1"), dict(schema="kn.temporal_input_reads.v1"),
                    dict(schema="kn.inherited_trace_input.v1"),
                    dict(input_reads={}), dict(retained_unread_sha256={}),
                    dict(different_input_reads=["mapping"]), dict(limit_bytes="12288", file_bytes=None, bytes_read="0", win32_error="2"),
                    dict(read_gap={}), dict(historical_observation={}), dict(historical_read={}), dict(replay_read={}),
                    dict(replay_stdout_sha256="c"*64), dict(matching_input_roles=["mapping", "allocation"]),
                    dict(comparison_sha256="b"*64, member_count=7),
                    dict(historical_context_status="supported", current_context_status="unfulfilled"),
                    dict(removed_copy_files=6, removed_copy_bytes="1024")):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                self.assertIn("private-evidence-bundle", {item["rule"] for item in AUDIT.inspect("excerpt.txt", json.dumps(row).encode(encoding))})
        self.assertFalse(AUDIT.inspect("guide.md", b"An archive uses kn.kmon_query_archive.v1."))

    def test_kmon_process_image_context(self):
        samples = (
            dict(schema="kn.kmon_process_image_context.v1"), dict(kmon_process_context=None),
            dict(bundle_boot_pointer="/payload/origin/local_boot_id"), {"from": "allocation-query:" + "ce" * 32},
            dict(boot_id="sample", pid="27", creation_filetime="42", state="0"),
        )
        for record in samples:
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                for sample in (json.dumps(record), "output\n" + json.dumps(record)[:-1]):
                    with self.subTest(record=record, encoding=encoding, sample=sample):
                        self.assertIn("private-evidence-bundle", {row["rule"] for row in
                                      AUDIT.inspect("renamed.txt", sample.encode(encoding))})
        self.assertFalse(AUDIT.inspect("guide.md", b"Replay can compare the KMON query with the process creation image."))

    def test_process_creation_image_file(self):
        fields = [
            dict(schema="kn.process_primary_image_file.v1"),
            dict(primary_image_file=None),
            dict(step="compare_creation_image", status_code="0"),
            dict(scope="process_creation_image", kind="mapped_from"),
            dict(to="volume-file:23:" + "cd" * 16),
            {"from": "process-creation-image:" + "dc" * 16 + ":12:34"},
            dict(original_file_identity="sample", status_domain="win32", step="reopen_file"),
        ]
        for record in fields:
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                for fragment in (json.dumps(record), "report\n" + json.dumps(record)[:-1]):
                    with self.subTest(record=record, encoding=encoding, fragment=fragment):
                        rules = {item["rule"] for item in AUDIT.inspect("renamed.txt", fragment.encode(encoding))}
                        self.assertIn("private-evidence-bundle", rules)
        self.assertFalse(AUDIT.inspect("guide.md", b"The process_creation_image scope uses the original file."))

    def test_timeline_image_backing(self):
        self.assertTrue(AUDIT.inspect("event.knimagemap", b""))
        digest = "ab" * 32
        samples = [
            json.dumps(dict(schema="kn.timeline_image_backing.v1")),
            json.dumps(dict(schema="kn.timeline_image_backing_replay.v1")),
            json.dumps(dict(original_event_sha256=digest)),
            json.dumps(dict(file_object="example", image_base="example", image_size="example")),
            json.dumps(dict(to="file-object-at-load:" + digest)),
            json.dumps(dict(image_file_id_128=digest[:32])),
            json.dumps(dict(image_file_volume_serial="7")),
            json.dumps(dict(image_file_begin_utc="12")),
            json.dumps(dict(image_file_end_utc="13")),
            json.dumps(dict(image_file_ntstatus="0")),
            json.dumps(dict(image_file_returned_bytes="24")),
            json.dumps(dict(image_file_query="file_cleanup_completed")),
            json.dumps(dict(image_stream_reference_sha256=digest)),
            json.dumps(dict(image_stream_comparison="different_stream")),
            json.dumps(dict(image_stream_compare_end_utc="4")),
            json.dumps(dict(image_stream_store_policy_sha256=digest)),
            json.dumps(dict(image_stream_retained_utc="4")),
            json.dumps(dict(retention_verified=True)),
            json.dumps(dict(reference_trust="R-retained")),
            json.dumps(dict(policy_sha256=digest, verified_utc="4")),
            "reference retained at example/" + digest + ".knstreamref",
            json.dumps(dict(recorded_comparison="same_stream")),
            json.dumps(dict(reference_sha256=digest, read_begin_utc="1", read_end_utc="2")),
            json.dumps(dict(supplied_sha256=digest, supplied_bytes="32")),
            json.dumps(dict(scope="compared_file_stream")),
            json.dumps(dict(to="stream-reference:" + digest + ":" + digest)),
            json.dumps(dict(scope="retained_callback_file_object", begin_utc="1", end_utc="2")),
            json.dumps(dict(kind="volume-file", label="7:" + digest[:32] + ":" + digest)),
            "  node kind=volume-file label=7:" + digest[:32] + ":" + digest,
            json.dumps(dict(kind="image-mapping", label=digest)),
            "  node kind=image-mapping label=" + digest,
            "  edge kind=mapped_from from=image-mapping:" + digest,
            "  edge kind=source-observes-mapping from=source:kernel-live to=image-mapping:" + digest,
        ]
        for sample in samples:
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                for prefix in ("", "report\n"):
                    with self.subTest(sample=sample, encoding=encoding, prefix=prefix):
                        rules = {item["rule"] for item in AUDIT.inspect("renamed.txt", (prefix + sample).encode(encoding))}
                        self.assertIn("private-evidence-bundle", rules)
        self.assertFalse(AUDIT.inspect("guide.md", b"Use kn.timeline_image_backing.v1 for mapped_from."))

    def test_inventory_checkpoints_and_build_reports(self):
        for schema in AUDIT.INVENTORY_WORK_SCHEMAS:
            record = json.dumps(dict(offset="0", schema=schema))
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                for text in (record, "report\n" + record[:-1]):
                    self.assertTrue(AUDIT.inspect("renamed.txt", text.encode(encoding)), (schema, encoding))
            self.assertFalse(AUDIT.inspect("guide.md", ("The format is " + schema).encode()))
        for fields in (dict(source_id="a", output_id="b", catalog_sha256="c"),
                       dict(chunk_sha256="a", originals_sha256="b"), dict(reused_entries="1", verified_entries="0"),
                       dict(verified_through="5", verification_seal="00"), dict(verified_through="4", raw_witness_prefix=""),
                       dict(raw_witness_prefix="", verification_seal="00"), dict(unique_bundles="1", duplicate_case_files="1"),
                       dict(observed_canonical_bytes="100", byte_mismatch_collections="1")):
            self.assertTrue(AUDIT.inspect("fragment.txt", ("log\n" + json.dumps(fields)[:-1]).encode()))

    def test_release_path_rule_export(self):
        cli = [sys.executable, "-B", str(Path(AUDIT.__file__).resolve()), "--package-path-rules"]
        result = subprocess.run(cli, cwd=tempfile.gettempdir(), capture_output=True, check=True)
        rules = json.loads(result.stdout)
        self.assertEqual(rules["schema"], "kn.publication_path_rules.v1")
        directory, file = (re.compile(rules[key]) for key in ("directory", "file"))
        private = ["image-captures/source-2.knsource", "image-captures/session-2.knsourceledger",
                   "source.knsource.pending-1", "session.knsourceledger.pending-1",
                   "ops.knmcpjournal.tmp.42", "rows.ETL.ZIP", "logs", "notes/LOGS/t.txt",
                   r"attachments\.KNBENCH-ETL-one\event.xml", ".env.example.prod", "archive.kncampaign-wal",
                   "record.knjlock.pending-1", "record.knbench.pending-1", ".pem", "capture.kncase.pending-7.part",
                   "original.kncase.KNPUBTIME", "record.knpubtime.pending-7.part", "original.kncase.KNMAPPING", "record.knmapping.pending-7.part", "original.kncase.KNALLOCATION", "record.knallocation.pending-7.part", "original.kncase.KNARRIVAL", "record.knarrival.pending-7.part", "original.kncase.KNEVENTTIME", "record.kneventtime.pending-7.part", "original.kncase.KNETWDELIVERY", "record.knetwdelivery.pending-7.part",
                   ".env.example\n", ".knbench-first\nsecond.tmp"]
        private += ["record" + ext.upper() for ext in AUDIT.PRIVATE_EXTENSIONS]
        private += ["record" + ext + ".pending-9" for ext in AUDIT.PRIVATE_EXTENSIONS if ext.startswith(".kn")]
        public = ["x.env", "environments/README.md", "docs/.env.example", "source.kncapture.md", "source.knsource.md",
                  "docs/.knbench-etl-readme.txt", "symbols-guide/note.txt", "docs/file [v2].txt"]
        for expected, paths in ((True, private), (False, public)):
            for path in paths:
                with self.subTest(path=path):
                    parts = path.replace("\\", "/").lower().split("/")
                    matched = any(directory.search(part) for part in parts[:-1]) or bool(file.search(parts[-1]))
                    self.assertEqual(matched, expected)
                    self.assertEqual(bool(AUDIT.path_rule(path)), expected)
        with tempfile.TemporaryDirectory() as temp:
            report = Path(temp) / "report.json"
            for other in (["--root", temp], ["--index"], ["--tree"], ["--report", str(report)], ["--allow-private-symbols"]):
                denied = subprocess.run([*cli, *other], cwd=temp, capture_output=True)
                self.assertEqual(denied.returncode, 2)
            self.assertFalse(report.exists())

    def test_store_input_gaps(self):
        rows = [dict(schema="kn.evidence_store_gaps.v1"), dict(gap_rows=[]), dict(gap_totals={}),
                dict(gap_rows_sha256="1"*64), dict(gap_offset="1"), dict(gap_rows_remaining="2"),
                dict(next_gap_cursor=""), dict(input_gap="missing"), dict(declared_input=None),
                dict(local_input_row="1"), dict(gap_peers=[]), dict(peer_input_state="matched"),
                dict(peer_retention="retired_requires_policy"), dict(peer_has_input_gap=True),
                dict(with_peer_match="1"), dict(without_peer_match="2"), dict(only_policy_matches="3"),
                dict(matched_peer_paths="1"), dict(matched_peer_named_bytes="8"), dict(policy_peer_paths="0"),
                dict(policy_peer_named_bytes="0"), dict(required_schema="raw.bytes")]
        samples = ["partial " + json.dumps({"result": [row]})[:-2] for row in rows]
        samples.extend(["kng1.262143." + "a"*64, "saved kng1.1." + "b"*32])
        samples.append(json.dumps(dict(store_index="1", publication_row="9"), separators=(",", ":"))[:-1] + ",")
        samples.extend(json.dumps(row, separators=(",", ":"))[1:-1] for row in
                       (dict(catalog_family="approval"), dict(uncaptured_references="5"), *rows[1:]))
        for sample in samples:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                with self.subTest(sample=sample, encoding=encoding):
                    self.assertIn("private-evidence-bundle", {i["rule"] for i in AUDIT.inspect("copy.txt", sample.encode(encoding))})
        self.assertFalse(AUDIT.inspect("guide.md", b"Review a kn.evidence_store_gaps.v1 report."))
        self.assertFalse(AUDIT.inspect("guide.md", b'Read "catalog_family" and "publication_row" together.'))

    def test_store_recovery(self):
        self.assertEqual(AUDIT.path_rule(".knstore-recovery-owned/index"), "local-state-directory")
        fields = ("recovered_collection_id recovered_from_stores recovered_index_entries recovered_catalog_sha256 "
                  "recovered_artifacts_sha256 recovered_counts recovered_replay_path recovered_file_sha256 "
                  "recovered_replay_schema recovered_replay_sha256 recovered_journal_member recovery_input_status "
                  "recovered_journals recovered_replays recovery_copy_bytes recovered_local_links "
                  "recovered_recipe_sha256 recovered_reference_sha256 recovered_publication_sha256 "
                  "recovered_assessment_sha256 recovered_capture_collections recovered_reference_collections "
                  "recovered_claim_status recovered_sweep_complete recovered_named_bytes "
                  "recovered_claim_file_sha256 recovered_claim_replay_sha256 recovered_capture_status "
                  "recovered_source_status recovered_source_open_status recovered_original_claim_matched "
                  "recovered_source_collections recovered_source_ledger_sha256 recovered_source_coverage "
                  "recovered_source_paths recovered_source_selected recovered_source_unselected "
                  "recovered_source_distinct recovered_source_outcomes recovered_distinct_outcomes "
                  "recovered_source_unattributed recovered_archived_attempts recovered_archived_claims")
        fragments = [json.dumps(dict(schema="kn.evidence_store_recovery.v1"))[:-1]]
        fragments.extend(json.dumps({key: None})[1:-1] for key in fields.split())
        for fragment in fragments:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                with self.subTest(fragment=fragment, encoding=encoding):
                    results = AUDIT.inspect("copy.txt", fragment.encode(encoding))
                    self.assertIn("private-evidence-bundle", {r["rule"] for r in results})
        self.assertFalse(AUDIT.inspect("guide.md", b"Read recovered_counts in kn.evidence_store_recovery.v1."))

    def test_case_inventory_archive(self):
        for name in ("a.KNCASEPACK", "q.kncasepart", "x.kncasepart.tmp", "a.kncasepack.bak",
                     "job.KNCASEPLAN", "job.kncaseplan.bak", ".kncaseplan.pending-123"):
            self.assertEqual(AUDIT.path_rule(name), "private-container-or-capture")
        self.assertEqual(AUDIT.path_rule(".kncase-recovery-example/cases/note"), "local-state-directory")
        for magic in (b"KNCASEP1", b"KNCASEP2", b"KNCASEP3", b"KNCASEP4"):
            self.assertIn("private-evidence-bundle", {r["rule"] for r in AUDIT.inspect("copy.bin", magic)})
        fragments = [json.dumps(dict(schema="kn.case_inventory_" + kind + version))[:-1]
                     for kind in ("pack", "transfer") for version in (".v1", ".v2", ".v3", ".v4")]
        fragments.extend(json.dumps(dict(schema=schema))[:-1] for schema in (
            "kn.case_inventory_restore_plan.v1", "kn.case_inventory_restore_plan.v2",
            "kn.case_inventory_restore_plan.v3", "kn.case_restore_retention.v1", "kn.case_restore_retention.v2"))
        fragments.extend(json.dumps({field: None})[1:-1] for field in AUDIT.CASE_PACK_FIELDS)
        for fragment in fragments:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                with self.subTest(fragment=fragment, encoding=encoding):
                    results = AUDIT.inspect("copy.txt", fragment.encode(encoding))
                    self.assertIn("private-evidence-bundle", {r["rule"] for r in results})
        self.assertFalse(AUDIT.inspect("guide.md", b"Read case_pack_state in kn.case_inventory_transfer.v1."))

    def test_installed_store(self):
        self.assertEqual(AUDIT.path_rule(".kn-private-incomplete/notes"), "local-state-directory")
        fragments = [json.dumps(dict(schema="kn.evidence_store_install.v1"))[:-1]]
        fields = ("installed_snapshot_sha256", "installed_files", "installed_efs", "installed_index_entries")
        fragments.extend(json.dumps({key: None})[1:-1] for key in fields)
        for fragment in fragments:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                with self.subTest(fragment=fragment, encoding=encoding):
                    results = AUDIT.inspect("copy.txt", fragment.encode(encoding))
                    self.assertIn("private-evidence-bundle", {r["rule"] for r in results})
        self.assertFalse(AUDIT.inspect("guide.md", b"Read installed_snapshot_sha256 in kn.evidence_store_install.v1."))

    def test_store_copy_plan(self):
        for name in ("job.knstoreplan", ".knstoreplan.pending-123", "abcd.knstorepart"):
            self.assertEqual(AUDIT.path_rule(name.upper()), "private-container-or-capture")
        fields = ("copy_record_name_sha256", "copy_efs_required", "copy_sources_sha256", "copy_survey_sha256",
                  "copy_plan_sha256", "copy_written_bytes", "copy_reused_bytes", "copy_completed_files",
                  "copy_reused_files", "copy_phase", "copy_total_files", "copy_total_bytes", "copy_partial_files",
                  "copy_partial_bytes", "copy_index_entries", "copy_total_index_entries")
        fragments = [json.dumps(dict(schema="kn.evidence_store_copy_plan.v1"))[:-1]]
        fragments.extend(json.dumps({key: None})[1:-1] for key in fields)
        for fragment in fragments:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                with self.subTest(fragment=fragment, encoding=encoding):
                    results = AUDIT.inspect("copy.txt", fragment.encode(encoding))
                    self.assertIn("private-evidence-bundle", {r["rule"] for r in results})
        self.assertFalse(AUDIT.inspect("guide.md", b"Supply the saved copy_plan_sha256 to continue."))

    def test_store_recovery_retention(self):
        fields = ("copy_retention_sha256", "source_retention", "recovered_retention", "retention_roots",
                  "retention_classes", "retention_failure_ledgers", "retention_priority",
                  "retention_paths", "retention_named_bytes", "closure_last_write_filetime",
                  "recovery_max_routine_bytes", "recovery_budget_stores", "recovery_store_retention_sha256",
                  "recovery_routine_bytes", "recovery_pool_routine_bytes", "recovery_budget_verified",
                  "prepared_irp_coverage", "recovered_irp_capture_sha256", "recovered_irp_recorded_sha256",
                  "recovered_irp_current_sha256", "recovered_irp_reference_bytes",
                  "recovered_irp_enumeration_complete", "recovered_irp_scan_cancelled",
                  "recovered_irp_readset_complete", "recovered_irp_unstable", "recovered_irp_inspected",
                  "recovered_irp_unknown_outcomes", "recovered_irp_claims_emitted",
                  "recovered_irp_claims_omitted", "recovered_irp_qualified", "recovered_irp_unqualified",
                  "recovered_irp_incomplete", "recovered_irp_incomplete_reads", "recovered_irp_cancelled_scans",
                  "recovered_irp_qualified_requests", "recovered_irp_coverage", "recovered_irp_mode",
                  "recovered_irp_paths", "recovered_irp_selected", "recovered_irp_unselected",
                  "recovered_irp_distinct", "recovered_irp_distinct_files", "recovered_irp_unattributed",
                  "recovered_irp_recorded", "recovered_irp_references", "recovered_irp_path_totals",
                  "recovered_irp_capture_totals")
        fragments = [json.dumps(dict(schema=f"kn.evidence_store_{kind}.v{version}"))[:-1]
                     for kind in ("copy_plan", "checkpoint") for version in (2, 3, 4)]
        fragments.extend(json.dumps({key: None})[1:-1] for key in fields)
        for fragment in fragments:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                with self.subTest(fragment=fragment, encoding=encoding):
                    findings = AUDIT.inspect("copy.txt", fragment.encode(encoding))
                    self.assertIn("private-evidence-bundle", {r["rule"] for r in findings})
        self.assertFalse(AUDIT.inspect("guide.md", b"Compare source_retention and recovered_retention."))

    def test_store_checkpoint(self):
        for name in ("receipt.knstorecheckpoint", ".knstorecheckpoint.pending-abc"):
            self.assertEqual(AUDIT.path_rule(name.upper()), "private-container-or-capture")
        fields = ("install_checkpoint_sha256", "install_checkpoint_recovered", "install_stage_id", "install_target_sha256",
                  "install_stage_policy_sha256", "install_record_policy_sha256",
                  "prepared_snapshot_sha256", "prepared_replay_paths")
        fragments = [json.dumps(dict(schema="kn.evidence_store_checkpoint.v1"))[:-1]]
        fragments.extend(json.dumps({key: None})[1:-1] for key in fields)
        for fragment in fragments:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                with self.subTest(fragment=fragment, encoding=encoding):
                    results = AUDIT.inspect("copy.txt", fragment.encode(encoding))
                    self.assertIn("private-evidence-bundle", {r["rule"] for r in results})
        self.assertFalse(AUDIT.inspect("guide.md", b"Check install_checkpoint_sha256 before resuming."))

    def test_store_paths(self):
        fragments = ["knp1.262143." + "a" * 64, "saved knp1.1." + "5" * 32,
                     json.dumps(dict(schema="kn.evidence_store_paths.v1"))[:-1]]
        fields = ("store_path_rows store_path_totals store_path_rows_sha256 next_store_path_cursor "
                  "store_path_offset store_path_rows_remaining store_relative_path path_requirement_state "
                  "path_input_count path_pin_count path_variant_count path_provider_count unsupported_path_inputs "
                  "path_file_matches matched_path_requirements covers_path_requirements path_conflicts "
                  "path_conflict_field first_requirement other_requirement requirement_origin requirement_value "
                  "store_path_count path_declarations path_journal_pins covered_input_paths conflicting_input_paths "
                  "unmet_input_paths variant_file_paths unreadable_catalogs uncaptured_references input_paths_covered")
        fragments.extend(json.dumps({key: None})[1:-1] for key in fields.split())
        for sample in fragments:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                with self.subTest(sample=sample, encoding=encoding):
                    findings = AUDIT.inspect("copy.txt", sample.encode(encoding))
                    self.assertIn("private-evidence-bundle", {i["rule"] for i in findings})
        self.assertFalse(AUDIT.inspect("guide.md", b"Read path_conflicts in kn.evidence_store_paths.v1."))

    def test_store_input_chains(self):
        fragments = ["knh1.262143." + "2" * 64, "saved knh1.1." + "f" * 32,
                     json.dumps(dict(schema="kn.evidence_store_chains.v1"))[:-1]]
        fields = ("input_chain_rows input_chain_totals input_chain_rows_sha256 next_input_chain_cursor "
                  "input_chain_offset input_chain_rows_remaining chain_links local_input_links declaring_files "
                  "input_chain_local input_chain_via_peers input_chain_blocked chain_peer_choices chain_peer_paths "
                  "chain_peer_named_bytes chain_max_depth chain_max_peer_hops chain_gap_row input_chain_state "
                  "chain_candidates chain_choice chain_input_count input_chain_hops input_chain_depth "
                  "publication_chain_hops publication_chain_depth")
        fragments.extend(json.dumps({key: None})[1:-1] for key in fields.split())
        for sample in fragments:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                with self.subTest(sample=sample, encoding=encoding):
                    findings = AUDIT.inspect("copy.txt", sample.encode(encoding))
                    self.assertIn("private-evidence-bundle", {i["rule"] for i in findings})
        self.assertFalse(AUDIT.inspect("guide.md", b"Read chain_candidates in kn.evidence_store_chains.v1."))

    def test_guarded_gc(self):
        for row in (dict(schema="kn.evidence_gc_policy.v3"), dict(policy="kn.gc_preserve_peer_inputs.v1"),
                    dict(guarded_stores=[]), dict(gc_peer_inventories=[])):
            sample = "saved " + json.dumps(row)[1:-1]
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                with self.subTest(sample=sample, encoding=encoding):
                    findings = AUDIT.inspect("copy.txt", sample.encode(encoding))
                    self.assertIn("private-evidence-bundle", {i["rule"] for i in findings})
        self.assertFalse(AUDIT.inspect("guide.md", b"Review the kn.evidence_gc_policy.v3 policy."))

    def test_store_comparison(self):
        rows = [dict(schema="kn.evidence_store_comparison.v1"), dict(comparison_sources=[]),
                dict(comparison_rows=[]), dict(comparison_totals={}), dict(comparison_rows_sha256="b"*64),
                dict(comparison_offset="0"), dict(comparison_rows_remaining="3"), dict(next_comparison_cursor=""),
                dict(directory_sha256="a"*64), dict(independent_replicas_established=False),
                dict(cross_store_replay_established=False), dict(strongest_active_class="routine_only"),
                dict(repeated_within_store_bytes="2"), dict(repeated_across_stores_bytes="1"),
                dict(failure_ledger_paths="1"), dict(unresolved_hold_paths="0"), dict(retired_only_paths="2"),
                dict(artifact_rows=["3"])]
        samples = ["partial " + json.dumps({"result": [row]})[:-2] for row in rows]
        samples.extend(["knx1.262143." + "f"*64, "saved knx1.1." + "a"*32])
        for sample in samples:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                with self.subTest(sample=sample, encoding=encoding):
                    self.assertIn("private-evidence-bundle", {i["rule"] for i in AUDIT.inspect("copy.txt", sample.encode(encoding))})
        self.assertFalse(AUDIT.inspect("guide.md", b"Compare kn.evidence_store_comparison.v1 reports."))

    def test_store_retirement_impact(self):
        rows = (dict(schema="kn.evidence_retirement_impact.v1"), dict(impact_rows=[]), dict(impact_totals=None),
                dict(impact_rows_sha256="0"*64), dict(retirement_authorized=False), dict(impact_rows_remaining="2"),
                dict(next_impact_cursor=""), dict(impact_reason="external_referrer"), dict(declaration_depth="2"),
                dict(impact_offset="1"), dict(artifact_row="2"),
                dict(matched_referrer_rows=["1"]), dict(mismatched_referrer_rows=["4"]),
                dict(unknown_referrer_possible=True), dict(shared_owner={}, internal_referrers={}))
        samples = ["partial " + json.dumps({"result": [row]})[:-2] for row in rows]
        samples.extend(["kni1.123." + "f"*64, "saved kni1.1." + "a"*32])
        for sample in samples:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                with self.subTest(sample=sample, encoding=encoding):
                    self.assertIn("private-evidence-bundle", {i["rule"] for i in AUDIT.inspect("copy.txt", sample.encode(encoding))})
        self.assertFalse(AUDIT.inspect("guide.md", b"Page a kn.evidence_retirement_impact.v1 report."))

    def test_store_catalog_scan_exports(self):
        samples = [json.dumps(dict(schema="kn.store_catalog_scan.v1")), json.dumps(dict(namespace_sha256="x", namespace_entries="2")),
                   json.dumps(dict(next_scan_cursor="held", scan_receipt="")),
                   "kncs1.2." + "a" * 64 + "." + "b" * 64, "kncr1.2." + "c" * 39]
        for sample in samples:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                data = ("retained\n" + sample).encode(encoding)
                self.assertIn("private-evidence-bundle", {row["rule"] for row in AUDIT.inspect("export.txt", data)})
        self.assertFalse(AUDIT.inspect("guide.md", b"Resume a kn.store_catalog_scan.v1 window with its cursor."))

    def test_process_image_source_receipts(self):
        samples = (dict(schema="kn.process_image_source.v1"), dict(schema="kn.image_source_replay.v1"),
                   dict(schema="kn.image_source_session.v1"), dict(schema="kn.image_source_collection.v1"),
                   dict(archived_attempts="1", archived_claims="0"), dict(report_committed=True, capture_status="failed"),
                   dict(committed_source_report_path="private"), dict(retained_collection_id="2", active_copies="3"),
                   dict(report_sha256="a" * 64, claim_file_sha256="b" * 64),
                   dict(requested_pid="1", requested_creation_filetime="3"),
                   dict(acquisition_id="2", parent_acquisition_id="1", requested_filetime="3"),
                   dict(pid="1", creation_filetime="3", win32_status="0"), dict(capture_status="failed", original_claim_matched=False))
        for sample in samples:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                data = json.dumps(sample).encode(encoding)
                self.assertIn("private-evidence-bundle", {row["rule"] for row in AUDIT.inspect("capture.txt", data)})
        self.assertFalse(AUDIT.inspect("guide.md", b"Replay a saved kn.process_image_source.v1 receipt."))

    def test_image_iat_reference(self):
        records = (dict(schema="kn.image_iat_reference.v1"), dict(iat_slot_rva="8", instruction_hex="00"),
                   dict(import_lookup_rva="8", import_descriptor_rva="4"), dict(instruction_reread=False, byte_receipts=[]))
        for record in records:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("capture.txt", json.dumps(record).encode(encoding))})
        self.assertFalse(AUDIT.inspect("guide.md", b"Replay the kn.image_iat_reference.v1 record."))

    def test_minidump_iat_observation(self):
        for header in (b"MDMP", b"MDMP\x93", b"MDMP\x93\xa7", b"MDMP\x93\xa7" + bytes(26), b"MDMP" + bytes(28)):
            self.assertIn("private-user-minidump", {f["rule"] for f in AUDIT.inspect("copy.dat", header)})
        self.assertFalse(AUDIT.inspect("guide.md", b"MDMP identifies a user minidump."))
        records = (dict(schema="kn.minidump_iat_observation.v1"), dict(slot_value_sha256="a" * 64),
                   dict(slot_file_spans=[]), dict(instruction_file_spans=[]),
                   dict(module_list_index="2", basename="sample.dll", coff_timestamp="3"),
                   dict(expected_dump_sha256="a" * 64, expected_reference_sha256="b" * 64, export="Fixture"))
        for record in records:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                data = json.dumps(record).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("report.txt", data)})
        self.assertFalse(AUDIT.inspect("reference.md", b"Read the kn.minidump_iat_observation.v1 report."))

    def test_minidump_import_declaration(self):
        records = (dict(schema="kn.minidump_import_declaration.v1"), dict(declaration_fields=[]),
                   dict(declaration_spans=[]), dict(reference_field_sha256="a" * 64),
                   dict(field_offset="0", state="different", bytes="1"),
                   dict(reference_import_name="Sample", reference_module="owned.dll", reference_ordinal=None),
                   dict(different_bytes="1", excluded_bytes="0", read_error_bytes="0"))
        for record in records:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("excerpt.txt", json.dumps(record).encode(encoding))})
        self.assertFalse(AUDIT.inspect("guide.md", b"Compare a kn.minidump_import_declaration.v1 result."))

    def test_store_file_ranges_and_positions(self):
        samples = [json.dumps(dict(schema="kn.store_file_scan.v1")), json.dumps(dict(next_file_cursor="", file_receipt="held")),
                   json.dumps(dict(file_offset="0", block_sha256="held")), json.dumps(dict(file_namespace_sha256="held", namespace_entries="3")),
                   "knfs1.0.65536." + "b" * 64, "knfr1.13.0." + "c" * 33]
        for sample in samples:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                self.assertIn("private-evidence-bundle", {row["rule"] for row in AUDIT.inspect("export.txt", sample.encode(encoding))})
        self.assertFalse(AUDIT.inspect("guide.md", b"Use the kn.store_file_scan.v1 schema."))

    def test_pooled_retirement(self):
        rows = [dict(schema="kn.evidence_retirement_policy.v3"), dict(schema="kn.evidence_retirement.v3"),
                dict(policy="kn.retire_pooled_routine_excess.v1"), dict(routine_stores=[]),
                dict(pooled_routine_named_byte_target="1"), dict(retention_sha256="fixture"),
                dict(routine_named_bytes="4"), dict(pooled_routine_named_bytes_before="6"),
                dict(pooled_routine_named_bytes_after="2")]
        for row in rows:
            for raw in (json.dumps(row), "receipt\n" + json.dumps(row)[:-1]):
                for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                    self.assertIn("private-evidence-bundle", {r["rule"] for r in AUDIT.inspect("export.txt", raw.encode(encoding))})
        self.assertFalse(AUDIT.inspect("guide.md", b"Review kn.evidence_retirement.v3 and routine_stores."))

    def test_store_retention_operation_output(self):
        for schema in ("kn.evidence_gc_result.v1", "kn.evidence_retirement_result.v1"):
            sample = json.dumps(dict(schema=schema, status="planned", issue=""))
            for text in (sample, "retention log\n" + sample[:sample.index(",") + 1]):
                for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                    self.assertIn("private-evidence-bundle", {row["rule"] for row in AUDIT.inspect("export.txt", text.encode(encoding))})
            self.assertFalse(AUDIT.inspect("guide.md", ("The command returns " + schema).encode()))
            prefix = json.dumps(dict(schema=schema), separators=(",", ":"))[:-1]
            self.assertFalse(AUDIT.inspect("consumer.py", f"matches = line.startswith({prefix!r})".encode()))

    def test_detached_store_retention(self):
        rows = (dict(input_matched=True, sha256="synthetic", path="fixture"),
                dict(artifact={}, uncommitted_approval_referrers=[]), dict(approval_catalog="resolved", artifact={}),
                dict(artifact={}, uncommitted_image_referrers=[]), dict(image_catalog="inputs_incomplete", artifact={}),
                dict(expected_sha256="synthetic", path="fixture", digest_basis="unwrapped_payload"),
                dict(artifact={}, irp_catalog="unreadable"), dict(artifact={}, irp_referrers=[]),
                dict(path="fixture", expected_bytes="4", root_committed=True), dict(retired_collections=["7"], retired_original_matched=True),
                dict(retired_collection_id="7", retirement_sha256="fixture"), dict(exclusive_nonledger={}, shared_nonledger={}, failure_ledgers={}),
                dict(collection_id="7", head_sha256="fixture", exclusive_byte_limit="4"),
                dict(collection_id="7", routine_paths="1", exclusive_routine_bytes="4"),
                dict(routine_named_bytes_before="20", routine_named_bytes_after="16"),
                dict(routine_named_byte_target="2", exclusive_byte_limit="4", catalog_sha256="fixture"),
                dict(paths="2", named_bytes="4", **{"class": "routine_only"}),
                dict(artifact_row_offset="1", next_artifact_cursor="owned"), dict(artifact_page_status="more", artifact_rows_remaining="2"))
        for row in rows:
            raw = json.dumps(dict(outer=[row])).encode()
            for sample in (raw, raw[:-3], raw.decode().encode("utf-16-le")):
                self.assertIn("private-evidence-bundle", {r["rule"] for r in AUDIT.inspect("export.txt", sample)})
        benign = json.dumps(dict(path="fixture", sha256="synthetic", allowed=True)).encode()
        self.assertFalse(AUDIT.inspect("example.txt", benign))
        ordinary = json.dumps(dict(paths="2", named_bytes="4", **{"class": "text_files"})).encode()
        self.assertFalse(AUDIT.inspect("file-counts.txt", ordinary))

    def test_detached_irp_disclosure(self):
        for name in ("case.knirp.KNCLAIMS", "case.knirp.knclaims.pending-7"):
            self.assertIsNotNone(AUDIT.path_rule(name))
        for fields in (dict(recorded_claims=None, requests_retained="1", qualified_replay=True),
                       dict(original_capture_sha256="fixture", recorded_claim_sha256=None, source_semantic_sha256="fixture"),
                       dict(claims_possible="7", claims_emitted="7", supported="3", not_applicable="1")):
            raw = json.dumps(dict(outer=[fields]))
            for data in (raw.encode(), raw[:-3].encode(), raw.encode("utf-16-le"), raw.encode("utf-16-be")):
                self.assertIn("private-evidence-bundle", {row["rule"] for row in AUDIT.inspect("attachment.txt", data)})
        for schema in ("kn.minimized_irp_facts.v1", "kn.redaction_manifest.v2", "kn.irp_capture.v1", "kn.irp_capture.v2",
                       "kn.irp_claim_publication.v1", "kn.irp_claim_report.v1"):
            raw = json.dumps(dict(schema=schema))
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                self.assertIn("private-evidence-bundle", {row["rule"] for row in AUDIT.inspect("renamed.txt", raw.encode(encoding))})

    def test_offline_ai_records(self):
        rows = [dict(schema=s) for s in ("kn.offline_evidence_review.v1", "kn.offline_evidence_request.v1",
                                         "kn.offline_evidence_explanation.v1", "kn.offline_inference.v1",
                                         "kn.offline_choice.v1", "kn.wait_claim_request.v1", "kn.wait_claim_review.v1",
                                         "kn.wait_claim_assessment.v1", "kn.wait_claim_deferred.v1",
                                         "kn.io_claim_request.v1", "kn.io_claim_review.v1",
                                         "kn.io_claim_assessment.v1", "kn.io_claim_deferred.v1",
                                         "kn.wct_claim_request.v1", "kn.wct_claim_review.v1",
                                         "kn.wct_claim_assessment.v1", "kn.wct_claim_deferred.v1",
                                         "kn.claim_cohort_plan.v1", "kn.claim_cohort_package.v1", "kn.claim_cohort_report.v1",
                                         "kn.claim_cohort_split.v1", "kn.claim_cohort_split.v2", "kn.claim_group_results.v1",
                                         "kn.claim_review_receipt.v1", "kn.claim_review_report.v1",
                                         "kn.claim_review_receipt.v2", "kn.claim_review_report.v2",
                                         "kn.claim_review_assignment.v1", "kn.claim_review_assigned.v1",
                                         "kn.claim_review_comparison.v1", "kn.claim_review_comparison.v2",
                                         "kn.claim_review_assignment.v2", "kn.claim_review_assigned.v2",
                                         "kn.claim_review_assignment.v3", "kn.claim_review_assigned.v3",
                                         "kn.claim_review_assignment.v4", "kn.claim_review_assigned.v4",
                                         "kn.claim_review_contrast.v1", "kn.claim_review_contrast.v2",
                                         "kn.claim_review_assignment.v5", "kn.claim_review_assigned.v5",
                                         "kn.claim_review_first_pass_set.v1", "kn.claim_review_observation_release.v1",
                                         "kn.claim_review_observations.v2",
                                         "kn.claim_review_packet.v1", "kn.claim_review_response.v1",
                                         "kn.claim_review_receipt.v3", "kn.claim_review_report.v3", "kn.claim_review_comparison.v3",
                                         "kn.claim_review_receipt.v4", "kn.claim_review_report.v4", "kn.claim_review_comparison.v4",
                                         "kn.claim_review_response.v2",
                                         "kn.claim_review_followups.v1", "kn.claim_review_comparison.v5",
                                         "kn.claim_review_followup_draft.v1", "kn.claim_review_followup_seal.v1",
                                         "kn.claim_review_followup_recorded.v1", "kn.claim_review_comparison.v6",
                                         "kn.claim_review_investigation.v1", "kn.claim_review_investigation_report.v1",
                                         "kn.claim_review_investigation_checkpoint.v1", "kn.claim_review_comparison.v7",
                                         "kn.claim_review_observations.v1", "kn.claim_review_observations_issued.v1",
                                         "kn.claim_review_investigation.v2", "kn.claim_review_investigation_report.v2",
                                         "kn.claim_review_display.v1", "kn.claim_review_checkpoint.v1",
                                         "kn.claim_cohort_package.v2", "kn.claim_cohort_report.v2",
                                         "kn.claim_execution_registration.v1", "kn.claim_execution_registered.v1",
                                         "kn.claim_execution_registration.v2", "kn.claim_execution_offer.v2",
                                         "kn.claim_execution_registration.v3", "kn.claim_execution_offer.v3",
                                         "kn.claim_execution_registration.v4", "kn.claim_execution_offer.v4",
                                         "kn.claim_execution_registration.v5",
                                         "kn.claim_execution_round.v1", "kn.claim_execution_report.v2",
                                         "kn.claim_references_report.v2",
                                         "kn.claim_execution_return.v2",
                                         "kn.offline_choice_receipt.v1",
                                         "kn.claim_execution_offer.v1", "kn.claim_execution_review.v1", "kn.claim_execution_admission.v1",
                                         "kn.claim_execution_return.v1", "kn.claim_execution_result.v1", "kn.claim_execution_deferred.v1",
                                         "kn.claim_execution_package.v1", "kn.claim_execution_report.v1",
                                         "kn.wait_reference_manifest.v1", "kn.wait_reference_archive.v1",
                                         "kn.wait_reference_report.v1", "kn.io_reference_journal.v1", "kn.io_reference_report.v1",
                                         "kn.wct_reference_report.v1",
                                         "kn.claim_references_archive.v1", "kn.claim_references_report.v1",
                                         "kn.disclosure_investigation.v1", "kn.disclosure_claim_proposal.v1",
                                         "kn.disclosure_investigation_plan.v1", "kn.irp_followup_request.v1",
                                         "kn.irp_followup_review.v1", "kn.irp_followup_receipt.v1",
                                         "kn.irp_followup_verification.v1", "kn.image_followup_request.v1",
                                         "kn.image_followup_review.v1", "kn.image_followup_receipt.v1",
                                         "kn.image_followup_verification.v1", "kn.offline_claim_request.v1",
                                         "kn.followup_resolution.v1", "kn.followup_claim_proposal.v1",
                                         "kn.journal_followup_request.v1", "kn.journal_followup_review.v1",
                                         "kn.journal_followup_receipt.v1", "kn.journal_followup_publication.v1",
                                         "kn.journal_followup_verification.v1", "kn.journal_followup_resolution.v1",
                                         "kn.journal_followup_claim_proposal.v1",
                                         "kn.offline_claim_review.v1", "kn.offline_claim_assessment.v1")]
        rows.extend([dict(worker_sha256="w", model_sha256="m", facts_sha256="f", prompt="example"),
                     dict(arms=[], cases=[]), dict(plan_base64="a", records_base64={}),
                     dict(paired_correct=None, questions=[]), dict(source_sha256="s", claim="c", reference="unknown"),
                     dict(verified_correct_yield={}, known_answer_accuracy={}),
                     dict(matches_reference=None, result_present=False, choice=None),
                     dict(file={}, original_base64="a"), dict(admission_sha256="a", process={}, assessment_sha256=None),
                     dict(admission_sha256="a", broker_confirmed=False),
                     dict(broker_pid=7, frame_hex="ab"), dict(registration_sha256="r", worker_receipts=["probe"]),
                     dict(cost_plan={}, worker_receipts=[]), dict(prefix_sha256="p", position=2),
                     dict(peak_win32=0, peak_job_bytes="7"), dict(by_first_arm=[], paired=None),
                     dict(arm2_minus_arm1={}, eligible={}),
                     dict(repeat_order="r", slots=4), dict(both_receipts={}, same_choice={}, changed_choice={}),
                     dict(both_orders={}, arm2_minus_arm1={}), dict(matches_independent_by_round=[], claim="c"),
                     dict(round_scores=[], repeated={}), dict(paired_costs={}, distinct_sources=1),
                     dict(boot_sha256="b", windows_build=1, pointer_bits=64), dict(first_arm=1, environment={}),
                     dict(arm=1, accounting={}, measured={}, metrics={}),
                     dict(window_ns="2", elapsed_ns="1", peak_job_bytes="9"),
                     dict(win32=0, active=1, total=1, user_100ns="1", kernel_100ns="1",
                          read_operations="1", write_operations="1"),
                     dict(token_ids=[0, 1, 2], choice_replayed=True), dict(confirmed_workers={}, replayed_cpu_choices={}),
                     dict(sandbox_verified=True, image_matched=True, created_100ns="1"),
                     dict(prompt_delivered=False, process_times={}, image_binding=None),
                     dict(registration_sha256="r", case=1, arm=1), dict(confirmed_brokers={}, execution_scope="s"),
                     dict(trial_schema="legacy"), dict(split_sha256="s"), dict(development_plans_sha256=["d"]),
                     dict(development_originals=1, evaluation_originals=1),
                     dict(reviewer_sha256="r"), dict(review_session="n"), dict(review_receipt_sha256="a"),
                     dict(review_displays_sha256="p"), dict(review_started_ns="0"), dict(review_finished_ns="1"),
                     dict(review_followup="none"), dict(review_choice="A"), dict(review_elapsed_ns="1"),
                     dict(review_prompt_sha256="d"),
                     dict(review_assignment_sha256=None), dict(available_advice_rounds=None),
                     dict(followup_rubric_sha256=None), dict(acceptable_followups=["none"]),
                     dict(followup_nonce=None), dict(followup_match=False), dict(followup_known=False),
                     dict(followup_attestation={}), dict(evaluator_sha256=None), dict(followup_rationale="private"),
                     dict(followup_decided_utc=None), dict(followup_sealed_utc=None),
                     dict(followup_draft_base64=""), dict(followup_draft_sha256=None),
                     dict(followup_agreement=None), dict(with_correct_verdict=None),
                     dict(review_observations=None), dict(review_observations_sha256=None),
                     dict(review_conditions=None), dict(material_by_role=None),
                     dict(first_checkpoints=None), dict(observation_packets=None),
                     dict(review_set_sha256=None), dict(verified_observation_roles=None),
                     dict(four_reviewer_times=None), dict(observed_minus_standard_gap_ns=None),
                     dict(observed_minus_standard_ns=None), dict(known_final_pairs=None), dict(final_abstentions=None),
                     dict(review_measurement=None), dict(observation_check=None),
                     dict(observation_value=None), dict(observation_checks=None),
                     dict(paired_observations=None), dict(matched_over_available=None),
                     dict(matched_and_correct_over_registered=None),
                     dict(investigation_choice=None), dict(investigation_note=None),
                     dict(investigation_note_sha256=None), dict(investigation_sha256=None),
                     dict(investigation_state=None), dict(investigation_outcomes=None),
                     dict(investigation_elapsed_ns=None), dict(investigation_setup_ns=None),
                     dict(investigation_response_ns=None), dict(review_pair_complete=None),
                     dict(investigation_final_choice=None), dict(investigation_combined_ns=None),
                     dict(paired_combined_times=None),
                     dict(review_isolation_nonce=None), dict(review_packet_sha256=None),
                     dict(review_packets=None), dict(review_displays=None),
                     dict(review_ready_ns=None), dict(review_setup_ns=None), dict(review_response_ns=None),
                     dict(paired_setup_times=None), dict(paired_response_times=None),
                     dict(paired_reviews=None), dict(paired_answers=None),
                     dict(paired_followup_changes=None), dict(paired_known_answers=None),
                     dict(paired_review_times=None), dict(assisted_minus_unaided_ns=None),
                     dict(assisted_only_correct=None), dict(unaided_only_correct=None),
                     dict(both_correct_with_advice=None), dict(unaided_ns=None),
                     dict(assisted_ns=None), dict(assisted_view=None),
                     dict(claim_report_sha256="c"), dict(claim_group_reference="registered"),
                     dict(claim_independence_groups=[]), dict(claim_sample_families=[]),
                     dict(fully_cpu_verified={}), dict(fully_verified_known={}),
                     dict(claim_corpus_sha256="c"), dict(claim_evaluation_layer="owned_fixture"),
                     dict(development_sample_families=2), dict(evaluation_sample_families=2),
                     dict(development_independence_groups=3), dict(evaluation_independence_groups=3),
                     dict(plan_sha256="a", bindings=[]),
                     dict(operation="o", request_sha256="r", head_sha256="h", journal_sha256="j"),
                     dict(manifest_base64="b", checkpoints_base64=[]),
                     dict(owner_reference="refuted", owner_evidence_id="x"),
                     dict(retained_operations={}, adjudicated_claims={}), dict(owner_scores=[], paired_owner_correct=None),
                     dict(terminal_reference="unknown", terminal_evidence_id=None),
                     dict(terminal_scores=[], paired_terminal_correct=None),
                     dict(terminal_outcome=None, win32_matches=None), dict(block_status=0, block_information="0"),
                     dict(actor_reference="unknown", actor_evidence_id=None),
                     dict(independent_reference="unknown", independent_evidence_id=None),
                     dict(source_base64={}, captures_base64={}), dict(decisions_sha256="d", challenge="c"),
                     dict(scope_qualified=True, observation_sha256="s"), dict(independent_scores=[], paired_verified=None),
                     dict(fully_verified_sources={}, confirmed_verified_over_registered={}),
                     dict(matches_independent=[None], frozen_verdict=None),
                     dict(paired_fully_verified_sources={}, paired_correct={}),
                     dict(positive_exclusions={}, adjudicated_claims={}), dict(frozen_deferral=None, frozen_replay="complete"),
                     dict(actor_scores=[], paired_actor_correct=None), dict(actor_transcripts=[], journal_sha256="j"),
                     dict(directions=[], reciprocal=False, repeated=False), dict(wait_lines=[], owner_lines=[]),
                     dict(state="root_only_without_call", owner_lines=[]),
                     dict(manifest_sha256="d", facts_sha256="f", model_claims_verified=False),
                     dict(worker_sha256="w", model_sha256="m", generated_tokens=1, text="example"),
                     dict(worker_sha256="w", model_sha256="m", prompt_sha256="p", choice="A"),
                     dict(max_model_calls=1, prompt_sha256="p", choices={}),
                     dict(manifest_sha256="d", facts_sha256="f", claims=[]),
                     dict(manifest_sha256="d", facts_sha256="f", hypotheses=[]),
                     dict(claim="fixture", proposed_verdict="refuted", result="verified"),
                     dict(selected_claims=[], inconclusive_claims=[], stop_reason="complete"),
                     dict(affected_claims=[], evidence_ids=[], requirement="missing"),
                     dict(raw_replay_sha256="a", publication_replay_sha256="b"),
                     dict(investigation_sha256="i", publication_file_sha256="f", original_capture_sha256="c"),
                     dict(original_file_sha256="a", restored_file_sha256="b", inputs_sha256="c"),
                     dict(original_proof_sha256="a", restored_proof_sha256="b"),
                     dict(max_model_calls=1, claim="q", evidence=[], choices={}),
                     dict(prompt_sha256="s", choice="C", proposal=None, investigation=None),
                     dict(review_sha256="r", receipt_sha256="s", claims=[]),
                     dict(receipt_verified=True, review_sha256="r", receipt_sha256="s"),
                     dict(original_proposal_sha256=None, investigation_sha256="i"),
                     dict(revision_sha256=None, all_revisions_verified=None),
                     dict(proposed_verdict="refuted", result="verdict_not_established", agrees_with_update=True),
                     dict(original_check=None, previous_verdict="inconclusive"),
                     dict(verified=True, review_sha256="r", receipt_sha256="s"),
                     dict(retained_sequences=[0, 2], added_sequences=[1], preserved_tail_bytes=0),
                     dict(affected_claims=[], max_restored_lines=32, original_sha256="a"),
                     dict(previous_evidence_ids=[], restored_evidence_ids=[], restored_verdict="supported"),
                     dict(review_sha256="r", receipt_sha256="s", replay_status="complete"),
                     dict(claim="example", previous_verdict="inconclusive", evidence_ids=[])])
        for row in rows:
            for document in (row, dict(outer=[row])):
                raw = json.dumps(document)
                for text in (raw, "console output\n" + raw[:-1]):
                    for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                        self.assertIn("private-evidence-bundle", {r["rule"] for r in AUDIT.inspect("renamed.txt", text.encode(encoding))},
                                      (row, text, encoding))
        ordinary = json.dumps(dict(worker_sha256="w", model_sha256="m")).encode()
        self.assertFalse(AUDIT.inspect("build-inputs.txt", ordinary))
        self.assertFalse(AUDIT.inspect("build-inputs.txt", json.dumps(dict(review_sha256="r", receipt_sha256="s")).encode()))

    def test_rotation_inventories_and_exports(self):
        for filename in ("source.knetlset", "source.knetlset.pending-1", "controller.knetlowner"):
            self.assertIsNotNone(AUDIT.path_rule(filename))
        rows = (dict(schema="kn.etl_rotation_inventory.v1"), dict(schema="kn.etl_rotation_set.v1"),
                dict(ordinal=1, etl_bytes="8", etl_sha256="digest"),
                dict(win32_status=0, final_ordinal=3, log_buffers_lost=0),
                dict(ordinal=1, expected_bytes=8, observed_bytes=8))
        for row in rows:
            wrapped = json.dumps(dict(outer=dict(inner=row))).encode()
            for text in (wrapped, wrapped[:-3], wrapped.decode().encode("utf-16-le")):
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", text)})
        header = json.dumps(dict(typ="kn.etl_rotation_inventory.v1+jws", alg="ES256")).encode()
        payload = json.dumps(dict(schema="kn.etl_rotation_inventory.v1", members=["x" * 5500])).encode()
        for part in (header, payload):
            encoded = base64.urlsafe_b64encode(part).rstrip(b"=")
            self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", encoded)})
        self.assertFalse(AUDIT.inspect("unrelated.json", json.dumps(dict(ordinal=1, observed_bytes=8)).encode()))

    def test_minidump_observation_archive(self):
        self.assertEqual(AUDIT.path_rule(".kniat-replay-owned/copied.bin"), "local-state-directory")
        for name in ("saved.KNIATARCHIVE", ".kniatarchive.pending-owned", ".KNIAT-RECOVER-owned.partial"):
            self.assertEqual(AUDIT.path_rule(name), "private-container-or-capture")
        for data in (b"KNMDIAT1", b"KNMDIAT1" + bytes(100)):
            self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.bin", data)})
        for row in (dict(schema="kn.minidump_iat_archive.v1"), dict(packing_reader_sha256="a" * 64),
                    dict(original_report_reproduced=True, report_sha256="b" * 64),
                    dict(pending_archive_sha256="c" * 64),
                    dict(retained_prefix_bytes="4294967297", appended_bytes="0")):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                found = AUDIT.inspect("excerpt.txt", json.dumps(row).encode(encoding))
                self.assertIn("private-evidence-bundle", {f["rule"] for f in found})
        self.assertFalse(AUDIT.inspect("guide.md", b"Replay a kn.minidump_iat_archive.v1 result."))

    def test_private_archive_scan_accounts_for_all_bytes_with_bounded_reads(self):
        class ArchiveStream(io.BytesIO):
            def read(self, size=-1):
                if not 0 <= size <= 1 << 20:
                    raise AssertionError("archive payload read exceeded the chunk limit")
                return super().read(size)

        for name, prefix, rule in (("renamed.bin", b"KNMDIAT1", "private-evidence-bundle"),
                                   ("renamed.bin", b"MDMP\x93\xa7", "private-user-minidump"),
                                   (".KNIAT-Recover-owned.partial", b"partial", "private-container-or-capture"),
                                   (".kniatarchive.pending-owned", b"damaged", "private-container-or-capture")):
            data = prefix + bytes((2 << 20) + 7)
            with ArchiveStream(data) as stream:
                size, findings = AUDIT.inspect_stream(name, stream)
                self.assertEqual(size, len(data))
                self.assertEqual([f["rule"] for f in findings], [rule])

    def test_portable_approval_evidence(self):
        for name in ("case.knapprovalarchive", ".knapprovalarchive.pending-owned"):
            self.assertEqual(AUDIT.path_rule(name), "private-container-or-capture")
        self.assertEqual(AUDIT.path_rule(".knapproval-replay-owned/raw.json"), "local-state-directory")
        for data in (b"KNAPARC1", b"KNAPARC1" + bytes(100)):
            self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.dat", data)})
        for row in (dict(schema="kn.image_approval_archive_result.v1"), dict(current_windows_verification=None),
                    dict(original_windows_verification={}), dict(archive_requires_efs=True, journal_head_sha256="pin")):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                data = ("receipt\n" + json.dumps(row)).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", data)})

    def test_native_loader_window_evidence(self):
        for item in (dict(schema="kn.image_loader_window.v1"), dict(capture_start_qpc="4", capture_end_qpc="9"),
                     dict(strictly_inside_reads=["1"], image={}), dict(recorded_loader_interval=False),
                     dict(loader_marker_status=0, loader_marker_submitted=True),
                     dict(read="1", address="12", start_qpc="5", end_qpc="6"), dict(previous_image={}, next_image={}),
                     dict(collector_generation={}, target_generation={}), dict(schema="kn.image_loader_window_replay.v1"),
                     dict(read_window_in_attested_etl=False), dict(expected_etl_sha256="x", expected_recipe_sha256="y"),
                     dict(claim_publication_sha256="a", replayed_page_sha256="b"), dict(schema="kn.image_observation_pair.v1"),
                     dict(supporting_reads=["1"], observed_bytes_sha256="sample"), dict(read_start_qpc="2", read_end_qpc="3"),
                     dict(earlier_read_end_qpc="3", later_read_start_qpc="7"), dict(observed_bytes_equal=False, differing_byte_count="1"),
                     dict(schema="kn.image_observation_pair.v2"), dict(original_query_pointer="/sample", overlap_bytes="2"),
                     dict(continuous_committed_image_contradicted=None), dict(whole_range_free_in_one_query=True),
                     dict(continuous_reservation_contradicted=True), dict(query_address="8", region_bytes="4"),
                     dict(mapping_queries=[], capture_end_qpc="8")):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                raw = ("result " + json.dumps(item)).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", raw)})

    def test_saved_etl_comparison_archives_and_excerpts(self):
        self.assertEqual(AUDIT.path_rule(".knbench-etl-abc/summary.txt"), "local-state-directory")
        for item in (b"KNETLBC1", b"KNETLBC1" + bytes(17), b"KNETLBB1", b"KNETLBB1" + bytes(17), b"KNCORP1\0", b"KNCORP1\0" + bytes(12),
                     b"KNEVSUB1", b"KNEVSUB1" + bytes(12)):
            self.assertIn("private-benchmark-package", {f["rule"] for f in AUDIT.inspect("renamed.bin", item)})
        for row in (dict(schema="kn.etl_reader_archive.v1"), dict(schema="kn.etl_reader_comparison.v1"),
                    dict(schema="kn.etl_reader_build_comparison.v1"), dict(schema="kn.etl_reader_build_archive.v1"),
                    dict(schema="kn.etl_reader_build_evaluation.v1"),
                    dict(created_100ns="1", exited_100ns="2", pid=7), dict(role="baseline", binary_sha256="b", process_times=None),
                    dict(candidate_minus_baseline_ns=None, attempts=[1, 2], first="baseline"),
                    dict(source_sha256="s", config_sha256="c", binaries={}, order=[]),
                    dict(schema="kn.etl_reader_evaluation.v1"), dict(schema="kn.etl_reader_comparison.v2"),
                    dict(schema="kn.etl_reader_evaluation.v2"), dict(retained_sha256="digest", byte_count=17),
                    dict(unresolved_opcode_names=0, supported_descriptors=2), dict(tracerpt=None, verdict="reader_unavailable", native=None),
                    dict(before_sha256="a", after_sha256="b", expected_sha256="c")):
            text = "export\n" + json.dumps(dict(payload=row), indent=2)[:-3]
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("excerpt.txt", text.encode(encoding))})
        for text in ("Files Processed:\r\n\tsource.etl", "Files Processed:\n\toriginal\nTotal Buffers Processed 1\n"):
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                self.assertIn("private-tracerpt-summary", {f["rule"] for f in AUDIT.inspect("summary.data", text.encode(encoding))})
        self.assertFalse(AUDIT.inspect("guide.md", b"The kn.etl_reader_comparison.v1 archive retains tracerpt output."))

    def test_registered_etl_campaign(self):
        distinct = (dict(plan_sha256="a", slot=2, ticket="t", admission_id="i"),
                    dict(admission_sha256="a", tick_ns="2", outcome="os_error"),
                    dict(planned_slots=2, plan_sha256="a"),
                    dict(observation="read", file_bytes=11, prefix_sha256="digest"),
                    dict(domain="admission", role="etl", expected_sha256="a", observed_sha256="b"),
                    dict(corpus_base64="example"), dict(unselected_eligible_case_ids=["a"]),
                    dict(agreement_per_planned_group=None, agreement_per_comparable_group=None),
                    dict(by_independence_group={}, unselected_corpus_cases=1),
                    dict(case_id="a", sample_family="family", partition="heldout", independence_group="group"),
                    dict(case_id="a", supplied_source_partition="development", acquisition="pin_mismatch"),
                    dict(agreement_per_planned=None, agreement_per_comparable=None),
                    dict(pairs_per_slot=2, tools={}, tickets=[]), dict(pairs_per_slot=2, reader_order=[]),
                    dict(compared_pairs_per_planned={}, pair_status_counts={}),
                    dict(fully_compared_groups_per_planned={}, selected_independence_groups=1),
                    dict(baseline="b", candidate="c", tracerpt="w"),
                    dict(acquisition="published", source_sha256="s", evidence="missing", comparison=None),
                    dict(acquisition="published", source_sha256="s", evidence="missing", pair=None))
        for value in [*distinct, *(dict(schema=s) for s in AUDIT.ETL_COMPARISON_SCHEMAS)]:
            sample = "retained\n" + json.dumps(dict(data=value), indent=2)[:-3]
            for enc in ("utf-8", "utf-16-le", "utf-16-be"):
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("excerpt.txt", sample.encode(enc))})
        self.assertFalse(AUDIT.inspect("guide.md", b"The kn.etl_reader_campaign.v1 snapshot records registered slots."))

    def test_private_operation_journal(self):
        for path in ("operations.KNMCPJOURNAL", "operations.knmcpjournal.tmp.1", "renamed.bin"):
            self.assertIn("private-operation-journal", {r["rule"] for r in AUDIT.inspect(path, b"KNMCPJ1\0ciphertext")})
        self.assertEqual(AUDIT.inspect("journal.cpp", b'const char* prefix = "KNMCPJ1";'), [])

    def test_private_query_reservation(self):
        uri = "kn://operations/next"
        record = dict(schema="kn.mcp_query_reservation.v1", tool="timeline.query",
                      operation_id="8" * 32, admitted=False, automatic_retry=False)
        body = json.dumps(record, separators=(",", ":"))
        resource = dict(uri=uri, mimeType="application/json", text=body)
        wire = json.dumps(dict(jsonrpc="2.0", result=dict(contents=[resource]), id=12))
        call = json.dumps(dict(name="timeline.query", arguments=dict(limit="1", operation_id=record["operation_id"])))
        reordered = json.dumps(dict(arguments=dict(operation_id=record["operation_id"]), name="timeline.query"))
        escaped = call.replace("operation_id", r"operation_\u0069d")
        for value in (body, "partial " + body[:-10], wire, "reply " + wire[:-22], call, reordered, escaped):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                with self.subTest(size=len(value), encoding=encoding):
                    self.assertIn("private-evidence-bundle", {
                        r["rule"] for r in AUDIT.inspect("renamed.dat", value.encode(encoding))})
        ordinary = json.dumps(dict(name="timeline.query", arguments=dict(limit="1")))
        separate = json.dumps(dict(name="operations.get", arguments=dict(operation_id=record["operation_id"])))
        for safe in (uri, record["schema"], json.dumps({"timeline_query_reservation": uri}),
                     ordinary, ordinary + "\n" + separate, separate + "\n" + ordinary):
            self.assertEqual(AUDIT.inspect("usage.md", safe.encode()), [])

    def test_pending_io_trace_pages_and_assessment(self):
        for name in ("report.KNIOTRACE", "report.kniotrace.pending-1"):
            self.assertEqual(AUDIT.path_rule(name), "private-container-or-capture")
        for data in (b"KNIT", b"KNIT\x01", b"KNIT" + bytes.fromhex("0100000088020000") + bytes(636)):
            self.assertIn("private-pending-io-trace", {r["rule"] for r in AUDIT.inspect("renamed.dat", data)})
        self.assertEqual(AUDIT.inspect("guide.md", b"KNIT pages are little endian."), [])
        schema = "kn.pending_io_trace.v1"
        for data in (json.dumps({"items": [], "schema": schema}),
                     "log\n" + json.dumps({"schema": schema, "requests": []}, indent=2)[:-2]):
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                self.assertIn("private-evidence-bundle",
                              {r["rule"] for r in AUDIT.inspect("renamed.txt", data.encode(encoding))})
        self.assertFalse(AUDIT.inspect("guide.md", ("Replay returns " + schema).encode()))

    def test_pending_read_graph_evidence(self):
        fields = ("pending_read_graphs", "trace_chain_edges", "trace_chain_qpc",
                  "trace_chain_waiting_ticks", "trace_condition_edge", "trace_fifo_pairs",
                  "trace_fifo_qpc", "trace_fifo_wait_qpc", "trace_issuer",
                  "trace_queue_comparisons", "trace_queue_end_bounds", "trace_queue_joint_ticks",
                  "trace_queue_majority", "trace_queue_off_cpu_ticks", "trace_queue_path", "trace_queue_ready_ticks",
                  "trace_queue_ticks", "trace_queue_waiting_ticks", "trace_queued_edge",
                  "trace_result_overlap_qpc", "trace_sample", "trace_service_edge")
        schemas = ("kn.pending_io_graph.v1", "kn.pending_io_graph_check.v1",
                   "kn.scheduler_wait_overlap.v21", "kn.scheduler_wait_receipt.v21")
        fragments = [json.dumps(dict(status="partial", schema=name))[:-1] for name in schemas]
        fragments.extend(json.dumps({key: []})[1:-1] for key in fields)
        for fragment in fragments:
            for codec in ("utf-8", "utf-8-sig", "utf-16-le", "utf-16-be"):
                with self.subTest(fragment=fragment, codec=codec):
                    rules = {r["rule"] for r in AUDIT.inspect("export.log", fragment.encode(codec))}
                    self.assertIn("private-evidence-bundle", rules)
        self.assertFalse(AUDIT.inspect("guide.md", b"Use --wait-graph for kn.pending_io_graph.v1."))

    def test_pending_read_signal_evidence(self):
        for data in (b"KNIT\x04", b"KNIT" + bytes.fromhex("0400000088020000") + bytes(636)):
            self.assertIn("private-pending-io-trace", {r["rule"] for r in AUDIT.inspect("copy.bin", data)})
        fields = ("trace_first_signal", "trace_signal_sequences", "trace_signal_source",
                  "trace_signal_span", "trace_signal_sample_qpc", "trace_signal_vs_wait",
                  "trace_dequeue_vs_signal", "trace_return_minus_signal_ticks", "trace_wake_escalated",
                  "trace_signal_edge", "trace_signal_node", "trace_signal_timing", "trace_signal_vs_episode",
                  "trace_ready_minus_signal_ticks", "trace_dispatch_minus_signal_ticks",
                  "trace_signal_calls", "trace_signal_comparisons")
        schemas = ("kn.pending_io_trace.v9", "kn.pending_io_graph.v3", "kn.pending_io_graph_check.v3",
                   "kn.scheduler_wait_overlap.v22", "kn.scheduler_wait_receipt.v22")
        fragments = [json.dumps(dict(version=4, schema=name))[:-1] for name in schemas]
        fragments.extend(json.dumps({key: None})[1:-1] for key in fields)
        for fragment in fragments:
            for codec in ("utf-8", "utf-8-sig", "utf-16-le", "utf-16-be"):
                with self.subTest(fragment=fragment, codec=codec):
                    rules = {r["rule"] for r in AUDIT.inspect("partial.log", fragment.encode(codec))}
                    self.assertIn("private-evidence-bundle", rules)
        self.assertFalse(AUDIT.inspect("guide.md", b"Use --signal-timing for kn.pending_io_trace.v9."))

    def test_intel_pt_private_records(self):
        for ext in ("knpt", "knptmeta", "knptreport", "knptstatement", "knptseries"):
            for suffix in ("", ".pending-1"):
                with self.subTest(ext=ext, suffix=suffix):
                    self.assertEqual(AUDIT.path_rule("run." + ext.upper() + suffix), "private-container-or-capture")
        psb = b"\x02\x82" * 8
        for raw in (psb[:8], psb, b"preamble" + psb + bytes(100)):
            with self.subTest(size=len(raw)):
                self.assertIn("private-intel-pt", {r["rule"] for r in AUDIT.inspect("renamed.dat", raw)})
        fields = ("pt_stream_sha256", "pt_decoder_sha256", "pt_cpu", "pt_vm_mode", "pt_stream_bytes",
                  "pt_reported_level", "pt_steps", "pt_checked_packets", "pt_checked_bytes", "pt_code_offset",
                  "pt_cross_check", "pt_cross_decoder", "pt_decision", "pt_statement",
                  "pt_target_ip", "pt_tip_offset", "pt_tip_bytes", "pt_series_sha256", "pt_segments",
                  "pt_segment_count", "pt_decoded_count", "pt_all_statements_authenticated",
                  "pt_series_order_authenticated", "pt_boundaries", "pt_boundary_issues", "pt_stream_offset",
                  "pt_from_tick", "pt_to_tick", "pt_unobserved_ticks", "pt_missing_samples",
                  "pt_series_statement", "pt_capture_stop", "pt_capture_segment_count", "pt_capture_members",
                  "pt_capture_ordinal", "pt_missing_segments", "pt_missing_ranges",
                  "pt_window_count", "pt_windows", "pt_resume_offset", "pt_disable_offset",
                  "pt_code_version", "pt_code_sha256")
        rows = [dict(schema="kn.intel_pt_" + part + ".v1") for part in ("segment", "flow", "replay", "statement")]
        rows.extend(dict(schema="kn.intel_pt_" + part + ".v2") for part in ("segment", "flow", "replay"))
        rows.extend(dict(schema="kn.intel_pt_" + part + ".v3") for part in ("flow", "replay"))
        rows.extend(dict(schema="kn.intel_pt_series" + part + ".v1") for part in ("", "_flow", "_replay", "_statement"))
        rows.extend(dict(schema="kn.intel_pt_series_" + part + ".v2") for part in ("flow", "replay"))
        rows.extend({name: None} for name in fields)
        for row in rows:
            for codec in ("utf-8", "utf-8-sig", "utf-16-le", "utf-16-be"):
                with self.subTest(row=row, codec=codec):
                    fragment = json.dumps(row)[1:-1].encode(codec)
                    self.assertIn("private-evidence-bundle",
                                  {r["rule"] for r in AUDIT.inspect("renamed.dat", fragment)})
        self.assertFalse(AUDIT.inspect("guide.md", b"Keep kn.intel_pt_segment.v1 private."))

    def test_signed_intel_pt_material(self):
        def encoded(obj):
            return base64.urlsafe_b64encode(json.dumps(obj, indent=2).encode()).decode().rstrip("=")

        for schema in ("kn.intel_pt_statement.v1", "kn.intel_pt_series_statement.v1"):
            header = encoded(dict(alg="ES256", typ=schema + "+jws"))
            claims = encoded(dict(role="capture_controller", schema=schema))
            for text in (header, claims, header + "." + claims + ".AAAA"):
                for codec in ("utf-8", "utf-8-sig", "utf-16-le", "utf-16-be"):
                    with self.subTest(schema=schema, size=len(text), codec=codec):
                        findings = AUDIT.inspect("copy.txt", ("copy\n" + text).encode(codec))
                        self.assertIn("private-evidence-bundle", {r["rule"] for r in findings})
        self.assertFalse(AUDIT.inspect("guide.md", b"Use kn.intel_pt_statement.v1+jws for PT."))

    def test_pending_page_audit_evidence(self):
        for raw in (b"KNPA", b"KNPA\x01", b"KNPA"+bytes.fromhex("01000000202c000080000000")+bytes(11280)):
            with self.subTest(size=len(raw)):
                self.assertIn("private-pending-io-trace", {r["rule"] for r in AUDIT.inspect("renamed.dat", raw)})
        fields = ("trace_page_audit_hex", "trace_page_peer_epoch", "trace_page_audit",
                  "trace_page_audit_verified", "trace_page_entries", "trace_page_header_sha256",
                  "trace_page_recorded", "trace_page_dropped", "trace_page_replies_matched",
                  "trace_page_rejections_matched")
        schemas = ("kn.pending_read_run.v2", "kn.pending_read_control.v2",
                   "kn.pending_read_cost_plan.v2", "kn.pending_read_cost_order.v2",
                   "kn.pending_read_cost_report.v2", "kn.pending_read_cost_receipt.v2",
                   "kn.scheduler_wait_overlap.v33", "kn.scheduler_wait_receipt.v33")
        fragments = [json.dumps(dict(schema=value))[:-1] for value in schemas]
        fragments.extend(json.dumps({key: None})[1:-1] for key in fields)
        for fragment in fragments:
            for codec in ("utf-8", "utf-8-sig", "utf-16-le", "utf-16-be"):
                with self.subTest(fragment=fragment, codec=codec):
                    rules = {r["rule"] for r in AUDIT.inspect("partial.dat", fragment.encode(codec))}
                    self.assertIn("private-evidence-bundle", rules)
        self.assertEqual(AUDIT.inspect("guide.md", b"KNPA records in kn.pending_read_run.v2."), [])

    def test_pipe_read_control_evidence(self):
        for path in ("local.KNPIPECONTROL", "local.knpipecontrol.pending-1"):
            self.assertEqual(AUDIT.path_rule(path), "private-container-or-capture")
        fields = ("pipe_read_comparison", "trace_pipe_ack", "trace_pipe_ack_qpc",
                  "trace_pipe_across_cancel", "trace_pipe_admitted_qpc", "trace_pipe_before_write_ticks",
                  "trace_pipe_cancel_qpc", "trace_pipe_cancelled", "trace_pipe_client",
                  "trace_pipe_compared_waits", "trace_pipe_continuous_waits", "trace_pipe_done_qpc",
                  "trace_pipe_intervals", "trace_pipe_matched_samples", "trace_pipe_matches",
                  "trace_pipe_pending", "trace_pipe_reads", "trace_pipe_report",
                  "trace_pipe_report_sha256", "trace_pipe_results", "trace_pipe_rounds",
                  "trace_pipe_separated", "trace_pipe_sha256", "trace_pipe_verified",
                  "trace_pipe_write_qpc", "trace_pipe_written",
                  "trace_pipe_clock", "trace_pipe_clock_matched", "trace_pipe_clock_sha256",
                  "trace_pipe_provider", "trace_pipe_enable", "trace_pipe_register",
                  "trace_pipe_unregister", "trace_pipe_launch_bounds", "trace_pipe_marks",
                  "trace_pipe_mark_records", "trace_pipe_mark_bounds", "trace_pipe_writer_pid",
                  "trace_pipe_writer_tid",
                  "trace_pipe_observer", "trace_pipe_action_qpc", "trace_pipe_waits",
                  "trace_watch_exit", "trace_watch_sample_inside", "trace_pipe_waiting_samples",
                  "trace_pipe_waits_verified", "trace_pipe_wait_alignment", "trace_pipe_aligned_waits",
                  "trace_watch_stage", "trace_watch_exchange", "trace_watch_value",
                  "trace_watch_command", "trace_watch_worker", "trace_watch_steps",
                  "trace_watch_final", "trace_watch_cut", "trace_watch_probe",
                  "trace_watch_armed", "trace_watch_call", "trace_watch_qpc",
                  "trace_watch_verified", "trace_watch_step", "trace_watch_action",
                  "trace_watch_change_qpc", "trace_watch_before_action", "trace_watch_return_delta_ticks",
                  "pipe_observer_comparison", "trace_watch_views", "trace_watch_rounds",
                  "trace_watch_view", "trace_watch_binding", "trace_watch_lifetime_qpc",
                  "trace_watch_matches", "trace_watch_issuer_samples", "trace_watch_ready_delta_ticks",
                  "trace_watch_dispatch_delta_ticks", "trace_watch_shared_qpc", "trace_watch_shared_ticks",
                  "trace_watch_matched_waits", "trace_watch_compared_waits", "trace_watch_shared_waits",
                  "trace_watch_shared_total_ticks",
                  "trace_ready_minus_action_ticks", "trace_ready_minus_watch_ticks",
                  "trace_read_clock", "trace_read_clock_matched", "trace_read_clock_sha256",
                  "trace_read_provider", "trace_read_enable", "trace_read_register",
                  "trace_read_unregister", "trace_read_launch_bounds", "trace_read_marks",
                  "trace_read_mark_records", "trace_read_mark_bounds", "trace_read_writer_pid",
                  "trace_read_writer_tid",
                  "pending_read_final", "trace_run_sha256", "trace_run_checks",
                  "trace_run_status_hex", "trace_run_pages_hex", "trace_run_cleanup_errors",
                  "trace_run_empty_ledgers", "trace_run_filter_absent", "trace_run_service_absent",
                  "trace_run_children_exited", "trace_run_ledger_verified", "trace_run_pending",
                  "trace_run_pages", "trace_run_expected", "trace_run_messages",
                  "trace_run_saved_pages",
                  "trace_cost_id", "trace_cost_prefix_sha256", "trace_cost_qpc", "trace_cost_job",
                  "trace_cost_pairs", "trace_cost_sha256", "trace_cost_loss",
                  "trace_pipe_cost_pairs", "trace_pipe_cost_qpc", "trace_pipe_cost_sha256",
                  "trace_pipe_job", "trace_pipe_plan_sha256", "trace_pipe_study_id",
                  "trace_pipe_study_sha256", "trace_pipe_trials")
        schemas = ("kn.pipe_read_control.v1", "kn.pipe_read_report.v1", "kn.pipe_read_receipt.v1",
                   "kn.scheduler_wait_overlap.v25", "kn.scheduler_wait_receipt.v25",
                   "kn.pipe_scheduler.v1", "kn.pipe_scheduler_owner.v1",
                   "kn.pipe_scheduler_started.v1", "kn.pipe_scheduler_cleanup.v1",
                   "kn.pipe_scheduler_receipt.v1", "kn.scheduler_wait_overlap.v26",
                   "kn.scheduler_wait_receipt.v26",
                   "kn.pending_read_scheduler.v1", "kn.pending_read_scheduler_owner.v1",
                   "kn.pending_read_scheduler_started.v1", "kn.pending_read_scheduler_cleanup.v1",
                   "kn.pending_read_scheduler_receipt.v1", "kn.scheduler_wait_overlap.v27",
                   "kn.scheduler_wait_receipt.v27",
                   "kn.pending_read_run.v1", "kn.scheduler_wait_overlap.v28",
                   "kn.scheduler_wait_receipt.v28",
                   "kn.pipe_read_control.v2", "kn.pipe_read_report.v2",
                   "kn.pipe_read_receipt.v2", "kn.scheduler_wait_overlap.v29",
                   "kn.scheduler_wait_receipt.v29", "kn.scheduler_wait_overlap.v30",
                   "kn.scheduler_wait_receipt.v30",
                   "kn.scheduler_wait_overlap.v31", "kn.scheduler_wait_receipt.v31",
                   "kn.scheduler_wait_overlap.v32", "kn.scheduler_wait_receipt.v32",
                   "kn.pending_read_control.v1", "kn.pending_read_cost_plan.v1",
                   "kn.pending_read_cost_order.v1", "kn.pending_read_cost_slot.v1",
                   "kn.pending_read_cost_report.v1", "kn.pending_read_cost_receipt.v1",
                   "kn.pipe_cost_plan.v1", "kn.pipe_cost_study.v1",
                   "kn.pipe_cost_report.v1", "kn.pipe_cost_receipt.v1")
        fragments = [json.dumps(dict(schema=name))[:-1] for name in schemas]
        fragments.extend(json.dumps({key: None})[1:-1] for key in fields)
        for fragment in fragments:
            for codec in ("utf-8", "utf-8-sig", "utf-16-le", "utf-16-be"):
                with self.subTest(fragment=fragment, codec=codec):
                    rules = {r["rule"] for r in AUDIT.inspect("partial.log", fragment.encode(codec))}
                    self.assertIn("private-evidence-bundle", rules)
        self.assertFalse(AUDIT.inspect("guide.md", b"Use --pipe-reads for kn.pipe_read_control.v1."))

    def test_pending_read_completion_event_evidence(self):
        fields = ("trace_event_basic", "trace_event_bytes", "trace_event_change_qpc", "trace_event_cut",
                  "trace_event_cut_qpc", "trace_event_evidence", "trace_event_key", "trace_event_matches",
                  "trace_event_qpc", "trace_event_reset", "trace_event_return", "trace_event_round",
                  "trace_event_samples", "trace_event_states", "trace_event_status", "trace_completion_event",
                  "trace_event_edge", "trace_event_node", "trace_event_changes", "trace_event_comparisons",
                  "pending_read_events")
        schemas = ("kn.pending_io_callers.v4", "kn.pending_io_trace.v10", "kn.pending_io_graph.v4",
                   "kn.pending_io_graph_check.v4", "kn.scheduler_wait_overlap.v24", "kn.scheduler_wait_receipt.v24")
        fragments = [json.dumps(dict(schema=name))[:-1] for name in schemas]
        fragments.extend(json.dumps({key: None})[1:-1] for key in fields)
        for fragment in fragments:
            for codec in ("utf-8", "utf-8-sig", "utf-16-le", "utf-16-be"):
                with self.subTest(fragment=fragment, codec=codec):
                    rules = {r["rule"] for r in AUDIT.inspect("partial.log", fragment.encode(codec))}
                    self.assertIn("private-evidence-bundle", rules)
        self.assertFalse(AUDIT.inspect("guide.md", b"Use --read-events for kn.pending_io_trace.v10."))

    def test_pending_read_stack_evidence(self):
        fields = ("pending_read_stacks", "trace_stack_batch", "trace_stack_frames",
                  "trace_read_stack_queries", "trace_read_stacks")
        schemas = ("kn.scheduler_wait_overlap.v23", "kn.scheduler_wait_receipt.v23")
        fragments = [json.dumps(dict(schema=name))[:-1] for name in schemas]
        fragments.extend(json.dumps({key: None})[1:-1] for key in fields)
        for fragment in fragments:
            for codec in ("utf-8", "utf-8-sig", "utf-16-le", "utf-16-be"):
                with self.subTest(fragment=fragment, codec=codec):
                    rules = {r["rule"] for r in AUDIT.inspect("partial.log", fragment.encode(codec))}
                    self.assertIn("private-evidence-bundle", rules)
        self.assertFalse(AUDIT.inspect("guide.md", b"Use --read-ready-stack for kn.scheduler_wait_overlap.v23."))

    def test_pending_read_dequeue_evidence(self):
        for data in (b"KNIT\x03", b"KNIT" + bytes.fromhex("0300000088020000") + bytes(636)):
            self.assertIn("private-pending-io-trace", {r["rule"] for r in AUDIT.inspect("copy.bin", data)})
        fields = ("trace_queue", "trace_queue_state", "trace_enqueue_sequence", "trace_dequeue_sequence",
                  "trace_queue_span", "trace_queue_residence_ticks", "trace_dequeue_to_wait_ticks",
                  "trace_choice_to_dequeue_qpc")
        schemas = ("kn.pending_io_trace.v8", "kn.pending_io_graph.v2", "kn.pending_io_graph_check.v2")
        fragments = [json.dumps(dict(version=3, schema=name))[:-1] for name in schemas]
        fragments.extend(json.dumps({key: None})[1:-1] for key in fields)
        for fragment in fragments:
            for codec in ("utf-8", "utf-8-sig", "utf-16-le", "utf-16-be"):
                with self.subTest(fragment=fragment, codec=codec):
                    rules = {r["rule"] for r in AUDIT.inspect("partial.log", fragment.encode(codec))}
                    self.assertIn("private-evidence-bundle", rules)
        self.assertFalse(AUDIT.inspect("guide.md", b"Use --queue-timing for kn.pending_io_trace.v8."))

    def test_lower_read_wait_evidence(self):
        for data in (b"KNIT\x02", b"KNIT" + bytes.fromhex("0200000088020000") + bytes(636)):
            self.assertIn("private-pending-io-trace", {r["rule"] for r in AUDIT.inspect("copy.bin", data)})
        fields = ("trace_cancel_polled", "trace_decision_flags", "trace_decision_guards",
                  "trace_decision_wake", "trace_lower_wait", "trace_pending_to_wait_ticks",
                  "trace_pre_wait_ticks", "trace_wait_entry_vs_resume", "trace_wait_result",
                  "trace_wait_return_vs_resume", "trace_wait_sample_qpc", "trace_wait_sequences",
                  "trace_wait_span", "trace_wait_status", "trace_wait_to_decision_ticks",
                  "trace_wire_version")
        fragments = [json.dumps(dict(version=2, schema="kn.pending_io_trace.v7"))[:-1]]
        fragments.extend(json.dumps({key: 0})[1:-1] for key in fields)
        for fragment in fragments:
            for codec in ("utf-8", "utf-8-sig", "utf-16-le", "utf-16-be"):
                with self.subTest(fragment=fragment, codec=codec):
                    rules = {r["rule"] for r in AUDIT.inspect("partial.log", fragment.encode(codec))}
                    self.assertIn("private-evidence-bundle", rules)
        self.assertFalse(AUDIT.inspect("guide.md", b"Use --lower-waits for kn.pending_io_trace.v7."))

    def test_read_return_evidence(self):
        fields = ("read_resumption", "trace_accounted_ticks", "trace_api_end_qpc",
                  "trace_components", "trace_dispatch_minus_event_ticks", "trace_last_status_layer",
                  "trace_later_slot", "trace_layer_marks", "trace_lead_ticks",
                  "trace_post_status", "trace_ready_minus_event_ticks", "trace_remaining_intervals",
                  "trace_return_contributions", "trace_return_gap_ticks", "trace_return_paths",
                  "trace_return_splits", "trace_state_partition", "trace_status_to_return_ticks",
                  "trace_strictly_largest", "trace_observed_status_shift_ticks", "trace_post_status_shift_ticks")
        fragments = [json.dumps(dict(version=1, schema=s))[:-1] for s in
                     ("kn.scheduler_wait_overlap.v20", "kn.scheduler_wait_receipt.v20")]
        fragments.extend(json.dumps({field: 1})[1:-1] for field in fields)
        for fragment in fragments:
            for codec in ("utf-8", "utf-8-sig", "utf-16-le", "utf-16-be"):
                with self.subTest(fragment=fragment, codec=codec):
                    rules = {r["rule"] for r in AUDIT.inspect("partial.log", fragment.encode(codec))}
                    self.assertIn("private-evidence-bundle", rules)
        self.assertFalse(AUDIT.inspect("guide.md", b"Use --read-resumption to inspect read_resumption."))

    def test_private_read_launch_and_measurements(self):
        for path in ("launch.KNIOSCHEDULE", "launch.knioschedule.pending-1"):
            self.assertEqual(AUDIT.path_rule(path), "private-container-or-capture")
        fields = ("trace_launch_callers", "trace_launch_child", "trace_launch_close_qpc",
                  "trace_launch_created", "trace_launch_id", "trace_launch_ready_qpc",
                  "trace_launch_sha256", "pending_read_comparison", "matched_read_episodes",
                  "measured_read_pairs", "shared_held_waiting_ticks", "held_api_qpc",
                  "held_waiting_ticks", "held_ready_ticks", "scheduler_records")
        fragments = [json.dumps(dict(version=1, schema=s))[:-1] for s in
                     ("kn.pending_io_launch.v1", "kn.scheduler_wait_overlap.v19", "kn.scheduler_wait_receipt.v19")]
        fragments.extend(json.dumps({field: 1})[1:-1] for field in fields)
        for fragment in fragments:
            for codec in ("utf-8", "utf-8-sig", "utf-16-le", "utf-16-be"):
                with self.subTest(fragment=fragment, codec=codec):
                    rules = {r["rule"] for r in AUDIT.inspect("partial.log", fragment.encode(codec))}
                    self.assertIn("private-evidence-bundle", rules)
        self.assertFalse(AUDIT.inspect("guide.md", b"Use --pending-reads with launch.knioschedule."))

    def test_private_pending_worker_samples(self):
        fields = ("trace_in_shared_hold", "trace_io_flags", "trace_native_sample",
                  "trace_observed_state", "trace_process_created", "trace_qualified_controls",
                  "trace_qualified_holds", "trace_sample_api", "trace_sample_index",
                  "trace_sample_links", "trace_sample_phase", "trace_sample_qpc",
                  "trace_sample_relation", "trace_shared_hold_samples", "trace_wait_capture",
                  "trace_wait_clock_issue", "trace_wait_evidence", "trace_wait_reason",
                  "trace_worker_bindings", "trace_worker_handle", "trace_worker_plan",
                  "trace_worker_samples")
        fragments = [json.dumps(dict(version=1, schema=s))[:-1]
                     for s in ("kn.pending_io_callers.v3", "kn.pending_io_trace.v6")]
        fragments.extend(json.dumps({field: 1})[1:-1] for field in fields)
        for fragment in fragments:
            for codec in ("utf-8", "utf-8-sig", "utf-16-le", "utf-16-be"):
                with self.subTest(fragment=fragment, codec=codec):
                    rules = {r["rule"] for r in AUDIT.inspect("partial.log", fragment.encode(codec))}
                    self.assertIn("private-evidence-bundle", rules)
        self.assertFalse(AUDIT.inspect("guide.md", b"Use --read-waits to produce kn.pending_io_callers.v3."))

    def test_private_pending_read_diagnosis(self):
        fields = ("trace_alternatives", "trace_assessment", "trace_cancel_comparisons",
                  "trace_cancel_qpc_bounds", "trace_cancel_sequences", "trace_condition",
                  "trace_counterevidence", "trace_hypothesis", "trace_limit",
                  "trace_next_observation", "trace_read_diagnosis", "trace_read_explanations",
                  "trace_schedule_issue", "trace_source", "trace_support",
                  "trace_unobserved", "trace_vs_cancel_return", "trace_vs_cancel_start")
        schema = "kn.pending_io_trace.v5"
        fragments = [json.dumps(dict(version=1, schema=schema))[:-1]]
        fragments.extend(json.dumps({field: 1})[1:-1] for field in fields)
        for fragment in fragments:
            for codec in ("utf-8", "utf-8-sig", "utf-16-le", "utf-16-be"):
                with self.subTest(fragment=fragment, codec=codec):
                    rules = {r["rule"] for r in AUDIT.inspect("partial.log", fragment.encode(codec))}
                    self.assertIn("private-evidence-bundle", rules)
        self.assertFalse(AUDIT.inspect("guide.md", b"Use --diagnose for kn.pending_io_trace.v5."))

    def test_private_pending_read_timing(self):
        keys = ("trace_api_overlap_ticks", "trace_api_phase_ticks", "trace_api_span",
                "trace_control_clock", "trace_control_hz", "trace_disposition_sequence",
                "trace_disposition_vs_resume", "trace_event_probe", "trace_event_state",
                "trace_latency", "trace_overlap_ticks", "trace_page_qpc",
                "trace_pending_pair", "trace_pending_phase_ticks", "trace_pending_span",
                "trace_probe_error", "trace_probe_inside_pending", "trace_probe_qpc",
                "trace_probe_state", "trace_read_api", "trace_read_clock_issue",
                "trace_read_timing", "trace_reset_error", "trace_result_qpc",
                "trace_resume_qpc", "trace_send_qpc", "trace_submit_error",
                "trace_submit_qpc", "trace_timed_reads", "trace_union_ticks",
                "trace_worker_hz", "trace_worker_tid")
        inputs = [json.dumps(dict(version=1, schema=s))[:-1]
                  for s in ("kn.pending_io_callers.v2", "kn.pending_io_trace.v4")]
        inputs.extend(json.dumps({key: 1})[1:-1] for key in keys)
        for fragment in inputs:
            for codec in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                with self.subTest(fragment=fragment, codec=codec):
                    rules = {r["rule"] for r in AUDIT.inspect("fragment.txt", fragment.encode(codec))}
                    self.assertIn("private-evidence-bundle", rules)
        self.assertFalse(AUDIT.inspect("help.md", b"Replay kn.pending_io_trace.v4 with --callers."))

    def test_private_pending_read_caller_paths(self):
        for path in ("batch.KNIOCALLER", "batch.kniocaller.pending-1"):
            self.assertEqual(AUDIT.path_rule(path), "private-container-or-capture")

    def test_private_pending_read_callers(self):
        keys = ("trace_caller_admission_sequence", "trace_caller_bindings", "trace_caller_cancel",
                "trace_caller_child", "trace_caller_clock", "trace_caller_lower",
                "trace_caller_pages", "trace_caller_pending_sequence", "trace_caller_record",
                "trace_caller_record_sha256", "trace_caller_replies", "trace_caller_reply_index",
                "trace_caller_slot", "trace_caller_tid", "trace_caller_upper")
        inputs = [json.dumps(dict(version=1, schema=name))[:-1]
                  for name in ("kn.pending_io_callers.v1", "kn.pending_io_trace.v3")]
        inputs.extend(json.dumps({key: 1})[1:-1] for key in keys)
        for fragment in inputs:
            for codec in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                with self.subTest(fragment=fragment, codec=codec):
                    rules = {r["rule"] for r in AUDIT.inspect("partial.txt", fragment.encode(codec))}
                    self.assertIn("private-evidence-bundle", rules)
        self.assertFalse(AUDIT.inspect("note.md", b"Read a kn.pending_io_callers.v1 record."))

    def test_private_pending_io_history(self):
        fields = ("trace_duplicate_events", "trace_earlier_only_events", "trace_file_index",
                  "trace_file_observation", "trace_file_upper_status", "trace_files", "trace_layer_stages",
                  "trace_missing_events", "trace_observations", "trace_origins", "trace_pending_file",
                  "trace_pending_layers", "trace_pending_outcomes", "trace_pending_to_outcome",
                  "trace_retirement_sequence", "trace_upper_outcome_sequence")
        schema = "kn.pending_io_trace.v2"
        fragments = [json.dumps(dict(items=[], schema=schema)), "log\n" + json.dumps(dict(schema=schema))[:-1]]
        fragments.extend(json.dumps({key: None})[1:-1] for key in fields)
        for text in fragments:
            for codec in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                with self.subTest(text=text, codec=codec):
                    self.assertIn("private-evidence-bundle",
                                  {r["rule"] for r in AUDIT.inspect("renamed.txt", text.encode(codec))})
        self.assertFalse(AUDIT.inspect("reference.md", ("Replay returns " + schema + " with " + fields[0]).encode()))

    def test_private_symbol_index(self):
        for name in ("symbols.KNSYMIDX", "symbols.knsymidx.pending-1"):
            self.assertTrue(AUDIT.inspect(name, b"empty"))
        self.assertIn("private-symbol-index", {row["rule"] for row in AUDIT.inspect("renamed.bin", b"KNSYMIDX" + b"\0" * 248)})
        self.assertEqual(AUDIT.inspect("sample.cpp", b'const char* magic = "KNSYMIDX";'), [])

    def test_private_files(self):
        for name in (".env", ".env.production", "sub/.env.backup", "signing.pfx",
                     "capture.DMP", "auth.json", "mcp-endpoint.json", "sub/id_ed25519",
                     ".build/trace.json", "sub/.kn-live-dbg/session.json", "run.log", "wait.KNLAB",
                     "capture.KNIRP", "capture.knirp.pending-1", "session.KNIRPLEDGER", "session.knirpledger.pending-1", "capture.KNCASE", "capture.kncase.pending-123", "session.knledger", "session.knledger.pending-123",
                     "manifest.KNINDEX", "chunk.knchunk", "manifest.knindex.pending-123", "chunk.knchunk.pending-123",
                     "types.KNSCHEMA", "types.knschema.pending-123", "ref.knblob", "ref.knblob.pending-123",
                     "case.KNSCOPEAPPROVAL", "case.knscopeapproval.pending-1", "input.KNSCOPEBLOB", "input.knscopeblob.pending-1", "session.KNSCOPELEDGER", "session.knscopeledger.pending-1", "case.KNAPPROVALCASE", "case.knapprovalcase.pending-1", "session.KNAPPROVALLEDGER", "session.knapprovalledger.pending-1", "changes.KNCHANGE", "changes.knchange.pending-1", "policy.KNAPPROVAL", "policy.knapproval.pending-1", "capture.KNCAPTURE", "capture.kncapture.pending-1", "source.KNSOURCE", "source.knsource.pending-1", "session.KNSOURCELEDGER", "session.knsourceledger.pending-1", "session.KNCAPTURELEDGER", "session.kncaptureledger.pending-1", "recipe.KNVERIFY", "recipe.knverify.pending-123", "capture.KNTRACE", "capture.kntrace.pending-123",
                     "original.KNREADS", "original.knreads.pending-123", "session.KNREADLEDGER", "session.knreadledger.pending-123",
                     "slice.KNSLICE", "slice.knslice.pending-123", "sweep.KNSWEEP", "sweep.knsweep.pending-123",
                     "session.KNSESSION", "session.knsession.pending-123", "record.KNJSEG", "record.knjseg.pending-123",
                     "chunk.KNJINDEX", "head.knjindex.pending-123", "writer.knjlock", "store.KNSTORELOCK", "operation.KNGC", "1.kngcintent", "1.kngcreceipt", "retirement.KNRETIREMENT", "retirement.knretirement.pending-123", "1.kngcintent.pending-123", "1.kngcreceipt.pending-123", "store.KNPRIVACY", "store.knprivacy.pending-123", "facts.KNSHARE", "facts.knshare.pending-1", "redaction.KNREDACT", "redaction.knredact.pending-1", "transfer.KNSEND", "transfer.knsend.pending-1", "transfer.KNSENDRESULT", "transfer.knsendresult.pending-1"):
            with self.subTest(name=name):
                self.assertTrue(AUDIT.inspect(name, b"empty"))

    def test_safe_examples(self):
        text = b"KNLIVEDBG_OPENROUTER_API_KEY=sk-or-replace-me\nAPI_KEY=sk-replace-me\n"
        self.assertEqual(AUDIT.inspect(".env.example", text), [])
        self.assertEqual(AUDIT.inspect("notes.md", b"sha256=" + b"a1" * 32), [])

    def test_paired_replay_hash_map(self):
        # Older public validation reports store one replay digest as a string.
        scalar = json.dumps(dict(report="sample", replay_sha256="a" * 64))
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            self.assertFalse(AUDIT.inspect("validation.json", scalar.encode(encoding)))
            for suffix in ("{", '{"reader.py":"digest"}}]}'):
                sample = 'record\n{"copy":[{"replay_sha256": ' + suffix
                rules = {f["rule"] for f in AUDIT.inspect("copy.txt", sample.encode(encoding))}
                self.assertIn("private-evidence-bundle", rules)

    def test_image_permission_query_exports(self):
        page = dict(reply_valid=True, translated_bytes=1, all_user=False, any_nx=True)
        receipt = dict(schema="kn.image_permission_queries.v1", pages=[page])
        encoded = json.dumps(receipt)
        # KMON persists evidence values as strings. A log may end mid-value.
        event = json.dumps(dict(evidence=dict(image_permission_queries_json=encoded)))
        cases = [encoded + "\n" + encoded, event, event[:event.index("schema")],
                 "prefix\n" + encoded[:-1], json.dumps([receipt]), json.dumps(page),
                 json.dumps(dict(root_revalidated=False, entry_read_status_available=False))]
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            for i, sample in enumerate(cases):
                with self.subTest(encoding=encoding, case=i):
                    rules = {f["rule"] for f in AUDIT.inspect("copy.txt", sample.encode(encoding))}
                    self.assertIn("private-evidence-bundle", rules)
            for public in ("kn.image_permission_queries.v1", json.dumps(dict(reply_valid=True)),
                           json.dumps([dict(all_user=False, any_nx=True), dict(translated_bytes=1, reply_valid=True)])):
                self.assertEqual(AUDIT.inspect("notes.txt", public.encode(encoding)), [])

    def test_private_process_inventory(self):
        counts = dict(nonempty_visited=7, processes=2, threads=4, unclassified=1, system_seen=True)
        attempt = dict(sequence=1, outcome="object_type", reads={}, classification=counts)
        receipt = dict(schema="kn.process_cid_attempts.v1", maximum_attempts=3, setup_reads={}, attempts=[attempt])
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            for obj in (counts, attempt, dict(attempt, classification=None), receipt, dict(cid_attempts=receipt),
                        dict(setup_reads={}, maximum_attempts=3), dict(owner_projection={}),
                        dict(eligible_by_mask=[], reserved_by_mask=[]), dict(schema="kn.process_discovery.v1")):
                sample = json.dumps(obj, indent=2)
                for fragment in (sample, "log " + sample[:-1], json.dumps([obj])):
                    rules = {f["rule"] for f in AUDIT.inspect("copy.txt", fragment.encode(encoding))}
                    self.assertIn("private-evidence-bundle", rules)
            for note in (receipt["schema"], json.dumps(dict(classification=None, sequence=1)),
                         json.dumps([dict(nonempty_visited=2), dict(system_seen=True, unclassified=1)])):
                self.assertFalse(AUDIT.inspect("note.txt", note.encode(encoding)))

    def test_private_revisit_coverage(self):
        group = dict(revisited=2, repeat_successes=8)
        visits = dict(schema="kn.candidate_revisits.v1", initial=dict(tail=group))
        event = dict(evidence=dict(candidate_revisits_json=json.dumps(visits)))
        summary = dict(retained=4, waiting_for_first=1, observed_once=1, revisited=2)
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            for value in (group, summary, visits, event, dict(candidate_gaps_json="{}"),
                          dict(schema="kn.candidate_gaps.v1")):
                sample = json.dumps(value)
                for fragment in (sample, "log " + sample[:-1], json.dumps([value])):
                    rules = {f["rule"] for f in AUDIT.inspect("copy.txt", fragment.encode(encoding))}
                    self.assertIn("private-evidence-bundle", rules)
            for note in (visits["schema"], json.dumps(dict(revisited=1)),
                         json.dumps([dict(repeat_successes=1), dict(revisited=1)])):
                self.assertFalse(AUDIT.inspect("note.txt", note.encode(encoding)))

    def test_private_candidate_batches(self):
        batch = dict(schema="kn.candidate_batch.v1", batch=1, status="measured")
        fields = dict(timed_successes=0, success_revisits=0, left_observed=None)
        summary = dict(candidate_slots=12, batch_rows=3, inventory_incomplete=1)
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            for item in (batch, dict(candidate_batch_json="{}"), fields, summary,
                         dict(schema="kn.candidate_outcomes.v1"), dict(candidate_outcomes_json="{}"),
                         dict(candidate_sessions=[]), dict(faults=False, events=4, jsonl_hex="7b7d0a"),
                         dict(missing_context=0, supplement_rows=2, missing_supplements=0),
                         dict(rotation_sha256="a" * 64),
                         dict(scan_schedule=None),
                         dict(timed_scans=3, period_ms=5000, max_dispatch_gap_ms=None),
                         dict(by_dispatch=1, during_preparation=1, after_start_without_calls=0, after_start_with_calls=2),
                         dict(bytes=1200, rows=4, first_seq=8, last_seq=11, rotation_sha256="b" * 64),
                         dict(exit_and_zero_threads=1, zero_threads=0),
                         dict(reconciled_flags_unavailable=0, reconciled_transition=1)):
                sample = json.dumps(item, indent=2)
                for fragment in (sample, "log " + sample[:-1], json.dumps([item])):
                    rules = {f["rule"] for f in AUDIT.inspect("copy.txt", fragment.encode(encoding))}
                    self.assertIn("private-evidence-bundle", rules)
            for note in (batch["schema"], json.dumps(dict(success_revisits=0)),
                         json.dumps([dict(by_dispatch=1), dict(during_preparation=2),
                                     dict(after_start_without_calls=3), dict(after_start_with_calls=4)]),
                         json.dumps([dict(exit_and_zero_threads=1), dict(zero_threads=1)]),
                         json.dumps([dict(candidate_slots=2), dict(batch_rows=1, inventory_incomplete=0)])):
                self.assertFalse(AUDIT.inspect("note.txt", note.encode(encoding)))

    def test_private_arrival_counts(self):
        counts = dict(scope="candidate_arrivals", entered=4, reserved=4, paired=3, single_cost=False)
        report = dict(arrival_reservation=counts)
        event = dict(evidence=dict(arrival_reservation_json=json.dumps(counts)))
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            for item in (counts, report, event, [report]):
                sample = json.dumps(item, indent=2)
                for fragment in (sample, sample[:-1]):
                    findings = AUDIT.inspect("copy.txt", fragment.encode(encoding))
                    self.assertIn("private-evidence-bundle", {f["rule"] for f in findings})
            self.assertFalse(AUDIT.inspect("note.txt", json.dumps(dict(reserved=4, paired=3)).encode(encoding)))

    def test_process_root_rechecks(self):
        binding = dict(start_ms="1", end_ms="2", result="root_changed", lookup={}, creation_read=None)
        page = dict(process_recheck=binding)
        envelope = dict(schema="kn.image_permission_queries.v2", pages=[page])
        truncated = "log " + json.dumps(page).partition(":")[0] + ":"
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            for sample in (json.dumps(envelope), json.dumps(binding), json.dumps(page, indent=2),
                           truncated, json.dumps(dict(schema=envelope["schema"]))):
                rules = {f["rule"] for f in AUDIT.inspect("trace.txt", sample.encode(encoding))}
                self.assertIn("private-evidence-bundle", rules)
            for note in (envelope["schema"], json.dumps(dict(result="matched", creation_read=None))):
                self.assertEqual(AUDIT.inspect("notes.txt", note.encode(encoding)), [])

    def test_private_translation_metadata(self):
        read = dict(level=3, copy_attempted=True, ntstatus=0, requested_bytes=8, transferred_bytes=8)
        receipt = dict(status_domain="ntstatus", walk_status=0, paging_levels=4, entry_reads=[read])
        page = dict(walk_receipt_requested=True, walk_receipt=receipt)
        bundle = dict(schema="kn.image_permission_queries.v3", pages=[page])
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            for content in (read, [read], receipt, page, bundle, dict(walk_receipt=None),
                            dict(entry_recheck=None), dict(entry_pairs_matched=1, translation_calls=2),
                            dict(schema="kn.image_permission_queries.v4", pages=[dict(entry_recheck=page)]),
                            dict(schema="kn.image_permission_queries.v5"),
                            dict(declared_executable=4, positions_remaining=1),
                            dict(retry_page=True, image_bytes=4097),
                            dict(ns=5, lookups=1, translations=0, slice={}),
                            dict(cycles=1, calls_per_cycle=1, median_ns=1234, p95_ns=1234),
                            dict(schema="kn.image_permission_series.v1"),
                            dict(schema="kn.native_connection_test.v2")):
                text = json.dumps(content, indent=2)
                for fragment in (text, text[:-1]):
                    findings = AUDIT.inspect("copy.txt", fragment.encode(encoding))
                    self.assertIn("private-evidence-bundle", {f["rule"] for f in findings})
            self.assertFalse(AUDIT.inspect("note.txt", json.dumps(dict(level=1, ntstatus=0)).encode(encoding)))

    def test_private_native_probe_including_detached_calls(self):
        session = dict(size=24, flags=1, owner_pid=701, current_pid=701, open_handle_count=2, reserved=0)
        version = dict(size=24, abi=17, major=0, minor=6, max_transfer_bytes=1048576, flags=5)
        query = dict(delivered=True, win32_status=0, returned_bytes=24, reply=session)
        failed = dict(delivered=False, win32_status=234, returned_bytes=8, reply=None)
        report = dict(schema="kn.native_connection_probe.v1", open_win32_status=0,
                      version_query=dict(query, reply=version), session_query=query, rejection=None)
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            for content in (session, version, query, failed, report, [report], dict(native_connection=None),
                            dict(schema=report["schema"]), dict(open_win32_status=2),
                            dict(version_query=None, session_query=None)):
                text = json.dumps(content, indent=2)
                for fragment in (text, "log " + text[:-1]):
                    findings = AUDIT.inspect("copy.txt", fragment.encode(encoding))
                    self.assertIn("private-evidence-bundle", {f["rule"] for f in findings})
            for note in (report["schema"], json.dumps(dict(returned_bytes=4, reply=None)),
                         json.dumps(dict(current_pid=1, open_handle_count=1))):
                self.assertFalse(AUDIT.inspect("note.txt", note.encode(encoding)))

    def test_connection_reports_stay_private_without_slices(self):
        record = dict(schema="kn.native_connection_test.v1", levels=4, rounds=16)
        totals = dict(closed_before_submission=1, call_intervals_overlap=15)
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            for sample in (json.dumps(record), json.dumps(totals), json.dumps([record]),
                           "log\n" + json.dumps(record)[:-1], json.dumps(totals, indent=2)):
                rules = {f["rule"] for f in AUDIT.inspect("trace.txt", sample.encode(encoding))}
                self.assertIn("private-evidence-bundle", rules)
            for note in (record["schema"], json.dumps(dict(call_intervals_overlap=1))):
                self.assertEqual(AUDIT.inspect("notes.txt", note.encode(encoding)), [])

    def test_renamed_evidence_stays_private(self):
        for schema in ("kmon.bundle.v1", "kmon.bundle.v2", "kmon.evidence.v1", "kmon.evidence.v2", "kn.temporal_facts.v1", "kn.evidence_publication.v1", "kn.evidence_arrival.v1", "kn.evidence_mapping.v1", "kn.evidence_allocation.v1", "kn.evidence_event_time.v1", "kn.evidence_etw_delivery.v1", "kmon.evidence_session.v1",
                       "kn.evidence_inventory.v1", "kn.evidence_inventory_chunk.v1", "kn.observation_read.v1", "kn.read_set.v1", "kn.type_schema.v1",
                       "kn.evidence_session.v1", "kn.evidence_journal_segment.v1", "kn.evidence_journal_recovery.v1",
                       "kn.evidence_journal_index.v1", "kn.evidence_journal_index_chunk.v1", "kn.evidence_store_inventory.v1",
                       "kn.evidence_gc_policy.v1", "kn.evidence_gc_policy.v2", "kn.evidence_gc_policy.v3", "kn.evidence_retirement_policy.v1", "kn.evidence_retirement_policy.v2", "kn.evidence_retirement_policy.v3", "kn.evidence_retirement.v1", "kn.evidence_retirement.v2", "kn.evidence_retirement.v3", "kn.evidence_collection_retention.v1", "kn.evidence_retirement_result.v1", "kn.evidence_gc_operation.v1", "kn.evidence_gc_intent.v1", "kn.evidence_gc_receipt.v1", "kn.evidence_gc_result.v1", "kn.image_retention.v1", "kn.image_read_drops.v1", "kn.evidence_private_store.v1", "kn.evidence_privacy.v1",
                    "kn.minimized_image_facts.v1", "kn.minimized_irp_facts.v1", "kn.redaction_manifest.v1", "kn.redaction_manifest.v2", "kn.disclosure_package.v1", "kn.disclosure_review.v1", "kn.disclosure_transfer_intent.v1", "kn.disclosure_transfer_result.v1",
                       "kn.irp_capture.v1", "kn.irp_capture.v2", "kn.irp_replay.v1", "kn.irp_capture_session.v1", "kn.irp_retention.v1", "kn.irp_retention_keys.v1", "kn.irp_claim_report.v1", "kn.irp_claim_publication.v1", "kn.routed_reads.v1", "kn.image_reads.v1", "kn.image_reads.v2", "kn.image_reads.v3", "kn.image_read_session.v1",
                       "kn.image_slice.v1", "kn.image_slice.v2", "kn.image_slice_proof.v1", "kn.image_slice_inputs.v1", "kn.image_slice_replay.v1",
                       "kn.image_sweep.v1", "kn.image_sweep_replay.v1", "kn.image_sweep_proof.v1", "kn.image_sweep_graph.v1",
                       "kn.translation_receipt.v1", "kn.image_permission_queries.v1", "kn.image_permission_queries.v2", "kn.native_connection_test.v1", "kn.dump_read.v1", "kn.dump_read.v2", "kn.dump_initialization.v1",
                       "kn.authorized_image_changes.v1", "kn.image_approval_policy.v1", "kn.image_change_assessment.v1", "kn.image_scope_change_assessment.v1", "kn.image_scope_approval_publication.v1", "kn.image_scope_approval_collection.v1", "kn.image_scope_approval_replay.v1", "kn.image_scope_approval_session.v1", "kn.image_approval_publication.v1", "kn.image_approval_replay.v1", "kn.image_approval_collection.v1", "kn.image_approval_session.v1", "kn.image_recipe.v1", "kn.image_recipe.v2", "kn.image_recipe.v3", "kn.process_image_mappings.v1", "kn.process_image_mapping_assessment.v1", "kn.image_replay.v1", "kn.image_capture.v1", "kn.image_capture.v2", "kn.image_capture.v3", "kn.image_capture_collection.v1", "kn.image_capture_session.v1", "kn.image_proof.v1", "kn.image_claim_report.v1", "kn.image_claim_publication.v1", "kn.image_scope_claim_publication.v1", "kn.capture_scheduling.v1", "kn.reference_scheduling.v1", "kn.reference_scheduler_test.v1", "kn.image_scheduling.v1", "kn.image_scheduler_test.v1", "kn.discovery_scheduling.v1", "kn.discovery_scheduler_test.v1", "kn.discovery_scheduler_fixtures.v1", "kn.user_inventory.v1", "kn.user_module_observation_debt.v1", "kn.owned_module_workload.v1", "kn.user_inventory_test.v1", "kn.user_inventory_fixtures.v1", "kn.user_deep_scheduling.v1", "kn.user_deep_test.v1", "kn.user_deep_fixtures.v1", "kn.analysis_scheduling.v1", "kn.analysis_scheduler_test.v1", "kn.analysis_scheduler_fixtures.v1", "kn.publication_scheduling.v1", "kn.publication_timing.v1", "kn.collection_timing.v1", "kn.page_io.v1", "kn.page_publication.v1", "kn.artifact_io.v1", "kn.artifact_publication.v1",
                    "kn.sweep_io.v1", "kn.sweep_publication.v1",
                    "kn.publication_load_test.v1", "kn.publication_load_analysis.v1",
                    "kn.page_reporting.v1", "kn.page_reporting_test.v1", "kn.page_reporting_analysis.v1",
                    "kn.diagnostic_drain.v1", "kn.diagnostic_drain.v2", "kn.diagnostic_drain.v3", "kn.diagnostic_drain_analysis.v1",
                    "kn.record_cost.v1", "kn.record_cost.v2", "kn.record_cost.v3", "kn.record_cost.v4",
                    "kn.record_classification.v1", "kn.record_classification.v2", "kn.pop_handoff.v1", "kn.pop_handoff.v2",
                    "kn.record_events_test.v1", "kn.record_events_analysis.v1", "kn.kmon_live_sources.v1",
                    "kn.consumer_gaps.v1", "kn.consumer_gap_analysis.v1",
                    "kn.image_drain_test.v1", "kn.image_drain_analysis.v1", "kn.image_drain_series.v1",
                    "kn.analysis_load_test.v1", "kn.analysis_load_analysis.v1",
                    "kn.preparation_load_test.v1", "kn.preparation_load_analysis.v1",
                    "kn.idle_load_test.v1", "kn.idle_load_analysis.v1",
                    "kn.idle_load_test.v2", "kn.idle_load_analysis.v2", "kn.analysis_waits.v1",
                    "kn.idle_load_test.v3", "kn.idle_load_analysis.v3", "kn.analysis_waits.v2",
                    "kn.idle_load_test.v4", "kn.idle_load_analysis.v4", "kn.analysis_waits.v3",
                    "kn.idle_load_test.v5", "kn.idle_load_analysis.v5", "kn.idle_load_plan.v2",
                    "kn.idle_load_evaluation.v2",
                    "kn.idle_load_test.v6", "kn.idle_load_analysis.v6", "kn.idle_load_plan.v3",
                    "kn.idle_load_evaluation.v3",
                    "kn.idle_load_test.v7", "kn.idle_load_analysis.v7", "kn.idle_load_plan.v4",
                    "kn.idle_load_evaluation.v4", "kn.analysis_idle.v2", "kn.analysis_idle_test.v2",
                    "kn.idle_load_test.v8", "kn.idle_load_analysis.v8", "kn.idle_load_plan.v5",
                    "kn.idle_load_evaluation.v5", "kn.idle_load_test.v9", "kn.idle_load_analysis.v9",
                    "kn.page_backlog.v1",
                    "kn.paired_idle_plan.v1", "kn.paired_idle_plan.v2", "kn.paired_idle_plan.v3", "kn.paired_idle_plan.v4", "kn.paired_idle_plan.v5",
                    "kn.paired_idle_plan.v6", "kn.paired_idle_plan.v7", "kn.paired_idle_plan.v8", "kn.paired_idle_plan.v9",
                    "kn.paired_idle_plan.v10", "kn.paired_idle_plan.v11", "kn.paired_idle_plan.v12", "kn.paired_idle_plan.v13",
                    "kn.paired_idle_plan.v14", "kn.paired_idle_plan.v15", "kn.paired_idle_plan.v16", "kn.paired_idle_plan.v17", "kn.paired_idle_plan.v18",
                    "kn.consumer_states.v2",
                    "kn.paired_idle_evaluation.v1", "kn.consumer_states.v1",
                    "kn.consumer_dispatch.v1", "kn.page_volume_space.v1", "kn.capture_requests.v1",
                    "kn.capture_requests.v2", "kn.capture_requests.v3",
                    "kn.writer_intervals.v1",
                    "kn.wait_handoff.v1", "kn.last_record_dispatch.v1", "kn.consumer_cycles.v1", "kn.writer_runtime.v1",
                    "kn.preparation_worker_delivery.v1", "kn.preparation_worker_activity.v1", "kn.diagnostic_admissions.v1",
                    "kn.idle_load_test.v11", "kn.idle_load_analysis.v11", "kn.idle_load_plan.v8", "kn.idle_load_evaluation.v8",
                    "kn.idle_load_test.v10", "kn.idle_load_analysis.v10", "kn.idle_load_plan.v7", "kn.idle_load_evaluation.v7",
                    "kn.idle_load_plan.v6", "kn.idle_load_evaluation.v6", "kn.analysis_idle.v3", "kn.analysis_idle_test.v3",
                    "kn.analysis_idle.v4", "kn.analysis_idle_test.v4",
                    "kn.analysis_waits.v4",
                    "kn.analysis_wait_lag.v1",
                    "kn.pressure_repeats.v1", "kn.pressure_roster.v1", "kn.pressure_shutdown.v1",
                    "kn.pressure_wakes_test.v1", "kn.pressure_wakes.v1",
                    "kn.pressure_wakes_test.v2", "kn.pressure_wakes.v2",
                    "kn.pressure_wakes_test.v3", "kn.pressure_wakes.v3",
                    "kn.pressure_wakes_test.v4", "kn.pressure_wakes.v4",
                    "kn.routed_pressure_test.v1", "kn.routed_pressure_analysis.v1",
                    "kn.flush_observer_test.v1", "kn.flush_observer_analysis.v1", "kn.writer_flush_samples.v1",
                    "kn.page_pacing_test.v1", "kn.page_pacing.v1",
                    "kn.page_pacing_test.v2", "kn.page_pacing.v2",
                    "kn.page_pacing_test.v3", "kn.page_pacing.v3",
                    "kn.page_pacing_test.v4", "kn.page_pacing.v4",
                    "kn.page_pacing_test.v5", "kn.page_pacing.v5",
                    "kn.page_pacing_test.v6", "kn.page_pacing.v6",
                    "kn.page_pacing_test.v7", "kn.page_pacing.v7", "kn.page_pacing.v8",
                    "kn.page_pacing_test.v8", "kn.page_pacing.v9",
                    "kn.page_pacing_test.v9", "kn.page_pacing.v10",
                    "kn.page_ceiling_exclusions.v1", "kn.page_ceiling_guard.v1",
                    "kn.page_ceiling_plan.v1", "kn.page_ceiling_snapshot.v1",
                    "kn.page_ceiling_evaluation.v1", "kn.registered_poll_intervals.v1",
                    "kn.page_delay_peak.v1", "kn.analysis_wait_peak.v1", "kn.pipeline_delay_test.v1", "kn.pipeline_delay_report.v1",
                    "kn.analysis_resume.v1", "kn.pipeline_delay_test.v2", "kn.pipeline_delay_report.v2",
                    "kn.analysis_work.v1", "kn.pipeline_delay_test.v3", "kn.pipeline_delay_report.v3",
                    "kn.pipeline_delay_test.v4", "kn.pipeline_delay_report.v4", "kn.pipeline_delay_report.v5",
                    "kn.journal_steps.v1", "kn.journal_steps.v2",
                    "kn.idle_load_plan.v1", "kn.idle_load_start.v1", "kn.idle_load_attempt.v1",
                    "kn.idle_load_snapshot.v1", "kn.idle_load_evaluation.v1",
                    "kn.image_content_handoff.v1",
                    "kn.preparation_delivery.v1", "kn.preparation_worker_signals.v1", "kn.preparation_dispatch.v1",
                    "kn.analysis_idle.v1", "kn.analysis_idle_test.v1", "kn.analysis_idle_report.v1", "kn.publication_picker_test.v1", "kn.publication_writer_test.v1", "kn.layout_collection_scheduling.v1", "kn.layout_verification_scheduling.v1", "kn.layout_scheduler_test.v1", "kn.layout_scheduling_fixture.v1", "kn.image_reference_preparation.v1", "kn.image_preparation_test.v1", "kn.image_preparation_core.v1",
                       "kn.evidence_graph.v1", "kn-live-dbg.hidden-process.v1", "kn.process_reads.v1", "kn.process_inventory_reads.v1", "kn.process_cid_attempts.v1", "kn.process_discovery.v1", "kn.candidate_revisits.v1", "kn.candidate_gaps.v1", "kn.candidate_batch.v1", "kn.candidate_outcomes.v1", "kn.process_supplement_reads.v1", "kn.process_scan_budget.v1", "kn.execution_evidence.v1", "kn.irp_observation.v1",
                       "kn.execution_trace.v1", "kn.execution_trace_query.v1", "kn.mcp_operation.v1",
                       "kn.benchmark_corpus.v1", "kn.benchmark_results.v1", "kn.benchmark_report.v1",
                       "kn.owned_module_benchmark.v1", "kn.owned_module_truth.v1", "kn.owned_module_evaluation.v1"):
            data = json.dumps({"schema": schema, "payload": {"bytes_hex": "c3"}})
            for encoding in ("utf-8", "utf-16"):
                self.assertIn("private-evidence-bundle",
                              {f["rule"] for f in AUDIT.inspect("renamed.json", data.encode(encoding))})

    def test_earlier_timedemo_logs(self):
        for name in ("game.out", "game.err", "reader.err"):
            for path in (name, "study/01-idle/" + name, "private\\01-observe\\" + name.upper()):
                self.assertEqual(AUDIT.path_rule(path), "private-container-or-capture")
            self.assertIsNone(AUDIT.path_rule("other-" + name))
            self.assertIsNone(AUDIT.path_rule(name + ".txt"))

    def test_private_workload_coverage(self):
        fields = (
            "workload_roster_sha256", "workload_counts", "workload_studies", "workload_kind", "workload_status",
            "workload_plan_sha256", "workload_reader_sha256", "workload_settings", "workload_replay_sha256",
            "workload_metrics", "clr_observation", "paired_positions", "controls_bracket_hunt",
            "eligible_observation", "published_observation", "investigations_per_eligible_hour",
            "unmatched_pair_numbers", "paired_cost_changes", "rotation_observations", "mapped_intervals",
            "intervals_with_scan", "no_scan_ordinals", "compared_submission", "compared_display_sync",
            "reader_costs", "reader_slots", "all_reader_costs", "eligible_reader_costs", "reader_metrics",
            "registered_reader_slots", "published_reader_slots", "eligible_reader_slots", "terminal_processes",
            "terminal_counters", "reader_elapsed_ns", "native_sampling", "clr_reader_bracket_100ns", "clr_reader", "clr_reader_cost",
            "registered_scans", "recorded_scans", "timed_scans", "scan_window_sum_100ns", "consecutive_scan_gaps",
            "registered_scan_gaps", "timed_scan_gaps", "matched_scan_gaps", "longest_matched_gap",
            "beyond_pause_100ns", "both_targets_matched",
            "clr_pair_runs", "clr_epoch_qpc", "clr_timed_requests", "missed_clr_slots", "outside_clr_gaps",
            "clr_run_coverage", "clr_slot_outcomes", "scheduled_clr_requests", "clr_control_requests",
            "clr_worker_states", "matched_clr_observation", "clr_pair_summaries",
            "clr_outside_scan_gaps", "workload_source_sha256",
            "clr_checkpoint_index", "clr_checkpoint_sha256", "clr_ready_worker", "clr_arm_state",
            "clr_reader_start_sha256", "clr_launch_100ns", "clr_launch_qpc", "publisher_generation_confirmed",
            "clr_checkpoint_replay", "clr_native_publication", "clr_native_observation",
            "clr_progress_count", "clr_progress_sha256", "clr_arm_progress", "clr_call", "clr_worker_reply",
            "clr_acknowledged_requests", "clr_unconfirmed_requests", "clr_replies", "clr_reader_exit", "clr_progress_recording",
            "clr_recording_windows", "clr_progress_comparison", "clr_recording_metrics", "clr_recording_matches",
            "clr_progress_enabled", "clr_recording_cost", "clr_reply_branch_ns", "clr_exit_branch_ns",
            "logged_pairs", "control_branch_ns", "scheduled_branch_ns", "exit_branch_ns",
            "sealed_clr_arms", "sealed_clr_requests", "unsealed_clr_requests", "clr_pair_plan_schema",
            "clr_dispatch_timing", "clr_dispatch_waits", "missed_cutoff_positions", "slot_budget_ticks",
            "dispatch_wait_ticks", "prior_at_target", "missed_at_cutoff", "earlier_roundtrips", "declaration_phase",
            "before_prior_response_ticks", "prior_response_gap_ticks", "after_prior_response_ticks",
            "dispatch_wait_sum_ticks", "dispatch_wait_union_ticks", "pending_inside_request_ticks",
            "pending_outside_request_ticks", "peak_pending_dispatches", "longest_pending_span",
            "clr_worker_clock", "worker_received_qpc", "worker_ready_qpc",
            "clr_worker_timing", "worker_phase", "worker_state",
            "to_worker_ticks", "worker_interval_ticks", "to_controller_ticks",
            "receive_to_jit_ticks", "load_to_ready_ticks",
            "to_worker_ns", "worker_interval_ns", "to_controller_ns",
            "receive_to_jit_ns", "load_to_ready_ns",
            "clr_observation_complete", "clr_request_deltas", "clr_pair_metrics", "clr_slot_outcome",
            "registered_clr_comparisons", "matched_clr_comparisons", "dispatch_lag_ns", "declaration_ns",
        )
        schemas = ("kn.hunt_workload_coverage.v1", "kn.hunt_workload_costs.v1",
                   "kn.hunt_workload_coverage.v2", "kn.hunt_workload_costs.v2",
                   "kn.hunt_clr_checkpoint.v1", "kn.hunt_clr_checkpoint_receipt.v1",
                   "kn.hunt_clr_checkpoint_replay.v1", "kn.hunt_clr_checkpoint_dispatch.v1",
                   "kn.hunt_clr_reader_start.v1", "kn.hunt_clr_publication_replay.v1",
                   "kn.hunt_clr_progress_plan.v1", "kn.hunt_clr_progress.v1", "kn.hunt_clr_progress_receipt.v1", "kn.hunt_clr_progress_replay.v1",
                   "kn.hunt_clr_overhead_plan.v1",
                   "kn.hunt_workload_coverage.v3", "kn.hunt_workload_costs.v3",
                   "kn.hunt_clr_pairs_plan.v1", "kn.hunt_clr_pairs_arm.v1",
                   "kn.hunt_clr_pairs.v1", "kn.hunt_clr_pairs_replay.v1",
                   "kn.hunt_clr_pairs_capture.v1", "kn.hunt_clr_dispatch.v1",
                   "kn.hunt_clr_pairs_plan.v2", "kn.hunt_clr_pairs_arm.v2",
                   "kn.hunt_clr_pairs.v2", "kn.hunt_clr_pairs_replay.v2",
                   "kn.hunt_clr_pairs_capture.v2", "kn.hunt_clr_dispatch.v2")
        for obj in [*(dict(schema=k) for k in schemas), *({field: 1} for field in fields)]:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                for sample in (json.dumps([dict(detail=obj)]), "log " + json.dumps(obj)[:-1]):
                    flags = AUDIT.inspect("renamed.txt", sample.encode(encoding))
                    self.assertIn("private-evidence-bundle", {f["rule"] for f in flags}, obj)
        for schema in schemas:
            self.assertFalse(AUDIT.inspect("help.md", ("Keep " + schema + " private.").encode()))

    def test_registered_poll_schema_in_log(self):
        for schema in ("kn.page_queue_evidence.v1",
                       "kn.balanced_ceiling_plan.v1", "kn.balanced_ceiling_evaluation.v1",
                       "kn.registered_poll_intervals.v1", "kn.page_ceiling_exclusions.v1", "kn.page_ceiling_guard.v1",
                       "kn.page_ceiling_plan.v1", "kn.page_ceiling_snapshot.v1", "kn.page_ceiling_evaluation.v1"):
            data = json.dumps(dict(schema=schema))
            for text in ("log " + data, "log " + data[:-1], json.dumps([dict(details=json.loads(data))])):
                for encoding in ("utf-8", "utf-16le", "utf-16be"):
                    flags = AUDIT.inspect("renamed.txt", text.encode(encoding))
                    self.assertIn("private-evidence-bundle", {f["rule"] for f in flags}, schema)
        self.assertFalse(AUDIT.inspect("help.md", b"Keep kn.registered_poll_intervals.v1 private."))

    def test_writer_queue_arrival_fragments(self):
        fields = (
            "overdue_requests", "overdue_request_totals", "overdue_flushes", "overdue_request_comparison",
            "long_only_prepare_us", "long_only_write_us", "long_only_to_flush_us",
            "long_only_flush_us", "long_only_close_us", "long_only_report_us",
            "long_only_pressure_us", "long_only_image_reads_us", "long_only_evidence_bundle_us",
            "long_only_manifest_us", "long_only_before_first_dispatch_us", "long_only_between_jobs_us",
            "short_only_prepare_us", "short_only_write_us", "short_only_to_flush_us",
            "short_only_flush_us", "short_only_close_us", "short_only_report_us",
            "short_only_pressure_us", "short_only_image_reads_us", "short_only_evidence_bundle_us",
            "short_only_manifest_us", "short_only_before_first_dispatch_us", "short_only_between_jobs_us",
            "both_prepare_us", "both_write_us", "both_to_flush_us",
            "both_flush_us", "both_close_us", "both_report_us",
            "both_pressure_us", "both_image_reads_us", "both_evidence_bundle_us",
            "both_manifest_us", "both_before_first_dispatch_us", "both_between_jobs_us",
            "overdue_request_pairs", "overdue_request_deltas", "long_late_pages", "long_waiting_pages",
            "long_page_wait_us", "short_late_pages", "short_waiting_pages", "short_page_wait_us",
            "long_only_us", "short_only_us", "both_us", "long_flush_long_only_us",
            "long_flush_short_only_us", "long_flush_both_us", "short_flush_long_only_us",
            "short_flush_short_only_us", "short_flush_both_us",
            "final_queue_work", "complete_jobs", "complete_job_us", "partial_jobs", "partial_job_us",
            "zero_tick_jobs", "job_overlap_us", "mean_job_us", "count_term_us", "mean_term_us", "one_sided_us",
            "more_complete_jobs", "comparable_means", "higher_mean", "both_increased", "longer_job_overlap",
            "request_close", "request_close_comparison", "request_close_pairs", "by_short_close", "short_close_change",
            "until_last_read_us", "until_last_close_us", "last_page_stages_us", "waits_before_last_read_us",
            "prior_wait_overlap_us", "queued_same", "queued_other", "queue_without_pressure_us", "limit_overlap",
            "longer_last_page_stages", "longer_queue_parts", "longer_queue_without_pressure", "later_read_starts",
            "baseline_slot", "candidate_slot",
            "writer_limit_shutdown", "writer_limit_groups", "unclocked_crossing_slots", "limit_to_resume_us",
            "admissions_at_limit", "survivors_at_limit", "survivors_unordered", "survivors_after_limit",
            "survivors_after_resume", "normal_pops_after_resume", "first_survivor_minus_resume_us",
            "first_excess_minus_limit_us", "survivor_totals",
            "shutdown_studies", "shutdown_slots", "terminal_backlog", "shutdown_groups", "repeat_reader_sha256",
            "last_writer_resume", "retained_at_resume", "retained_after_resume", "sample_minus_resume_us",
            "completion_minus_resume_us", "writer_blocked_us", "cumulative_excess_us", "shutdown_sources",
            "retained_at_sample", "sample_to_completion_us", "pages_not_closed", "pages_tied", "last_close_minus_sample_us",
            "page_pairs", "receipt_only", "closed_before_sample", "closed_on_sample", "closed_after_sample",
            "first_excess_source", "first_excess_minus_sample_us",
            "wait_gate", "gate_request_us", "gate_acquired_us", "posted_at_entry", "notify_return_us",
            "stop_stores", "capture_stop_begin_us", "capture_stop_end_us", "writer_stop_begin_us",
            "writer_stop_end_us", "pressure_maxima", "gate_observations", "notify_parts",
            "writer_excess_overlap_us", "stop_bounds", "final_wait_members", "fill_member",
            "over_limit_member", "wake_recordings", "notify_call_us", "before_gate_acquired",
            "after_notify_return", "retained_before_min", "retained_before_max", "poll_to_stop_us",
            "capture_join_to_stop_us", "gate_to_wake_us", "gate_request_delay_us", "after_turn_us",
            "after_wait_entry_us", "before_deadline_us", "before_wake_us", "gate_acquisition_us",
            "expired_requests", "turn_spent",
            "gate_released_us", "notify_unlock_us", "wake_minus_release_us", "unlock_bracket",
            "released_to_wake", "consumer_probe", "cycle_attempts", "failed_cycles",
            "failed_switches", "state_query_us", "switch_increases", "added_switches",
            "resume_window", "writer_excess_intervals",
            "consumer_counter_waits", "counter_attempt_us", "counter_start_gap_us",
            "sampler_overrun_us", "paired_span_us", "unchanged_span_us",
            "longest_unpaired_us", "counter_coverage",
            "sampler_elapsed_us", "counter_batch", "before_first_sample", "after_capacity", "no_counter_samples",
            "consumer_priority", "level_before", "level_applied", "level_at_return",
            "level_restored", "priority_apply_begin_us", "priority_apply_end_us", "priority_restore_begin_us",
            "priority_restore_end_us", "priority_pairs", "priority_comparison", "priority_delta",
            "priority_limits", "priority_order", "normal_recording", "above_recording",
            "priority_apply_us", "priority_restore_us", "first_to_last_poll_us", "retained_before_turn_end",
            "retained_through_turn_end", "request_close_bounds_us", "request_close_delta_us",
            "page_pacing", "page_lead", "read_permits", "drain_releases",
            "pops_before", "pops_after", "permit_checks", "permit_elapsed_us",
            "paced_waits", "paced_wait_us", "longest_paced_wait_us", "last_permit_pops",
            "page_close_p99_us", "unpaced_recording", "paced_recording", "pacing_delta",
            "pacing_recordings", "pacing_pairs",
            "flush_policy", "flush_updates", "closed_before", "closed_after",
            "ahead_limit", "flush_post_us", "min_ahead_limit", "max_pages_ahead",
            "over_limit_at_entry", "both_limits_at_entry", "over_limit_at_grant", "slowest_page",
            "slowest_queue_us", "preceding_flush_us", "late_initial_pages", "late_permitted_pages",
            "fixed_recording", "adaptive_recording", "producer_wait_us",
            "startup_fill_pages", "first_128_max_us", "next_64_max_us", "after_192_max_us",
            "first_128_late", "next_64_late", "after_192_late", "first_128_elapsed_us",
            "start_192_recording", "start_128_recording",
            "recent_ahead_limit", "recent_tighter_updates", "recent_only_blocks",
            "recent_only_wait_us", "recent_excess_at_grant", "mean32_recording", "dual_recording",
            "depth_128_recording", "depth_16_recording", "writer_start_to_128_us", "page_128_to_submit_us",
            "first_31_max_us", "pages_32_to_128_max_us", "after_128_max_us",
            "first_31_late", "pages_32_to_128_late", "after_128_late",
            "launch_order", "writer_first_recording", "image_first_recording", "fill_to_writer_us",
            "last_fill_to_close_us", "first_image_call_us", "page_service_during_image_us", "closes_during_image",
            "fill_to_manifest_us", "fill_to_bundle_us", "fill_to_short_us", "fill_to_first_poll_us",
            "page_delay_peak_json", "analysis_wait_peak_json", "page_attempt", "eligible_reads",
            "slowest_read", "own_flush_us", "flush_history", "earlier_flushes",
            "earlier_flush_us", "wait_ordinal", "post_at_wake", "worst_late_return",
            "published_closes", "pages_ahead_at_grant", "first_tighter_update", "permit_finish_us",
            "mixed_page_peak", "mixed_wait_peak", "peak_permit", "delay_recordings",
            "analysis_resume_json", "wait_returns", "wait_again", "stopped_before_poll",
            "poll_timing_errors", "ordinary_polls", "idle_polls", "max_return_to_poll_us",
            "worst_late_poll", "pending_wait_ordinal", "posted_at_wake", "no_post_at_wake",
            "poll_kind", "poll_entry_us", "return_to_poll_us", "poll_lag_us",
            "mixed_resume", "resume_verified",
            "analysis_work_json", "resolved_polls", "no_dispatch", "dispatch_without_drain",
            "drain_without_record", "polls_with_record", "stopped_polls", "faulted_polls",
            "work_timing_errors", "slowest_dispatch", "slowest_drain", "slowest_record",
            "poll_ordinal", "first_stage", "first_dispatch_us", "first_drain_us",
            "first_record_us", "mixed_work", "work_verified", "poll_work",
            "poll_exit_us", "turn_entry_us", "first_decision_us",
            "admission_poll", "peer_push_begin_us", "peer_push_end_us", "metadata_submit_begin_us",
            "metadata_submit_end_us", "predicate_checks", "predicate_first_us", "predicate_last_us",
            "admission_phases", "consumer_phases", "phase_probes_recorded", "consumer_wait_slices",
            "admission_slices", "writer_slices", "phase_totals_us", "phase_parts_us",
            "pre_deadline_us", "late_to_predicate_us", "late_in_predicate_wait_us", "late_predicate_exit_us",
            "late_unsplit_wake_us", "late_state_lock_us", "peer_push_us", "metadata_submit_us",
            "other_admission_us", "unsplit_admission_us", "other_until_first_pop_us", "first_to_relief_us",
            "relief_to_resume_us",
            "page_closure", "page_flush_total_us", "slowest_close", "earlier_read_flush_us",
            "late_closure", "overdue_pages", "peak_overdue_pages", "overdue_page_us", "overdue_wall_us",
            "during_page_flush", "outside_page_flush", "consumer_sleep_us", "before_wait_deadline_us",
            "past_wait_deadline_us", "outside_consumer_wait_us",
            "held_read_ceiling", "writer_holds", "held_after_page", "hold_begin_us", "hold_return_us",
            "held_writer_us", "held_at_peak_us", "held_overdue_us", "hold_112_recording", "hold_16_recording",
            "short_submit_to_first_us", "short_read_span_us", "short_read_tail_us",
            "held_before_short_read_us", "held_in_short_span_us", "held_in_short_tail_us",
            "fill_to_first_image_read_us", "unheld_overdue_us", "ceiling_block",
            "lower_ceiling_recording", "higher_ceiling_recording",
            "read_ahead_ceiling", "injected_writer_waits", "limit_112_recording", "limit_32_recording",
            "ceiling_only_permits", "ceiling_only_wait_us", "short_ceiling_only_permits", "short_ceiling_only_wait_us",
            "before_short_submit_us", "after_short_close_us", "pages_after_short_close",
            "after_short_permit_us", "after_short_flush_us",
            "restore_after_close", "restored_read_ceiling", "granted_ceiling", "restored_permits",
            "restored_over_32", "restore_crossings", "restore_block", "fixed_recording_index", "restored_recording",
            "pacing_readers", "excluded_page_recordings", "control_timeline_sha256",
            "mixed_timeline_sha256", "exclusion_indexes", "excluded_runs", "exclusion_sha256",
            "registration_sha256", "series_ids", "blocks_per_series", "acquisition_started",
            "sealed_by_recorder", "control_late_closure",
            "consumer_task_us", "late_consumer_task_us", "decision_from_poll_us",
            "decision_to_entry_us", "deadline_from_poll_us", "observed_wake_from_poll_us",
            "return_from_poll_us", "before_wake_deadline_us", "past_wake_deadline_us",
            "early_relock_us", "late_relock_us", "return_to_step_us", "poll_wait_details",
            "wake_lateness_us", "poll_limit_exceeded", "registered_poll_runs", "poll_reader_sha256",
            "balance_reader_sha256", "position_pairing", "balance_block",
            "block_position", "block_orders", "position_pairs",
            "position_cells", "planned_position_pairs", "pair_order",
            "queue_reader_sha256", "queue_recordings", "queue_by_mode",
            "queue_evidence", "startup_depth_bound", "later_depth_bound",
            "bound_excludes_wait", "observed_queue_peak", "writer_wait_episodes",
            "bound_excludes_runs", "threshold_reached_runs", "runs_with_writer_wait",
            "refilled_episodes", "first_crossing_pop", "downward_crossings",
            "first_removal_us", "wait_to_first_crossing_us", "refill_span_us",
            "threshold_crossings", "writer_threshold",
            "read_pages", "queued_pages", "completed_pages", "short_request",
            "short_after_publications", "progress_before", "progress_after", "long_reads_in_call", "short_reads_in_call",
            "short_submission", "short_after_pages", "short_arrival", "short_first_page", "long_next_page",
            "long_pages_before_short", "short_pages_before_long", "long_next_read_us", "long_revisit_us",
            "long_next_read_lower_us", "long_next_read_upper_us", "short_first_read_lower_us", "short_first_read_upper_us",
            "short_last_close_lower_us", "short_last_close_upper_us", "throttle_waits",
            "capture_request_profile", "capture_request_count", "request_fairness", "request_coverage",
            "submission_span_us", "from_admission_us", "revisit_gaps", "gap_after_page", "gap_before_page",
            "max_intervening_pages", "max_revisit_gap_us", "worst_first_read_lower_us", "worst_first_read_upper_us",
            "worst_last_close_lower_us", "worst_last_close_upper_us", "page_order", "result_sequence",
            "capture_queue_limit", "page_depth_costs", "first_read_to_last_read_us", "first_read_to_last_close_us",
            "capture_queue_p99_us", "capture_queue_sum_us", "writer_to_last_read_us",
            "page_volume_space", "page_volume_ranges", "caller_available_bytes", "volume_free_bytes",
            "late_page_work", "full_late_wait", "overdue_wait", "phase_page_counts", "phase_page_wait_us",
            "prior_flushes", "prior_flush_count", "flush_union_us", "longest_prior_flushes",
            "largest_prior_waits", "selected_prior_flushes", "flush_overlap_us",
            "writer_queue_arrivals", "threshold_admission", "last_admission", "wait_admissions", "before_wait_us",
            "first_pop_depth", "first_drain_number", "first_drain_exit", "first_pop_at_or_after_budget",
            "pop_arrivals", "relief_drain_number", "check_to_request_us", "request_to_acquired_us",
            "between_check_request", "between_request_acquired", "on_boundary_tick", "threshold_sources",
            "waits_with_insertions", "lock_timed_waits", "first_pops_at_or_after_budget", "later_drain_waits",
            "later_drain_gap_us",
            "writer_first_pop", "writer_check_timing", "idle_entry_timing", "first_pop_slices", "first_pop_progress",
            "request_timing", "over_limit_waits",
            "before_pop_excess_us", "pop_to_relief_excess_us", "relief_to_resume_excess_us", "first_pop_steps_us",
            "first_notify_sources_us", "waits_over_before_pop", "relief_from_wait_us", "excess_from_wait_us",
            "deadline_from_wait_us", "wake_from_wait_us", "post_from_wait_us", "notify_from_wait_us",
            "sample_from_wait_us", "start_from_wait_us", "raised_from_wait_us", "checked_from_wait_us",
        )
        for key in fields:
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                with self.subTest(field=key, encoding=encoding):
                    copy = "record " + json.dumps({"details": [{key: 1}]})
                    flags = AUDIT.inspect("renamed.txt", copy.encode(encoding))
                    self.assertIn("private-evidence-bundle", {f["rule"] for f in flags})
        self.assertEqual(AUDIT.inspect("usage.md", " ".join(fields).encode()), [])
        self.assertEqual(AUDIT.inspect("log.txt", json.dumps({"before_check": 1, "waits": 3}).encode()), [])

    def test_fixed_ceiling_stdout_stays_private(self):
        digest = "a" * 64
        for row in (dict(planned=64, recorded=64, snapshot_sha256=digest),
                    dict(snapshot_sha256=digest)):
            for encoding in ("utf-8", "utf-16", "utf-16le", "utf-16be"):
                with self.subTest(encoding=encoding, keys=list(row)):
                    for body in (json.dumps(row, separators=(",", ":")), "record " + json.dumps(row, indent=2)[:-2]):
                        flags = AUDIT.inspect("renamed.txt", body.encode(encoding))
                        self.assertIn("private-evidence-bundle", {f["rule"] for f in flags})
        source = b'result = {"snapshot_sha256": freeze(directory, plan, out)}'
        self.assertFalse(AUDIT.inspect("controller.py", source))
        self.assertFalse(AUDIT.inspect("guide.md", b"Save the snapshot_sha256 after recovery."))
        self.assertFalse(AUDIT.inspect("counts.json", b'{"planned":64,"recorded":64}'))

    def test_detached_flush_observations(self):
        for row in (dict(state="ready", pending_io="both_pending", samples=1),
                    dict(pending=2, clear=1, unavailable=0)):
            for body in (json.dumps(row), "log\n" + json.dumps(dict(results=[row]))[:-2],
                         "partial " + json.dumps(row, indent=2).rstrip("}\n")):
                for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                    with self.subTest(row=row, encoding=encoding):
                        rules = {f["rule"] for f in AUDIT.inspect("copy.txt", body.encode(encoding))}
                        self.assertIn("private-evidence-bundle", rules)
        for control in (dict(state="running", samples=2), dict(pending=1, clear=0), dict(unavailable=1)):
            self.assertFalse(AUDIT.inspect("control.json", json.dumps(control).encode()))

    def test_paired_idle_plan_fragments(self):
        for version in range(1, 20):
            schema = "kn.paired_idle_plan.v" + str(version)
            row = {"other": 1, "schema": schema}
            for body in (json.dumps({"data": [row]}), json.dumps([row]),
                         "Probe: " + json.dumps(row), json.dumps(row, indent=2).rstrip("}\n")):
                for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                    with self.subTest(version=version, body=body, encoding=encoding):
                        flags = AUDIT.inspect("renamed.txt", body.encode(encoding))
                        self.assertIn("private-evidence-bundle", {f["rule"] for f in flags})
        for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
            with self.subTest(timing=encoding):
                data = dict(observer_timing_required_by_side=dict(baseline=False, candidate=True))
                flags = AUDIT.inspect("renamed.txt", ("record " + json.dumps(data)).encode(encoding))
                self.assertIn("private-evidence-bundle", {f["rule"] for f in flags})
        for body in ("See kn.paired_idle_plan.v9.", json.dumps({"label": schema}),
                     json.dumps({"schema": schema + "0"})):
            self.assertEqual(AUDIT.inspect("guide.md", body.encode()), [])

    def test_game_manifest_and_registry_evidence(self):
        self.assertEqual(AUDIT.path_rule("owned.KNMANIFEST"), "private-container-or-capture")
        self.assertEqual(AUDIT.path_rule("owned.knmanifest.pending-123"), "private-container-or-capture")
        for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
            for version in (1, 2):
                wire = "KNDBG_GAME_MANIFEST " + str(version) + "\r\n"
                self.assertIn("private-game-manifest", {f["rule"] for f in AUDIT.inspect("renamed.txt", wire.encode(encoding))})
            evidence = json.dumps({"lifetime_source": "game_reported_registry_slot_v1"})
            self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("copy.txt", evidence.encode(encoding))})
        self.assertEqual(AUDIT.inspect("guide.md", b"Use KNDBG_GAME_MANIFEST 2 with a selected build."), [])

    def test_crash_dump_and_diagnosis(self):
        for signature in (b"PAGEDU64", b"PAGEDUMP"):
            for data in (signature, signature + bytes(128)):
                self.assertIn("private-crash-dump", {f["rule"] for f in AUDIT.inspect("renamed.bin", data)})
        schema = "kn.crash_diagnosis.v1"
        frame = {"ip": "0x4000", "sp": "0x8000", "return": "0x10", "virtual": True, "module": {}}
        for data in (json.dumps({"x": 1, "schema": schema}), "log\n" + json.dumps({"header": {}, "schema": schema}),
                     "log\n" + json.dumps({"schema": schema, "header": {}}, indent=2)[:-3],
                     "trace\n" + json.dumps(frame, indent=2)[:-2]):
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", data.encode(encoding))})
        self.assertEqual(AUDIT.inspect("guide.md", ("See " + schema + " for the report.").encode()), [])

    def test_whea_record_and_detached_sections(self):
        for raw in (b"CPER", b"CPER\x10", b"CPER\x10\x02\xff", b"CPER" + bytes(5), b"CPER" + bytes.fromhex("1002ffffffff") + bytes(128)):
            self.assertIn("private-whea-record", {f["rule"] for f in AUDIT.inspect("renamed.dat", raw)})
        self.assertFalse(AUDIT.inspect("guide.md", b"CPER records can include padding."))
        schema = "kn.crash_diagnosis.v2"
        cases = (json.dumps({"header": {}, "schema": schema}), "log\n" + json.dumps({"whea_record": {}, "schema": schema}),
                 "log\n" + json.dumps({"schema": schema, "status": "matched"}, indent=2)[:-3],
                 json.dumps({"status": "linked", "reads": [], "captured_bytes": 4, "captured_sha256": "x"}, indent=2),
                 json.dumps({"type_guid": "id", "revision": 0, "offset": 1, "length": 2, "sha256": "x"}, indent=2),
                 json.dumps({"revision": 1, "record_id": 1, "creator": "id", "notify_type": "id"}),
                 json.dumps({"bank": 1, "status": "0x0", "valid": False, "matches_stop_status": None}),
                 json.dumps({"valid_bits": 0, "physical_address": None, "physical_address_mask": None, "error_type": None}))
        for sample in cases:
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.log", sample.encode(encoding))})
        self.assertFalse(AUDIT.inspect("guide.md", ("See " + schema).encode()))

    def test_disk_service_and_queue_counts(self):
        cases = (dict(schema="kn.scheduler_wait_overlap.v18"), dict(schema="kn.scheduler_wait_receipt.v18"),
                 dict(schema="kn.traceprocessor_disk_service.v1"), dict(scheduler_disk_service={}),
                 dict(service_filter_qpc=["1", "2"]), dict(disk_history={}, service_rows=[]),
                 dict(io_duration=None, disk_service_duration=None, storport_duration=None),
                 dict(nanoseconds="0", is_partial=True), dict(queue_at_init=2, queue_at_complete=0),
                 dict(before_before=1, before_after=0, after_before=0, after_after=2),
                 dict(reconstructed_queue={}), dict(service_minus_io_ns="-10"), dict(service_matches_bound=False),
                 dict(selected_service_rows=[]), dict(service_requests=1, queue_matches=0),
                 dict(partial_service_requests=1), dict(issue_queue_ticks={}),
                 dict(busy_at_issue="0", mixed_at_issue="1"), dict(empty_issue_rows=[]), dict(busy_issue_rows=[]),
                 dict(unconfirmed_issue_rows=[]), dict(candidate="another_request_at_every_selected_disk_initiation"))
        for row in cases:
            for enc in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                for msg in (json.dumps(row), "data\n"+json.dumps(dict(event=[row]), indent=2)[:-4]):
                    with self.subTest(fields=tuple(row), encoding=enc):
                        hits = AUDIT.inspect("copy.log", msg.encode(enc))
                        self.assertIn("private-evidence-bundle", {hit["rule"] for hit in hits})
        for clean in (dict(nanoseconds="1"), dict(is_partial=False), dict(service_requests=3), dict(queue_matches=1)):
            self.assertFalse(AUDIT.inspect("ordinary.json", json.dumps(clean).encode()))

    def test_same_disk_concurrency(self):
        rows = (dict(schema="kn.scheduler_wait_overlap.v17"), dict(schema="kn.scheduler_wait_receipt.v17"),
                dict(schema="kn.traceprocessor_disk_peers.v1"), dict(scheduler_disk_peers={}),
                dict(peer_filter_qpc=["1", "3"]), dict(peer_requests=[]), dict(later_unpaired_disk_ordinals=[6]),
                dict(disk_peer_parts=1), dict(peer_parts=[]), dict(selected_disk_index=None), dict(peer_part=0),
                dict(same_disk_groups=[]), dict(selected_disk_indices=[1], outside_table_rows=[2]),
                dict(distinct_outside_requests=1), dict(peak_same_disk_requests=3), dict(peer_class_ticks={}),
                dict(no_observed_peer="0", selected_only="1", outside_only="2", both="3"),
                dict(supporting_peer_parts=[1]), dict(contrary_peer_parts=[2]),
                dict(candidate="outside_request_present_throughout_selected_disk_time"))
        for row in rows:
            for encoding in ("utf-8", "utf-16", "utf-16-be", "utf-16-le"):
                for text in (json.dumps(row), "entry\n"+json.dumps(dict(body=[row]), indent=2)[:-4]):
                    with self.subTest(fields=tuple(row), encoding=encoding):
                        hits = AUDIT.inspect("transcript.txt", text.encode(encoding))
                        self.assertIn("private-evidence-bundle", {hit["rule"] for hit in hits})
        self.assertFalse(AUDIT.inspect("example.json", b'{"peer":1,"both":2,"disk_number":0}'))

    def test_hard_fault_memory_context(self):
        rows = (dict(schema="kn.scheduler_wait_overlap.v16"), dict(schema="kn.scheduler_wait_receipt.v16"),
                dict(scheduler_fault_memory={}), dict(fault_memory_ms="400"),
                dict(bracketed_faults=2, unbracketed_faults=0, distinct_memory_pairs=1),
                dict(guarded_fault_ticks_by_sample_class={}), dict(memory_pair=None, interior_samples=[]),
                dict(before_fault={}, after_fault=None), dict(memory_sample=1, nearest_ticks="1", farthest_ticks="2"),
                dict(first_sample=0, last_sample=1, fault_indices=[0]), dict(below_samples=[], at_or_above_samples=[]),
                dict(candidate="low_available_memory_around_faults"), dict(supporting_memory_pairs=[]),
                dict(contrary_memory_pairs=[]), dict(mixed_memory_pairs=[]), dict(unbracketed_fault_indices=[]),
                dict(all_below="0", none_below="1", mixed="4", unresolved="0"))
        for row in rows:
            for encoding in ("utf-8", "utf-16", "utf-16-be", "utf-16-le"):
                for text in (json.dumps(row), "log entry\n"+json.dumps(dict(item=[row]), indent=2)[:-4]):
                    with self.subTest(fields=tuple(row), encoding=encoding):
                        hits = AUDIT.inspect("transcript.txt", text.encode(encoding))
                        self.assertIn("private-evidence-bundle", {hit["rule"] for hit in hits})
        self.assertFalse(AUDIT.inspect("example.json", b'{"before":1,"after":2,"mixed":0,"first_sample":10}'))

    def test_saved_wer_dump_and_fragments(self):
        rows = [dict(schema="kn.crash_diagnosis.v13"), dict(schema="kn.wer_dump_comparison.v1"),
                dict(candidate="wer_reports_describe_dump_stop")]
        for key in ("wer_evidence", "wer_header_code_match", "wer_header_parameter_matches",
                    "wer_header_tuple_match", "wer_dump_stop_qualified", "wer_system_vs_header",
                    "wer_application_vs_header", "wer_restart_vs_header"):
            rows.append({key: None})
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                for text in (json.dumps(row), "log\n" + json.dumps({"result": [row]}, indent=2)[:-5]):
                    with self.subTest(row=row, encoding=encoding):
                        hits = AUDIT.inspect("capture.txt", text.encode(encoding))
                        self.assertIn("private-evidence-bundle", {hit["rule"] for hit in hits})
        self.assertFalse(AUDIT.inspect("example.json", b'{"matches":[true,false],"same_version":false}'))

    def test_saved_storage_window_and_fragments(self):
        rows = [dict(schema="kn.crash_diagnosis.v12"), dict(schema="kn.storage_reset_window.v1"),
                dict(candidate="storage_reset_between_saved_starts")]
        for key in ("storage_window", "storage_record_id", "storage_record_status", "storage_win32_error",
                    "storage_event", "storage_record_window", "storage_timestamp_window", "recorded_tuple_equal",
                    "storage_provider_in_driver_text", "stored_dump_second", "storage_publication_order",
                    "storage_minus_dump_100ns", "same_device_verified", "same_host_boot_verified", "reset_cause_verified",
                    "raid_port_number",
                    "storage_xml_filetime", "storage_typed_filetime", "storage_xml_sha256", "storage_binary_sha256"):
            rows.append({key: None})
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                clip = ("log\\n" + json.dumps({"result": [row]})[:-2]).encode(encoding)
                with self.subTest(row=row, encoding=encoding):
                    self.assertIn("private-evidence-bundle", {v["rule"] for v in AUDIT.inspect("capture.txt", clip)})
        self.assertFalse(AUDIT.inspect("example.json", b'{"storage":{"port":1,"received":true}}'))

    def test_whea_driver_comparison_and_fragments(self):
        rows = (dict(schema="kn.crash_diagnosis.v11"), dict(whea_driver={}), dict(whea_driver_record={}),
                dict(driver_comparison_scope="stored_bytes_only"),
                dict(driver_text_matches=[]), dict(driver_stem_text="Example"), dict(opaque_section_index=0),
                dict(opaque_sections_compared=1), dict(triage_name_offset=0), dict(eligible_driver_count=1),
                dict(section_format_decoded=False), dict(reporting_driver_verified=False),
                dict(driver_frame_comparison={}), dict(driver_frame_rows=[]), dict(confirmed_frame_count=1),
                dict(overlap_frame_count=0), dict(frame_range_status="confirmed"), dict(driver_text_indices=[0]),
                dict(driver_stack_words={}), dict(stack_byte_limit=1), dict(stack_hit_limit=1),
                dict(stack_file_offset=1), dict(stack_byte_count=1), dict(stack_block_sha256="test"),
                dict(stack_tail_bytes=2), dict(excluded_record_words=0), dict(compared_stack_words=0),
                dict(matching_stack_words=1), dict(driver_stack_hits=[]), dict(stack_word_offset=0),
                dict(return_frame_indices=[]), dict(return_slot_checks=[]), dict(return_frame_index=1),
                dict(return_slot_status="word_matches_return"), dict(compared_return_slots=1),
                dict(matching_return_slots=1), dict(driver_return_word_hits=1), dict(omitted_stack_hits=1),
                dict(driver_execution_verified=False), dict(candidate="whea_driver_range_in_saved_stack_words"),
                dict(candidate="whea_driver_range_in_returned_frames"), dict(candidate="driver_name_in_opaque_section"))
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                clip = ("log\n" + json.dumps({"result": [row]})[:-2]).encode(encoding)
                with self.subTest(row=row, encoding=encoding):
                    self.assertIn("private-evidence-bundle", {v["rule"] for v in AUDIT.inspect("capture.txt", clip)})
        self.assertFalse(AUDIT.inspect("ordinary.json", b'{"driver":"demo","matches":[],"encoding":"ascii"}'))

    def test_saved_whea_window_and_fragments(self):
        rows = (dict(schema="kn.crash_diagnosis.v10"), dict(schema="kn.whea_boot_window.v1"),
                dict(whea_window={}), dict(whea_record_window="previous"), dict(whea_timestamp_window="receiving"),
                dict(whea_publication_order="within_dump_second"), dict(whea_minus_dump_100ns=None),
                dict(fault_occurrence_time_verified=False), dict(candidate="whea_publication_between_saved_starts"))
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                clip = ("log\n" + json.dumps({"result": [row]})[:-2]).encode(encoding)
                with self.subTest(row=row, encoding=encoding):
                    self.assertIn("private-evidence-bundle", {v["rule"] for v in AUDIT.inspect("capture.txt", clip)})
        self.assertFalse(AUDIT.inspect("ordinary.json", b'{"interval":{"minimum":"-10","maximum":"2"}}'))

    def test_saved_whea_archive_and_fragments(self):
        rows = (dict(schema="kn.crash_diagnosis.v9"), dict(schema="kn.whea_event_comparison.v2"),
                dict(whea_archive={}), dict(typed_whea_fields=None), dict(xml_sha256="0"*64, declared_payload_bytes=10),
                dict(candidate="same_whea_record_bytes_in_saved_log"),
                dict(provider="Fixture", channel="System", event_record_id="2", system_time_utc="test"),
                dict(typed_whea_fields={}, requested_record_id="2", log_sha256="0"*64),
                dict(filetime_100ns="1000", property_count=2, payload_bytes=1, payload_sha256="a"*64))
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                clip = ("log\n" + json.dumps({"result": [row]})[:-2]).encode(encoding)
                with self.subTest(row=row, encoding=encoding):
                    self.assertIn("private-evidence-bundle", {v["rule"] for v in AUDIT.inspect("capture.txt", clip)})
        self.assertFalse(AUDIT.inspect("ordinary.json", b'{"property_count":2,"payload_bytes":10}'))
        self.assertFalse(AUDIT.inspect("ordinary.json", b'{"meta":{"channel":"System","system_time_utc":"test"}}'))

    def test_saved_exception_context_and_fragments(self):
        rows = (dict(schema="kn.crash_diagnosis.v8"), dict(exception_context={}), dict(context_record_read={}),
                dict(exception_record_read=None), dict(exception_read_offset=0), dict(exception_prefix_sha256="a"*64),
                dict(exception_control={}), dict(exception_context_flags="0x100003"), dict(exception_record={}),
                dict(record_exception_address="0x1"), dict(matches_stop_instruction=True), dict(context_stack_hr="0x0"),
                dict(effective_processor_hr="0x0"),
                dict(consistent_frame_prefix=0), dict(exception_frames=[]), dict(exception_matches_saved=False),
                dict(saved_frame_indices=[1]), dict(reconstructed_control_matches=None), dict(frame_location={}),
                dict(candidate="exception_context_at_reported_instruction", state="unresolved"))
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                clip = ("log\n" + json.dumps({"result": [row]})[:-2]).encode(encoding)
                with self.subTest(row=row, encoding=encoding):
                    self.assertIn("private-evidence-bundle", {v["rule"] for v in AUDIT.inspect("capture.txt", clip)})
        self.assertFalse(AUDIT.inspect("ordinary.json", b'{"exception":"timeout","frames":[1],"returned":2}'))

    def test_recorded_stack_fragments(self):
        fields = ("paired_crash_reports", "paired_reader_terminals", "paired_projection", "paired_crash_positions", "paired_matching_positions",
                  "paired_matching_returns", "paired_named_returns", "paired_unknown_names", "paired_stop",
                  "paired_kinds", "paired_image_roles", "paired_rvas", "paired_name_hits",
                  "debugger_pdb_references", "debugger_pdb_role", "debugger_pdb_use_verified", "debugger_pdb_observed",
                  "debugger_info_age", "debugger_link_age", "debugger_info_offset", "debugger_dbi_offset",
                  "debugger_info_sha256", "debugger_dbi_sha256", "debugger_rsds_offset", "debugger_rsds_bytes",
                  "debugger_rsds_sha256", "debugger_timestamp_flag", "debugger_pdb_changes", "debugger_control",
                  "debugger_pdb_assessment", "debugger_pdb_0", "debugger_pdb_1", "debugger_pdb_2", "debugger_pdb_3",
                  "debugger_pdb_4", "debugger_pdb_5", "debugger_pdb_6", "debugger_pdb_7",
                  "debugger_module_receipts", "debugger_stack_limit", "debugger_mapping_reported",
                  "debugger_symbol_state", "debugger_module_offset", "debugger_module_bytes", "debugger_module_sha256",
                  "debugger_table_warnings", "debugger_warning_offset", "debugger_warning_bytes", "debugger_warning_sha256",
                  "debugger_image_pairs", "debugger_image_assessment", "debugger_log_indices",
                  "debugger_mapping_changes", "debugger_symbol_changes", "debugger_differing_row",
                  "debugger_log_comparisons", "debugger_log_assessment", "primary_unwind_status",
                  "debugger_input_role", "debugger_provenance_verified", "debugger_kind", "debugger_version",
                  "debugger_stack_command", "debugger_registers_checked", "debugger_row_receipts",
                  "debugger_row_offset", "debugger_row_bytes", "debugger_row_sha256",
                  "debugger_vs_projection", "debugger_vs_reader", "debugger_expected_rows",
                  "debugger_matching_rows", "debugger_matching_transitions", "debugger_checked_rows",
                  "debugger_row_index", "debugger_sp_equal", "debugger_return_equal",
                  "debugger_next_sp_equal", "debugger_uncompared_rows", "debugger_log_0",
                  "debugger_log_1", "debugger_log_2", "debugger_log_3")
        rows = [{field: None} for field in fields]
        rows.extend((dict(candidate="recorded_stack_matches_calculation"), dict(schema="kn.crash_image.v4"),
                     dict(candidate="recorded_stack_stable_across_image_sets"), dict(schema="kn.crash_image.v5"),
                     dict(candidate="recorded_stack_stable_across_pdb_sets"), dict(schema="kn.crash_image.v6"),
                     dict(candidate="same_signed_positions_to_zero_slots"), dict(schema="kn.crash_image.v7")))
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                for blob in (json.dumps(row), "log\n"+json.dumps({"fragment": [row]})[:-2], json.dumps(row)[:-1]):
                    with self.subTest(row=row, encoding=encoding):
                        rules = {v["rule"] for v in AUDIT.inspect("log.txt", blob.encode(encoding))}
                        self.assertIn("private-evidence-bundle", rules)

    def test_debugger_module_lines(self):
        word = "12345678"+chr(96)+"abcd5678"
        for line in ("Mapped memory image file: D:/samples/example.sys", "Loaded symbol image file: example.sys",
                     "Opened log file 'D:/private/session.txt'", "Image path: example.sys", "Image name: example.sys",
                     "kd> .bugcheck; r rip; r rsp; k 21; lmv a "+word+"; r rip; r rsp; q",
                     "0: kd> .bugcheck; .cxr "+word+"; r rip; r rsp; k 21; q",
                     "*** WARNING: Unable to verify timestamp for example.sys", "lmv a "+word,
                     word+" "+word+"  demo (deferred)", word+" "+word+" demo T (no symbols)"):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                with self.subTest(line=line, encoding=encoding):
                    found = AUDIT.inspect("fragment.txt", ("   "+line).encode(encoding))
                    self.assertIn("private-debugger-stack", {v["rule"] for v in found})
        self.assertFalse(AUDIT.inspect("fragment.txt", b"Compare lmv a with a module base."))

    def test_debugger_symbol_fragments(self):
        word = "a"*16
        path = "D:\\symbol cache\\demo.pdb\\"+"1"*33+"\\demo.pdb"
        for line in (word+" "+word+" demo T (pdb symbols) "+path, word+" "+word+" demo (pdb symbols)",
                     path, path.replace("\\", "/"), path.split("cache\\")[1]):
            for enc in ("utf-8", "utf-16-le", "utf-16-be"):
                with self.subTest(line=line, encoding=enc):
                    rules = {v["rule"] for v in AUDIT.inspect("log.txt", line.encode(enc))}
                    self.assertIn("private-debugger-stack", rules)
        self.assertFalse(AUDIT.inspect("log.txt", b"debug symbols in example.pdb"))

    def test_debugger_templates_in_binaries(self):
        for encoding in ("ascii", "utf-16-le"):
            for template in ("     Image Name: %s", "Opened log file '%s'", "*** WARNING: Unable to verify timestamp for %s"):
                for value in ("%s", "%s.txt", "example.sys", "%s/real"):
                    with self.subTest(template=template, encoding=encoding, value=value):
                        blob = b"\x01\x00\x00"+(template % value).encode(encoding)+b"\0\0"
                        rules = {v["rule"] for v in AUDIT.inspect("fixture.bin", blob)}
                        self.assertEqual("private-debugger-stack" in rules, value != "%s")

    def test_raw_debugger_stack_fragments(self):
        address = "a"*8+"`"+"0"*8
        for line in (" # Child-SP   RetAddr   Call Site", "Bugcheck code "+"D"*8, "rip="+address,
                     "rsp="+address.replace("`", ""), "0a "+address+" "+address+"   text",
                     "Arguments "+address+" "+address, "00 "+"1"*16+" "+"2"*16):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                with self.subTest(line=line, encoding=encoding):
                    found = AUDIT.inspect("copy.txt", ("prefix\r\n"+line).encode(encoding))
                    self.assertIn("private-debugger-stack", {v["rule"] for v in found})
        self.assertFalse(AUDIT.inspect("copy.txt", b"Columns named Child-SP and RetAddr"))

    def test_machine_transition_fragments(self):
        fields = ("unwind_machine_frame", "unwind_machine_boundary", "machine_error_code_present",
                  "machine_frame_offset", "machine_frame_bytes", "machine_frame_sha256",
                  "machine_rsp_offset", "machine_rsp_sha256", "machine_resume_offset",
                  "machine_resume_block_index", "unwind_stack_blocks", "unwind_stack_block_index",
                  "reader_next_sp_matches_machine")
        rows = [{field: None} for field in fields]
        rows.append(dict(candidate="calculated_stack_transitions_match_reader"))
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                for blob in (json.dumps(row), "log\n"+json.dumps({"fragment": [row]})[:-2], json.dumps(row)[:-1]):
                    with self.subTest(row=row, encoding=encoding):
                        rules = {v["rule"] for v in AUDIT.inspect("log.txt", blob.encode(encoding))}
                        self.assertIn("private-evidence-bundle", rules)

    def test_frame_register_fragments(self):
        fields = ("unwind_frame_register", "unwind_frame_displacement", "unwind_frame_source",
                  "unwind_frame_file_offset", "unwind_frame_sha256", "unwind_frame_base_offset",
                  "unwind_fixed_adjustment", "unwind_frame_saved_by")
        for field in fields:
            row = {field: None}
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                for blob in (json.dumps(row), "log\\n"+json.dumps({"fragment": [row]})[:-2], json.dumps(row)[:-1]):
                    with self.subTest(field=field, encoding=encoding):
                        rules = {v["rule"] for v in AUDIT.inspect("log.txt", blob.encode(encoding))}
                        self.assertIn("private-evidence-bundle", rules)

    def test_driver_return_fragments(self):
        fields = ("reader_divergence", "unwind_step_index", "reader_slot_status",
                  "reader_return_matches_caller", "reader_next_ip_matches_caller",
                  "reader_next_sp_matches_slot", "reader_slot_offset", "reader_slot_sha256",
                  "reader_slot_matches_return", "reader_slot_matches_next_ip", "whea_return_comparison",
                  "whea_return_assessment", "driver_record_slices", "driver_record_sha256",
                  "driver_text_sha256", "projected_return_rows", "caller_image_supplied",
                  "referenced_driver_returns", "range_only_driver_returns", "reader_driver_frame_status",
                  "reader_driver_frame_overlaps")
        rows = [{k: None} for k in fields]
        rows.append(dict(candidate="whea_driver_range_in_referenced_returns"))
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                for blob in (json.dumps(row), "log\\n"+json.dumps({"fragment": [row]})[:-2], json.dumps(row)[:-1]):
                    with self.subTest(row=row, encoding=encoding):
                        rules = {v["rule"] for v in AUDIT.inspect("log.txt", blob.encode(encoding))}
                        self.assertIn("private-evidence-bundle", rules)

    def test_epilog_pending_register_fragments(self):
        field = "unwind_epilog_pending_registers"
        row = {field: ["rbp", "r13"]}
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            for blob in (json.dumps(row), "log\n"+json.dumps({"fragment": [row]})[:-2], json.dumps(row)[:-1]):
                with self.subTest(encoding=encoding, blob=blob):
                    rules = {v["rule"] for v in AUDIT.inspect("log.txt", blob.encode(encoding))}
                    self.assertIn("private-evidence-bundle", rules)

    def test_return_boundary_fragments(self):
        fields = ("unwind_epilog_start", "unwind_epilog_last", "unwind_epilog_operations",
                  "unwind_epilog_remaining", "unwind_adjustment_basis", "unwind_epilog_file_offset",
                  "unwind_epilog_code_sha256", "unwind_body_stack_bytes", "unwind_slot_zero",
                  "unwind_terminal_slot")
        for field in fields:
            row = {field: None}
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                for blob in (json.dumps(row), "log\\n"+json.dumps({"fragment": [row]})[:-2], json.dumps(row)[:-1]):
                    with self.subTest(field=field, encoding=encoding):
                        rules = {v["rule"] for v in AUDIT.inspect("log.txt", blob.encode(encoding))}
                        self.assertIn("private-evidence-bundle", rules)

    def test_signed_module_walk_fragments(self):
        fields = ("unwind_references", "unwind_input_role", "unwind_parents", "unwind_directories",
                  "unwind_code_windows", "unwind_code_status", "unwind_code_assessment")
        rows = [{k: None} for k in fields]
        rows += [dict(schema="kn.crash_image.v3"), dict(candidate="projected_code_matches_saved_bytes")]
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                for blob in (json.dumps(row), "log\\n"+json.dumps({"fragment": [row]})[:-2], json.dumps(row)[:-1]):
                    with self.subTest(row=row, encoding=encoding):
                        rules = {v["rule"] for v in AUDIT.inspect("log.txt", blob.encode(encoding))}
                        self.assertIn("private-evidence-bundle", rules)

    def test_derived_stack_position_fragments(self):
        keys = (
            "reference_unwind", "runtime_directory_offset", "runtime_directory_sha256", "runtime_function_count",
            "unwind_steps", "unwind_stop", "unwind_ip_rva", "runtime_entry_offset", "runtime_begin_rva",
            "runtime_end_rva", "unwind_record_rva", "unwind_record_offset", "unwind_record_length",
            "unwind_record_sha256", "unwind_version", "unwind_prolog_bytes", "unwind_inside_prolog", "unwind_operations",
            "applied_unwind_operations", "unwind_stack_adjustment", "unwind_stack_offset", "unwind_slot_offset",
            "unwind_slot_sha256", "unwind_caller_entry", "unwind_caller_rva", "reader_transition_agrees",
            "reader_agreement_prefix", "selected_control_available",
        )
        rows = [{key: None} for key in keys]
        rows += [dict(schema="kn.crash_image.v2"), dict(candidate="calculated_return_positions_match_reader")]
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                for blob in (json.dumps(row), "log\\n"+json.dumps({"fragment": [row]})[:-2], json.dumps(row)[:-1]):
                    with self.subTest(row=row, encoding=encoding):
                        rules = {v["rule"] for v in AUDIT.inspect("log.txt", blob.encode(encoding))}
                        self.assertIn("private-evidence-bundle", rules)

        progress = b'{"completed_operations":10,"pending_operations":2}'
        self.assertFalse(AUDIT.inspect("progress.json", progress))

    def test_signed_crash_reference_fragments(self):
        keys = (
            "crash_reader_binding", "crash_reader_exit", "crash_report_sha256", "crash_window_status",
            "crash_input_pins", "crash_reference_signature", "crash_module_location", "crash_reference_mode",
            "crash_image_base", "crash_ip_rva", "window_slices", "recorded_build", "reference_build_fields",
            "crash_build_agreement", "crash_image_comparison", "reference_window_offset", "compared_ip_bytes",
            "reference_original_sha256", "reference_normalized_sha256", "window_dir64_rvas", "raw_window_equal",
            "normalized_window_equal", "loaded_image_identity_verified",
        )
        rows = [{key: None} for key in keys]
        rows += [dict(reader="a", dump="b", image="c"), dict(leaf="k", image_size=1, checksum=2, timestamp=3)]
        rows += [dict(schema="kn.crash_image.v1"), dict(candidate="saved_window_matches_signed_reference")]
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                for blob in (json.dumps(row), "log\\n"+json.dumps({"fragment": [row]})[:-2], json.dumps(row)[:-1]):
                    with self.subTest(row=row, encoding=encoding):
                        rules = {v["rule"] for v in AUDIT.inspect("log.txt", blob.encode(encoding))}
                        self.assertIn("private-evidence-bundle", rules)
        self.assertFalse(AUDIT.inspect("ordinary.json", b'{"image_size":1,"checksum":2,"timestamp":3}'))

    def test_saved_fault_site_and_fragments(self):
        rows = (dict(instruction_window={}), dict(instruction_window_role="exception_ip"), dict(window_ip_evidence=None),
                dict(window_requested_bytes=16), dict(window_covered_bytes=8), dict(window_full_copies=0),
                dict(window_table_offset=1), dict(window_block_count=1), dict(instruction_slices=[]),
                dict(window_block_index=1), dict(window_file_offset=0), dict(window_slice_start=0),
                dict(window_slice_size=1), dict(window_slice_sha256="sample"), dict(saved_window_sha256="sample"),
                dict(window_interface_hr="0x0"), dict(window_read_hr="0x0"), dict(window_bytes_read=1),
                dict(debugger_window_sha256="sample"), dict(instruction_execution_verified=False),
                dict(candidate="reported_ip_bytes_in_saved_blocks"),
                dict(schema="kn.crash_diagnosis.v7"), dict(fault_site={}), dict(stop_parameter=4, address="0x1"),
                dict(matching_loaded_ranges=2), dict(module_query={}, module_offset="0x1"),
                dict(operation_parameter=3), dict(stop_irql="0x2"), dict(page_fault_type="0x0"),
                dict(matches_saved_ip=False), dict(matches_selected_ip=None), dict(matching_frame_indices=[1]),
                dict(same_loaded_range=True), dict(loaded_list_complete=False), dict(code_bytes_verified=False),
                dict(triage_entry_offset=0), dict(triage_directory={}), dict(table_offset=1, declared_entries=2, entry_stride=3),
                dict(lookup_hr="0x0", parameters_hr="0x0"), dict(index=0, base="0x1", size=4, name="fixture"),
                dict(candidate="saved_context_at_reported_instruction", state="unresolved"), dict(top_range_confirmed=False))
        for row in rows:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                for text in (json.dumps(row), "log\n"+json.dumps({"fragment": [row]})[:-2], json.dumps(row)[:-1]):
                    with self.subTest(row=row, encoding=encoding):
                        self.assertIn("private-evidence-bundle", {v["rule"] for v in AUDIT.inspect("log.txt", text.encode(encoding))})
        self.assertFalse(AUDIT.inspect("ordinary.json", b'{"instruction":1,"reference":2,"address":3,"status":"ok"}'))

    def test_saved_reboot_event_and_comparison(self):
        self.assertIsNotNone(AUDIT.path_rule("system.EvTx"))
        self.assertIsNotNone(AUDIT.path_rule("system.EVTX.zip"))
        for identity in ("Name='Microsoft-Windows-Kernel-Power'", 'Guid="{331C3B3A-2005-44C2-AC5E-77220C37D6B4}"',
                         "Name='Microsoft-Windows-Kernel-General'", 'Guid="{A68CA8B7-004F-D7B6-A698-07E2DE0F1F5D}"',
                         "Name='Microsoft-Windows-WER-SystemErrorReporting'", 'Guid="{abce23e7-de45-4366-8631-84fa6c525952}"',
                         "Name='Windows Error Reporting'", 'Guid="{0ead09bd-2157-539a-8d6d-c87f95b64d70}"'):
            export = "log\n" + "<Event><System><Provider " + identity + "/></System></Event>"
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                self.assertIn("private-reboot-event", {f["rule"] for f in AUDIT.inspect("renamed.txt", export.encode(encoding))})
        for signature in (b"ElfFile\0", b"ElfChnk\0"):
            self.assertIn("private-windows-event-log", {f["rule"] for f in AUDIT.inspect("renamed.bin", signature + bytes(128))})
        for schema in ("kn.crash_diagnosis.v3", "kn.reboot_event_comparison.v1", "kn.crash_diagnosis.v4", "kn.reboot_timeline.v1",
                       "kn.crash_diagnosis.v5", "kn.reboot_clock_history.v1", "kn.crash_diagnosis.v6", "kn.reboot_boot_window.v1",
                       "kn.wer_report_comparison.v1"):
            for text in (json.dumps({"status": "example", "schema": schema}),
                         "log\n" + json.dumps({"schema": schema, "status": "example"}, indent=2)[:-3],
                         "log\n" + json.dumps({"requested_record_id": "1", "log_sha256": "example", "same_stop_tuple": None})):
                for encoding in ("utf-8", "utf-16", "utf-16-be"):
                    self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("capture.txt", text.encode(encoding))})
            self.assertFalse(AUDIT.inspect("guide.md", ("See " + schema).encode()))
        for key in ("header_system_filetime", "header_uptime_100ns", "dbgeng_unix_seconds", "dbgeng_uptime_seconds",
                    "event_xml_filetime", "event_typed_filetime", "event_minus_dump_100ns", "estimated_dump_boot_filetime",
                    "clock_old_filetime", "clock_new_filetime", "clock_typed_old_filetime", "clock_typed_new_filetime",
                    "clock_delta_100ns", "boot_start_record_id", "boot_start_xml_filetime", "boot_start_typed_filetime", "contiguous_from_record_id",
                    "last_read_record_id", "last_shutdown_marker_id", "earlier_restart_record_id", "previous_start_in_estimated_boot",
                    "wer_record_id", "wer_event_filetime", "wer_report_guid", "wer_bugcheck_code", "wer_bugcheck_parameters",
                    "wer_log_sha256", "same_wer_report_id", "wer_intervening_record", "restart_report_corroborated"):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                cut = ("log\n" + json.dumps({"result": {key: "example"}}, indent=2)[:-4]).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("excerpt.txt", cut)})
        for where in ("previous_start", "receiving_start"):
            row = dict(boot_start_record_id="7", version=0, status="observed")
            prefix = json.dumps({where: row}, indent=2).split('"status"')[0]
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("cut.txt", prefix.encode(encoding))})

    def test_detached_wer_fields(self):
        fields = dict(ReportId="12345678-aaaa-4444-8888-123456789abc", AttachedFiles="synthetic attachment",
                      StorePath="synthetic directory", param1="0x10 (0x1, 0x2, 0x3, 0x4)",
                      param2=r"C:\Windows\test.dmp", param3="12345678-aaaa-4444-8888-123456789abc")
        for name, value in fields.items():
            xml = f'<e:Data xmlns:e="urn:test" Name="{name}">{value}</e:Data>'
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                self.assertIn("private-reboot-event", {f["rule"] for f in AUDIT.inspect("excerpt.txt", xml.encode(encoding))})
        assessment = json.dumps(dict(candidate="same_recorded_bugcheck_report", support=[]), indent=2)
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("excerpt.txt", assessment.encode(encoding))})
        self.assertFalse(AUDIT.inspect("guide.md", b"Use the WER ReportId and the recorded stop tuple."))
        self.assertFalse(AUDIT.inspect("ordinary.xml", b'<Data Name="param1">normal</Data>'))
        partial_path = '<Data Name="param2">' + "C:" + "\\" + "a" * 300
        self.assertIn("private-reboot-event", {f["rule"] for f in AUDIT.inspect("cut.txt", partial_path.encode())})

    def test_code_integrity_export(self):
        name = "Microsoft-Windows-CodeIntegrity"
        guid = "{4ee76bd8-3cf4-44a0-a0ac-3937643e37a3}"
        for enc in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
            for attr in (f"Name='{name}'", f'Guid="{guid.upper()}"'):
                fragment = "log\n<e:Event><e:System><e:Provider " + attr + "/>"
                self.assertIn("private-code-integrity-event", {f["rule"] for f in AUDIT.inspect("excerpt.txt", fragment.encode(enc))})
            for key in ("IssuerTBSHash", "PublisherTBSHash", "SHA256 Flat Hash", "PublisherName", "IssuerName", "FileNameBuffer", "ProcessNameBuffer"):
                detached = f"<e:Data Name='{key}'>" + "0123"
                self.assertIn("private-code-integrity-event", {f["rule"] for f in AUDIT.inspect("row.txt", detached.encode(enc))})
        for sample in ("Use the " + name + " provider.", f'<Event><System><Provider Name="{name}-Test"/></System></Event>',
                       json.dumps({"settings": 1, "exemption": 0})):
            self.assertFalse(AUDIT.inspect("guide.md", sample.encode()))

    def test_vbs_boot_exports(self):
        for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
            for identity in ("Name='Microsoft-Windows-Kernel-Boot'", 'Guid="{15CA44FF-4D7A-4BAA-BBA5-0998955E531E}"'):
                xml = "<e:Event><e:System><e:Provider " + identity + "/>"
                self.assertIn("private-kernel-boot-event", {f["rule"] for f in AUDIT.inspect("system.txt", xml.encode(encoding))})
            for field in ("VsmPolicy", "EnableDisableReason"):
                xml = "<e:Data Name='" + field + "'>2"
                self.assertIn("private-kernel-boot-event", {f["rule"] for f in AUDIT.inspect("excerpt.txt", xml.encode(encoding))})
            for obj in (dict(schema="kn.etl_platform.v12"), dict(schema="kn.etl_vbs_boot.v1"), dict(vsm_policy_flags=[]), dict(linked_to_etl_boot=False)):
                self.assertIn("private-runtime-probe", {f["rule"] for f in AUDIT.inspect("report.txt", json.dumps(obj).encode(encoding))})
        self.assertFalse(AUDIT.inspect("guide.md", b"Match an archived Kernel-Boot VBS policy to its boot."))

    def test_sysmon_driver_load(self):
        for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
            for name in ("Name='Microsoft-Windows-Sysmon'", 'Guid="{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"'):
                source = "<e:Event><e:System><e:Provider " + name + "/>"
                self.assertIn("private-sysmon-event", {f["rule"] for f in AUDIT.inspect("partial.txt", source.encode(encoding))})
            for field in ("ImageLoaded", "SignatureStatus", "Signature", "Signed", "Hashes"):
                source = "<Data Name='" + field + "'>example"
                self.assertIn("private-sysmon-event", {f["rule"] for f in AUDIT.inspect("field.txt", source.encode(encoding))})
            for value in (dict(schema="kn.etl_platform.v14"), dict(schema="kn.etl_driver_load.v1"),
                          dict(reported_image_hashes=[]), dict(reported_sha256_matches_reference=False)):
                self.assertIn("private-runtime-probe", {f["rule"] for f in AUDIT.inspect("report.txt", json.dumps(value).encode(encoding))})
        self.assertFalse(AUDIT.inspect("guide.md", b"Compare a Sysmon driver load with a supplied file."))

    def test_boot_configuration_audits(self):
        for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
            for identity in ("Name='Microsoft-Windows-Security-Auditing'", 'Guid="{54849625-5478-4994-A5BA-3E3B0328C30D}"'):
                xml = "<e:Event><e:System><e:Provider " + identity + "/>"
                self.assertIn("private-security-audit-event", {f["rule"] for f in AUDIT.inspect("audit.txt", xml.encode(encoding))})
            for name in ("KernelDebug", "HypervisorLoadOptions", "TestSigning", "SubjectUserName"):
                xml = "<e:Data Name='" + name + "'>" + "%%1843"
                self.assertIn("private-security-audit-event", {f["rule"] for f in AUDIT.inspect("field.txt", xml.encode(encoding))})
            for report in (dict(schema="kn.etl_platform.v13"), dict(schema="kn.etl_boot_configuration.v1"),
                           dict(kernel_debugger_attached_at_event=None), dict(KernelDebug=dict(message_id=1843, value=False))):
                self.assertIn("private-runtime-probe", {f["rule"] for f in AUDIT.inspect("fragment.txt", json.dumps(report).encode(encoding))})
        self.assertFalse(AUDIT.inspect("guide.md", b"Read Security event 4826 and the KernelDebug setting."))
        self.assertFalse(AUDIT.inspect("example.json", b'{"message_id":42,"value":false}'))

    def test_wininit_event_exports(self):
        for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
            for identity in ("Name='Microsoft-Windows-Wininit'", 'Guid="{206F6DEA-D3C5-4D10-BC72-989F03C8B84B}"'):
                xml = "<e:Event><e:System><e:Provider " + identity + "/>"
                self.assertIn("private-wininit-event", {f["rule"] for f in AUDIT.inspect("capture.log", xml.encode(encoding))})
            fragment = "<e:Data Name='IsAutoEnabled'>" + "1"
            self.assertIn("private-wininit-event", {f["rule"] for f in AUDIT.inspect("excerpt.txt", fragment.encode(encoding))})
        self.assertFalse(AUDIT.inspect("guide.md", b"Read Wininit events 13 to 17 in the System channel."))

    def test_whea_export_and_event_comparison(self):
        name = "Microsoft-Windows-WHEA-Logger"
        guid = "{c26c4f3c-3f66-4e99-8f8a-39405cfed220}"
        header = '<e:Event xmlns:e="urn:test"><e:System><e:Provider '
        schema = "kn.whea_event_comparison.v1"
        for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
            for attribute in (f'Name="{name}"', f"Guid='{guid.upper()}'"):
                content = ("log\n" + header + attribute + "/>").encode(encoding)
                self.assertIn("private-whea-event", {f["rule"] for f in AUDIT.inspect("export.txt", content)})
            for report in ({"schema": schema}, {"provider": name, "channel": "System", "event_record_id": "1", "system_time_utc": "time"}):
                content = ("log\n" + json.dumps(report, indent=2)).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("result.txt", content)})
        self.assertFalse(AUDIT.inspect("guide.md", ("Use the " + name + " provider.").encode()))
        scattered = '\n'.join(json.dumps({key: "example"}) for key in ("provider", "channel", "event_record_id", "system_time_utc"))
        self.assertFalse(AUDIT.inspect("examples.txt", scattered.encode()))
        nested = json.dumps({"provider": name, "channel": "System", "inner": {"event_record_id": "1", "system_time_utc": "time"}})
        self.assertFalse(AUDIT.inspect("examples.txt", nested.encode()))
        partial = 'log\n' + json.dumps({"provider": name, "channel": "System", "event_record_id": "1", "system_time_utc": "time"}, indent=2)[:-5]
        self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("result.txt", partial.encode())})


    def test_io_lifecycle_journals_and_reports(self):
        for schema in ("kn.io_lifetime.v1", "kn.io_lifetime_assessment.v1", "kn.io_lifetime_timing.v1",
                       "kn.io_lifetime_investigation.v1", "kn.io_lifetime_claim_proposal.v1",
                       "kn.io_lifetime_port.v1", "kn.io_lifetime_port_assessment.v1",
                       "kn.io_wait_graph.v1", "kn.io_wait_graph_check.v1",
                       "kn.io_lifetime_wait_all.v1", "kn.io_lifetime_wait_all_assessment.v1", "kn.io_lifetime_wait_all_timing.v1",
                       "kn.io_thread_wait_all_capture.v1", "kn.io_thread_wait_all_study.v1"):
            first = json.dumps({"schema": schema, "seq": 1, "kind": "result"})
            reordered = json.dumps({"kind": "result", "schema": schema, "seq": 1})
            for sample in (first, "log\n" + first[:-4], "log\n" + reordered + "\n" + reordered):
                for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                    findings = AUDIT.inspect("unrelated-name.txt", sample.encode(encoding))
                    self.assertIn("private-evidence-bundle", {f["rule"] for f in findings})
            self.assertFalse(AUDIT.inspect("guide.md", ("See the " + schema + " journal.").encode()))

    def test_io_timing_detached_evidence(self):
        for row in (dict(evidence_line=3, tick_field="start", tick_ms="20"),
                    dict(request_node_id="a", condition_ids=[]),
                    dict(condition_id="b", member_generations=[1, 2], qualified_generations=[]),
                    dict(arguments_match=False, call_tick_ms=["5", "6"]),
                    dict(directory_identity={}, observed_outcome="UnknownOutcome"),
                    dict(node_id="c", kind="completion_port", evidence=[]),
                    dict(policy="kn.io_lifetime_claim_policy.v1", generation=1, receipt_sha256="a"*64),
                    dict(kind="result", generation=1, evidence_lines=[1, 9]),
                    dict(conflicting_generations=[], disputed_wait_lines=[6]),
                    dict(cancellation_bound=True, packet_correspondence="packet_and_result_agree"),
                    dict(end_tick_ms="42", evidence_line=8, start_tick_ms="37"),
                    dict(clear_or_submission_from_line=11, signal_by_line=6),
                    dict(proven_precedences=[], possible_latest_generations=[1, 2]),
                    dict(accepted=2, right_censored=1, bounded_signals=1),
                    dict(signal_window=None, submission_to_signal_ms=None),
                    dict(wait_all=True, generations=[1, 2]),
                    dict(native_signaled_generations=[1, 2], qualified_signaled_generations=[]),
                    dict(possible_unsignaled_generations=[2], prior_signaled_probe_lines=[5]),
                    dict(post_wait_probe_line=12, pending_probe_line=6),
                    dict(ok=False, event_result=258, event_error=None, win32_error=996, bytes=None),
                    dict(completion_key="9", overlapped="64"), dict(port_open_line=2, phase_line=15),
                    dict(overlapped="64", directory_handle="7"), dict(start=7, ok=False, port_handle="4"),
                    dict(returned_port="4", directory_handle="7"),
                    dict(disputed_dequeue_lines=[7], packet_outcome=None), dict(joined_packets=1, corroborated_results=0)):
            snippet = "log\n" + json.dumps(dict(part=row), indent=2)[:-4]
            for enc in ("utf-8", "utf-16-le", "utf-16-be"):
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", snippet.encode(enc))})
        self.assertFalse(AUDIT.inspect("timing.md", b"The optional report exposes signal_window and tick_field."))
        for field in ("overlapped", "directory_handle", "returned_port", "port_handle"):
            tail = 'log\n {"' + field + '": "128'
            for enc in ("utf-8", "utf-16-le", "utf-16-be"):
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("partial.txt", tail.encode(enc))})
        self.assertFalse(AUDIT.inspect("config.json", json.dumps(dict(overlapped=True)).encode()))

    def test_hard_fault_pages_and_detached_rows(self):
        for row in (dict(status="partial", schema="kn.etl_hard_faults.v1"), dict(record_ordinal=15, fault_ordinal=2),
                    dict(faulting_thread_id=8, initial_time_raw="72"), dict(timing_status="ordered_qpc", elapsed_qpc_ticks="0"),
                    dict(untimed_faults=1, timed_faults=0), dict(first_longest_fault=None, longest_fault_ties=0),
                    dict(disk_request=None, critical_path=None, thread_lifetime=None),
                    dict(status="read", schema="kn.etl_hard_faults.v2"),
                    dict(status="partial", schema="kn.etl_hard_faults.v3"),
                    dict(status="read", schema="kn.etl_activity_markers.v1"), dict(marker_ordinal=3, event={}),
                    dict(fault_union_ticks="0", window_ticks="1"), dict(activity_id="private", record_ordinal=4),
                    dict(requested_start_record=1, requested_stop_record=2),
                    dict(on_cpu_ticks=None, off_cpu_ticks=None), dict(overlap_end_raw="2", overlap_start_raw="1"),
                    dict(before_ready_ticks="1", after_ready_ticks="0"), dict(requested_fault_ordinal=1, source_status="partial")):
            text = "log\n" + json.dumps(dict(part=row), indent=2)[:-4]
            for enc in ("utf-8", "utf-16-le", "utf-16-be"):
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", text.encode(enc))})
        self.assertFalse(AUDIT.inspect("performance.md", b"The kn.etl_hard_faults.v1 page reports elapsed_qpc_ticks."))
        self.assertFalse(AUDIT.inspect("performance.md", b"The kn.etl_hard_faults.v2 page reports on_cpu_ticks."))

    def test_saved_disk_io(self):
        for row in (dict(status="partial", schema="kn.etl_disk_io.v1"), dict(disk_event_ordinal=3, record_ordinal=42),
                    dict(reported_issuing_tid=32, high_res_response_ticks="0"),
                    dict(completions=0, longest_response_ties=0, initiations=1),
                    dict(cross_provider_join=False, device_service_time=None, request_generation=None)):
            sample = "log\n" + json.dumps(dict(part=row), indent=2)[:-4]
            for enc in ("utf-8", "utf-16-le", "utf-16-be"):
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", sample.encode(enc))})
        self.assertFalse(AUDIT.inspect("disk.md", b"See the kn.etl_disk_io.v1 report."))

    def test_saved_cpu_profile(self):
        for name in ("input.ETL", "input.etl.zip"):
            self.assertEqual(AUDIT.path_rule(name), "private-container-or-capture")
        for header_type in (1, 2):
            header = bytearray(80)
            header[:4] = (1024).to_bytes(4, "little")
            header[54] = 4
            header[74:76] = bytes((header_type, 192))
            self.assertIn("private-etl-buffer", {r["rule"] for r in AUDIT.inspect("renamed.bin", bytes(header))})
        schema = "kn.etl_profile.v1"
        for data in (json.dumps({"samples": [], "schema": schema}),
                     "log\n" + json.dumps({"schema": schema, "samples": []}, indent=2)[:-2]):
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                self.assertIn("private-evidence-bundle", {r["rule"] for r in AUDIT.inspect("renamed.txt", data.encode(encoding))})
        v2 = "kn.etl_profile.v2"
        point = dict(record_ordinal=1, raw_timestamp="2", event="start", opcode=1, payload_pid=3, payload_tid=4)
        pair = dict(relation="one_boundary", paired_record_pid=None, before=point, after=None)
        v3 = "kn.etl_profile.v3"
        image = dict(record_ordinal=8, raw_timestamp="9", payload_pid=3, image_base="0x20", image_size="0x10")
        identity = dict(image_checksum=4, pe_timestamp=5, recorded_file_name="sample.dll")
        witness = dict(relation="one_boundary", before_record=8, after_record=None)
        evidence = dict(relation="one_boundary", candidate_ranges=1, reported_rva=None, witnesses=[witness])
        switch_schema = "kn.etl_switches.v1"
        location = dict(switch_ordinal=1, record_ordinal=2, raw_timestamp="3", cpu=0)
        tids = dict(new_thread_id=4, old_thread_id=5, new_priority=8, old_priority=9)
        wait = dict(old_thread_id=4, new_thread_id=5, old_wait_reason=17)
        intervals = "kn.etl_switches.v2"
        cpu_span = dict(relation="running_on_cpu", elapsed_ticks="10", previous_switch=None)
        off_cpu = dict(previous_thread_event=None, relation="off_cpu", elapsed_ticks="30")
        readiness = dict(relation="ready_unobserved", ready_records=0, dispatchable_records=0)
        ready_point = dict(ready_flags=1, payload_tid=5, adjust_increment=-1)
        edge = dict(kind="switch_out", logger_id=0, payload_tid=5, raw_timestamp="2", record_ordinal=3)
        source = dict(thread_filter=5, matched_switches=2)
        split = dict(ready_to_switch_in_ticks="10", switch_out_to_ready_ticks="15")
        for raw in (b"x64\0C", b"ia32\0M", b"arm64\0G"):
            self.assertIn("private-v8-code-log", {x["rule"] for x in AUDIT.inspect("renamed.bin", raw)})
        self.assertIsNotNone(AUDIT.path_rule("capture.log.ll"))
        for raw in ("tick,0x1,9,0,0x0,0", "code-creation,JS,12,4,0x10000,16,f,0x1,*", "code-move,0x10000,0x20000"):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                self.assertIn("private-v8-profile", {x["rule"] for x in AUDIT.inspect("renamed.txt", raw.encode(encoding))})
        v8 = "kn.etl_profile.v8"
        v7 = "kn.etl_profile.v7"
        switch_settings = "kn.etl_switches.v3"
        mask_bracket = dict(relation="equal_group_snapshots", before_record=5, after_record=6)
        v6 = "kn.etl_profile.v6"
        rsds = dict(rsds_guid="00000000-0000-0000-0000-000000000000", pdb_age=0)
        markers = dict(marker_count=1, marker_records=[8])
        v5 = "kn.etl_profile.v5"
        artifact = dict(max_window_bytes=32, file_sha256="a" * 64, file_bytes=1024)
        reference_name = dict(file_sha256="a" * 64, file_bytes=1024, file_name="fixture.bin")
        reference_error = dict(reference_sha256="b" * 64, win32_status=None, source_sha256="a" * 64)
        fields = dict(default_base_relation="recorded_load", image_checksum=True, image_size=True)
        window = dict(file_offset=512, byte_count=13, sha256="b" * 64)
        admitted = dict(reference_window=window, file_location="executable_file_bytes", loader_fields=fields)
        v4 = "kn.etl_profile.v4"
        process = dict(relation="start_end", candidate_pid=5, before_record=6, after_record=9,
                       opaque_key_comparison="equal", recorded_generation=dict(payload_pid=5, start_record=6))
        process_point = dict(payload_pid=5, parent_pid=4, session_id=1, exit_status=0)
        process_image = dict(relation="inside_process_generation", process_start_record=6, reported_rva="0x10")
        process_source = dict(generation_scope="source_sha256_and_start_record", defunct_events=1, decoded_events=4)
        for record in (dict(schema="kn.execution_trace_query.v2", samples=[]), dict(status="matched", schema="kn.etl_page_replay.v1"),
                       dict(schema="kn.etl_profile.v9", samples=[]), dict(sample_switch_source={}),
                       dict(schema="kn.etl_profile.v10", samples=[]), dict(sample_migration={}),
                       dict(reported_sample_migration={}), dict(previous_switch_out={}),
                       dict(previous_switch_out_record=4), dict(image_load_phase="before_departure"),
                       dict(clr_load_phase="while_off_cpu"), dict(previous_cpu=2), dict(off_cpu_ticks="45"),
                       dict(schema="kn.etl_profile.v11", samples=[]), dict(clr_history={}), dict(reported_clr_history=None),
                       dict(schema="kn.etl_profile.v12", samples=[]), dict(clr_sample_pair={}), dict(reported_clr_sample_pair=None),
                       dict(first_sample_ordinal=1), dict(second_sample_ordinal=2), dict(same_method_id=True), dict(same_start=False),
                       dict(same_thread_bracket=True), dict(same_scheduled_cpu=None), dict(ticks_between_samples="7"),
                       dict(ticks_unload_to_load="2"), dict(adjacent_at_start=False),
                       dict(schema="kn.etl_clr_windows.v1"), dict(arithmetic_windows=[]), dict(sampled_reuse_pairs=[]),
                       dict(schema="kn.etl_clr_windows.v2"), dict(window_code_observations=[]), dict(recorded_code_reads=12),
                       dict(code_compared_reused_starts=1), dict(code_changed_reused_starts=1), dict(bracketed_reuse_pairs=0),
                       dict(window_code_read_record=2), dict(window_code_sha256="e"*64), dict(code_extent_bytes=10),
                       dict(window_hashes_equal=None), dict(window_mappings_equal=False), dict(same_code_extent=True),
                       dict(reuse_hashes_equal=False), dict(reuse_mappings_equal=True), dict(samples_between_reads=False),
                       dict(window_marker_record=1), dict(thread_samples_in_window=0), dict(observed_reused_starts=1),
                       dict(checked_reused_starts=1), dict(withheld_profile_samples=2), dict(pair_page_sha256=None),
                       dict(first_load_phase="before_departure"), dict(second_load_phase="while_off_cpu"),
                       dict(first_migration="same_cpu"), dict(second_migration="different_cpu"),
                       dict(ticks_since_load="32"), dict(ticks_to_unload="64"),
                       dict(previous_load_record=2), dict(previous_unload_record=3),
                       dict(previous_same_method_id=False), dict(previous_covers_ip=True),
                       dict(next_load_record=7), dict(next_unload_record=9),
                       dict(next_same_method_id=True), dict(next_covers_ip=False),
                       dict(sample_schedule={}), dict(reported_sample_schedule={}), dict(conflicting_sample_record=9),
                       dict(reported_process_generation=None), dict(reported_image_mapping={}),
                       dict(reported_mapping_relation="image_pair_unavailable"), dict(reported_process_relation="one_boundary"),
                       dict(process_start_record=2, process_end_record=17, thread_before_record=3, thread_after_record=14),
                       dict(image_before_record=4, image_after_record=8, image_base="32768", rva="7"),
                       dict(ticks_since_switch_in="4", ticks_to_switch_out="5"),
                       dict(schema="kn.v8_profile_query.v1", samples=[]), dict(profile_sha256="a" * 64, code_log_sha256=None),
                       dict(logger_time_us="8", sampled_pc="0x1"), dict(creation_record=3, mapped_start="0x1"),
                       dict(binary_record=9, body_sha256="b" * 64), dict(byte_relation="matched_code_record", code_record_bytes=None),
                       dict(schema=v8, samples=[]), dict(load_events=3, rundown_events=2, unsupported_events=0),
                       dict(candidate_ranges=1, method_offset="0x5", witnesses=[]), dict(before_record=3, after_record=7),
                       dict(method_start="0x10000", method_id="0x3", module_id="0x4"),
                       dict(reported_clr_relation="load_unload", reported_clr_method=None),
                       dict(load_record=9, unload_record=50, method_offset="5"),
                       dict(native_schema=v7, reported_etl_sha256="a" * 64), dict(expected_page_sha256="b" * 64, replayed_page_sha256=None),
                       dict(source_after=8, decoded_samples=9, records_seen=50), dict(sequence="9", record_ordinal=50, tick="4", ip="40"),
                       dict(file_sha256="a" * 64, reported_etl_sha256="b" * 64),
                       dict(raw_type=1, kind="qpc", header_perf_frequency="1000"), dict(start_filetime="4", events_lost=0, buffers_written=1),
                       dict(schema=switch_schema, switches=[]), location, tids, wait,
                       dict(schema=v7, samples=[]), dict(samples=[], schema=v7), dict(switches=[], schema=switch_settings),
                       dict(group_mask_records=1, profile_interval_records=2), dict(group_masks=[0] * 8, kernel_event_version=0),
                       dict(profile_source=0, new_interval_raw=10000, old_interval_raw=10000, profile_source_name="Timer"),
                       dict(header_flags=832, payload_bytes=0, record_ordinal=5, raw_timestamp="100"),
                       dict(group_mask_bracket=mask_bracket), dict(collection_start_record=4, reported_period_100ns=10000),
                       dict(schema=v6, samples=[]), dict(build_records=[], schema=v6), rsds, markers,
                       dict(loader_count=1, native_rsds=markers), dict(relation="endpoint_unqualified", reference_comparison=None),
                       dict(rsds_guid_equal=True, pdb_age_equal=True, merge_timestamp_equal=None),
                       dict(other_opcodes=0, header_pid_conflicts=1),
                       dict(record_ordinal=1, header_process_id=3, payload_pid=3, image_base="0x1000"),
                       dict(schema=v5, samples=[]), dict(samples=[], schema=v5), artifact, fields, window, admitted, reference_name, reference_error,
                       dict(schema=v4, samples=[]), dict(samples=[], schema=v4), process, process["recorded_generation"],
                       process_point, process_image, process_source,
                       dict(schema=intervals, switches=[]), dict(switches=[], schema=intervals),
                       cpu_span, off_cpu, readiness, ready_point, edge, source, split,
                       dict(schema=v2, samples=[]), point, pair, dict(schema=v3, image_records=[]),
                       image, identity, evidence, witness):
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                intact = json.dumps(record, indent=2).encode(encoding)
                self.assertIn("private-evidence-bundle", {r["rule"] for r in AUDIT.inspect("page.txt", intact)})
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                fragment = ("log\n" + json.dumps(record)[:-1]).encode(encoding)
                self.assertIn("private-evidence-bundle", {r["rule"] for r in AUDIT.inspect("fragment.txt", fragment)})
        row = json.dumps(dict(sample_ordinal=1, record_ordinal=2, raw_timestamp="3",
                              instruction_pointer="0x4", sampled_thread_id=5))
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            self.assertIn("private-evidence-bundle", {r["rule"] for r in
                          AUDIT.inspect("fragment.txt", ("log\n" + row[:-1]).encode(encoding))})
        for version in (schema, v2, v3, v4, switch_schema, intervals):
            self.assertEqual(AUDIT.inspect("guide.md", ("Reports use " + version + ".").encode()), [])

    def test_signed_etl_capture_material(self):
        def encoded(data):
            return base64.urlsafe_b64encode(data).decode().rstrip("=")

        for indent in (None, 2):
            header = encoded(json.dumps({"typ": "kn.etl_capture_statement.v1+jws", "alg": "ES256"}, indent=indent).encode())
            claims = encoded(json.dumps({"role": "archive_witness", "schema": "kn.etl_capture_statement.v1"}, indent=indent).encode())
            for value in (header + "." + claims + "." + encoded(bytes(64)), header + ".", claims,
                          json.dumps({"schema": "kn.etl_page_replay.v2", "capture_statement": {}}),
                          json.dumps({"trusted_key_sha256": "a"*64, "statement_file_sha256": "b"*64})[:-1],
                          json.dumps({"role": "capture_controller", "session_id": None, "se_system_profile_privilege_enabled": False})[:-1]):
                for codec in ("utf-8", "utf-16-le", "utf-16-be"):
                    self.assertIn("private-evidence-bundle", {r["rule"] for r in AUDIT.inspect("copy.txt", ("log\n"+value).encode(codec))})
        self.assertEqual(AUDIT.inspect("guide.md", b"Capture statements use ES256 and kn.etl_page_replay.v2."), [])
        self.assertEqual(AUDIT.inspect("note.txt", encoded(b'{"alg":"ES256","typ":"unrelated"}').encode()), [])

    def test_wait_captures_and_reports(self):
        for schema in ("kn.wait_chain.v1", "kn.wait_assessment.v1", "kn.wait_series.v1", "kn.wait_series_assessment.v1",
                       "kn.wait_process_series.v1", "kn.wait_process_series_assessment.v1", "kn.wait_diagnosis.v1"):
            intact = json.dumps({"requested": {}, "schema": schema})
            cut = "log start\n" + json.dumps({"schema": schema, "requested": {}}, indent=2)[:-3]
            for text in (intact, cut):
                for encoding in ("utf-8", "utf-16"):
                    rules = {f["rule"] for f in AUDIT.inspect("unrelated-name.txt", text.encode(encoding))}
                    self.assertIn("private-evidence-bundle", rules)
            self.assertEqual(AUDIT.inspect("guide.md", ("See the " + schema + " schema.").encode()), [])

        part = json.dumps({"pause": None, "views": [{"timing": None, "receipt": {"schema": "kn.wait_chain.v1"}}]})
        clock = json.dumps({"pause": {"start": 10, "signal": {"result": 258}}, "begin_qpc": "1", "end_qpc": None})
        for fragment in (part[:-4], clock[:-2]):
            for prefix in ("", "log start\n,"):
                for encoding in ("utf-8", "utf-16"):
                    rules = {f["rule"] for f in AUDIT.inspect("trace.log", (prefix + fragment).encode(encoding))}
                    self.assertIn("private-evidence-bundle", rules)

    def test_detached_thread_wait_dependencies(self):
        rows = (
            dict(target_created="12", target_tid=3, thread_created="11", node_indices=[0, 1, 2],
                 relation="waits_for_thread_termination"),
            dict(evidence=["/threads/0"], kind="thread_termination_wait_observed", round=1,
                 target_tid=3, target_created="12"),
            dict(waiter_created="11", waiter_tid=2, wait_semantics="thread_termination", target_tid=3,
                 target_created="12"))
        for row in rows:
            for text in (json.dumps(row), "log\n" + json.dumps(row, indent=2)[:-2]):
                for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                    self.assertIn("private-evidence-bundle",
                                  {f["rule"] for f in AUDIT.inspect("renamed.txt", text.encode(encoding))})
        self.assertFalse(AUDIT.inspect("guide.md", b'Fields "target_created" and "target_tid" identify the peer.'))
        self.assertFalse(AUDIT.inspect("example.json", b'{"target_created": null, "target_tid": null}'))

    def test_private_benchmark_archive(self):
        head = b"PK\x03\x04" + bytes(26)
        self.assertEqual(AUDIT.path_rule("case.KNBENCH"), "private-container-or-capture")
        self.assertEqual(AUDIT.path_rule(".knbench-interrupted.tmp"), "private-container-or-capture")
        self.assertIn("private-benchmark-package", {f["rule"] for f in AUDIT.inspect("renamed.dat", head + b"owned-module-manifest.json")})
        self.assertFalse(AUDIT.inspect("guide.zip", head + b"guide.txt"))
        for kind in ("benchmark", "truth", "evaluation", "plan", "campaign", "campaign_evaluation", "attempt", "attempt_receipt", "watch", "worker_failure"):
            truncated = "logged\n" + json.dumps({"schema": "kn.owned_module_" + kind + ".v1", "run_id": "interrupted"}, indent=2)[:-4]
            for encoding in ("utf-8", "utf-16"):
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", truncated.encode(encoding))})

    def test_campaign_database_and_recovery_files(self):
        for name in ("state.KNCAMPAIGN", "renamed.knruns", "state.kncampaign-journal", "state.kncampaign-wal", "state.kncampaign-shm"):
            self.assertEqual(AUDIT.path_rule(name), "private-container-or-capture")
        head = b"SQLite format 3\0" + bytes(52)
        for raw in (head + b"KNMC", b"\0journal page" + b'{"schema":"kn.owned_module_attempt_receipt.v1",',
                    b'\0journal page{"schema":"kn.owned_module_plan.v3",',
                    b'\0journal page{"schema":"kn.owned_module_plan.v4",',
                    b'\0journal page{"schema":"kn.owned_module_plan.v5",',
                    b'\0journal page{"schema":"kn.owned_module_plan.v6",',
                    b'\0journal page{"schema":"kn.owned_module_plan.v7",',
                    b'\0journal page{"schema":"kn.owned_module_plan.v8",',
                    b'\0journal page{"schema":"kn.owned_module_plan.v9",',
                    b'\0journal page{"schema":"kn.owned_module_plan.v10",',
                    b'\0journal page{"schema":"kn.owned_module_plan.v11",',
                    b'\0journal page{"schema":"kn.owned_module_plan.v12",'):
            self.assertIn("private-benchmark-campaign", {f["rule"] for f in AUDIT.inspect("renamed.db", raw)})
        self.assertFalse(AUDIT.inspect("ordinary.db", head + bytes(4)))

    def test_paired_benchmark_documents(self):
        for kind in ("benchmark.v2", "truth.v2", "plan.v2", "evaluation.v2", "campaign_evaluation.v2", "plan.v3",
                     "benchmark.v3", "truth.v3", "evaluation.v3", "campaign_evaluation.v3", "plan.v4",
                     "benchmark.v4", "truth.v4", "evaluation.v4", "campaign_evaluation.v4", "plan.v5",
                     "benchmark.v5", "truth.v5", "evaluation.v5", "campaign_evaluation.v5", "plan.v6",
                     "benchmark.v6", "truth.v6", "evaluation.v6", "campaign_evaluation.v6", "plan.v7",
                     "benchmark.v7", "truth.v7", "evaluation.v7", "campaign_evaluation.v7", "plan.v8",
                     "benchmark.v8", "truth.v8", "evaluation.v8", "campaign_evaluation.v8", "plan.v9",
                     "benchmark.v9", "truth.v9", "evaluation.v9", "campaign_evaluation.v9", "plan.v10",
                     "benchmark.v10", "truth.v10", "evaluation.v10", "campaign_evaluation.v10", "plan.v11",
                     "benchmark.v11", "truth.v11", "evaluation.v11", "campaign_evaluation.v11", "plan.v12", "worker_failure.v2"):
            schema = f"kn.owned_module_{kind}"
            complete = json.dumps({"run_id": "synthetic", "schema": schema})
            cut = "worker output\n" + json.dumps({"schema": schema, "record": ["sample"]}, indent=2)[:-6]
            header = 'worker output\n{"schema":"' + schema + '"'
            for raw in (complete, cut, header):
                for encoding in ("utf-8", "utf-16"):
                    rules = {f["rule"] for f in AUDIT.inspect("renamed.txt", raw.encode(encoding))}
                    self.assertIn("private-evidence-bundle", rules)
            self.assertEqual(AUDIT.inspect("guide.md", f"The format is {schema}.".encode()), [])
        self.assertEqual(AUDIT.inspect("other.json", b'{"schema":[]}'), [])

    def test_paired_plan_in_sqlite_recovery_page(self):
        plan = json.dumps({"schema": "kn.owned_module_plan.v2", "tickets": ["synthetic"]},
                          separators=(",", ":")).encode()
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "fixture.db"
            with closing(sqlite3.connect(db)) as connection:
                self.assertEqual(connection.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
                connection.execute("CREATE TABLE plans (record BLOB)")
                connection.execute("INSERT INTO plans VALUES (?)", (plan,))
                connection.commit()
                page = Path(str(db) + "-wal").read_bytes()
                self.assertIn(plan, page)
                self.assertIn("private-benchmark-campaign", {f["rule"] for f in AUDIT.inspect("renamed.dat", page)})

    def test_owned_module_workload_transcripts(self):
        schema = "kn.owned_module_workload.v1"
        event = json.dumps({"schema": schema, "payload": {"kind": "dispatch", "base": 123}})
        trace = json.dumps({"schema": schema, "passed": True, "worlds": []})
        for text in (event + "\n" + event, "runner output\n" + event[:-3], trace + "\n" + trace):
            for encoding in ("utf-8", "utf-16"):
                findings = AUDIT.inspect("renamed.txt", text.encode(encoding))
                self.assertIn("private-evidence-bundle", {f["rule"] for f in findings})
        self.assertFalse(AUDIT.inspect("guide.md", ("The trace uses " + schema + ".").encode()))

    def test_real_shaped_secrets_are_not_reported_verbatim(self):
        samples = ["gh" + "p_" + "A" * 36, "sk-" + "proj-" + "B" * 50,
                   "-----BEGIN " + "PRIVATE KEY-----",
                   "API_KEY=" + "not-a-placeholder",
                   "export SERVICE_ACCESS_TOKEN=" + "arbitrary-value",
                   "https://" + "user:password" + "@example.invalid",
                   "https://example.invalid?" + "sig=" + "c" * 40,
                   "<RSAKeyValue>\n" + "<D>example</D></RSAKeyValue>"]
        for sample in samples:
            with self.subTest(kind=samples.index(sample)):
                findings = AUDIT.inspect("sample.txt", sample.encode())
                self.assertTrue(findings)
                self.assertNotIn(sample, json.dumps(findings))

    def test_runtime_capability_is_not_public_compiled_inventory(self):
        compiled = {"schema": "kn.capabilities.v1", "target_probed": False}
        self.assertFalse(AUDIT.inspect("capabilities.json", json.dumps(compiled).encode()))
        runtime = {"schema": "kn.capabilities.v1", "target_probed": True}
        for encoding in ("utf-8", "utf-16"):
            findings = AUDIT.inspect("renamed.json", json.dumps(runtime).encode(encoding))
            self.assertIn("private-runtime-probe", {f["rule"] for f in findings})
        for overrides in ({"target_probed": False, "probe": {}}, {"target_probed": "true"},
                          {"target_probed": False, "scope": "runtime_probe"}):
            inconsistent = {**runtime, **overrides}
            self.assertTrue(AUDIT.inspect("renamed.json", json.dumps(inconsistent).encode()))

    def test_trace_cpu_probe_fragments(self):
        samples = [dict(schema="kn.trace_cpu_probe.v1"), dict(scope="trace_cpu_probe"),
                   dict(trace_cpuid={}), dict(cpuid_evidence={}), dict(trace_processors=[]),
                   dict(cpu_masks_before=["3"]), dict(cpu_masks_after=[]), dict(cpuid_check_passed=False),
                   dict(leaf_1_ecx=0), dict(leaf_7_ebx=0), dict(leaf_14_ecx=5),
                   dict(leaf_80000001_ecx=0), dict(leaf_8000001b_eax=7)]
        for sample in samples:
            for encoding in ("utf-8", "utf-16"):
                for text in (json.dumps(sample), json.dumps(sample, indent=2)[:-1], json.dumps([sample])):
                    with self.subTest(field=next(iter(sample)), encoding=encoding, length=len(text)):
                        hits = AUDIT.inspect("fragment.txt", text.encode(encoding))
                        self.assertIn("private-runtime-probe", {f["rule"] for f in hits})

    def test_wait_investigation_exports(self):
        samples = (dict(schema="kn.wait_claim_proposal.v1"), dict(schema="kn.wait_investigation.v1"),
                   dict(schema="kn.mutex_claim_proposal.v1"), dict(schema="kn.mutex_investigation.v1"),
                   dict(mutex_slot=0, selection_evidence="/owner_observation/selections/0"),
                   dict(mutex_slot=2, kind="mutex_state_change", evidence=["/owner_observation/selections/2"]),
                   dict(mutex_slot=2, candidate="primary_wait_owner_identified", unobserved=[]),
                   dict(primary_mutex_waits=3, primary_waits_with_owner=3),
                   dict(policy="kn.mutex_claim_policy.v1", mutex_slot=1, receipt_sha256="a" * 64),
                   dict(schema="kn.retained_mutex_waits.v1"), dict(schema="kn.retained_mutex_assessment.v1"),
                   dict(requested_utf16le="7800"), dict(native_name_utf16le="7800"), dict(node=1, name_utf16le="7800"),
                   dict(query_index=0, mutex_node=1, retained_slots=[2]), dict(query_index=1, mutex_node=3, reason="unavailable"),
                   dict(begin_qpc="1", end_qpc="2", mutex_nodes=[]), dict(held_from_qpc="1", held_through_qpc="3"),
                   dict(held_qpc=["1", "3"]), dict(query_qpc=["1", "2"]),
                   dict(schema="kn.mutex_owner_waits.v1"), dict(schema="kn.mutex_owner_assessment.v1"),
                   dict(schema="kn.wait_objects.v1"), dict(schema="kn.wait_object_assessment.v1"),
                   dict(schema="kn.wait_objects.v2"), dict(allow_capture=True, requested_observations=8),
                   dict(preflight_begin_qpc="1", preflight_end_qpc="2"),
                   dict(snapshot_attempts=4, observations_attempted=8), dict(recorded_observations=4, totals_confirmed=False),
                   dict(observer_actions=["self_pss_handle_snapshot"], observer_effects=["handles_may_extend_object_lifetime"]),
                   dict(schema="kn.lab_wait_store.v1"), dict(schema="kn.lab_wait_checkpoint.v1"),
                   dict(schema="kn.lab_wait_checkpoint.v2"), dict(schema="kn.lab_wait_status.v2"),
                   dict(schema="kn.lab_wait_investigation.v2"), dict(max_signals=1, max_thread_samples=8),
                   dict(schema="kn.wait_object_graph.v1"), dict(schema="kn.wait_object_graph_check.v1"),
                   dict(graph_scope="f"*64, wait_relation_status="passive_capture"), dict(graph_sha256="a"*64, matched=True),
                   dict(condition_id="b"*64, member_slots=[0, 1]), dict(object_lifetime={}, call_interval={}),
                   dict(member_slots=[0], owner_semantics="no_exclusive_owner"), dict(source_node="a", target_node="b", edge_id="c"),
                   dict(record_sha256="d"*64, byte_offset=12, byte_length=7), dict(evidence_id="e"*64, json_pointers=["/qpc"]),
                   dict(linked_parent_call=False, signal_outcome=None), dict(generation={}, node_id="a", role="collector"),
                   dict(intent_sha256="b"*64, intent_qpc="1"), dict(parent_signal=None, effect_verified=False),
                   dict(same_object_after=True, previous_count=None), dict(waiting_samples=[], gate_qpc=None),
                   dict(kernel_waker_identified=False, applied=True), dict(thread_close_win32=0, last_live=None),
                   dict(interval_wait=None, sample={}, begin_qpc="1"),
                   dict(schema="kn.lab_wait_status.v1"), dict(store_sha256="c"*64, principal_sha256="a"*64),
                   dict(journal_base64="YWJj", journal_sha256="d"*64), dict(probe_results=[[258]], probe_win32=[0]),
                   dict(expected_selection=[0], expected_after=[]), dict(role="wait", objects=[], witness="inspect"),
                   dict(approval_sha256="b"*64, parent={}), dict(child={}, image_binding="matched"),
                   dict(engine_returned=None, effect_verified=False), dict(approval_bytes=None, approval_errno=22),
                   dict(schema="kn.wait_objects.v3"), dict(allow_consume=True, max_satisfied=1),
                   dict(challenge="b"*32, possible_effects=["semaphore_decrement"]),
                   dict(for_challenge="b"*32, status="approved"), dict(possible_effects=[], decision_line=5),
                   dict(possible_effect="auto_event_reset", max_satisfied=2),
                   dict(schema="kn.wait_object_slot.v1"), dict(schema="kn.wait_object_slot_check.v1"),
                   dict(schema="kn.wait_object_investigation.v1"), dict(schema="kn.wait_object_claim_proposal.v1"),
                   dict(policy="kn.wait_object_claim_policy.v1", slot=0, receipt_sha256="a" * 64),
                   dict(slot=0, kind="slot_snapshot", evidence_lines=[1, 2, 3]),
                   dict(slot_action="semaphore_decrement", expected_after=None, comparison="initially_not_ready"),
                   dict(planned_snapshots=2, recorded_snapshots=1, qualified_snapshots=1),
                   dict(claim="slot_selected_by_wait", required_observation="successful_return_with_ordered_operands"),
                   dict(line_sha256="a"*64, byte_offset=16, json_pointer="/objects/0"),
                   dict(selected_by_wait=None, wait_status="timeout"), dict(slot=0, report_sha256="b"*64, matched=True),
                   dict(json_pointer="/comparisons/1", slots=[0, 2], relation="same", native=dict(same=True, win32=0)),
                   dict(current_count=3, maximum_count=7), dict(manual_reset=False, signaled=True),
                   dict(native_satisfied_slots=[0], effects=[]), dict(wait_all=True, slots=[0, 1], timeout_ms=20),
                   dict(slot=0, action="semaphore_decrement", evidence_lines=[3, 4, 5]),
                   dict(slot=1, property="current_count", evidence_lines=[3, 6]),
                   dict(slots=[0, 1], comparison_line=2, comparison_indices=[0]),
                   dict(first_observation=[3, 0], other_observation=[3, 1]),
                   dict(pss_flags=9, pss_type=3), dict(owner_pid=1, owner_tid=2, abandoned=False),
                   dict(snapshot_free_win32=0, walk_win32=259), dict(wct_begin_qpc="10", wct_end_qpc="11"),
                   dict(sample_qpc=["1", "2"]), dict(outer_qpc=["1", "4"]), dict(earlier_sample=1, later_sample=5),
                   dict(generation_bound_owners=2, slot_samples=4), dict(name_slot=None, input_win32=0, compare_win32=0),
                   dict(requested=1, id=1, pid=1, created="20", initial=None), dict(tick=100, result=258, error=None),
                   dict(mutex_nodes=3, selected_name_nodes=2, qualified_sightings=1),
                   dict(peer_path=[], peer_path_reason="peer_generation_unavailable"),
                   dict(semantics="mutex", waiter={}, target={}, node_indices=[0, 1, 2]),
                   dict(qualified_peer_paths=1, overlapping_reciprocal_rounds=0),
                   dict(schema="kn.mutex_lifetimes.v1"), dict(schema="kn.mutex_wait_capture.v1"),
                   dict(schema="kn.mutex_wait_graph.v1"), dict(schema="kn.mutex_wait_graph_check.v1"),
                   dict(schema="kn.lock_wait_journal.v1"), dict(schema="kn.lock_wait_graph.v1"),
                   dict(schema="kn.lock_wait_receipt.v1"), dict(schema="kn.lock_wait_graph_check.v1"),
                   dict(schema="kn.queue_wait_journal.v1"), dict(schema="kn.queue_wait_graph.v1"),
                   dict(schema="kn.queue_wait_receipt.v1"), dict(schema="kn.queue_wait_graph_check.v1"),
                   dict(request_id="a", run="b", qpc="1"), dict(request_id="c", wait_results=[]),
                   dict(worker_limit=2, fifo_instance="1234"), dict(worker=1, timeout_ms=9, evidence={}),
                   dict(node_id="a", worker=0, tid=3), dict(node_id="b", instance="23", evidence=[]),
                   dict(cycle_id="a", required_workers=[]), dict(completion_event="4", signal_qpc="9"),
                   dict(tid=123, thread_created="1"),
                   dict(actor=1, instance="7", mode="shared", action="try"), dict(exclusive_try=1, mutex_try=0),
                   dict(active_edge_ids=[], cycle_ids=[]), dict(blocking_owner_ids=[], wait_line=6),
                   dict(try_line=4, call_qpc=["10", "12"]), dict(sample_line=3, waiting=True, interior=True),
                   dict(graph_scope="a"*64, attempt_pairs=[]), dict(unqualified_ownership=[], deadlock_excluded=False),
                   dict(node_id="a", actor=1, generation={}), dict(node_id="b", object_slot=1, held_from_qpc="1"),
                   dict(active_edge_ids=[], cycle_id=None), dict(cycle_id=None, attempts=[1, 1]),
                   dict(wait_edge_id=None, observations=0, attempt=1), dict(object_slot=1, acquired_line=2, actor=0),
                   dict(valid_qpc=["9", "15"], lower_bound_ticks="6", edge_ids=[]),
                   dict(schema="kn.mutex_wait_assessment.v1"), dict(schema="kn.mutex_actor.v1"),
                   dict(schema="kn.wait_process_series.v2"), dict(schema="kn.wait_process_series_assessment.v2"),
                   dict(node=1, slot=1, comparison="session_name"), dict(ntstatus=0, utf16le="0100"),
                   dict(attempts=[1, 2], lower_bound_ticks="10", qpc=["20", "30"]),
                   dict(event="wait_begin", attempt=1, qpc="123"),
                   dict(schema="kn.scheduler_wait_overlap.v1"), dict(schema="kn.etl_switches.v7"), dict(schema="kn.mutex_scheduler_owner.v1"),
                   dict(schema="kn.scheduler_wait_overlap.v2"), dict(schema="kn.scheduler_wait_receipt.v2"),
                   dict(schema="kn.scheduler_wait_overlap.v3"), dict(schema="kn.scheduler_wait_receipt.v3"),
                   dict(schema="kn.scheduler_wait_overlap.v4"), dict(schema="kn.scheduler_wait_receipt.v4"),
                   dict(schema="kn.scheduler_wait_overlap.v5"), dict(schema="kn.scheduler_wait_receipt.v5"),
                   dict(schema="kn.scheduler_wait_overlap.v6"), dict(schema="kn.scheduler_wait_receipt.v6"),
                   dict(schema="kn.scheduler_wait_overlap.v7"), dict(schema="kn.scheduler_wait_receipt.v7"),
                   dict(schema="kn.scheduler_wait_overlap.v8"), dict(schema="kn.scheduler_wait_receipt.v8"),
                   dict(schema="kn.scheduler_wait_overlap.v9"), dict(schema="kn.scheduler_wait_receipt.v9"),
                   dict(schema="kn.scheduler_wait_overlap.v10"), dict(schema="kn.scheduler_wait_receipt.v10"),
                   dict(schema="kn.scheduler_wait_overlap.v11"), dict(schema="kn.scheduler_wait_receipt.v11"),
                   dict(schema="kn.scheduler_wait_overlap.v12"), dict(schema="kn.scheduler_wait_receipt.v12"),
                   dict(schema="kn.scheduler_wait_overlap.v13"), dict(schema="kn.scheduler_wait_receipt.v13"),
                   dict(schema="kn.scheduler_wait_overlap.v14"), dict(schema="kn.scheduler_wait_receipt.v14"),
                   dict(schema="kn.scheduler_wait_overlap.v15"), dict(schema="kn.scheduler_wait_receipt.v15"),
                   dict(scheduler_resume={}), dict(resume_pairs=0, order_reversals=0),
                   dict(resume_pairs=[], ready_parts=None), dict(remaining_pairs=[], remaining_part=None),
                   dict(resume_group=0, remaining_context="idle"), dict(remaining_qpc=[], remaining_ticks={}),
                   dict(ready_order={}, resume_order={}), dict(last_actor=None, separation_ticks="1"),
                   dict(resume_pair_indices={}, remaining_wall_ticks=None),
                   dict(thread="4", idle="1", unresolved="0", dpc="0", isr="0"),
                   dict(schema="kn.network_activity.v1"), dict(schema="kn.network_activity_receipt.v1"),
                   dict(schema="kn.etl_transfer_records.v1"), dict(network_activity={}),
                   dict(transfer_reader_sha256="a", transfer_groups=[]), dict(activity_marks=[], transfer_marks=0),
                   dict(stream="tcp", record_ordinal=1, pid=2, raw_timestamp="3"), dict(activity_mark=2, transfer_record=5),
                   dict(transfer_link=1, process_sides=[0, 1]), dict(transfer_events=1, recorded_bytes=1),
                   dict(transfer_events=1, unplaced_transfers=0), dict(window_transfer_indices=[], qpc="5"),
                   dict(tcp_send={}, tcp_receive={}, udp_send={}, udp_receive={}),
                   dict(scheduler_delay={}), dict(delay_parts=1), dict(delay_part=0, phase_window=0),
                   dict(delay_part=None, memory_sample=1), dict(delay_observations=[], disk_fragment=None),
                   dict(delay_observations=[], wall_ticks="1"), dict(joint_observations=[], guarded_wall_ticks="1"),
                   dict(waiting_observation_ticks={}, ready_observation_ticks={}), dict(delay_part_indices={}, hypothesis="x"),
                   dict(neither_observed="0", fault_only="0", disk_only="0"),
                   dict(different_generation="0", same_generation="0", isr="0", idle="0"),
                   dict(supporting=[0], contrary=[1], unresolved=[]),
                   dict(scheduler_wake_path={}), dict(wake_paths=1, wake_path_parts=2),
                   dict(wake_path=1, dispatch_observation="thread"), dict(ready_path_parts=[], qpc="88"),
                   dict(ready_dpc_record=1, completion_contexts=[]), dict(ready_wall_ticks="7", dispatch_ticks_by_actor=[]),
                   dict(ready_dpc="4", other_dpc="1", isr="1"), dict(completion_dpc_order="supporting", completion_cpu=3),
                   dict(interrupt=None, boundary=True),
                   dict(critical_path=None, processor_eligibility_established=False, delay_cause_established=False),
                   dict(scheduler_io_wake={}), dict(wake_episodes=2, matched_wake_stacks=1),
                   dict(wake_queries=[], wake_limit=1), dict(wake_selector=8, reader={}),
                   dict(wake_candidates=[1], ready_record=12), dict(wake_episode=0, disk_fragments=[0]),
                   dict(file_end_phase="waiting", dispatch_to_file_end_ticks=None), dict(guarded_disk="1", unsplit_waiting="1"),
                   dict(supporting_wake_candidates=[], contrary_wake_candidates=[]), dict(wake_candidates=[], wake_episodes=[]),
                   dict(scheduler_file_lifetimes={}), dict(observed_file_opens=1, file_contexts=2),
                   dict(lifetime_queries=[], context_bindings=[]), dict(name_selectors=[1, 4], reader={}),
                   dict(lifetime_selector=3, file_generation=None), dict(lifetime_index=1, file_context=0),
                   dict(fault_file_key_value="different", fault_read_pair=1), dict(active_lifetimes=[], file_fragment=3),
                   dict(lifetime_coverage="no_context", file_generations=[]), dict(shared_request_ticks={}, unresolved_open_fragments=[]),
                   dict(lifetime_coverage_ticks={}, actor=0), dict(all_bracketed="1", some_bracketed="0", none_bracketed="2"),
                   dict(shared_open="0", separate_opens="1", unresolved="0"), dict(lifetime_bindings=[3], file_fragment=1),
                   dict(scheduler_files={}), dict(file_contexts=3, disk_fragments=2), dict(file_queries=[], operation_pages=[]),
                   dict(operation_selectors=[], includes_faults=False), dict(file_disk_query=1, issuer_binding=0),
                   dict(file_links=[], disk_fragment=0), dict(context_indices=[], disks_without_context=[2]),
                   dict(file_coverage_ticks={}, actor=0), dict(all_enclosed="0", some_enclosed="0", none_enclosed="1"),
                   dict(requests_without_file_context=[], actors=[]), dict(fault_file_spans=[], file_fragment=None),
                   dict(disk_fields={}, file_reads=[]), dict(disk_fault_overlap=1, read_pairs=[2]),
                   dict(disk_verdict_ticks={}, file_verdict_ticks={}), dict(one_match="0", several_matches="1", incomplete="0", no_read="0"),
                   dict(scheduler_disk={}), dict(disk_fragments=0, phase_windows=1), dict(disk_queries=[], native_pages=[]),
                   dict(issuer_binding=1, disk_query=0), dict(issuer_binding=1, disk_filter_qpc=["1", "2"]),
                   dict(disk_indices=[0], phase_window=1), dict(disk_fragment=1, phase_window=1, qpc="2"),
                   dict(disk_fragment=0, fault_fragment=0, shared_actors=[1]),
                   dict(disk_union_ticks="1", outside_observed_disk_ticks="2"),
                   dict(disk_state_ticks={}, operation_union_ticks={}), dict(read="1", write="0", flush="0"),
                   dict(waiting="2", transition="0", ready="0"),
                   dict(source_sha256="a"*64, clock={}, log_header={}, loss_marker_records=0, buffers_processed=2),
                   dict(scheduler_processes={}), dict(observed_process_generations=0, phase_windows=1),
                   dict(requested_peers=2, phase_links=[]), dict(lifetimes=None, pages=[], pid=2, tid=4),
                   dict(observed_process_qpc=["1", "2"], process_records=[1, 2]),
                   dict(process_generation=1, thread_records=[3, 4]), dict(actor_bindings=[1, 2], process_relation="unresolved"),
                   dict(owner_binding=None, process_relation="idle"), dict(overlap_by_process_ticks={}, ready_by_process_ticks=None),
                   dict(same_generation="1", different_generation="0", unresolved="0"),
                   dict(process_phase={}, scheduled_processes=None),
                   dict(schema="kn.dispatch_slices.v1"), dict(scheduler_dispatch={}),
                   dict(dispatch_parts=1, phase_windows=2), dict(dispatch_parts=[None, 0], phase_window=3),
                   dict(dispatch_pairs=[0], episode=2), dict(dispatch_part=0, interrupt_span=3),
                   dict(idle="2", matching_pid="4", other_pid="1"), dict(dispatch_begin={}, dispatch_end={}),
                   dict(switch_row=1, processor_row=1, incoming_tid=2), dict(boundary_row=1, sequence=1, logger_id=0, qpc=2),
                   dict(dispatch_slice_row=1, residency="idle", generation_rows=None),
                   dict(dispatch_slice_row=1, incoming_tid=0, start_qpc=3), dict(scheduled_context="idle", dispatch_pair=3),
                   dict(supporting_dispatch_parts=[], contrary_idle_parts=[3]), dict(any_ready_wall_ticks="2", actors=[]),
                   dict(schema="kn.interrupt_rows.v1"), dict(scheduler_interrupts={}),
                   dict(interrupt_record=2, initial_qpc=3), dict(interrupt_activity_row=6, exclusive_ns=[[1, 2]]),
                   dict(interrupt_activity_rows=1, exclusive_fragments=2), dict(interrupt_at_ready=None, dispatch_cpu=0),
                   dict(dispatch_interrupts=[], phase_window=0), dict(interrupt_union_ticks="0", outside_observed_interrupts_ticks="5"),
                   dict(left_only="1", right_only="2", same_cpu="0", distinct_cpus="4"),
                   dict(supporting_interrupt_spans=[], contrary_ready_windows=[]), dict(dpc="1", isr="2", outside="0"),
                   dict(phase_window=3, ready_outside_interrupt_ticks="42"), dict(interrupt_span=None, qpc="3"),
                   dict(memory_sample=2, interrupt_span=0), dict(interrupt_spans=0, phase_windows=3),
                   dict(schema="kn.hard_fault_rows.v1"), dict(scheduler_faults={}),
                   dict(fault_fragment=0, memory_sample=1), dict(fault_fragment=None, qpc="20"),
                   dict(fault_fragments=4, phase_windows=5), dict(fault_interval=2, episode=4),
                   dict(fault_table_row=1, fault_record=3), dict(fault_table_row=1, io_100ns=34),
                   dict(fault_indices=[0], phase_window=4), dict(left_only="3", right_only="2", both="0"),
                   dict(supporting_fragments=[], contrary_fragments=[2]), dict(transition_fragments=[], state_ticks={}),
                   dict(outside_fault_interiors_ticks="1", fault_union_ticks="3"), dict(selected_faults=[], fault_table_count=0),
                   dict(schema="kn.system_memory_rows.v1"), dict(memory_record=1, page_counts="AA=="),
                   dict(snapshot_row=1, commit_bytes=0), dict(available_bytes="11", commit_bytes="9"),
                   dict(available_below_bytes="12", unsampled_windows=4), dict(phase_windows=5, sampled_windows=1),
                   dict(scheduler_memory={}), dict(memory_query={}, window_samples=[]),
                   dict(memory_record_count=2, snapshot_count=2),
                   dict(new_thread_id=3, match_ordinal=4, record_ordinal=15),
                   dict(episode_indices=[0, 1], states=["waiting", "ready"], qpc=["1", "3"]),
                   dict(guarded_overlap_ticks="5", classified_ticks="1"), dict(waiting_waiting="1", ready_ready="2"),
                   dict(phase_window=2, qpc="1"), dict(phase_windows=2, overlapping_waits=1),
                   dict(sdk_batch=0, sdk_index=3), dict(scheduler_phases={}),
                   dict(sdk_queries=[], complete_thread_history_established=False),
                   dict(before_qpc="10", command_utf16le_sha256="1" * 64, retired_by_qpc="40"),
                   dict(payload_pid=10, key_record=1, command_utf16le_sha256="2" * 64),
                   dict(record_ordinal=12, payload_pid=10, command_utf16le_sha256="2" * 64),
                   dict(record_ordinal=12, payload_pid=10, opcode=1, logger_id=2, raw_timestamp="45"),
                   dict(raw_payload_hex="01" * 28, record_ordinal=12, raw_timestamp="45", cpu=0, logger_id=2, opcode=36, version=5),
                   dict(thread_records=[2, 14], switch_out=4, ready=9),
                   dict(span_indices=[0, 0], lower_bound_ticks="2", qpc=["4", "6"]),
                   dict(stop_win32=0, retry_stop_win32=None, final_query_win32=4201),
                   dict(claim="primary_cycle_observed", verdict="supported", evidence_ids=["a" * 64]),
                   dict(claim="primary_cycle_observed", verdict="supported", supporting_facts=["a" * 64]),
                   dict(candidate="reference_cycle_persisted_to_end_of_capture", unobserved=["continuous_wait"], next_observation="review"),
                   dict(id="b" * 64, kind="cycle_observed_in_traversal", round=1, evidence=["/query"]),
                   dict(pid=4000, process_created="1000", tid=5000, thread_created="2000"))
        for obj in samples:
            for encoding in ("utf-8", "utf-16", "utf-16-be", "utf-16-le"):
                text = "log entry\n" + json.dumps(dict(entry=[obj]), indent=2)[:-4]
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("transcript.txt", text.encode(encoding))})
                self.assertTrue(AUDIT.inspect("renamed.log", ("banner\n" + json.dumps([obj])[:-1]).encode(encoding)))
        self.assertFalse(AUDIT.inspect("manual.md", b"Use kn.wait_investigation.v1 to check evidence_ids."))
        self.assertFalse(AUDIT.inspect("manual.md", b"The kn.wait_object_investigation.v1 report checks slot_selected_by_wait."))

    def test_retained_corpus_private_records(self):
        for row in (dict(schema="kn.benchmark_retention.v1"), dict(schema="kn.benchmark_retained_report.v1"),
                    dict(schema="kn.benchmark_original_recovery.v1"), dict(package_sha256="a", original_sha256="b", original_bytes=0),
                    dict(schema="kn.benchmark_original_files.v1"), dict(original_files=["sample.bin"]),
                    dict(case_id="sample", original_status={"artifact_sha256": "missing"}),
                    dict(missing_sha256=["f" * 64]), dict(package_sha256="a", results_sha256="b", corpus_sha256="c")):
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                data = ("record\n" + json.dumps({"nested": [row]})[:-2]).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", data)})
        self.assertFalse(AUDIT.inspect("guide.md", b"Read the missing_sha256 field in kn.benchmark_retained_report.v1."))

    def test_registered_event_selections_and_partition_results(self):
        rows = [dict(schema=s) for s in ("kn.benchmark_corpus.v3", "kn.benchmark_event_partition_report.v1",
                                         "kn.benchmark_corpus.v4", "kn.benchmark_event_type_report.v1", "kn.windows_event_type.v1",
                                         "kn.windows_event_reader_execution.v1", "kn.benchmark_event_reader_report.v1",
                                         "kn.benchmark_event_reader_capture.v1", "kn.windows_event_host_plan.v1",
                                         "kn.windows_event_channel_export.v1", "kn.windows_event_reader_execution.v2",
                                         "kn.windows_event_host_plan.v2", "kn.windows_event_channel_export.v2",
                                         "kn.windows_event_submission.v1", "kn.benchmark_event_submission_capture.v1",
                                         "kn.benchmark_event_submission_report.v1", "kn.benchmark_unique_events.v1",
                                         "kn.event_alert_burden_plan.v1", "kn.windows_event_subscription.v1",
                                         "kn.event_alert_burden_capture.v1", "kn.event_alert_burden.v1",
                                         "kn.hunt_process_burden.v1", "kn.hunt_process_burden_replay.v1", "kn.hunt_process_burden_capture.v1",
                                         "kn.hunt_observation_publication.v1", "kn.hunt_observation_latency.v1", "kn.hunt_observation_plan.v1",
                                         "kn.hunt_observation_registration.v1", "kn.hunt_observation_study.v1", "kn.hunt_observation_study_capture.v1",
                                         "kn.hunt_observation_study_replay.v1", "kn.hunt_observation_recovery.v1",
                                         "kn.hunt_observation_checkpoint.v1", "kn.hunt_observation_journal_replay.v1", "kn.hunt_observation_journal_extract.v1",
                                         "kn.hunt_native_publication.v1", "kn.hunt_observation_checkpoint.v2",
                                         "kn.hunt_clr_workload.v1", "kn.hunt_clr_workload_replay.v1",
                                         "kn.hunt_clr_workload.v2", "kn.hunt_clr_workload_replay.v2",
                                         "kn.hunt_game_plan.v1", "kn.hunt_game_arm.v1", "kn.hunt_game_cost.v1", "kn.hunt_game_cost_replay.v1",
                                         "kn.game_frames_plan.v1", "kn.game_frames_arm.v1", "kn.game_frames_study.v1",
                                         "kn.game_frames_replay.v1", "kn.game_frames_recovery.v1", "kn.game_frames_capture.v1",
                                         "kn.game_rotation_plan.v1", "kn.game_rotation_arm.v1", "kn.game_rotation_study.v1",
                                         "kn.game_rotation_checkpoint.v1", "kn.game_rotation_replay.v1", "kn.game_rotation_capture.v1",
                                         "kn.game_rotation_recovery.v1",
                                         "kn.defender_scan_plan.v1", "kn.defender_scan_plan.v2", "kn.defender_scan_plan.v3",
                                         "kn.defender_scan_arm.v1", "kn.defender_scan_study.v1", "kn.defender_scan_replay.v1",
                                         "kn.windows_event_export_capture.v1", "kn.windows_event_export_report.v1",
                                         "kn.benchmark_event_provenance_report.v1")]
        rows.extend({field: "private"} for field in AUDIT.EVENT_PARTITION_FIELDS)
        for row in rows:
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                data = ("partial\n" + json.dumps({"nested": [row]})[:-2]).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", data)})
        self.assertFalse(AUDIT.inspect("guide.md", b"Read windows_event_record_id in a kn.benchmark_corpus.v3 plan."))

    def test_hunt_journal_notifications(self):
        for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
            line = "reader stderr: hunt-journal 5 started 2 " + "a" * 64
            self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", line.encode(encoding))})
            line = "hunt-native-publication " + "a" * 64 + " " + "b" * 64
            self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", line.encode(encoding))})
        self.assertFalse(AUDIT.inspect("guide.md", b"hunt-journal 5 started 2 <checkpoint-sha256>"))

    def test_native_event_xml_observations(self):
        for root in ("Event xmlns", "e:Event xmlns:e"):
            partial = "<" + root + "='" + AUDIT.EVENT_XML_NAMESPACE + "'><"
            for preamble in ("", "excerpt\n  ", "<?xml version='1.0'?>", "<!-- export -->"):
                for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                    self.assertIn("private-windows-event-log", {f["rule"] for f in
                                  AUDIT.inspect("renamed.txt", (preamble + partial).encode(encoding))})
        self.assertFalse(AUDIT.inspect("guide.md", b"The reader accepts the Windows event XML namespace."))

    def test_publisher_reference_and_comparison_exports(self):
        samples = (dict(schema="kn.benchmark_tuf_reference.v1"), dict(schema="kn.benchmark_target_scope.v1"),
                   dict(schema="kn.benchmark_publisher_report.v1"), dict(publisher_truth="unknown", truth_reason="scope_missing"),
                   dict(trusted_root_sha256="a", verification_time_utc="b"), dict(target_path="a", file_bytes=2, missing=[]),
                   dict(target_path="a", signed_hashes={}), dict(root="a", snapshot="b", timestamp="c", targets="d"),
                   dict(truth_ref_sha256="a", failed_role="root"), dict(truth_ref_sha256="a", metadata_links={}),
                   dict(valid_key_ids=2, threshold=2, expires="2030"))
        for sample in samples:
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                data = ("record\n" + json.dumps({"records": [sample]})[:-2]).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("unsorted.txt", data)})
        self.assertFalse(AUDIT.inspect("guide.md", b"Use kn.benchmark_tuf_reference.v1 for retained metadata."))

    def test_image_policy_provisioning_receipts(self):
        samples = (dict(schema="kn.image_approval_provision.v1"), dict(native_policy_sha256=None),
                   dict(native_policy_sha256="a"), dict(policy_target="name", publisher_proof={}),
                   dict(publisher_reference_sha256="a", policy_target="name"),
                   dict(source_approval_count=2, manifest_sha256="b"),
                   dict(source_policy_sha256="c", policy_target_comparison={}),
                   dict(manifest_sha256="d", reference_sha256="e", reference_bytes=4),
                   dict(issuer="team", policy_epoch="3", not_before_filetime="1", not_after_filetime="9"))
        for sample in samples:
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                data = ("receipt\n" + json.dumps({"items": [sample]})[:-2]).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", data)})
        self.assertFalse(AUDIT.inspect("guide.md", b"Read native_policy_sha256 from the provisioning receipt."))

    def test_publisher_root_history_and_detached_progress(self):
        samples = (dict(schema="kn.benchmark_tuf_reference.v2"), dict(root_updates=["metadata"]),
                   dict(root_rotation={}), dict(last_root_sha256=None), dict(anchor_version=5, presented_updates=11),
                   dict(presented_updates=2, verified_updates=1), dict(verified_updates=3, last_root_version=8),
                   dict(minimum_root_version=2, failed_role="root"), dict(schema="kn.benchmark_tuf_reference.v3"),
                   dict(schema="kn.benchmark_publisher_report.v2"), dict(delegated_roles={"example": "metadata"}),
                   dict(delegated_role_checks=[]), dict(delegation_search={}), dict(role_check_indices=[], target_role=None),
                   dict(parent_role="targets", delegated_role="example"), dict(snapshot_link={}, metadata_sha256="a"),
                   dict(_type="targets", spec_version="1.0", targets={}),
                   dict(keyids=[], threshold=1, terminating=True), dict(keyids=[], threshold=1, name_prefix="bin", bit_length=8))
        for sample in samples:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                data = ("record\n" + json.dumps({"part": [sample]})[:-2]).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", data)})
        self.assertFalse(AUDIT.inspect("guide.md", b"Supply root_updates in ascending order."))

    def test_publisher_observation_files_and_receipts(self):
        for name in ("case.KNPUBHISTORY", "case.knpubhistory.pending-1"):
            self.assertIn("private-container-or-capture", {f["rule"] for f in AUDIT.inspect(name, b"")})
        for data in (b"KNPUBHS1", b"KNPUBHS1" + bytes(96)):
            self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.bin", data)})
            self.assertEqual(AUDIT.inspect_stream("renamed.bin", io.BytesIO(data))[0], len(data))
        for sample in (dict(schema="kn.publisher_history_result.v1"), dict(schema="kn.benchmark_publisher_report.v3"),
                       dict(publisher_history={}), dict(checkpoint_sha256="a"), dict(previous_checkpoint_sha256="a"),
                       dict(current_verification_time="time"), dict(rotated_online_roles=["timestamp"]),
                       dict(previous_snapshot_entries=3), dict(current_snapshot_entries=4), dict(previous_verification_time="time"),
                       dict(checkpoint_witness="role"), dict(previous_failed_role="snapshot"), dict(metadata_filename="test", previous_version=7),
                       dict(failed_observation="current")):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                fragment = ("receipt\n" + json.dumps({"part": [sample]})[:-2]).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("result.txt", fragment)})
        self.assertFalse(AUDIT.inspect("guide.md", b"Record checkpoint_sha256 after a successful observation."))

    def test_publisher_file_range_evidence(self):
        samples = (dict(schema="kn.benchmark_corpus.v2"), dict(schema="kn.benchmark_publisher_report.v4"),
                   dict(publisher_file_sha256="a"), dict(file_range_comparison={}), dict(range_replay={}),
                   dict(stored_capture_bytes=30), dict(declared_observed_bytes=6), dict(publisher_file_verified=False),
                   dict(first_difference_offset=0, differing_bytes=2), dict(distinct_comparisons=1, reused_comparisons=2),
                   dict(cases_decided_from_partial_captures=1))
        for sample in samples:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                data = ("row\n" + json.dumps({"nested": [sample]})[:-2]).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("receipt.txt", data)})
        self.assertFalse(AUDIT.inspect("guide.md", b"Use publisher_file_sha256 to register the reference."))

    def test_private_file_read_receipts(self):
        samples = (dict(schema="kn.benchmark_windows_reads.v1"), dict(schema="kn.benchmark_read_capture.v1"),
                   dict(schema="kn.benchmark_publisher_report.v5"), dict(capture_nonce="nonce"),
                   dict(collector_key_sha256="key"), dict(packed_sha256="bytes"), dict(opened_path_sha256="name"), dict(read_acquisition={}),
                   dict(authenticated_scopes_per_planned_case={}), dict(volume_serial="volume", file_id="id"),
                   dict(start_ns=0, end_ns=1, transferred=5))
        for value in samples:
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                data = ("saved\n" + json.dumps({"entry": [value]})[:-2]).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("fragment.txt", data)})

    def test_timeline_reconciliation_evidence(self):
        for fragment in (dict(schema="kn-live-dbg.timeline-reconcile.v1"), dict(snapshotBootSource="local_receipt"),
                         dict(tiSessionLoss={"sample": None}), dict(ti_session_loss_json="{}"), dict(ti_session_loss_sampled="false"),
                         dict(sampleFiletime="10", lastRequestFiletime="11", identityMismatch=True),
                         dict(lastPositiveTiSessionLoss=None), dict(readEarlierGeneration=False), dict(ti_read_earlier_generation="true"),
                         dict(ti_session_loss_generation="4"), dict(ti_session_loss_status="unavailable"),
                         dict(tiExcludedCallbacks={"records": 3}), dict(lastTiCallbackLoss=None),
                         dict(ti_callback_loss_generation="4"), dict(ti_excluded_callbacks_json="{}"),
                         dict(rtLostEvent=2, rtLostBuffer=1, rtLostFile=0),
                         dict(ti_etw_header_json="{}"), dict(etwHeader=None, task_id=7), dict(etwHeader={}, taskId=7),
                         dict(timestamp=1, etwHeader={}), dict(providerGuid="fixture", eventId=7, processorNumber=0, processorIndex=None),
                         dict(providerGuid="fixture", processorNumber=None, processorIndex=257, subscriptionGeneration="7"),
                         dict(lastReaderGap=None), dict(ti_ring_reader_gap_json="{}"),
                         dict(firstSequence="1", lastSequence="8", outsideHistory="2"),
                         dict(outsideHistory="2", withoutHeader={}, byProcessor=[]),
                         dict(subscriptionGeneration="7", loggerId=0, processorIndex=None, overflow=2, cleared=0),
                         dict(kernelRingLoss={"status": "unavailable", "dropped": None}),
                         dict(kernel_ring_loss_status="not_sampled"),
                         dict(tiRecentRing={"sampled": True}), dict(missingSequences=2, generationChanges=1, cursorResets=0),
                         dict(ti_ring_missing_sequences="2"), dict(ti_generation_changes="1", ti_cursor_resets="0"),
                         dict(comparedEvents=1, localTargetEvents=1), dict(eventId=1, acquisition="local_kernel_ring", source="fixture")):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                data = ("row\n" + json.dumps({"nested": [fragment]})[:-2]).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", data)})
        self.assertFalse(AUDIT.inspect("example.json", b'{"acquisition":"purchase"}'))
        self.assertFalse(AUDIT.inspect("example.json", b'{"missingSequences":2}'))
        self.assertFalse(AUDIT.inspect("example.json", b'{"status":"sampled","dropped":0}'))
        self.assertFalse(AUDIT.inspect("example.json", b'{"identityMismatch":false,"eventsLost":0}'))
        self.assertFalse(AUDIT.inspect("example.json", b'{"generationFirstSequence":1}'))
        self.assertFalse(AUDIT.inspect("example.json", b'{"records":7,"rtLostBuffer":0}'))
        self.assertFalse(AUDIT.inspect("example.json", b'{"etwHeader":{},"processorIndex":0}'))
        self.assertFalse(AUDIT.inspect("example.json", b'{"byProcessor":[],"outsideHistory":"0"}'))

    def test_managed_sample_evidence(self):
        for name in ("run.NETTRACE", "tmp.Etlx", "controller.knmanaged", "run.knmanaged.pending-1"):
            self.assertEqual("private-container-or-capture", AUDIT.path_rule(name))
        for blob in (b"Nettrace", b"Nettrace\x14\0\0\0!FastSerialization.1", b"\x14\0\0\0!FastSerialization.1",
                     b"KNE1\x80\0\0\0Nettrace", b"KNE2\x80\0\0\0Nettrace", b"KMS1" + bytes(40),
                     b"KNE3\x80\0\0\0Nettrace", b"KJV1", b"KJV1\x80\0\0\0Nettrace",
                     b"KNE4\x80\0\0\0Nettrace", b"KJR1", b"KJR1\x80\0\0\0Nettrace",
                     b"KNE5\x80\0\0\0Nettrace", b"KJU1", b"KJU1\x80\0\0\0Nettrace",
                     b"KNE6\x80\0\0\0Nettrace", b"KJA1", b"KJA1\x80\0\0\0Nettrace"):
            self.assertIn("private-evidence-bundle", {r["rule"] for r in AUDIT.inspect("renamed.bin", blob)})
        for row in (dict(schema="kn.managed_controller.v1"), dict(schema="kn.managed_sample_run.v1"),
                    dict(schema="kn.managed_controller.v2"), dict(schema="kn.managed_sample_run.v2"),
                    dict(schema="kn.managed_sample_run.v3"), dict(schema="kn.managed_sample_replay.v3"),
                    dict(schema="kn.managed_sample_run.v4"), dict(schema="kn.managed_sample_replay.v4"),
                    dict(schema="kn.managed_controller.v3"), dict(schema="kn.managed_version_run.v1"),
                    dict(schema="kn.managed_controller.v4"), dict(schema="kn.managed_reuse_run.v1"),
                    dict(schema="kn.managed_sample_run.v5"), dict(schema="kn.managed_sample_replay.v5"),
                    dict(schema="kn.managed_controller.v5"), dict(schema="kn.managed_unload_run.v1"),
                    dict(schema="kn.managed_sample_run.v6"), dict(schema="kn.managed_sample_replay.v6"),
                    dict(schema="kn.managed_controller.v6"), dict(schema="kn.managed_arithmetic_run.v1"),
                    dict(schema="kn.managed_sample_run.v7"), dict(schema="kn.managed_sample_replay.v7"),
                    dict(schema="kn.managed_sample_replay.v8"), dict(merged_etl={}), dict(merged_profile={}),
                    dict(merged_etl_signed=False), dict(matching_arithmetic_events=36), dict(signed_reused_starts=4),
                    dict(matched_profile_pairs=[]), dict(profile_actor_bounds=None), dict(cpu_profile_ordinal=3),
                    dict(profile_clock_checked=True), dict(shifted_event_timestamps=8), dict(max_event_delta_qpc=7),
                    dict(observation_intervals={}), dict(observation_window={}), dict(initial_max_gap_deltas=[]),
                    dict(longest_unobserved_ms=5), dict(gap_from_reply=1), dict(gap_to_reply=2),
                    dict(native_ledger_ms={}), dict(dispatch_upper_bounds_ms={}), dict(ready_to_admission_ms=4),
                    dict(longest_gap_phase="tail"), dict(exceeded_by_phase={}), dict(admitted_after_limit=2),
                    dict(startup_schedule=[]), dict(startup_study={}), dict(startup_measurement={}), dict(pace_event=1),
                    dict(spawn_event=3), dict(ready_to_group_confirmation_ms=1), dict(release_to_admission_ms=0),
                    dict(initial_wait_max_ms=0), dict(first_launch_to_last_confirmation_ms=2), dict(minuend_slot=1),
                    dict(steady_schedule={}), dict(steady_campaign={}), dict(steady_rounds=320), dict(phase_measurements={}),
                    dict(last_warmup_reply=10), dict(roster_change_ms=15), dict(admission_intervals_ms={}), dict(peak_revisit=None),
                    dict(recovery_schedule=[]), dict(recovery_campaign={}), dict(recovery_markers={}), dict(original_trajectories=[]),
                    dict(membership_rechecks=1), dict(longest_skip_censuses=1), dict(recovered_to_first_ms=12),
                    dict(original_gap_deltas_ms={}), dict(selection_by_tier={}), dict(removal_gap={}),
                    dict(at=17, assigned=2, pids=[101, 102]),
                    dict(kind="recovered", samples=[dict(at=17, assigned=1, pids=[105])]),
                    dict(entry_schedule=[]), dict(entry_campaign={}), dict(entry_order=["serial", "prepared"]),
                    dict(entry_waits=[]), dict(initial_crossings=[]), dict(original_deltas=[]),
                    dict(attach_event=2), dict(marker_to_admission_ms=7), dict(pressure_increase_ms=9),
                    dict(kind="attach", key=[101, "1"], parent=[101, "1"], start=2, end=3),
                    dict(kind="ready", child=[101, "1"], parent=[101, "1"], image_file_id="example"),
                    dict(image_schedule=[]), dict(image_campaign={}), dict(sweep_fixture_sha256="test"),
                    dict(sweep_file_id="example"), dict(sweep_slices=[]), dict(sweep_passes=1),
                    dict(image_begin_event=1), dict(observed_stop_qpc=22), dict(slice_completions=2),
                    dict(stop_crossing_ms=1), dict(burst_schedule=[]), dict(burst_campaign={}),
                    dict(burst_rounds=16), dict(burst_overlap={}), dict(burst_verified=False),
                    dict(drain_crossing_ms={}), dict(resident_peak_ms=1),
                    dict(pipeline_schedule=1), dict(pipeline_campaign=1), dict(pipeline_rounds=1),
                    dict(max_preparation_censuses=1), dict(preparation_censuses=1), dict(handoff_to_admission_ms=1),
                    dict(pipeline_overlap=1), dict(pipeline_verified=1), dict(launch_dispatch_intersections=1),
                    dict(admission_crossing_ms=1),
                    dict(admission_schedule=1), dict(admission_campaign=1), dict(admission_rounds=1),
                    dict(admission_batch_size=1), dict(batch_censuses=1), dict(admission_batches=1),
                    dict(first_before_full=1), dict(early_success_intersections=1), dict(newcomer_rank_deltas=1),
                    dict(removal_schedule=1), dict(removal_campaign=1), dict(removal_rounds=1),
                    dict(exit_witnesses=1), dict(stop_request_event=1), dict(drain_to_request_ms=1),
                    dict(request_to_ack_ms=1), dict(ack_to_confirmation_ms=1), dict(drain_to_last_sent_ms=1),
                    dict(drain_to_last_ack_ms=1), dict(drain_to_last_confirmation_ms=1), dict(confirmation_to_roster_ms=1),
                    dict(removal_overlap=1), dict(previous_to_drain_ms=1), dict(workload_controller_line=1),
                    dict(page_io_json=1), dict(page_publication_json=1), dict(read_end_to_close_us=1),
                    dict(read_end_to_failed_return=1), dict(capture_collection_id=1), dict(flush_end_to_close=1),
                    dict(no_read_origin=1), dict(writer_return_us=1),
                    dict(artifact_io_json=1), dict(artifact_publication_json=1), dict(last_read_to_publication_us=1),
                    dict(primary_rename_us=1), dict(segment_accepted_us=1), dict(evidence_ledger_rename_us=1),
                    dict(image_ledger_rename_us=1), dict(closure_segment_accepted_us=1), dict(primary_in_transaction=1),
                    dict(last_read_to_incomplete_return=1), dict(rename_to_acceptance=1), dict(timed_reads=1),
                    dict(sweep_io_json=1), dict(sweep_publication_json=1), dict(trigger_read_set_id=1),
                    dict(interleaved_family=1), dict(interleaved_id=1), dict(interleaved_start_us=1),
                    dict(interleaved_end_us=1), dict(manifest_start_us=1), dict(manifest_end_us=1),
                    dict(manifest_rename_us=1), dict(interleaved_pages=1), dict(interleaved_bundles=1),
                    dict(manifest_service=1), dict(uncommitted_service=1), dict(pending_since_us=1),
                    dict(capture_backpressure_relieved=1), dict(capture_backpressure_timeouts=1), dict(capture_timing=1),
                    dict(capture_wait_outcomes=1), dict(capture_gap_us=1), dict(read_minus_dispatch_us=1),
                    dict(before_dispatch_us=1), dict(after_dispatch_us=1), dict(initial_queue_to_writer_us=1),
                    dict(writer_to_last_queued_us=1), dict(writer_to_last_close_us=1), dict(capture_read_to_queue_us=1),
                    dict(after_dispatch_distribution=1), dict(longest_after_dispatch=1), dict(selected_capture=1),
                    dict(capture_comparison=1), dict(capture_pairs=1), dict(capture_deltas=1), dict(prior_writer_page=1),
                    dict(capture_totals=1),
                    dict(room_at_start_gaps=1), dict(room_at_start_us=1), dict(longest_with_room=1),
                    dict(writer_progress=1), dict(writer_pop_limit=1), dict(writer_progress_totals=1),
                    dict(before_first_pop_us=1), dict(first_to_last_relief_us=1), dict(same_drain_pops=1),
                    dict(checkpoint_pop=1), dict(relief_to_checkpoint_or_resume_us=1),
                    dict(after_checkpoint_us=1), dict(waits_reaching_checkpoint=1),
                    dict(longest_writer_wait=1), dict(selected_writer_wait=1),
                    dict(writer_progress_comparison=1), dict(writer_progress_pairs=1),
                    dict(writer_progress_deltas=1),
                    dict(writer_overruns=1), dict(through_first_pop=1), dict(through_resume=1),
                    dict(run_wait_crossing=1), dict(writer_wait_timeline=1), dict(wait_slices=1),
                    dict(page_crossing_slice=1), dict(run_wait_before_us=1), dict(first_pop_number=1),
                    dict(wait_offset_us=1), dict(wait_step=1), dict(slice_number=1),
                    dict(page_excess_us=1), dict(run_excess_us=1), dict(idle_after_turn=1),
                    dict(idle_part=1), dict(turn_kind=1), dict(request_number=1),
                    dict(diagnostic_idle_budget={}), dict(extended_drains=1),
                    dict(idle_diagnostic_drains=1), dict(admitted_to_last_decision=1),
                    dict(admitted_after_last_pop=1), dict(space_crossings=1), dict(selection_depth=1),
                    dict(last_pop_to_exit_us=1), dict(exit_to_last_decision_us=1),
                    dict(writer_runtime_profile=1), dict(writer_runtime_observations=1), dict(writer_runtime_enabled=1),
                    dict(worker_delivery_profile=1), dict(worker_delivery_observations=1), dict(worker_delivery_enabled=1),
                    dict(worker_activity_profile=1), dict(worker_activity_observations=1), dict(worker_activity_enabled=1),
                    dict(enclosing_delta=1), dict(inside_delta=1), dict(outside_pair_us=1),
                    dict(between_queries_us=1), dict(successful_inside=1), dict(boundary_read_us=1),
                    dict(claimed_rounds=1), dict(observer_read_us=1),
                    dict(queue_worker_delivery=1), dict(preparation_queue_us=1), dict(initial_metadata_queue_us=1),
                    dict(later_content_queue_us=1), dict(initial_content_queue_us=1), dict(later_metadata_queue_us=1),
                    dict(waiter_mask=1), dict(last_false_us=1), dict(release_to_run_us=1),
                    dict(release_to_wait_enter_us=1),
                    dict(queue_to_notify=1), dict(notify_to_release=1), dict(release_to_return=1), dict(return_to_pick=1),
                    dict(writer_elapsed_us=1), dict(queue_writer_runtime=1),
                    dict(consumer_cycle_profile=1), dict(consumer_cycles=1), dict(consumer_cycle_observations=1),
                    dict(consumer_sampling_ms=1), dict(cycle_increases=1), dict(added_cycles=1), dict(state_copy_to_filter=1),
                    dict(consumer_state_profile=1), dict(state_readings=1), dict(scheduler_state=1),
                    dict(consumer_dispatch_profile=1), dict(dispatch_readings=1), dict(dispatch_totals=1),
                    dict(dispatch_attempts=1), dict(failed_dispatch_reads=1), dict(dispatch_coverage=1),
                    dict(profiled_dispatch_runs=1), dict(disabled_dispatch_runs=1), dict(adjacent_dispatch_pairs=1),
                    dict(counter_status=1), dict(dispatch_start_offset_us=1), dict(dispatch_end_offset_us=1),
                    dict(dispatch_win32=1), dict(shutdown_dispatch=1), dict(missing_shutdown_waits=1),
                    dict(first_excess_from_start_us=1), dict(late_writer_intersections=1), dict(with_dispatch_profile=1),
                    dict(with_dispatch_pair=1), dict(with_switch_increase=1), dict(increasing_dispatch_pairs=1),
                    dict(unchanged_dispatch_pairs=1), dict(fill_wake_intervals=1),
                    dict(consumer_state_sampling_ms=1), dict(state_counts=1), dict(state_boundary_queries=1),
                    dict(interior_state_samples=1), dict(state_observations=1), dict(state_queries=1),
                    dict(late_state_counts=1), dict(relative_to_notify=1), dict(late_wakes_with_state=1),
                    dict(late_wakes_without_state=1),
                    dict(last_record_dispatch=1), dict(dispatch_bracket_us=1), dict(exit_to_decision_parts_us=1),
                    dict(diagnostic_admissions=1), dict(shutdown_origin=1), dict(shutdown_origin_totals=1),
                    dict(shutdown_origin_comparison=1), dict(shutdown_origin_pairs=1), dict(shutdown_origin_deltas=1),
                    dict(refill_timing=1), dict(refill_totals=1), dict(extra_turn_refills=1),
                    dict(carried_into_idle=1), dict(through_extra_callback=1), dict(admitted_before_deadline=1),
                    dict(at_turn_end=1), dict(queued_before_deadline=1), dict(end_attempts=1),
                    dict(post_turn=1), dict(post_turn_totals=1), dict(post_turn_windows=1),
                    dict(post_turn_waits=1), dict(post_turn_comparison=1), dict(post_turn_pairs=1),
                    dict(post_turn_deltas=1), dict(turn_occupancy=1), dict(occupancy_totals=1),
                    dict(turn_state=1), dict(turn_depth_min=1), dict(turn_depth_max=1),
                    dict(after_deadline_before_wake=1), dict(throttled_before_deadline=1), dict(last_pop_refill=1),
                    dict(depth_after_pop=1), dict(throttle_phase=1), dict(pop_to_throttle_us=1),
                    dict(shutdown_crossing=1), dict(shutdown_crossings=1),
                    dict(crossing_phase=1), dict(turn_to_crossing_us=1),
                    dict(wake_depth_min=1), dict(wake_depth_max=1),
                    dict(above_before_deadline_us=1), dict(above_after_deadline_us=1),
                    dict(shutdown_excess=1), dict(surviving_admission=1), dict(admitted_minus_deadline_us=1),
                    dict(diagnostic_residence=1), dict(diagnostic_age_us=1), dict(diagnostic_wait_parts_us=1),
                    dict(diagnostic_budgets=1), dict(budget_expiry=1), dict(budget_overrun_us=1),
                    dict(expiry_phase=1), dict(expiry_phases=1), dict(overrun_parts_us=1),
                    dict(unlocked_overrun_min_us=1), dict(queue_at_expiry=1), dict(depth_before_tick=1),
                    dict(overrun_progress=1), dict(insertions_on_tick=1), dict(removals_on_tick=1),
                    dict(last_pop_number=1), dict(turn_number=1), dict(drain_number=1),
                    dict(budget_exits=1), dict(unmeasured_budget_slots=1),
                    dict(oldest_diagnostic=1), dict(drain_kind=1), dict(unknown_wake=1),
                    dict(diagnostic_waits=1), dict(first_post_kind=1),
                    dict(shutdown_boundaries=1), dict(survivors_before=1), dict(survivors_on=1),
                    dict(survivors_after=1), dict(first_excess_offset_us=1), dict(unclocked_slots=1),
                    dict(without_extra=1), dict(after_extra=1),
                    dict(late_queue=1), dict(late_queue_totals=1), dict(peak_waiting_pages=1),
                    dict(late_queue_comparison=1), dict(late_queue_pairs=1), dict(late_queue_deltas=1),
                    dict(page_wait_us=1), dict(shared_us=1),
                    dict(until_first_deadline_us=1), dict(deadline_to_wake_us=1), dict(wake_to_exit_us=1),
                    dict(before_windows_us=1), dict(between_windows_us=1), dict(exit_to_first_pop_us=1),
                    dict(unmatched_first_pop_us=1), dict(first_to_resume_us=1), dict(after_turns=1),
                    dict(end_windows=1), dict(waiting_windows=1), dict(matched_pages=1),
                    dict(page_cost_comparison=1), dict(page_cost_pairs=1), dict(page_cost_deltas=1),
                    dict(page_cost_totals=1), dict(page_file_us=1), dict(page_overrun=1),
                    dict(overrun_file_us=1), dict(overrun_waiting_us=1), dict(page_flush_us=1),
                    dict(first_setup_us=1), dict(later_setup_us=1), dict(late_page_count=1),
                    dict(wait_handoff_schema=1), dict(notice_handoff=1), dict(observed_at_wake=1),
                    dict(first_post=1), dict(notice_handoffs=1), dict(notice_relock_us=1),
                    dict(posts_during_relock=1), dict(notify_to_wake_us=1), dict(post_minus_writer_start_us=1),
                    dict(notify_minus_writer_start_us=1), dict(wake_minus_writer_start_us=1),
                    dict(admitted_after_image_selection=1), dict(cpu_bracket_us=1), dict(record_parts_us=1),
                    dict(terminal_record=1), dict(before_record_us=1), dict(after_record_us=1),
                    dict(persistence_queue_peak=1), dict(capture_backpressure_waits=1), dict(capture_backpressure_us=1),
                    dict(stop_before_us=1), dict(stop_after_us=1), dict(read_overlap=1),
                    dict(pending_overlap_us=1), dict(wait_during_service_us=1), dict(wait_outside_service_us=1),
                    dict(zero_length_reads=1), dict(read_calls_with_io=1), dict(waiting_with=1),
                    dict(capture_depth_before=1), dict(capture_accepted=1), dict(capture_rejected=1),
                    dict(active_wait_since_us=1), dict(receipt_rejected=1), dict(pressure_waits=1),
                    dict(pressure_sleep_us=1), dict(pressure_peak=1), dict(event_ready_us=1),
                    dict(first_wait_us=1), dict(event_start_us=1), dict(observed_wait_us=1),
                    dict(consumer_action_us=1), dict(close_to_hash=1), dict(close_to_return=1),
                    dict(push_start_us=1), dict(push_end_us=1), dict(reporting_intervals=1),
                    dict(missing_receipts=1), dict(reporting_coverage=1), dict(receipt_unknown=1),
                    dict(diagnostic_drain_json=1), dict(drain_summary=1), dict(drain_batches=1),
                    dict(drain_calls=1), dict(between_drains=1), dict(drain_start_us=1),
                    dict(depth_before_pop=1), dict(pop_number=1), dict(record_begin_us=1),
                    dict(relief_crossings=1), dict(consumer_wait=1), dict(wait_pops=1),
                    dict(wait_depth=1), dict(resume_pops=1), dict(relief_pop=1),
                    dict(wait_to_relief=1), dict(relief_to_resume=1), dict(drain_metrics=1),
                    dict(wait_decomposition=1), dict(wait_to_first_pop=1), dict(first_pop_to_relief=1),
                    dict(lock_to_unlock=1), dict(filter_to_release=1),
                    dict(exit_check_us=1), dict(pop_check_us=1), dict(first_check_us=1), dict(first_check_ms=1), dict(first_budget_exits=1), dict(to_first_check=1),
                    dict(worker_signals=1), dict(worker_waiters=1), dict(after_submit=1), dict(after_take=1),
                    dict(after_abandon=1), dict(after_cancel=1), dict(after_expiry=1), dict(metadata_apply=1),
                    dict(take_return_us=1), dict(matched_us=1), dict(disposition_us=1), dict(installed_us=1),
                    dict(slot_checked_us=1), dict(slot_open=1), dict(handoff_elapsed_ms=1), dict(apply_end_us=1),
                    dict(metadata_application=1), dict(metadata_parts_us=1), dict(remaining_setup_us=1), dict(apply_us=1),
                    dict(first_budget_check=1), dict(from_prepared=1), dict(budget_to_return=1),
                    dict(ring_publication=1), dict(ring_prepare=1), dict(ring_publish=1),
                    dict(ring_detach=1), dict(ring_unlock=1), dict(ring_retire=1),
                    dict(record_stage_ends_us=1), dict(record_cost=1), dict(record_stages=1),
                    dict(consumer_progress=1), dict(post_unlock_intervals=1), dict(post_unlock_progress=1),
                    dict(fill_observations=1), dict(fill_deadline_counts=1), dict(unused_fill_deadlines=1),
                    dict(fill_deadline_phase=1), dict(fill_notification=1), dict(fill_to_wake=1),
                    dict(first_fill_posts=1), dict(fills_during_relock=1), dict(fills_without_turn=1),
                    dict(insertion_minus_deadline_us=1), dict(post_minus_deadline_us=1), dict(notify_minus_deadline_us=1),
                    dict(wake_minus_deadline_us=1), dict(return_minus_deadline_us=1), dict(seen_minus_deadline_us=1),
                    dict(writer_insertions=1), dict(traversal_inserted=1), dict(traversal_insertions=1),
                    dict(writer_overlap_us=1), dict(writer_overlaps=1), dict(cycle_interval=1),
                    dict(between_cycle_reads=1), dict(between_reads_us=1), dict(equal_cycle_pairs=1),
                    dict(writer_insertions_between_equal_reads=1), dict(fill_runs=1), dict(unlock_runs=1),
                    dict(backlog_policy=1), dict(entry_backlog=1), dict(entry_backlog_idle=1),
                    dict(entry_without_budget=1), dict(ordinary_drain_exit=1), dict(ordinary_pops=1),
                    dict(unlock_bounds=1), dict(post_unlock_min_us=1), dict(pops_with_insertion=1),
                    dict(through_unlock_us=1), dict(to_insertion_us=1),
                    dict(pop_handoff_schema=1), dict(pop_handoff=1), dict(exit_space_notice=1),
                    dict(pop_lock=1), dict(empty_pop_lock=1), dict(lock_request_us=1),
                    dict(lock_acquired_us=1), dict(pop_lock_parts_us=1), dict(empty_lock_parts_us=1),
                    dict(check_to_lock=1), dict(lock_acquisition=1), dict(acquired_to_removal=1),
                    dict(pop_lock_peaks=1), dict(last_pop_lock=1), dict(end_from_expiry_us=1),
                    dict(pop_return_us=1), dict(entry_check_us=1), dict(completion_check_us=1),
                    dict(completion_return_us=1), dict(deferred_crossing=1), dict(space_notice=1),
                    dict(pop_handoff_metrics=1), dict(writer_handoffs=1), dict(deferred_notice=1),
                    dict(previous_entry_us=1), dict(other_to_first_pop_us=1), dict(notice_bracket_us=1),
                    dict(before_record_parts_us=1),
                    dict(classification_schema=1), dict(classification_ends_us=1), dict(category_lookup=1),
                    dict(classification_metrics=1), dict(classification_parts_us=1),
                    dict(longest_classification=1), dict(wait_during_classification=1),
                    dict(prepare_ends_us=1), dict(record_thread_cpu=1), dict(prepare_parts=1), dict(record_cpu_samples=1),
                    dict(prepare_part_metrics=1), dict(longest_prepare=1), dict(wait_during_record=1), dict(record_preparation=1),
                    dict(before_100ns="0", after_100ns=None), dict(elapsed_100ns="0", bracket_us="20"),
                    dict(thread_100ns=None, bracket_us=19), dict(display_policy="8", watch_write="9"),
                    dict(log_states=1), dict(first_utf8_hex=1), dict(saved_sha256=1),
                    dict(reference_format_us=1), dict(current_format_us=1), dict(record_stage_metrics=1),
                    dict(event_log_sha256=1), dict(print_queued=1), dict(flush_succeeded=1),
                    dict(consumer_entry_us=1), dict(status_checked_ms=1), dict(status_due_ms=1),
                    dict(post_drain_ends_us=1), dict(gap_stages=1), dict(consumer_gaps=1),
                    dict(drain_tail=1), dict(consumer_activities=1), dict(pipeline_status_events=1),
                    dict(after_drains=1), dict(gap_metrics=1), dict(wait_outside_stages=1),
                    dict(observation_delays=1), dict(caller_metrics=1), dict(status_costs=1),
                    dict(image_opportunities=1), dict(wait_depths=1), dict(image_delays=1),
                    dict(pre_image_calls=1), dict(queue_wait_returns=1), dict(image_drain_runs=1),
                    dict(analysis_turns=1), dict(ready_service=1), dict(selection_ms=1),
                    dict(stage_opportunities=1), dict(peer_ingested=1), dict(peer_dropped=1),
                    dict(scheduled_images=1), dict(analysis_load_runs=1), dict(dispatch_to_pop=1),
                    dict(preparation_waves=1), dict(preparation_delivery=1), dict(preparation_load_runs=1),
                    dict(compare_start_us=1), dict(ready_to_take_us=1), dict(metadata_preparation=1), dict(content_preparation=1),
                    dict(slot_checks=1), dict(slot_check_span_us=1), dict(slot_denials=1),
                    dict(analysis_idle_json=1), dict(signal_to_claim=1), dict(deadline_limited_turns=1),
                    dict(analysis_wait_lag_json=1), dict(analysis_wait_lag=1), dict(late_writer_intervals=1),
                    dict(late_wake_queues=1), dict(throttle_from_deadline_us=1), dict(notify_from_deadline_us=1),
                    dict(throttle_timing=1), dict(throttled_writer_us=1), dict(gate_lag_us=1),
                    dict(repeat_series=1), dict(repeat_summary=1), dict(repeat_pairs=1),
                    dict(development_screen=1), dict(excluded_recordings=1), dict(unrecorded_attempts=1),
                    dict(pressure_roster=1), dict(pressure_roster_sha256=1), dict(evaluation_plans=1), dict(development_snapshots=1),
                    dict(journal_steps=1), dict(commit_entry_us=1), dict(members_verified_us=1),
                    dict(transaction_check_start_us=1), dict(transaction_check_end_us=1), dict(member_checks=1),
                    dict(check_start_us=1), dict(check_end_us=1), dict(open_start_us=1), dict(open_end_us=1),
                    dict(stream_start_us=1), dict(stream_end_us=1), dict(digest_end_us=1), dict(document_end_us=1),
                    dict(verified_members=1), dict(verification_parts_us=1), dict(p99_verification_overlap_us=1),
                    dict(measured_verifications=1), dict(unmeasured_verification_slots=1),
                    dict(p99_read_to_close_us=1), dict(p99_overrun=1), dict(p99_deadlines=1), dict(late_p99_slots=1),
                    dict(ranked_startup_us=1), dict(ranked_job_gaps=1), dict(p99_late_service_us=1),
                    dict(p99_late_journal_us=1), dict(p99_late_verification_us=1),
                    dict(before_initial_image=1), dict(after_content_pickup=1), dict(before_initial_bundle=1),
                    dict(before_writer_launch=1), dict(after_writer_launch=1),
                    dict(stream_and_hash=1), dict(pinned_reference=1), dict(finish_member=1),
                    dict(segment_save_start_us=1), dict(segment_flush_start_us=1), dict(segment_flush_end_us=1),
                    dict(segment_save_end_us=1), dict(chunk_start_us=1), dict(chunk_save_start_us=1),
                    dict(chunk_flush_start_us=1), dict(chunk_flush_end_us=1), dict(chunk_save_end_us=1),
                    dict(chunk_verified_us=1), dict(writer_files=1), dict(flush_exposure=1),
                    dict(waiting_through_flush=1), dict(joined_during_flush=1), dict(queued_page_us=1),
                    dict(flush_work_us=1), dict(longest_flush=1), dict(largest_flush_exposure=1),
                    dict(selected_flush=1), dict(p99_writer_page=1), dict(journal_service=1),
                    dict(measured_journals=1), dict(unmeasured_journal_slots=1), dict(journal_attempts=1),
                    dict(service_parts_us=1), dict(journal_parts_us=1), dict(p99_service_overlap_us=1),
                    dict(p99_journal_overlap_us=1), dict(through_member_checks=1), dict(segment_before_flush=1),
                    dict(segment_flush=1), dict(segment_after_flush=1), dict(chunk_before_flush=1),
                    dict(chunk_flush=1), dict(chunk_after_flush=1),
                    dict(p99_queue_parts_us=1), dict(p99_queue_delta_us=1), dict(p99_queue_delta_sum_us=1),
                    dict(backlog_reader_sha256=1),
                    dict(repeat_slots=1), dict(abba_blocks=1), dict(unmeasured_metrics=1),
                    dict(within_arm_span=1), dict(by_pair_order=1), dict(signed_changes=1),
                    dict(median_span=1), dict(candidate_ranges=1), dict(intact_blocks=1),
                    dict(p99_phase_delta_us=1), dict(p99_phase_us=1), dict(p99_phase_delta_sum_us=1),
                    dict(tied_pages=1), dict(median_delta=1), dict(candidate_range=1),
                    dict(late_writer_overlap=1), dict(lag_part=1), dict(after_deadline_us=1),
                    dict(intervals_with_profile=1), dict(intervals_with_state=1), dict(late_returns=1),
                    dict(total_lag_us=1), dict(max_lag_us=1), dict(skipped_lag_us=1),
                    dict(no_post_lag_us=1), dict(before_notify_lag_us=1), dict(after_notify_lag_us=1),
                    dict(relock_lag_us=1),
                    dict(poll_gaps=1), dict(poll_phases_us=1), dict(poll_excess_us=1), dict(past_poll_limit=1),
                    dict(observer_phases_us=1), dict(poll_progress=1), dict(poll_excess_by_phase_us=1), dict(poll_gap_summary=1),
                    dict(observer_detail_us=1), dict(observer_timing_us=1), dict(observer_timing_required=1),
                    dict(state_call=1), dict(sampler_wait=1), dict(past_sampler_period=1), dict(to_sampler_wait=1),
                    dict(earlier_first_reads=1), dict(wait_to_return_us=1), dict(maximum_extra_turns_per_window=1),
                    dict(idle_report=1), dict(idle_windows=1), dict(idle_timing=1),
                    dict(fill_idle=1), dict(fill_windows=1), dict(fill_turns=1), dict(fill_wakes=1),
                    dict(diagnostic_fill_depth=1), dict(fill_not_before_ms=1), dict(queue_fill=1), dict(queue_refill=1), dict(fill_pops=1), dict(insert_to_post_us=1),
                    dict(diagnostic_not_before_ms=1),
                    dict(post_to_seen_us=1), dict(post_to_poll_us=1), dict(woke_wait=1),
                    dict(backlog_windows=1), dict(backlog_turns=1), dict(backlog_idle=1),
                    dict(idle_entry_queue=1), dict(backlog_turn_ms=1), dict(backlog_retry=1),
                    dict(eligible_windows=1), dict(notice_turns=1), dict(expired_windows=1), dict(retry_pops=1),
                    dict(retry_windows=1),
                    dict(shutdown_queue=1), dict(shutdown_timing=1), dict(capture_result_sequence=1),
                    dict(last_receipt_sequence=1), dict(last_service_poll=1), dict(before_idle=1),
                    dict(last_event_return=1), dict(completion_poll=1), dict(capture_joined=1),
                    dict(writer_joined=1), dict(after_drain=1), dict(queue_depths=1), dict(last_ordinary_turn=1),
                    dict(final_idle_window=1), dict(through_capture_join=1), dict(through_writer_join=1),
                    dict(final_cleanup=1), dict(after_last_callback=1), dict(late_capture_result=1),
                    dict(late_writer_receipt=1), dict(capture_join_us=1), dict(writer_join_us=1),
                    dict(completion_to_status_us=1),
                    dict(handoff_no_budget=1), dict(deferred_metadata_ticket=1), dict(deferred_metadata_claim=1),
                    dict(admission_intervals_us=1), dict(prior_bundle_us=1), dict(wait_for_admission_us=1),
                    dict(admit_to_metadata_us=1), dict(metadata_to_pickup_us=1), dict(pickup_to_request_us=1), dict(request_to_ready_us=1), dict(ready_to_first_read_us=1),
                    dict(idle_load_limits=1), dict(idle_load_attempts=1), dict(idle_load_results=1),
                    dict(idle_load_metrics=1), dict(idle_measurements=1), dict(idle_image_waves=1),
                    dict(idle_content_groups=1), dict(content_ready_phase=1),
                    dict(writer_interrupts=1), dict(held_file_hints=1), dict(image_check_ms=1),
                    dict(before_us=4, late_us=1), dict(claimed_ms="10", checked_ms="11"),
                    dict(end_wake_us=1), dict(end_wait_us=1), dict(end_relock_us=1),
                    dict(end_wait_late_us=1), dict(end_relock_late_us=1), dict(writer_end_parts=1),
                    dict(worker_dispatch=1), dict(preparation_dispatch=1), dict(preparation_stages_us=1),
                    dict(longest_wave=1), dict(queue_to_release_us=1), dict(release_to_pick_us=1),
                    dict(pick_to_start_us=1), dict(sole_requests=1), dict(with_waiters=1),
                    dict(metadata_queue_us=1), dict(metadata_worker_us=1), dict(metadata_publish_us=1),
                    dict(metadata_ready_to_take_us=1), dict(content_queue_us=1), dict(content_worker_us=1),
                    dict(content_publish_us=1), dict(content_ready_to_take_us=1),
                    dict(image_timing=1), dict(scheduled_reads=1), dict(writer_offsets_us=1),
                    dict(prior_consumer_us=1), dict(image_occupancy_us=1), dict(image_comparison=1),
                    dict(image_pairs=1), dict(image_deltas=1), dict(image_timing_totals=1),
                    dict(before_prior_call_us=1), dict(in_prior_call_us=1), dict(prior_call_us=1),
                    dict(admit_after_start_us=1), dict(read_after_start_us=1), dict(page_after_start_us=1),
                    dict(end_wait_drains=1), dict(crossing_to_sample_us=1), dict(idle_to_writer_wait=1), dict(extra_drains=1),
                    dict(queue_pressure_parts_us=1), dict(writer_pressure_parts_us=1),
                    dict(page_queue_us=1), dict(page_queue_parts_us=1), dict(page_backlog_arms=1),
                    dict(page_backlog_slots=1), dict(own_dispatch_to_close_us=1), dict(writer_work_us=1),
                    dict(longest_read_to_close=1), dict(queue_over_limit=1), dict(read_to_queue_us=1),
                    dict(pressure_builds=1), dict(paired_sha256=1), dict(pressure_arms=1),
                    dict(pressure_pairs=1), dict(pressure_deltas=1), dict(pressure_totals=1),
                    dict(run_wait_us=1), dict(read_to_close_us=1), dict(read_to_close_p99_us=1),
                    dict(adjacent_waits=1), dict(adjacent_wait_us=1), dict(first_pop_us=1),
                    dict(pre_pop_before_us=1), dict(pre_pop_late_us=1), dict(pre_pop_other_us=1),
                    dict(pop_to_space_us=1), dict(max_writer_wait_us=1), dict(max_read_to_close_us=1),
                    dict(max_poll_gap_us=1), dict(max_page_to_read_us=1), dict(candidate_minus_baseline=1),
                    dict(writer_intervals=1), dict(writer_page=1), dict(wait_to_resume_us=1),
                    dict(to_first_relief_us=1), dict(between_reliefs_us=1), dict(additional_reliefs=1),
                    dict(last_relief_to_resume_us=1), dict(condition_intersections=1), dict(overlap_begin_us=1),
                    dict(overlap_end_us=1), dict(writer_start_minus_deadline_us=1), dict(consumer_return_lag_us=1),
                    dict(writer_wait_parts=1), dict(early_writer_claims=1), dict(early_writer_relief=1),
                    dict(page_pressure=1), dict(page_only_turns=1), dict(writer_check=1),
                    dict(writer_idle=1), dict(writer_wakeups=1), dict(wait_in_condition_us=1),
                    dict(first_relief_in_turn=1), dict(pressure_turns=1), dict(wait_to_claim_us=1),
                    dict(raised_us=1), dict(first_crossing_us=1),
                    dict(blocking_waits=1), dict(window_tick_ms=1), dict(wait_requests=1),
                    dict(checks_before=1), dict(expired_at_entry=1), dict(return_lag_us=1),
                    dict(post_turn_blocked_us=1), dict(post_turn_outside_us=1), dict(wait_breakdown=1),
                    dict(entry_delay_us=1), dict(wait_overrun_us=1),
                    dict(image_content_handoff_json=1), dict(content_handoff=1), dict(worker_handoff=1), dict(routed_recheck=1),
                    dict(idle_writer=dict(notifications=5, timeouts=0)),
                    dict(observer_query_failures=dict(state=1)), dict(overdue_observed_flushes=1),
                    dict(flush_io_queries={}), dict(overdue_io_queries={}),
                    dict(writer_flush_observer=1), dict(writer_enter_us=1), dict(writer_leave_us=1),
                    dict(observer_joined_us=1), dict(before_io=1), dict(after_io=1), dict(io_win32=1),
                    dict(io_pending=1), dict(state_begin_us=1), dict(state_end_us=1), dict(state_win32=1),
                    dict(writer_state=1), dict(flush_views=1), dict(observed_flushes=1),
                    dict(unassigned_views=1), dict(usable_flush_views=1), dict(overdue_flush_views=1),
                    dict(flush_state_counts=1), dict(overdue_state_counts=1), dict(late_queue_union_us=1),
                    dict(late_queue_flush_us=1),
                    dict(reference_recheck=1), dict(recheck_exercised=True), dict(recheck_deferred_pairs=[]), dict(recheck_elapsed_us=1),
                    dict(recheck_lookup_us=1), dict(recheck_compare_us=1), dict(recheck_prequeued=1),
                    dict(recheck_poll_lookup_us=1), dict(recheck_poll_compare_us=1), dict(recheck_poll_elapsed_us=1),
                    dict(recheck_deferred=1), dict(cached_open=None), dict(apply_to_compare_end_us=1),
                    dict(lookup_begin_us=1), dict(lookup_end_us=2), dict(cached_open_us=None),
                    dict(open_begin_us=1), dict(compared_us=2),
                    dict(content_origins=1), dict(drain_to_request_us=1), dict(metadata_in_drain=1),
                    dict(end_to_ordinary_poll_us=1), dict(ordinary_poll_gap_us=1), dict(read_to_ordinary_poll_us=1),
                    dict(in_extra_turn=1), dict(extra_pops=1), dict(extra_images=1), dict(extra_peers=1),
                    dict(drain_end_us=1), dict(wait_crossings=1), dict(resume_crossings=1),
                    dict(relief_us=1), dict(resume_depth=1), dict(record_end_us=1),
                    dict(kind="stop_request", key=[5, "6"], request=1, sent=2, begin_qpc=3, end_qpc=4),
                    dict(kind="exit", key=[5, "6"], request=1, ack=2, wait_start=3, received=4, confirmed=5),
                    dict(marker_to_first_batch_ms=1), dict(full_census_reply=1), dict(before_full_selection=1),
                    dict(kind="image_begin", begin_qpc=5, end_qpc=9, start=2, end=3),
                    dict(cpu_sample_qpc=6), dict(cpu_method_offset=7), dict(eventpipe_ordinal=9),
                    dict(eventpipe_qpc=10), dict(eventpipe_method_offset=2),
                    dict(arithmetic_etl_sha256="a"*64), dict(arithmetic_archive_sha256="b"*64),
                    dict(arithmetic_etl={}), dict(matching_observer_reads=12), dict(arithmetic_jit_record=3),
                    dict(arithmetic_load_record=4), dict(arithmetic_unload_record=7), dict(child_code_record=5),
                    dict(child_hash_agrees=True), dict(child_region_agrees=False), dict(thread_reuse_pairs=[]),
                    dict(first_eventpipe_ordinal=None), dict(second_eventpipe_ordinal=8), dict(arithmetic_thread_samples=0),
                    dict(sequence_point_ticks=[4]), dict(stack_interval=1), dict(sampled_digest_change=True),
                    dict(unload_archive_sha256="e" * 64), dict(unload_witness={}), dict(unload_issues=[]),
                    dict(reuse_archive_sha256="c" * 64), dict(method_generations=[]), dict(reuse_witness={}),
                    dict(bodies_sha256="d" * 64), dict(method_generation=1),
                    dict(version_archive_sha256="e" * 64), dict(jit_versions=[]), dict(version_rejit_id=1),
                    dict(version_rounds=[]), dict(version_witness={}),
                    dict(supervisor_target={}), dict(supervisor_marker_qpc=10), dict(supervisor_challenge="c" * 64),
                    dict(collector_launch_verified=True), dict(target_lifetime_verified=True),
                    dict(schema="kn.managed_sample_replay.v2"), dict(jit_code_hex="ab" * 8),
                    dict(jit_code_sha256="a" * 64), dict(code_read_pair=[1, 2]), dict(code_window_status="consistent"),
                    dict(jit_trace_sha256="b" * 64), dict(code_window_sha256="d" * 64),
                    dict(schema="kn.managed_sample_replay.v1"), dict(nettrace_sha256="a" * 64),
                    dict(managed_receipt_sha256="b" * 64), dict(sample_stacks_sha256="c" * 64),
                    dict(capture_sequence=3, stack_id=2, leaf_pc=1), dict(nettrace_begin_qpc=1),
                    dict(nettrace_end_qpc=2), dict(target_thread_created=4, target_thread_exited=5)):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                sample = ("row\n" + json.dumps({"nested": [row]})[:-2]).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("part.txt", sample)})

    def test_etw_supervisor_writer_lifetime(self):
        schema = "kn.etl_canary_supervision.v2"
        for row in (dict(alg="ES256", typ=schema + "+jws"), dict(schema=schema, role="canary_supervisor")):
            part = base64.urlsafe_b64encode(json.dumps(row).encode()).rstrip(b"=")
            self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("part.txt", part)})
        for row in (dict(schema=schema), dict(schema="kn.etl_canary_replay.v4"),
                    dict(schema="kn.etl_canary_observation.v3"), dict(supervisor_writer_ready_qpc="1"),
                    dict(supervisor_writer_exit_observed_qpc="2"), dict(writer_lifetime_source="supervisor_held_handles")):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                sample = json.dumps({"row": row})[:-2].encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("part.txt", sample)})

    def test_etw_supervision_records(self):
        schema = "kn.etl_canary_supervision.v1"
        header = base64.urlsafe_b64encode(json.dumps(dict(alg="ES256", typ=schema + "+jws")).encode()).rstrip(b"=")
        claims = base64.urlsafe_b64encode(json.dumps(dict(role="canary_supervisor", schema=schema)).encode()).rstrip(b"=")
        for sample in (header, claims, header + b"." + claims + b".AA"):
            self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", sample)})
        for fragment in (dict(schema=schema), dict(schema="kn.etl_canary_replay.v3"),
                         dict(schema="kn.etl_canary_observation.v2"), dict(observer_challenge="0" * 64),
                         dict(observer_python_sha256="a" * 64), dict(observer_package_sha256="b" * 64),
                         dict(observer_statement_sha256="c" * 64), dict(supervisor_key_sha256="d" * 64),
                         dict(observer_authentication="supervisor_signed_launch"), dict(supervisor_begin_qpc="1"),
                         dict(supervisor_end_qpc="2"), dict(observer_exit_filetime="3"),
                         dict(supervisor_signature_verified=True, observer_runtime_attested=False)):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                data = ("row\n" + json.dumps({"nested": [fragment]})[:-2]).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", data)})

    def test_etw_canary_receipts(self):
        for fragment in (dict(schema="kn.etl_canary.v1"), dict(schema="kn.etl_canary.v2"),
                         dict(schema="kn.etl_canary.v3"), dict(canary_code={}), dict(canary_context={}),
                         dict(schema="kn.etl_canary_replay.v1"), dict(canary_report_sha256="a" * 64),
                         dict(delivered_markers=[]), dict(contexts_replayed=7), dict(rejected_writes_reported=3),
                         dict(writer_lifetime_independently_verified=False),
                         dict(schema="kn.etl_canary_writer_witness.v1"), dict(schema="kn.etl_canary_replay.v2"),
                         dict(schema="kn.etl_canary_observation.v1"), dict(writer_witness_sha256="a" * 64),
                         dict(writer_witness={}), dict(witness_ready_qpc="2"), dict(witness_begin_qpc="1"),
                         dict(witness_end_qpc="3"), dict(thread_owner_pid=12, thread_wait_before=258),
                         dict(process_create_filetime_at_exit="42"), dict(process_wait_after=0, thread_wait_after=0),
                         dict(canary_site_pc="345"), dict(canary_window_sha256="a" * 64),
                         dict(context_capture_begin_qpc="12"), dict(context_capture_end_qpc="14"),
                         dict(canary_code_before=True), dict(canary_code_after=False),
                         dict(context_read_begin_qpc="10"), dict(context_read_end_qpc="15"),
                         dict(controller_code_before=True, controller_code_after=True, exe_rechecked=True),
                         dict(site_rva="512", image_base="65736", file_offset="80"),
                         dict(expected_exe_sha256="0" * 64, exe_sha256="1" * 64),
                         dict(contexts_checked=2, ordered_context=True),
                         dict(canary_placement={}), dict(canary_begin_qpc="21", canary_end_qpc="29"),
                         dict(writer_lifetime={}), dict(writer_release_qpc="10"),
                         dict(writer_exit_observed_qpc="45"), dict(thread_create_filetime_at_exit="110"),
                         dict(thread_exit_filetime="120", thread_exit_code=0, lifetime_matched=True),
                         dict(thread_exit_filetime="120"),
                         dict(start_query_win32=0, exit_query_win32=0, owner_pid=4, thread_id=9),
                         dict(owner_pid=4, thread_id=9, process_create_filetime="100", thread_create_filetime="110"),
                         dict(canary_raw_timestamp="25", etl_cpu_matched=True, etl_time_enclosed=True),
                         dict(process_create_filetime="100", thread_create_filetime="110", writer_pid=1),
                         dict(qpc_clock_matched=True, processor_map_matched=True, file_counts_matched=True),
                         dict(requested_cpu={}, pin_win32=0),
                         dict(rejected_on_cpu=1, unplaced_rejections=0), dict(other_provider_records=2, invalid_canary_records=0),
                         dict(write_win32=234, cpu_before={}, cpu_after={}), dict(logger_id=0, processor_index=1, processor_number=None),
                         dict(etl_sha256="ab" * 32, etl_bytes=34, replay_complete=False)):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                data = ("row\n" + json.dumps({"nested": [fragment]})[:-2]).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", data)})
        self.assertFalse(AUDIT.inspect("example.json", b'{"cpu_before":1,"processor_index":0}'))
        self.assertFalse(AUDIT.inspect("example.json", b'{"owner_pid":4,"thread_id":9}'))

    def test_capture_clock_witness(self):
        schema = "kn.capture_clock_witness.v1"
        for value in ({"schema": schema, "padding": "x" * 19000}, {"typ": schema + "+jws", "alg": "ES256"}):
            part = base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=")
            self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.log", part)})
        for row in (dict(schema=schema), dict(schema="kn.capture_clock_sample.v1"), dict(request_id="x", source_ms="8", local_boot_id="y"),
                    dict(all_captures_bound=True, statement_sha256="x"),
                    dict(source_ms="100", send_qpc="7", receive_qpc="9"), dict(witnessed_capture_order={}),
                    dict(capture_witness_interval={}), dict(minimum_gap_qpc=None, maximum_gap_qpc=None)):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                data = ("events\n" + json.dumps({"nested": [row]})[:-2]).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("excerpt.txt", data)})

    def test_local_snapshot_boot_receipt(self):
        for fragment in (dict(local_boot_receipt=None), dict(local_boot_receipt="ab" * 64),
                         dict(schema="kn.saved_snapshot_diff.v1"), dict(baseline_boot_source="local_receipt"),
                         dict(current_boot_source="receipt_missing")):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                data = ("row\n" + json.dumps({"nested": [fragment]})[:-2]).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", data)})

    def test_original_publication_receipt(self):
        for row in (dict(schema="kn.evidence_publication.v1"), dict(local_protection="abcd"),
                    dict(publication_receipt_status="bound"), dict(publication_receipt_sha256=None),
                    dict(publication_order="unestablished"), dict(publisher_scope="x", publisher_boot_id="y"),
                    dict(volume_serial="1", file_id_128="a" * 32)):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                data = ("row\n" + json.dumps({"nested": [row]})[:-2]).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("excerpt.txt", data)})

    def test_index_arrival_receipt(self):
        for key in ("arrival_receipt_status", "arrival_receipt_sha256", "admission_recorder", "admission_boot_id",
                    "arrival_basis", "arrival_order", "arrival_tick_ms", "sample_time_order",
                    "arrival_receipt", "index_order", "index_epoch", "arrival_inferred"):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                raw = ("row\n" + json.dumps({"nested": [{key: "value"}]})[:-2]).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", raw)})

    def test_event_clock_receipt(self):
        for key in ("event_clock_receipt", "event_clock_receipt_status", "event_clock_receipt_sha256", "event_clocks",
                    "event_clock_order", "etw_delivery_receipt", "etw_delivery_receipt_status", "etw_delivery_receipt_sha256", "etw_delivery_key_conflict", "etw_delivery", "etw_delivery_relation", "subscriber_ring_epoch", "intervening_sequence_positions", "ring_order", "subscriber_generation", "ring_sequence", "reference_clock_origin", "source_event_clock", "surface_scan_clock",
                    "reference_queue_clock", "verifier_clock_read", "clock_recorder", "clock_boot_id", "verifier_sample_order",
                    "queue_sample_order", "surface_sample_order", "source_event_order", "latest_collector_qpc",
                    "left_source_before_right_verifier", "right_source_before_left_verifier", "reference_filetime", "clock_error_100ns", "utc_conversion_error_100ns"):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                raw = ("row\n" + json.dumps({"nested": [{key: "value"}]})[:-2]).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", raw)})

    def test_independent_windows_read_observations(self):
        for data in (b"KNREADW1", b"KNREADW1" + bytes(128)):
            self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.bin", data)})
        for fragment in (dict(schema="kn.windows_file_read_observation.v1"), dict(schema="kn.windows_file_read_observer_plan.v1"),
                         dict(observer_key="private path"), dict(schema="kn.benchmark_read_capture.v2"),
                         dict(schema="kn.benchmark_publisher_report.v6"), dict(collector_receipt_sha256="capture"),
                         dict(os_read_observation={}), dict(repeat_ntstatus=0), dict(repeat_packed_sha256="bytes"),
                         dict(observer_key_sha256="observer"), dict(corroborated_acquisitions_per_planned_case={}),
                         dict(position=10, read_operations=3, read_bytes=9), dict(collector_file_truth="unknown"),
                         dict(matching_attempt_results=1, repeated_content_matches=True), dict(repeat_requested_bytes=4),
                         dict(repeat_returned_bytes=3), dict(sampled_process_read_operations=1), dict(sampled_process_read_bytes=3)):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                probe = ("row\n" + json.dumps({"nested": [fragment]})[:-2]).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", probe)})

    def test_windows_publisher_policy_and_receipts(self):
        samples = (dict(schema="kn.image_approval_policy.v2"), dict(schema="kn.image_approval_provision.v2"),
                   dict(windows_publisher={}), dict(reference_signature={}, issuer="team"),
                   dict(signature_policy={}, started_utc="time"), dict(signer_certificate_sha256=None),
                   dict(catalog_member_sha256="b"), dict(catalog_sha256="a", catalog_bytes=32),
                   dict(wintrust_status="0x800b0100", status="wintrust_rejected"),
                   dict(win32_status=33, finished_utc="time"))
        for sample in samples:
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                data = ("receipt\n" + json.dumps({"nested": [sample]})[:-2]).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("detached.txt", data)})
        self.assertFalse(AUDIT.inspect("guide.md", b"The signer_certificate_sha256 field names the Windows publisher."))

    def test_window_message_wait_exports(self):
        for row in (dict(schema="kn.wait_message_fixture.v1"), dict(receiver_tid=17, receiver_created="20"),
                    dict(send_return_tick=200, handler_entry_tick=100, handler_leave_tick=200)):
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                data = ("log\n" + json.dumps(dict(entries=[row]))[:-2]).encode(encoding)
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("renamed.txt", data)})

        self.assertFalse(AUDIT.inspect("guide.md", b"The receiver_created field identifies a recorded thread generation."))

    def test_saved_crash_probe_exports(self):
        rows = [dict(scope="saved_crash_probe"), dict(schema="kn.crash_capability_probe.v1")]
        keys = ("dump_sha256", "crash_probe_status", "crash_input_revalidated", "debugger_input_opened",
                "debugger_session_ended", "debugger_file_version", "debugger_calls", "crash_sample",
                "header_dump_type", "ordinary_dump_attributes", "debugger_target", "stop_tuple_match",
                "header_control_present", "selected_registers_match", "header_context_matches_stack_top",
                "unwind_verified")
        for row in rows + [{key: None} for key in keys]:
            for enc in ("utf-8", "utf-16-le", "utf-16-be"):
                with self.subTest(row=row, enc=enc):
                    clipped = "report\n" + json.dumps({"nested": [row]})[:-2]
                    self.assertIn("private-evidence-bundle", {m["rule"] for m in AUDIT.inspect("log.txt", clipped.encode(enc))})
        self.assertFalse(AUDIT.inspect("manual.md", b"saved_crash_probe compares the stop and first stack frame."))

    def test_saved_dump_probe_exports(self):
        scope = dict(schema="kn.capabilities.v1", target_probed=False, scope="saved_dump_probe")
        metadata = dict(status="header_digest_mismatch", schema="kn.dump_capability_probe.v1")
        rows = (dict(expected_header_sha256="1" * 64, digest_scope="first_8192_bytes"),
                dict(availability_scope="supplied_dump_virtual_range", range_evidence=None),
                dict(range_state="partial", captured_bytes=8, unobserved_bytes=8),
                dict(range_offset=8, state="complete", span_sha256="a" * 64),
                dict(range_offset=0, translation_state="unsupported", translation_reason="reserved_paging_entry_bits"),
                dict(physical_read_sequence=9, native_status_domain="win32", win32_status=33))
        for encoding in ("utf-8", "utf-16", "utf-16-be", "utf-16-le"):
            for obj in (scope, metadata):
                rules = {f["rule"] for f in AUDIT.inspect("renamed.log", ("log\n" + json.dumps(obj)[:-1]).encode(encoding))}
                self.assertIn("private-runtime-probe", rules)
            for row in (*rows, scope, metadata):
                for indent in (None, 2):
                    fragment = "log\n" + json.dumps(dict(export=[row]), indent=indent)[:-3]
                    self.assertTrue(AUDIT.inspect("transcript.txt", fragment.encode(encoding)))
        self.assertFalse(AUDIT.inspect("manual.md", b"saved_dump_probe reports a range_state and span_sha256."))

    def test_dump_initialization_exports(self):
        receipt = dict(purpose="list_head", candidate_levels=4, file_offset="32", requested_bytes=8)
        metadata = dict(decision="depth_ambiguous", schema="kn.dump_initialization.v1")
        for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
            for group in ([receipt], [metadata], dict(archive=metadata)):
                fragment = "banner\n" + json.dumps(group)[:-1]
                self.assertTrue(AUDIT.inspect("log.txt", fragment.encode(encoding)))
            for obj in (receipt, metadata, dict(schema="kn.dump_read.v2", initialization=metadata)):
                text = "private report\n" + json.dumps(obj, indent=2)[:-1]
                self.assertIn("private-evidence-bundle", {f["rule"] for f in AUDIT.inspect("log.txt", text.encode(encoding))})

    def test_dump_physical_links(self):
        checks = dict(physical_receipt="3", file_offset="4096", before_identity_matched=True,
                      before_identity_win32_status=0, seek_win32_status=0, read_win32_status=33,
                      after_identity_matched=True, after_identity_win32_status=0)
        for obj in (checks, dict(payload_receipts=["3", None], file_checks=[]),
                    dict(physical_receipt="0", file_offset=None), dict(before_identity_matched=False,
                    before_identity_win32_status=5), dict(after_identity_matched=False, after_identity_win32_status=0)):
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                for indent in (None, 2):
                    text = "log\n" + json.dumps(dict(nested=[obj]), indent=indent)[:-2]
                    self.assertTrue(AUDIT.inspect("export.log", text.encode(encoding)))
        self.assertFalse(AUDIT.inspect("guide.md", b"Compare payload_receipts with file_checks for the same read."))

    def test_dump_image_capture(self):
        for obj in (dict(schema="kn.dump_image_capture.v1"), dict(virtual_read_set=None, physical_read_set={}),
                    dict(read_set_confirmed=True, final_identity_matched=True),
                    dict(virtual_receipt="2", physical_links=None, translations=None)):
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                for indent in (None, 2):
                    text = "banner\n" + json.dumps(dict(content=[obj]), indent=indent)[:-2]
                    self.assertTrue(AUDIT.inspect("capture.log", text.encode(encoding)))
        self.assertFalse(AUDIT.inspect("guide.md", b"Inspect kn.dump_image_capture.v1 and read_set_confirmed."))

    def test_dump_image_replay(self):
        for obj in (dict(schema="kn.dump_image_replay.v1"), dict(recomputed_translations="0", file_checks="0"),
                    dict(header_reparsed=False, file_offsets_recomputed_from_header=False),
                    dict(opening_physical_digests="4", opening_digests_checked_against_reads="3"),
                    dict(virtual_attempts="2", physical_attempts="3"), dict(original_dump_opened=False, image_replay={})):
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
                for indent in (None, 2):
                    text = "log\n" + json.dumps(dict(content=[obj]), indent=indent)[:-2]
                    self.assertTrue(AUDIT.inspect("replay.log", text.encode(encoding)))
        self.assertFalse(AUDIT.inspect("guide.md", b"Read kn.dump_image_replay.v1 and recomputed_translations."))

    def test_saved_etl_capability_exports(self):
        nested = dict(schema="kn.etl_capability_probe.v1", expected_sha256="a" * 64)
        report = dict(schema="kn.capabilities.v1", target_probed=False, scope="saved_etl_probe", probe=nested)
        family = dict(observation="decoded_records", decoded=1, unsupported=0, first_decoded_record=18)
        for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be"):
            for content in (json.dumps(report), "log\n" + json.dumps(report)[:-8], json.dumps(nested, indent=2)):
                rules = {f["rule"] for f in AUDIT.inspect("renamed.log", content.encode(encoding))}
                self.assertIn("private-runtime-probe", rules)
            self.assertTrue(AUDIT.inspect("row.log", json.dumps(family).encode(encoding)))

    def test_saved_etl_platform_exports(self):
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            for obj in (dict(schema="kn.etl_capability_probe.v2"), dict(schema="kn.etl_platform.v1"), dict(schema="kn.etl_platform.v2"),
                        dict(schema="kn.etl_platform.v3"), dict(schema="kn.etl_kernel_build.v1"), dict(kernel_loader_records=2),
                        dict(schema="kn.etl_platform.v4"), dict(schema="kn.etl_cpu_vendor.v1"), dict(common_vendor_id=None), dict(vendor_evidence={}),
                        dict(schema="kn.etl_platform.v5"), dict(schema="kn.etl_ci_policy_load.v1"), dict(ci_policy_load={}),
                        dict(policy_guid=None), dict(policy_hash_hex="00ff"), dict(recorded_time_relation=None),
                        dict(schema="kn.etl_platform.v6"), dict(schema="kn.etl_whql_boot.v1"), dict(whql_boot={}),
                        dict(reported_whql_enforced=False), dict(retained_boot_reports={}), dict(first_opposite_event=None),
                        dict(whql_enforced_for_trace_boot=None), dict(enforcing_reports=1), dict(non_enforcing_reports=0),
                        dict(first_opposite_record_id="23"), dict(first_unresolved_record_id="24"), dict(first_unresolved_reason="missing"),
                        dict(schema="kn.etl_platform.v7"), dict(schema="kn.etl_driver_metadata.v1"), dict(driver_metadata={}),
                        dict(requested_driver_name="input.sys"), dict(requested_loader_record=5), dict(candidate_loader_records=[]),
                        dict(recorded_signature_level=0), dict(recorded_signature_type=1), dict(merge_debug_identity={}),
                        dict(driver_reference=None), dict(selected_loader={}), dict(merge_version=None), dict(loader_key_count=2),
                        dict(version_resource_status="read"), dict(fixed_file_version="1.2.3.4"),
                        dict(recorded_binary_version="1.2.3.4"), dict(bin_file_version="1.2.3.4"),
                        dict(first_fixed_version="0.0.0.0"), dict(conflicting_fixed_version=None), dict(capture_time_driver_sha256=None),
                        dict(signer_at_load=None),
                        dict(schema="kn.etl_platform.v8"), dict(schema="kn.etl_driver_metadata.v2"), dict(schema="kn.pe_embedded_signature.v1"),
                        dict(embedded_signature={}), dict(certificate_table_sha256="00"), dict(encoded_message_sha256="01"),
                        dict(signed_content_oid="1.2.3"), dict(signed_image_digest_hex="02"), dict(computed_image_digest_hex="03"),
                        dict(image_digest_matches=True), dict(signer_certificate_sha256="04"), dict(signer_subject_common_name="example"),
                        dict(cms_signature_valid=False), dict(signed_attribute_layout_valid=True), dict(cms_verification_error=1),
                        dict(sip_indirect_data_verified=False), dict(nested_signatures=[]), dict(certificate_chain_trust=None),
                        dict(schema="kn.etl_platform.v9"), dict(schema="kn.etl_driver_metadata.v3"), dict(schema="kn.pe_catalog_membership.v1"),
                        dict(schema="kn.etl_platform.v10"), dict(schema="kn.etl_ci_evaluation.v1"), dict(ci_evaluation={}), dict(recorded_activity={}),
                        dict(schema="kn.etl_platform.v11"), dict(schema="kn.etl_credential_guard.v1"), dict(credential_guard={}),
                        dict(config_value=2), dict(secure_kernel_running_at_event=False), dict(credential_guard_running_at_trace_end=None),
                        dict(rendered_xml_utf16le_sha256="00"), dict(requested_driver_leaf_matches=False), dict(supplied_driver_flat_sha256_matches=True),
                        dict(manifest_fields={}), dict(TotalSignatureCount=1), dict(PublisherTBSHash="01"), dict(IssuerTBSHash="02"), dict(VerificationError=12),
                        dict(catalog_reference={}), dict(catalog_membership=True), dict(catalog_member_algorithm="1.2.3"), dict(catalog_signature={}),
                        dict(catalog_message_sha256="01"), dict(signed_ctl_sha256="02"), dict(same_signed_ctl=True), dict(verified_member_rows=2),
                        dict(member_witnesses=[]), dict(first_unresolved_member=None), dict(subject_identifier_sha256="03"), dict(member_info_sha256="04"),
                        dict(member_subject_guid="example"), dict(identifier_digest_hex="05"), dict(catalog_api_image_digest_hex="06"),
                        dict(pe_sip_image_digest_hex="07"), dict(identifier_matches_image=False), dict(member_indirect_sha256="08"),
                        dict(capture_time_pdb_sha256=None), dict(schema="kn.etl_boot_revision.v1"), dict(same_recorded_boot_start=False), dict(servicing_revision_at_boot=None),
                        dict(single_header_matches_open_trace=True), dict(expected_source_evidence_sha256=None)):
                for body in (json.dumps(obj), "console\n" + json.dumps(obj, indent=2)[:-2]):
                    rules = {f["rule"] for f in AUDIT.inspect("renamed.log", body.encode(encoding))}
                    self.assertIn("private-runtime-probe", rules)

    def test_utf16_and_binary_strings(self):
        secret = "gh" + "p_" + "A" * 36
        for data in (secret.encode("utf-16"), b"MZ\0\1" + secret.encode(),
                     b"MZ\0\1" + secret.encode("utf-16-le")):
            self.assertTrue(AUDIT.inspect("sample.bin", data))

    def test_filename_findings_are_redacted(self):
        secret = "gh" + "p_" + "A" * 36
        findings = AUDIT.inspect(secret + ".txt", b"empty")
        self.assertTrue(findings)
        self.assertNotIn(secret, json.dumps(findings))

    def test_profile_paths_and_test_controls(self):
        base = "C:" + "\\Users\\"
        self.assertTrue(AUDIT.inspect("notes.md", (base + "private-account\\source.cpp").encode()))
        for user in ("Public", "test", "a", "O'Brien", "O''Brien"):
            self.assertFalse(AUDIT.inspect("test.cpp", (base + user + "\\test.cpp").encode()))

    def test_private_symbols_opt_in_is_not_a_secret_bypass(self):
        data = ("C:" + "\\Users\\private-account\\source.cpp").encode()
        self.assertTrue(AUDIT.inspect("sample.pdb", data))
        self.assertFalse(AUDIT.inspect("sample.pdb", data, True))
        self.assertTrue(AUDIT.inspect("sample.cpp", data, True))
        self.assertTrue(AUDIT.inspect("sample.pdb", ("gh" + "p_" + "A" * 36).encode(), True))

    def test_exact_index_and_untracked_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            subprocess.run(["git", "init", "-q", str(root)], check=True, capture_output=True)
            (root / "tracked.txt").write_text("staged")
            subprocess.run(["git", "-C", str(root), "add", "tracked.txt"], check=True, capture_output=True)
            (root / "tracked.txt").write_text("working")
            (root / "untracked.txt").write_text("new")
            self.assertEqual(dict(AUDIT.inputs(root, True, False)), {"tracked.txt": b"staged"})
            self.assertEqual(dict(AUDIT.inputs(root, False, False)),
                             {"tracked.txt": b"working", "untracked.txt": b"new"})
            (root / "tracked.txt").unlink()
            self.assertEqual(dict(AUDIT.inputs(root, False, False)), {"untracked.txt": b"new"})
            archived = b"KNMDIAT1" + bytes((1 << 20) + 19)
            (root / "tracked.txt").write_bytes(archived)
            subprocess.run(["git", "-C", str(root), "add", "tracked.txt"], check=True, capture_output=True)
            (root / "tracked.txt").write_bytes(b"working copy")
            size, findings = dict(AUDIT.inputs(root, True, False, AUDIT.inspect_stream))["tracked.txt"]
            self.assertEqual(size, len(archived))
            self.assertEqual([f["rule"] for f in findings], ["private-evidence-bundle"])

    def test_tree_mode_checks_ignored_files_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.local").write_text("synthetic")
            result = subprocess.run([sys.executable, str(Path(AUDIT.__file__)),
                                     "--tree", "--root", str(root)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn("synthetic", result.stdout)
            self.assertEqual(json.loads(result.stdout)["files"], 1)
            # A temporary directory inside a checkout would otherwise discover its parent repository.
            isolated = dict(os.environ, GIT_CEILING_DIRECTORIES=str(root.resolve().parent))
            missing = subprocess.run([sys.executable, str(Path(AUDIT.__file__)),
                                      "--root", str(root)], env=isolated, capture_output=True, text=True)
            self.assertEqual(missing.returncode, 2)
            empty = root / "empty"
            empty.mkdir()
            for candidate in (empty, root / "missing"):
                result = subprocess.run([sys.executable, str(Path(AUDIT.__file__)),
                                         "--tree", "--root", str(candidate)], capture_output=True, text=True)
                self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
