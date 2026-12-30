"""Offline publication checks. Reports locations/rule names, never matched values.

Default: current tracked and non-ignored untracked files, including new docs.
--index: exact Git index blobs. --tree: every file in a prepared package directory.
Pattern checks cannot prove that arbitrary prose, captures or media contain no secrets.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import re
import stat
import subprocess
from pathlib import Path

PRIVATE_ARCHIVE_HEADERS = (b"KNAPARC1", b"KNMDIAT1", b"KNTLIMG1", b"KNKQARC1", b"KNKQARC2", b"KNKQARC3", b"KNKQWRK1", b"KNPUBHS1", b"KNREADW1", b"KNCASEP1", b"KNCASEP2", b"KNCASEP3", b"KNCASEP4")
PRIVATE_EXTENSIONS = {".knlab", ".pfx", ".p12", ".pem", ".key", ".dmp", ".dump", ".etl", ".evtx", ".log", ".kncase", ".kncasepack", ".kncasepart", ".kncaseplan", ".knpubtime", ".knarrival", ".knmapping", ".knallocation", ".knimagemap", ".knstreamref", ".kntimeline", ".kneventtime", ".knetwdelivery", ".knledger", ".knindex", ".knchunk", ".knirp", ".knirpledger", ".knclaims", ".knschema", ".knsymidx", ".knblob", ".knchange", ".knapproval", ".knapprovalcase", ".knapprovalarchive", ".knpubhistory", ".kniatarchive", ".knqueryarchive", ".knquerywork", ".knscopeapproval", ".knscopeledger", ".knscopeblob", ".knapprovalledger", ".knverify", ".kncapture", ".kncaptureledger", ".knsource", ".knsourceledger", ".kntrace", ".knetlstatement", ".knetlset", ".knetlowner", ".kniotrace", ".kniocaller", ".knioschedule", ".knpipecontrol", ".knreads", ".knreadledger", ".knslice", ".knsweep", ".knsession", ".knjseg", ".knjindex", ".knjlock", ".knstorelock", ".kngc", ".kngcintent", ".kngcreceipt", ".knretirement", ".knprivacy", ".knstorecheckpoint", ".knstoreplan", ".knstorepart", ".knshare", ".knredact", ".knsend", ".knsendresult", ".knbench", ".knmanifest"}
PRIVATE_EXTENSIONS.update({".knpt", ".knptmeta", ".knptreport", ".knptstatement", ".knptseries"})
PRIVATE_EXTENSIONS.update({".nettrace", ".etlx", ".knmanaged"})
PRIVATE_ARCHIVE_HEADERS += (b"Nettrace",)
PRIVATE_NAMES = {"auth.json", "credentials.json", "mcp-endpoint.json", "id_rsa", "id_ed25519"}
PRIVATE_DIRECTORIES = {".git", ".build", ".vs", ".codex", ".kn-live-dbg",
                       "logs", "knlivedbg-logs", "dump-bin", "symbols", "mcp-clients"}
REBOOT_REPORT_SCHEMAS = ("kn.crash_diagnosis.v4", "kn.reboot_timeline.v1", "kn.crash_diagnosis.v5",
                         "kn.reboot_clock_history.v1", "kn.crash_diagnosis.v6", "kn.reboot_boot_window.v1", "kn.wer_report_comparison.v1",
                         "kn.crash_diagnosis.v7", "kn.crash_diagnosis.v8", "kn.crash_diagnosis.v9",
                         "kn.whea_event_comparison.v2", "kn.crash_diagnosis.v10", "kn.whea_boot_window.v1",
                         "kn.crash_diagnosis.v11", "kn.crash_diagnosis.v12", "kn.storage_reset_window.v1",
                         "kn.crash_diagnosis.v13", "kn.wer_dump_comparison.v1")
EXCEPTION_CONTEXT_FIELDS = ("exception_context", "exception_context_flags", "exception_record_read",
                            "context_record_read", "exception_control", "exception_record", "first_matches_exception",
                            "exception_data_hr", "exception_control_hr", "context_stack_hr", "exception_read_offset",
                            "effective_processor_hr",
                            "exception_prefix_sha256", "matches_stop_instruction", "record_exception_code",
                            "record_exception_address", "matches_stop_exception", "exception_frame_limit",
                            "exception_limit_reached", "exception_matches_saved", "exception_matches_selected",
                            "consistent_frame_prefix", "exception_frames", "reconstructed_control_matches",
                            "previous_return_matches", "stack_pointer_advanced", "saved_frame_indices", "frame_location")
FAULT_SITE_FIELDS = ("crash_reader_binding", "crash_reader_exit", "crash_report_sha256", "crash_window_status",
                     "paired_crash_reports", "paired_reader_terminals", "paired_projection", "paired_crash_positions", "paired_matching_positions",
                     "paired_matching_returns", "paired_named_returns", "paired_unknown_names", "paired_stop",
                     "paired_kinds", "paired_image_roles", "paired_rvas", "paired_name_hits",
                     "crash_input_pins", "crash_reference_signature", "crash_module_location", "crash_reference_mode",
                     "crash_image_base", "crash_ip_rva", "window_slices", "recorded_build", "reference_build_fields",
                     "crash_build_agreement", "crash_image_comparison", "reference_window_offset",
                     "compared_ip_bytes", "reference_original_sha256", "reference_normalized_sha256",
                     "window_dir64_rvas", "raw_window_equal", "normalized_window_equal",
                     "loaded_image_identity_verified",
                     "unwind_references", "unwind_input_role", "unwind_parents", "unwind_directories",
                     "unwind_code_windows", "unwind_code_status", "unwind_code_assessment",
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
                     "debugger_log_1", "debugger_log_2", "debugger_log_3",
                     "unwind_machine_frame", "unwind_machine_boundary", "machine_error_code_present",
                     "machine_frame_offset", "machine_frame_bytes", "machine_frame_sha256",
                     "machine_rsp_offset", "machine_rsp_sha256", "machine_resume_offset",
                     "machine_resume_block_index", "unwind_stack_blocks", "unwind_stack_block_index",
                     "reader_next_sp_matches_machine",
                     "unwind_frame_register", "unwind_frame_displacement", "unwind_frame_source",
                     "unwind_frame_file_offset", "unwind_frame_sha256", "unwind_frame_base_offset",
                     "unwind_fixed_adjustment", "unwind_frame_saved_by",
                     "reader_divergence", "unwind_step_index", "reader_slot_status",
                     "reader_return_matches_caller", "reader_next_ip_matches_caller",
                     "reader_next_sp_matches_slot", "reader_slot_offset", "reader_slot_sha256",
                     "reader_slot_matches_return", "reader_slot_matches_next_ip", "whea_return_comparison",
                     "whea_return_assessment", "driver_record_slices", "driver_record_sha256",
                     "driver_text_sha256", "projected_return_rows", "caller_image_supplied",
                     "referenced_driver_returns", "range_only_driver_returns", "reader_driver_frame_status",
                     "reader_driver_frame_overlaps",
                     "unwind_epilog_pending_registers",
                     "unwind_epilog_start", "unwind_epilog_last", "unwind_epilog_operations",
                     "unwind_epilog_remaining", "unwind_adjustment_basis", "unwind_epilog_file_offset",
                     "unwind_epilog_code_sha256", "unwind_body_stack_bytes", "unwind_slot_zero",
                     "unwind_terminal_slot", "reference_unwind", "runtime_directory_offset", "runtime_directory_sha256",
                     "runtime_function_count", "unwind_steps", "unwind_stop", "unwind_ip_rva", "runtime_entry_offset",
                     "runtime_begin_rva", "runtime_end_rva", "unwind_record_rva", "unwind_record_offset",
                     "unwind_record_length", "unwind_record_sha256", "unwind_version", "unwind_prolog_bytes", "unwind_inside_prolog",
                     "unwind_operations", "applied_unwind_operations", "unwind_stack_adjustment", "unwind_stack_offset",
                     "unwind_slot_offset", "unwind_slot_sha256", "unwind_caller_entry", "unwind_caller_rva",
                     "reader_transition_agrees", "reader_agreement_prefix", "selected_control_available",
                     "instruction_window", "instruction_window_role", "window_ip_evidence", "window_requested_bytes",
                     "window_covered_bytes", "window_full_copies", "window_table_offset", "window_block_count",
                     "instruction_slices", "window_block_index", "window_file_offset", "window_slice_start",
                     "window_slice_size", "window_slice_sha256", "saved_window_sha256", "window_interface_hr",
                     "window_read_hr", "window_bytes_read", "debugger_window_sha256", "instruction_execution_verified",
                     "fault_site", "matching_loaded_ranges", "stop_parameter", "module_query", "operation_parameter",
                     "stop_irql", "page_fault_type", "matches_saved_ip", "matches_selected_ip", "matching_frame_indices",
                     "same_loaded_range", "loaded_list_complete", "code_bytes_verified", "triage_entry_offset",
                     "triage_directory", "top_range_confirmed")
REBOOT_EVIDENCE_FIELDS = ("dump_sha256", "crash_probe_status", "crash_input_revalidated", "debugger_input_opened",
                          "debugger_session_ended", "debugger_file_version", "debugger_calls", "crash_sample",
                          "header_dump_type", "ordinary_dump_attributes", "debugger_target", "stop_tuple_match",
                          "header_control_present", "selected_registers_match", "header_context_matches_stack_top",
                          "unwind_verified", "storage_window", "storage_record_id", "storage_record_status", "storage_win32_error",
                          "storage_event", "storage_record_window", "storage_timestamp_window", "recorded_tuple_equal",
                          "storage_provider_in_driver_text", "stored_dump_second", "storage_publication_order",
                          "storage_minus_dump_100ns", "same_device_verified", "same_host_boot_verified", "reset_cause_verified",
                          "raid_port_number",
                          "storage_xml_filetime", "storage_typed_filetime", "storage_xml_sha256", "storage_binary_sha256",
                          "whea_driver", "driver_comparison_scope", "whea_driver_record", "driver_text_matches", "driver_stem_text",
                          "driver_frame_comparison", "driver_frame_rows", "confirmed_frame_count", "overlap_frame_count",
                          "frame_range_status", "driver_text_indices",
                          "driver_stack_words", "stack_byte_limit", "stack_hit_limit", "stack_file_offset",
                          "stack_byte_count", "stack_block_sha256", "stack_tail_bytes", "excluded_record_words",
                          "compared_stack_words", "matching_stack_words", "driver_stack_hits", "stack_word_offset",
                          "return_frame_indices", "return_slot_checks", "return_frame_index", "return_slot_status",
                          "compared_return_slots", "matching_return_slots", "driver_return_word_hits",
                          "omitted_stack_hits", "driver_execution_verified",
                          "opaque_section_index", "opaque_sections_compared", "triage_name_offset",
                          "section_format_decoded", "reporting_driver_verified", "eligible_driver_count",
                          "whea_window", "whea_record_window", "whea_timestamp_window", "whea_publication_order",
                          "whea_minus_dump_100ns", "fault_occurrence_time_verified",
                          "whea_archive", "typed_whea_fields", "declared_payload_bytes",
                       "header_system_filetime", "header_uptime_100ns", "dbgeng_unix_seconds", "dbgeng_uptime_seconds",
                       "event_xml_filetime", "event_typed_filetime", "event_minus_dump_100ns", "estimated_dump_boot_filetime",
                       "clock_old_filetime", "clock_new_filetime", "clock_typed_old_filetime", "clock_typed_new_filetime",
                       "clock_delta_100ns", "boot_start_record_id", "boot_start_xml_filetime", "boot_start_typed_filetime",
                       "contiguous_from_record_id", "last_read_record_id", "last_shutdown_marker_id", "earlier_restart_record_id",
                       "previous_start_in_estimated_boot", "wer_record_id", "wer_event_filetime", "wer_report_guid", "wer_bugcheck_code",
                       "wer_evidence", "wer_header_code_match", "wer_header_parameter_matches",
                       "wer_header_tuple_match", "wer_dump_stop_qualified", "wer_system_vs_header",
                       "wer_application_vs_header", "wer_restart_vs_header",
                       "wer_bugcheck_parameters", "wer_log_sha256", "same_wer_report_id", "wer_intervening_record", "restart_report_corroborated")
CRASH_SCHEMAS = (*REBOOT_REPORT_SCHEMAS, "kn.crash_diagnosis.v1", "kn.crash_diagnosis.v2", "kn.crash_diagnosis.v3",
                 "kn.whea_event_comparison.v1", "kn.reboot_event_comparison.v1")
EVENT_EXPORT_PROVIDER = re.compile(
    r'''(?is)<(?:[\w.-]+:)?Provider\b[^<>]*\b(?:Name|Guid)\s*=\s*["'](?:'''
    r'''(?P<whea>Microsoft-Windows-WHEA-Logger|\{c26c4f3c-3f66-4e99-8f8a-39405cfed220\})|'''
    r'''(?P<ci>Microsoft-Windows-CodeIntegrity|\{4ee76bd8-3cf4-44a0-a0ac-3937643e37a3\})|'''
    r'''(?P<wininit>Microsoft-Windows-Wininit|\{206f6dea-d3c5-4d10-bc72-989f03c8b84b\})|'''
    r'''(?P<vbsboot>Microsoft-Windows-Kernel-Boot|\{15ca44ff-4d7a-4baa-bba5-0998955e531e\})|'''
    r'''(?P<security>Microsoft-Windows-Security-Auditing|\{54849625-5478-4994-a5ba-3e3b0328c30d\})|'''
    r'''(?P<sysmon>Microsoft-Windows-Sysmon|\{5770385f-c22a-43e0-bf4c-06f5698ffbd9\})|'''
    r'''Microsoft-Windows-Kernel-Power|\{331c3b3a-2005-44c2-ac5e-77220c37d6b4\}|'''
    r'''Microsoft-Windows-Kernel-General|\{a68ca8b7-004f-d7b6-a698-07e2de0f1f5d\}|'''
    r'''Microsoft-Windows-WER-SystemErrorReporting|\{abce23e7-de45-4366-8631-84fa6c525952\}|'''
    r'''Windows Error Reporting|\{0ead09bd-2157-539a-8d6d-c87f95b64d70\})["']''')
WER_EVENT_FIELD = re.compile(
    r'''(?im)(?:^|>)\s*<(?:[\w.-]+:)?Data\b[^<>]{0,1024}?\bName\s*=\s*(?:'''
    r'''["'](?:ReportId|AttachedFiles|StorePath)["'][^<>]*>\s*[^\s<]|'''
    r'''["']param1["'][^<>]*>\s*0x[0-9a-f]{1,8}\s*\(\s*0x|'''
    r'''["']param2["'][^<>]*>\s*(?:[a-z]:[\\/]|\\\\|[^<>\r\n]*\.dmp\b)|'''
    r'''["']param3["'][^<>]*>\s*\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-)''')
CI_SIGNING_XML_FIELD = re.compile(
    r'''(?im)(?:^|>)\s*<(?:[\w.-]+:)?Data\b[^<>]{0,1024}?\bName\s*=\s*(?:'''
    r'''["'](?:PublisherTBSHash|IssuerTBSHash|SHA256 Flat Hash)["'][^<>]*>\s*[0-9a-f]{2}|'''
    r'''["'](?:PublisherName|IssuerName|FileNameBuffer|ProcessNameBuffer)["'][^<>]*>\s*[^\s<])''')
WININIT_XML_FIELD = re.compile(
    r'''(?im)(?:^|>)\s*<(?:[\w.-]+:)?Data\b[^<>]{0,1024}?\bName\s*=\s*["'](?:IsTestConfig|IsAutoEnabled)["'][^<>]*>\s*[0-9]''')
VBS_BOOT_XML_FIELD = re.compile(
    r'''(?im)(?:^|>)\s*<(?:[\w.-]+:)?Data\b[^<>]{0,1024}?\bName\s*=\s*["'](?:VsmPolicy|EnableDisableReason)["'][^<>]*>\s*[0-9]''')
BCD_SETTING_NAMES = ("AdvancedOptions", "ConfigAccessPolicy", "RemoteEventLogging", "KernelDebug", "VsmLaunchType",
                     "TestSigning", "FlightSigning", "DisableIntegrityChecks", "HypervisorLaunchType", "HypervisorDebug")
BCD_XML_FIELD = re.compile(r'''(?im)(?:^|>)\s*<(?:[\w.-]+:)?Data\b[^<>]{0,1024}?\bName\s*=\s*["'](?:''' +
                           "|".join((*BCD_SETTING_NAMES, "LoadOptions", "HypervisorLoadOptions", "SubjectUserSid",
                                     "SubjectUserName", "SubjectDomainName", "SubjectLogonId")) + r''')["'][^<>]*>\s*[^\s<]''')
BCD_JSON_SETTING = re.compile(r'"(?:' + "|".join(BCD_SETTING_NAMES) + r')"\s*:\s*\{\s*"(?:message_id|value)"\s*:')
SYSMON_LOAD_FIELD = re.compile(
    r'''(?im)(?:^|>)\s*<(?:[\w.-]+:)?Data\b[^<>]{0,1024}?\bName\s*=\s*["'](?:ImageLoaded|SignatureStatus|Signature|Signed|Hashes)["'][^<>]*>\s*[^<\s]''')
ETL_COMPARISON_SCHEMAS = ("kn.etl_reader_archive.v1", "kn.etl_reader_comparison.v1", "kn.etl_reader_evaluation.v1",
                          "kn.etl_reader_build_archive.v1", "kn.etl_reader_build_comparison.v1", "kn.etl_reader_build_evaluation.v1",
                          "kn.etl_reader_build_comparison.v2", "kn.etl_reader_build_evaluation.v2", "kn.etl_reader_plan_receipt.v2",
                          "kn.etl_reader_plan.v3", "kn.etl_reader_campaign.v3", "kn.etl_reader_campaign_evaluation.v3",
                          "kn.etl_reader_comparison.v2", "kn.etl_reader_evaluation.v2", "kn.etl_reader_comparison.v3",
                          "kn.etl_reader_evaluation.v3", "kn.etl_reader_plan.v1", "kn.etl_reader_admission.v1",
                          "kn.etl_reader_outcome.v1", "kn.etl_reader_campaign.v1", "kn.etl_reader_campaign_evaluation.v1",
                          "kn.etl_reader_plan_receipt.v1", "kn.etl_reader_slot_receipt.v1", "kn.etl_reader_snapshot_receipt.v1",
                          "kn.etl_reader_plan.v2", "kn.etl_reader_campaign.v2", "kn.etl_reader_campaign_evaluation.v2")
BENCHMARK_RECORD_SCHEMAS = frozenset(ETL_COMPARISON_SCHEMAS) | frozenset(
    f"kn.owned_module_{kind}.{version}"
    for version, kinds in (
        ("v1", ("benchmark", "truth", "evaluation", "plan", "campaign", "campaign_evaluation",
                "attempt", "attempt_receipt", "watch", "worker_failure")),
        ("v2", ("benchmark", "truth", "plan", "evaluation", "campaign_evaluation", "worker_failure")),
        ("v3", ("plan", "benchmark", "truth", "evaluation", "campaign_evaluation")),
        ("v4", ("plan", "benchmark", "truth", "evaluation", "campaign_evaluation")),
        ("v5", ("plan", "benchmark", "truth", "evaluation", "campaign_evaluation")),
        ("v6", ("plan", "benchmark", "truth", "evaluation", "campaign_evaluation")),
        ("v7", ("plan", "benchmark", "truth", "evaluation", "campaign_evaluation")),
        ("v8", ("plan", "benchmark", "truth", "evaluation", "campaign_evaluation")),
        ("v9", ("plan", "benchmark", "truth", "evaluation", "campaign_evaluation")),
        ("v10", ("plan", "benchmark", "truth", "evaluation", "campaign_evaluation")),
        ("v11", ("plan", "benchmark", "truth", "evaluation", "campaign_evaluation")),
        ("v12", ("plan",)),
    )
    for kind in kinds
)
BENCHMARK_RECORD_START = re.compile(
    r'(?m)^[ \t]*\{\s*"schema"\s*:\s*"(?:' +
    "|".join(re.escape(schema) for schema in sorted(BENCHMARK_RECORD_SCHEMAS)) + r')"\s*(?:[,}]|$)')
PAIRED_IDLE_PLAN_SCHEMAS = tuple(f"kn.paired_idle_plan.v{i}" for i in range(1, 20))
PAIRED_IDLE_PLAN_MEMBER = re.compile(
    r'[{,]\s*("schema")\s*:\s*"(?:' +
    "|".join(map(re.escape, PAIRED_IDLE_PLAN_SCHEMAS)) + r')"\s*(?:[,}]|$)')
RULES = {
    "private-key": re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
    "provider-token": re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|"
        r"sk-(?:proj-|ant-[\w-]*|or-v1-)?[A-Za-z0-9_-]{24,}|"
        r"xox[baprs]-[A-Za-z0-9-]{20,}|AKIA[0-9A-Z]{16}|"
        r"AIza[0-9A-Za-z_-]{35}|glpat-[A-Za-z0-9_-]{20,})\b"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}"),
    "credential-url": re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/<>\"':]+:[^\s/<>\"'@]+@"),
    "signed-url": re.compile(r"[?&](?:access_token|api_key|apikey|token|secret|sig|signature|password)=[^\s&<>\"']{8,}", re.I),
    "storage-key": re.compile(r"AccountKey=[A-Za-z0-9+/]{30,}={0,2}"),
}
ENV_SECRET = re.compile(
    r"(?m)^[ \t]*(?:export[ \t]+)?(?:[A-Z][A-Z0-9]*_)*(?:API_KEY|ACCESS_TOKEN|AUTH_TOKEN|CLIENT_SECRET|PASSWORD|SECRET_ACCESS_KEY)[ \t]*=[ \t]*(\S[^\r\n]*)")
PROFILE_PATH = re.compile(
    r"(?<![\w/\\])(?:[a-z]:[\\/]+Users[\\/]+|/Users/|/home/)(\w[^\\/\s<>\"`]*)", re.I)
RSA_XML = re.compile(r"<RSAKeyValue>\s*(?:<[A-Za-z]+>[A-Za-z0-9+/=\s]+</[A-Za-z]+>\s*)*<D>[A-Za-z0-9+/=\s]+</D>[\s\S]*?</RSAKeyValue>")
# Synthetic users in checked-in self-tests; never add a developer's real account here.
EXAMPLE_USERS = {"a", "test", "user", "public", "default", "o'brien", "o''brien"}
PLACEHOLDERS = {"", "sk-replace-me", "sk-or-replace-me", "<api-key>", "<password>"}


def alternatives(values) -> str:
    return "(?:" + "|".join(re.escape(value) for value in sorted(values)) + ")"


# Both engines match one lower-case path component. '$' alone also matches before a final newline.
END_OF_NAME = r"(?![\s\S])"
PRIVATE_DIRECTORY_NAME = "^" + alternatives(PRIVATE_DIRECTORIES) + END_OF_NAME
PRIVATE_PARENT = re.compile(PRIVATE_DIRECTORY_NAME + r"|^\.knbench-etl-|^\.knapproval-replay-|^\.kniat-replay-|^\.knquery-replay-|^\.knstore-recovery-|^\.kncase-recovery-|^\.kn-private-")
PRIVATE_FILE_RULES = (
    ("local-state-directory", re.compile(PRIVATE_DIRECTORY_NAME)),
    ("private-container-or-capture", re.compile("^" + alternatives(("game.out", "game.err", "reader.err")) + END_OF_NAME)),
    ("private-operation-journal", re.compile(r"\.knmcpjournal" + END_OF_NAME + r"|\.knmcpjournal\.tmp\.")),
    ("private-container-or-capture", re.compile(alternatives((
        ".log.ll", ".etl.zip", ".evtx.zip", ".kncampaign-journal", ".kncampaign-wal", ".kncampaign-shm",
        ".kncampaign", ".knruns")) + END_OF_NAME)),
    ("credential-file", re.compile(r"^\.env(?!\.example" + END_OF_NAME + ")|^" + alternatives(PRIVATE_NAMES) + END_OF_NAME)),
    ("private-container-or-capture", re.compile(
        r"^\.kniat-recover-|\.kncase(?:pack|part|plan)\.|^\.knbench-[\s\S]*\.tmp" + END_OF_NAME + "|" + alternatives(PRIVATE_EXTENSIONS) + END_OF_NAME + "|" +
        alternatives(ext for ext in PRIVATE_EXTENSIONS if ext.startswith(".kn")) + r"\.pending-")),
)


def path_rule(name: str) -> str | None:
    parts = name.replace("\\", "/").lower().split("/")
    if any(PRIVATE_PARENT.search(part) for part in parts[:-1]):
        return "local-state-directory"
    # On POSIX a backslash can also be part of the actual filename in a Git tree.
    basenames = {parts[-1], Path(name).name.lower()}
    return next((rule for rule, pattern in PRIVATE_FILE_RULES if any(pattern.search(s) for s in basenames)), None)


# Binary text views include SDK format strings. Ignore only an entire unexpanded %s value.
DEBUGGER_STACK_TEXT = re.compile(
    r"(?im)^[ \t]*(?:# +Child-SP +RetAddr\b|Bugcheck code +[a-f0-9]{8}\b|"
    r"(?:Mapped memory image file|Loaded symbol image file|Image (?:path|name)): +(?!%s[ \t]*\r?$)\S|"
    r"Opened log file +'(?!%s'[ \t]*\r?$)\S|(?:[0-9a-f]+: )?kd> +(?:(?:kd|cdb): Reading initial command +')?\.bugcheck\b|"
    r"\*{3} WARNING: Unable to verify timestamp for +(?!%s[ \t]*\r?$)\S|lmv a +[a-f0-9]{8}`?[a-f0-9]{8}\b|"
    r"(?:[a-f0-9]{8}`?[a-f0-9]{8} +){2}\S+ +(?:T +)?\((?:deferred|no symbols|export symbols|pdb symbols)\)|"
    r"(?:[a-z]:[\\/][^\r\n]{0,4096})?[\w.-]{1,255}\.pdb[\\/]{1,2}[0-9a-f]{33,40}[\\/]{1,2}[\w.-]{1,255}\.pdb\b|"
    r"(?:rip|rsp)=[a-f0-9]{8}`?[a-f0-9]{8}\b|"
    r"(?:Arguments|[a-f0-9]{2})(?: +[a-f0-9]{8}`?[a-f0-9]{8}){2}\b)")


def text_views(data: bytes) -> list[str]:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return [data.decode("utf-16", errors="replace")]
    if b"\0" not in data[:8192]:
        return [data.decode("utf-8-sig", errors="replace")]
    # Inspect printable ASCII and UTF-16 strings in binaries without executing them.
    ascii_strings = re.findall(rb"[\x20-\x7e]{8,}", data)
    wide_strings = re.findall(rb"(?:[\x20-\x7e]\x00){8,}", data)
    return [b"\n".join(ascii_strings).decode("ascii"),
            "\n".join(s.decode("utf-16-le") for s in wide_strings)]


DISK_IO_SCHEMA = "kn.etl_disk_io.v1"
DISK_REQUEST_SCHEMA = "kn.traceprocessor_disk_requests.v1"
FILE_OPERATION_SCHEMAS = ("kn.traceprocessor_file_operations.v1", "kn.etl_operation_records.v1", "kn.etl_fault_file_records.v1",
                          "kn.etl_file_name_records.v1", "kn.etl_file_lifetime.v1", "kn.etl_file_lifetime_replay.v1",
                          "kn.etl_file_disk_lifetime.v1", "kn.etl_file_disk_lifetime_replay.v1",
                          "kn.etl_directory_request.v1", "kn.etl_directory_request_replay.v1",
                          "kn.etl_typed_directory_request.v1", "kn.etl_typed_directory_request_replay.v1",
                          "kn.etl_manifest_directory_request.v1", "kn.etl_manifest_directory_request_replay.v1")
FAULT_QUERY_SCHEMAS = ("kn.etl_hard_faults.v1", "kn.etl_hard_faults.v2", "kn.etl_hard_faults.v3", "kn.etl_activity_markers.v1",
                       "kn.etl_activity_comparison.v1", "kn.etl_activity_comparison_receipt.v1",
                       "kn.etl_activity_comparison.v2", "kn.etl_activity_comparison_receipt.v2", "kn.traceprocessor_activity_rows.v1")
ETL_ROTATION_SCHEMAS = ("kn.etl_rotation_inventory.v1", "kn.etl_rotation_set.v1")
HANDOFF_SCHEMAS = ("kn.owned_etl_handoff.v1", "kn.owned_etl_handoff.v2", "kn.owned_etl_handoff.v3", "kn.owned_etl_handoff.v4", "kn.etl_handoff_markers.v1",
                   "kn.etl_handoff_capture.v1", "kn.etl_handoff_capture_receipt.v1", "kn.traceprocessor_activity_markers.v1",
                   "kn.etl_handoff_study.v5", "kn.etl_handoff_study_receipt.v5",
                   "kn.etl_handoff_study.v6", "kn.etl_handoff_study_receipt.v6",
                   "kn.etl_handoff_plan.v5", "kn.etl_handoff_plan_receipt.v5",
                   "kn.etl_handoff_study.v7", "kn.etl_handoff_study_receipt.v7",
                   "kn.etl_handoff_study.v8", "kn.etl_handoff_study_receipt.v8",
                   *(f"kn.etl_handoff_{kind}{receipt}.v{version}" for kind in ("plan", "study")
                     for receipt in ("", "_receipt") for version in (1, 2, 3, 4)))
ACTIVITY_WAITS_SCHEMAS = ("kn.etl_activity_waits.v1", "kn.etl_activity_waits_receipt.v1", "kn.etl_activity_waits.v2",
                          "kn.etl_activity_waits_receipt.v2", "kn.etl_activity_waits.v3", "kn.etl_activity_waits_receipt.v3",
                          "kn.etl_activity_waits.v4", "kn.etl_activity_waits_receipt.v4", "kn.etl_activity_waits.v5", "kn.etl_activity_waits_receipt.v5",
                          "kn.etl_activity_waits.v6", "kn.etl_activity_waits_receipt.v6",
                          "kn.etl_activity_waits.v7", "kn.etl_activity_waits_receipt.v7",
                          "kn.etl_activity_waits.v8", "kn.etl_activity_waits_receipt.v8",
                          *FILE_OPERATION_SCHEMAS,
                          DISK_REQUEST_SCHEMA, "kn.traceprocessor_interrupt_window.v1", "kn.traceprocessor_ready_contexts.v1", "kn.etl_switches.v6",
                          "kn.etl_ready_stack.v1", "kn.traceevent_ready_stack.v1", "kn.traceevent_ready_stack_records.v1",
                          "kn.traceevent_ready_inline_frames.v1",
                          "kn.traceevent_directory_stack.v1", "kn.traceevent_directory_driver.v1", "kn.traceevent_directory_driver.v2",
                          "kn.traceevent_directory_driver_terminals.v1", "kn.traceevent_directory_ready_records.v1")
LOADER_WINDOW_SCHEMA = "kn.image_loader_window.v1"
LOADER_REPLAY_SCHEMA = "kn.image_loader_window_replay.v1"
LOADER_SCHEMAS = (LOADER_WINDOW_SCHEMA, LOADER_REPLAY_SCHEMA, "kn.image_observation_pair.v1", "kn.image_observation_pair.v2")
LOADER_WINDOW_FIELDS = (frozenset(("capture_start_qpc", "capture_end_qpc")), frozenset(("read_windows", "matching_markers")),
                        frozenset(("strictly_inside_reads", "image")), frozenset(("recorded_loader_interval",)),
                        frozenset(("loader_marker_status", "loader_marker_submitted")),
                        frozenset(("read", "address", "start_qpc", "end_qpc")), frozenset(("previous_image", "next_image")),
                        frozenset(("collector_generation", "target_generation")),
                        frozenset(("read_window_in_attested_etl",)), frozenset(("expected_etl_sha256", "expected_recipe_sha256")),
                        frozenset(("claim_publication_sha256", "replayed_page_sha256")),
                        frozenset(("supporting_reads", "observed_bytes_sha256")), frozenset(("read_start_qpc", "read_end_qpc")),
                        frozenset(("earlier_read_end_qpc", "later_read_start_qpc")), frozenset(("observed_bytes_equal", "differing_byte_count")),
                        frozenset(("original_query_pointer", "overlap_bytes")), frozenset(("continuous_committed_image_contradicted",)),
                        frozenset(("continuous_reservation_contradicted",)), frozenset(("whole_range_free_in_one_query",)),
                        frozenset(("mapping_queries", "capture_end_qpc")), frozenset(("query_address", "region_bytes")))
TRACE_QUERY_SCHEMAS = (*LOADER_SCHEMAS, *ACTIVITY_WAITS_SCHEMAS, "kn.etl_switches.v5", "kn.etl_switches.v4", DISK_IO_SCHEMA, *FAULT_QUERY_SCHEMAS, "kn.execution_trace_query.v2", "kn.v8_profile_query.v1", "kn.etl_page_replay.v1", "kn.etl_page_replay.v2", "kn.etl_capture_statement.v1", "kn.etl_clr_windows.v1", "kn.etl_clr_windows.v2", *ETL_ROTATION_SCHEMAS, *HANDOFF_SCHEMAS)
CLR_CODE_FIELDS = ("window_code_observations", "recorded_code_reads", "code_compared_reused_starts",
                   "code_changed_reused_starts", "bracketed_reuse_pairs", "window_code_read_record",
                   "window_code_sha256", "code_extent_bytes", "window_hashes_equal", "window_mappings_equal",
                   "same_code_extent", "reuse_hashes_equal", "reuse_mappings_equal", "samples_between_reads")
CLR_WINDOW_TAGS = ("window ", "window\t", "KnArithmetic_", "415731", "415732", "414331")
CLR_WINDOW_DATA = re.compile(r"(?im)(?:\bwindow[ \t]+[1-6](?:[ \t]+[0-9]{1,20}){7}\b|"
                             r"\bKnArithmetic_[0-9a-f]{32}_[1-6]\b|4b(?:41573[12]|414331)[0-9a-f]{136})")
V8_RAW_RECORD = re.compile(r"(?m)^(?:v8-version,\d+,\d+,\d+,\d+,[^\r\n]*\r?\nv8-platform,|"
                           r"tick,0x[0-9a-fA-F]+,\d+,[01],0x|code-creation,[A-Za-z]+,-?\d+,\d+,0x|"
                           r"code-(?:move|delete|source-info|disassemble),0x[0-9a-fA-F]+(?:,|$))")
# Detect a complete protected header or payload even after a JWS is renamed or cut.
CAPTURE_JWS_OBJECT = re.compile(r"(?<![A-Za-z0-9_-])(e[wy][A-Za-z0-9_-]{18,32768})(?![A-Za-z0-9_-])")
CAPTURE_JWS_SCHEMAS = ("kn.etl_capture_statement.v1", "kn.etl_rotation_inventory.v1",
                       "kn.etl_canary_supervision.v1", "kn.etl_canary_supervision.v2",
                       "kn.capture_clock_witness.v1", "kn.intel_pt_statement.v1", "kn.intel_pt_series_statement.v1")
CAPTURE_JWS_TYPES = tuple(schema + "+jws" for schema in CAPTURE_JWS_SCHEMAS)


def capture_jws_offset(text: str) -> int | None:
    for match in CAPTURE_JWS_OBJECT.finditer(text):
        part = match.group(1)
        try:
            fields = json.loads(base64.b64decode(part + "=" * (-len(part) % 4), altchars=b"-_", validate=True).decode("utf-8"))
        except (binascii.Error, ValueError, UnicodeError, RecursionError):
            continue
        if isinstance(fields, dict) and (fields.get("typ") in CAPTURE_JWS_TYPES or
                                         fields.get("schema") in CAPTURE_JWS_SCHEMAS):
            return match.start()
    return None


PENDING_TRACE_FIELDS = ("trace_duplicate_events", "trace_earlier_only_events", "trace_file_index",
                        "trace_file_observation", "trace_file_upper_status", "trace_files",
                        "trace_layer_stages", "trace_missing_events", "trace_observations", "trace_origins",
                        "trace_pending_file", "trace_pending_layers", "trace_pending_outcomes",
                        "trace_pending_to_outcome", "trace_retirement_sequence", "trace_upper_outcome_sequence",
                        "trace_caller_admission_sequence", "trace_caller_bindings", "trace_caller_cancel",
                        "trace_caller_child", "trace_caller_clock", "trace_caller_lower",
                        "trace_caller_pages", "trace_caller_pending_sequence", "trace_caller_record",
                        "trace_caller_record_sha256", "trace_caller_replies", "trace_caller_reply_index",
                        "trace_caller_slot", "trace_caller_tid", "trace_caller_upper",
                        "trace_api_overlap_ticks", "trace_api_phase_ticks", "trace_api_span",
                        "trace_control_clock", "trace_control_hz", "trace_disposition_sequence",
                        "trace_disposition_vs_resume", "trace_event_probe", "trace_event_state",
                        "trace_latency", "trace_overlap_ticks", "trace_page_qpc",
                        "trace_pending_pair", "trace_pending_phase_ticks", "trace_pending_span",
                        "trace_probe_error", "trace_probe_inside_pending", "trace_probe_qpc",
                        "trace_probe_state", "trace_read_api", "trace_read_clock_issue",
                        "trace_read_timing", "trace_reset_error", "trace_result_qpc",
                        "trace_resume_qpc", "trace_send_qpc", "trace_submit_error",
                        "trace_submit_qpc", "trace_timed_reads", "trace_union_ticks",
                        "trace_worker_hz", "trace_worker_tid",
                        "trace_alternatives", "trace_assessment", "trace_cancel_comparisons",
                        "trace_cancel_qpc_bounds", "trace_cancel_sequences", "trace_condition",
                        "trace_counterevidence", "trace_hypothesis", "trace_limit",
                        "trace_next_observation", "trace_read_diagnosis", "trace_read_explanations",
                        "trace_schedule_issue", "trace_source", "trace_support",
                        "trace_unobserved", "trace_vs_cancel_return", "trace_vs_cancel_start",
                        "trace_in_shared_hold", "trace_io_flags", "trace_native_sample",
                        "trace_observed_state", "trace_process_created", "trace_qualified_controls",
                        "trace_qualified_holds", "trace_sample_api", "trace_sample_index",
                        "trace_sample_links", "trace_sample_phase", "trace_sample_qpc",
                        "trace_sample_relation", "trace_shared_hold_samples", "trace_wait_capture",
                        "trace_wait_clock_issue", "trace_wait_evidence", "trace_wait_reason",
                        "trace_worker_bindings", "trace_worker_handle", "trace_worker_plan",
                        "trace_worker_samples",
                        "trace_launch_callers", "trace_launch_child", "trace_launch_close_qpc",
                        "trace_launch_created", "trace_launch_id", "trace_launch_ready_qpc",
                        "trace_launch_sha256", "pending_read_comparison", "matched_read_episodes",
                        "measured_read_pairs", "shared_held_waiting_ticks", "held_api_qpc",
                        "held_waiting_ticks", "held_ready_ticks", "scheduler_records",
                        "read_resumption", "trace_accounted_ticks", "trace_api_end_qpc",
                        "trace_components", "trace_dispatch_minus_event_ticks", "trace_last_status_layer",
                        "trace_later_slot", "trace_layer_marks", "trace_lead_ticks",
                        "trace_post_status", "trace_ready_minus_event_ticks", "trace_remaining_intervals",
                        "trace_return_contributions", "trace_return_gap_ticks", "trace_return_paths",
                        "trace_return_splits", "trace_state_partition", "trace_status_to_return_ticks",
                        "trace_strictly_largest", "trace_observed_status_shift_ticks", "trace_post_status_shift_ticks",
                        "trace_cancel_polled", "trace_decision_flags", "trace_decision_guards",
                        "trace_decision_wake", "trace_lower_wait", "trace_pending_to_wait_ticks",
                        "trace_pre_wait_ticks", "trace_wait_entry_vs_resume", "trace_wait_result",
                        "trace_wait_return_vs_resume", "trace_wait_sample_qpc", "trace_wait_sequences",
                        "trace_wait_span", "trace_wait_status", "trace_wait_to_decision_ticks",
                        "trace_wire_version", "trace_queue", "trace_queue_state", "trace_enqueue_sequence",
                        "trace_dequeue_sequence", "trace_queue_span", "trace_queue_residence_ticks",
                        "trace_dequeue_to_wait_ticks", "trace_choice_to_dequeue_qpc",
                        "trace_first_signal", "trace_signal_sequences", "trace_signal_source",
                        "trace_signal_span", "trace_signal_sample_qpc", "trace_signal_vs_wait",
                        "trace_dequeue_vs_signal", "trace_return_minus_signal_ticks", "trace_wake_escalated",
                        "trace_signal_edge", "trace_signal_node", "trace_signal_timing", "trace_signal_vs_episode",
                        "trace_ready_minus_signal_ticks", "trace_dispatch_minus_signal_ticks",
                        "trace_signal_calls", "trace_signal_comparisons",
                        "trace_event_basic", "trace_event_bytes", "trace_event_change_qpc", "trace_event_cut",
                        "trace_event_cut_qpc", "trace_event_evidence", "trace_event_key", "trace_event_matches",
                        "trace_event_qpc", "trace_event_reset", "trace_event_return", "trace_event_round",
                        "trace_event_samples", "trace_event_states", "trace_event_status", "trace_completion_event",
                        "trace_event_edge", "trace_event_node", "trace_event_changes", "trace_event_comparisons",
                        "pending_read_events",
                        "pipe_read_comparison", "trace_pipe_ack", "trace_pipe_ack_qpc",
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
                        "trace_page_audit_hex", "trace_page_peer_epoch", "trace_page_audit",
                        "trace_page_audit_verified", "trace_page_entries", "trace_page_header_sha256",
                        "trace_page_recorded", "trace_page_dropped", "trace_page_replies_matched",
                        "trace_page_rejections_matched",
                        "trace_cost_id", "trace_cost_prefix_sha256", "trace_cost_qpc", "trace_cost_job",
                        "trace_cost_pairs", "trace_cost_sha256", "trace_cost_loss",
                        "trace_pipe_cost_pairs", "trace_pipe_cost_qpc", "trace_pipe_cost_sha256",
                        "trace_pipe_job", "trace_pipe_plan_sha256", "trace_pipe_study_id",
                        "trace_pipe_study_sha256", "trace_pipe_trials",
                        "pending_read_stacks", "trace_stack_batch", "trace_stack_frames",
                        "trace_read_stack_queries", "trace_read_stacks",
                        "pending_read_graphs", "trace_chain_edges", "trace_chain_qpc",
                        "trace_chain_waiting_ticks", "trace_condition_edge", "trace_fifo_pairs",
                        "trace_fifo_qpc", "trace_fifo_wait_qpc", "trace_issuer",
                        "trace_queue_comparisons", "trace_queue_end_bounds", "trace_queue_joint_ticks",
                        "trace_queue_majority", "trace_queue_off_cpu_ticks", "trace_queue_path", "trace_queue_ready_ticks",
                        "trace_queue_ticks", "trace_queue_waiting_ticks", "trace_queued_edge",
                        "trace_result_overlap_qpc", "trace_sample", "trace_service_edge")
PENDING_TRACE_SCHEMAS = ("kn.pending_io_trace.v1", "kn.pending_io_trace.v2",
                         "kn.pending_io_trace.v3", "kn.pending_io_trace.v4", "kn.pending_io_trace.v5",
                         "kn.pending_io_trace.v6", "kn.pending_io_trace.v7", "kn.pending_io_trace.v8",
                         "kn.pending_io_callers.v1", "kn.pending_io_callers.v2",
                         "kn.pending_io_callers.v3", "kn.pending_io_launch.v1",
                         "kn.scheduler_wait_overlap.v19", "kn.scheduler_wait_receipt.v19",
                         "kn.scheduler_wait_overlap.v20", "kn.scheduler_wait_receipt.v20",
                         "kn.scheduler_wait_overlap.v21", "kn.scheduler_wait_receipt.v21",
                         "kn.pending_io_graph.v1", "kn.pending_io_graph_check.v1",
                         "kn.pending_io_graph.v2", "kn.pending_io_graph_check.v2",
                         "kn.pending_io_trace.v9", "kn.pending_io_graph.v3", "kn.pending_io_graph_check.v3",
                         "kn.scheduler_wait_overlap.v22", "kn.scheduler_wait_receipt.v22",
                         "kn.scheduler_wait_overlap.v23", "kn.scheduler_wait_receipt.v23",
                         "kn.pending_io_callers.v4", "kn.pending_io_trace.v10", "kn.pending_io_graph.v4",
                         "kn.pending_io_graph_check.v4", "kn.scheduler_wait_overlap.v24", "kn.scheduler_wait_receipt.v24",
                         "kn.pipe_read_control.v1", "kn.pipe_read_report.v1", "kn.pipe_read_receipt.v1",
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
                         "kn.pending_read_run.v2", "kn.pending_read_control.v2",
                         "kn.pending_read_cost_plan.v2", "kn.pending_read_cost_order.v2",
                         "kn.pending_read_cost_report.v2", "kn.pending_read_cost_receipt.v2",
                         "kn.scheduler_wait_overlap.v33", "kn.scheduler_wait_receipt.v33",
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
PT_SCHEMAS = ("kn.intel_pt_segment.v1", "kn.intel_pt_flow.v1", "kn.intel_pt_replay.v1",
              "kn.intel_pt_statement.v1", "kn.intel_pt_flow.v2", "kn.intel_pt_replay.v2",
              "kn.intel_pt_segment.v2", "kn.intel_pt_flow.v3", "kn.intel_pt_replay.v3",
              "kn.intel_pt_series.v1", "kn.intel_pt_series_flow.v1", "kn.intel_pt_series_replay.v1",
              "kn.intel_pt_series_statement.v1", "kn.intel_pt_series_flow.v2", "kn.intel_pt_series_replay.v2")
PT_FIELDS = ("pt_stream_sha256", "pt_decoder_sha256", "pt_cpu", "pt_vm_mode", "pt_stream_bytes",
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
PENDING_TRACE_MARKERS = (*PENDING_TRACE_SCHEMAS, *PT_SCHEMAS, *(f'"{key}"' for key in PT_FIELDS),
                         *(f'"{key}"' for key in PENDING_TRACE_FIELDS))
PENDING_TRACE_RECORD = re.compile(r'"schema"\s*:\s*"(?:' + '|'.join(map(re.escape, (*PENDING_TRACE_SCHEMAS, *PT_SCHEMAS))) + r')"'
                                  r'|"(?:' + '|'.join((*PENDING_TRACE_FIELDS, *PT_FIELDS)) + r')"\s*:')
IO_LIFETIME_SCHEMAS = ("kn.io_lifetime.v1", "kn.io_lifetime_assessment.v1", "kn.io_lifetime_timing.v1",
                       "kn.io_lifetime_investigation.v1", "kn.io_lifetime_claim_proposal.v1",
                       "kn.pool_lifetime_rows.v1", "kn.pool_lifetime_study.v1", "kn.pool_lifetime_receipt.v1", "kn.pool_lifetime_oracle.v1",
                       "kn.pool_lifetime_diagnosis.v1", "kn.pool_lifetime_diagnosis_rows.v1",
                       "kn.pool_lifetime_diagnosis_receipt.v1", "kn.pool_lifetime_diagnosis_oracle.v1",
                       "kn.pool_lifetime_age.v1", "kn.pool_lifetime_age_rows.v1",
                       "kn.pool_lifetime_age_receipt.v1", "kn.pool_lifetime_age_oracle.v1",
                       "kn.io_change_wait_any.v1", "kn.io_change_wait_all.v1", "kn.io_change_wait_assessment.v1", "kn.io_change_wait_timing.v1",
                       "kn.io_change_thread_any_capture.v1", "kn.io_change_thread_all_capture.v1", "kn.io_change_thread_study.v1",
                       "kn.io_change_thread_capture_receipt.v1", "kn.io_change_thread_receipt.v1", "kn.io_rename_actor.v1",
                       "kn.io_rename_capture.v1", "kn.io_rename_comparison.v1", "kn.io_rename_receipt.v1",
                       "kn.etl_directory_threads.v1", "kn.io_rename_trace_owner.v1", "kn.io_rename_trace_started.v1",
                       "kn.io_rename_trace_cleanup.v1", "kn.io_rename_trace_receipt.v1", "kn.io_rename_trace_session.v1",
                       "kn.io_rename_trace_comparison.v1", "kn.io_rename_trace_replay.v1",
                       "kn.io_rename_trace_ready_stack_session.v1", "kn.io_rename_trace_ready_stack_comparison.v1",
                       "kn.io_rename_trace_stack_functions.v1", "kn.io_rename_trace_driver_session.v1",
                       "kn.io_rename_trace_driver_session.v2", "kn.io_rename_trace_driver_comparison.v1", "kn.etl_directory_driver.v1",
                       "kn.io_rename_trace_driver_terminals.v1", "kn.etl_directory_driver_terminals.v1",
                       "kn.io_rename_trace_directory_results_session.v1", "kn.io_rename_trace_directory_results.v1",
                       "kn.io_rename_trace_held_objects_session.v1", "kn.io_rename_trace_held_objects.v1",
                       "kn.io_rename_trace_held_ready_session.v1", "kn.io_rename_trace_held_ready.v1", "kn.io_rename_trace_held_ready_functions.v1",
                       "kn.io_rename_trace_held_wait_latency.v1", "kn.io_rename_trace_wait_comparison.v1", "kn.io_rename_trace_wait_comparison_receipt.v1",
                       "kn.io_rename_trace_issuer_build_comparison.v1", "kn.io_rename_trace_issuer_build_comparison_receipt.v1",
                       *("kn.io_rename_trace_campaign_" + kind + ".v1" for kind in
                         ("plan", "plan_receipt", "admission", "outcome", "pair_receipt", "snapshot", "snapshot_receipt", "comparison", "comparison_receipt")),
                       "kn.io_rename_trace_rename_delay_session.v1", "kn.io_rename_trace_rename_delay_ready_session.v1",
                       "kn.io_rename_trace_rename_delay.v1", "kn.io_rename_trace_rename_delay_comparison.v1", "kn.io_rename_trace_rename_delay_comparison_receipt.v1",
                       "kn.io_live_wait_inputs.v1", "kn.io_held_wait_objects.v1", "kn.io_directory_object_comparison.v1",
                       "kn.io_basic_object_rename_capture.v1", "kn.io_extended_object_rename_capture.v1",
                       "kn.io_basic_result_wait_any.v1", "kn.io_extended_result_wait_any.v1",
                       "kn.io_basic_result_thread_capture.v1", "kn.io_extended_result_thread_capture.v1",
                       "kn.io_basic_result_rename_capture.v1", "kn.io_extended_result_rename_capture.v1",
                       "kn.io_timed_change_wait_any.v1", "kn.io_timed_change_thread_any_capture.v1", "kn.io_timed_rename_capture.v1",
                       "kn.io_basic_change_wait_any.v1", "kn.io_basic_change_wait_all.v1", "kn.io_basic_change_wait_timing.v1",
                       "kn.io_basic_change_wait_assessment.v1", "kn.io_basic_change_thread_any_capture.v1", "kn.io_basic_change_thread_all_capture.v1",
                       "kn.io_basic_change_thread_study.v1", "kn.io_basic_change_thread_capture_receipt.v1", "kn.io_basic_change_thread_receipt.v1",
                       "kn.io_basic_rename_capture.v1", "kn.io_basic_rename_comparison.v1", "kn.io_basic_rename_trace_comparison.v1",
                       "kn.io_event_wait_any.v1", "kn.io_event_wait_all.v1", "kn.io_event_wait_timing.v1", "kn.io_event_wait_assessment.v1",
                       "kn.io_event_thread_any_capture.v1", "kn.io_event_thread_all_capture.v1", "kn.io_event_thread_study.v1",
                       "kn.io_event_thread_capture_receipt.v1", "kn.io_event_thread_receipt.v1",
                       "kn.io_lifetime_port.v1", "kn.io_lifetime_port_assessment.v1",
                       "kn.io_wait_graph.v1", "kn.io_wait_graph_check.v1",
                       "kn.io_lifetime_wait_all.v1", "kn.io_lifetime_wait_all_assessment.v1", "kn.io_lifetime_wait_all_timing.v1",
                       "kn.io_thread_wait_all_capture.v1", "kn.io_thread_wait_all_study.v1",
                       "kn.io_thread_port_capture.v1", "kn.io_thread_port_study.v1", "kn.io_thread_port_witness.v1",
                       "kn.io_thread_port_capture_receipt.v1", "kn.io_thread_port_receipt.v1",
                       "kn.io_thread_wait_capture.v1", "kn.io_thread_wait_capture_receipt.v1", "kn.io_thread_waits.v1", "kn.io_thread_waits_receipt.v1",
                       "kn.io_thread_wait_witness.v1")
POOL_AGE_FIELDS = ("pool_age_ms", "age_by_birth_round", "age_exposure_byte_ns", "age_censored",
                   "freed_by_age", "freed_after_age", "unfreed_at_age", "pool_age_comparison",
                   "survivors_at_age", "exposure_lower_byte_ns", "exposure_upper_byte_ns",
                   "age_support", "age_counterevidence", "age_unknown", "age_oracle")
IO_TIMING_MARKERS = (*IO_LIFETIME_SCHEMAS, '"tick_field"', '"start_tick_ms"', '"signal_window"', '"signal_by_line"',
                     *(f'"{field}"' for field in POOL_AGE_FIELDS), "allocation_live_at_age_in_each_steady_round",
                     '"by_birth_round"',
                     '"request_node_id"', '"member_generations"', '"call_tick_ms"', '"directory_identity"', '"condition_ids"', '"node_id"',
                     'kn.io_lifetime_claim_policy.v1', '"evidence_lines"', '"disputed_wait_lines"', '"packet_correspondence"',
                     '"pool_projection"', '"pool_row_counts"', '"outstanding_at_round_end"', '"no_observed_free_by_birth_round"',
                     '"round_end_qpc"', '"round_end_ns"', '"pool_groups"', '"pool_clock_rows"', '"actor_lifecycle_rows"', '"open_by_birth"',
                     '"releases_by_birth_round"', '"birth_ns"', '"free_ns"', '"matching_rows"', '"byBirth"',
                     '"notification_buffer_hex"', '"rename_reference"', '"rename_info_hex"', '"file_id_info_hex"', '"final_name_utf16le"',
                     '"changed_file_id_info_hex"', '"parent_id_info_hex"', '"file_id_le"', '"parent_file_id_le"', '"normalized_name_sha256"', '"rename_actor_sha256"',
                     '"wait_event_handle"', '"thread_reference"', '"file_reference"',
                     '"open_marker"', '"close_marker"', '"directory_names"', '"kernel_dispatcher_object"', '"completion_and_ready_context"',
                     '"clock_offset_bounds"', '"directory_notifications"', '"scheduler_readers"', '"index_coverage"',
                     '"file_path_sha256"', '"manifest_records"', '"kernel_rename"',
                     '"basic_submissions"', '"submit_begin_qpc"', '"submit_return_qpc"', '"native_outcomes"',
                     '"manifest_directory_packet"', '"kernel_manifest_request"',
                     '"ready_stack_win32"', '"wait_stack_reader"', '"stack_context_matches_rename_caller"', '"ready_minus_completion_qpc"',
                     '"merged_etl_sha256"', '"stack_functions"', '"runtime_begin_rva"', '"merged_rsds"', '"stack_references"',
                     '"stack_function_status"', '"merged_image_ids"', '"merged_image"',
                     '"watched_directories"', '"issuerCalls"',
                     '"driver_records"', '"dispatch_group_record"', '"driver_stack_win32"', '"driver_notifications"',
                     '"driver_event_counts"', '"driver_match_id"', '"common_submission_offset_bounds"', '"dispatch_context"',
                     '"packet_identity_record"',
                     '"terminal_association"', '"terminal_block"', '"terminal_port"', '"dispatch_result_pairs"', '"directory_results"',
                     '"held_wait_objects"', '"held_source_sha256"', '"roster_line_sha256"', '"event_name_hex"', '"alias_probes"',
                     '"event_ready_stack"', '"event_ready_functions"', '"event_ready_stack_observed"', '"ke_set_event_frames"',
                     '"wait_latency"', '"latency_adapter"', '"wait_latency_status"', '"sdk_query"', '"native_wait_qpc"', '"outside_selected_span_ticks"',
                     '"blocked_before_rename_ticks"', '"rename_to_ready_ticks"', '"ready_queue_ticks"', '"wait_call_ticks"',
                     '"outside_selected_span_tick_bounds"',
                     '"pair_status_counts"', '"condition_groups"', '"sdk_requested_keys"', '"replay_report_sha256"', '"compared_pairs"', '"watched_volumes"',
                     '"rename_delay"', '"rename_delay_pair_ms"', '"rename_delay_status"', '"before_marker"', '"call_qpc"', '"issuer_build_sha256"',
                     '"arm_state_counts"', '"previous_end_sha256"', '"registered_condition"', '"registered_conditions"', '"source_present"',
                     '"rename_delay_call_ticks"', '"delay_marker_span_ticks"', '"blocked_outside_delay_ticks"',
                     '"readying_actor"', '"signal_event_argument"', '"ready_minus_entry_qpc"', '"ready_inside_rename_for_all_marker_offsets"',
                     '"ready_minus_return_qpc"', '"driver_completion_entry"', '"driver_completion_return"', '"kernel_frames_named"',
                     '"named_frames"', '"frame_index"',
                     '"retained"', '"basic_hex"', '"clear_sample_qpc"', '"after_issuer_exit"', '"witness"',
                     '"matching_file_ends"', '"file_end_counts"', '"driver_terminal_status"', '"driver_terminals"', '"bounded_information"', '"fileEnds"',
                     '"created_event"', '"operation_event"', '"checked_event"', '"witness_handle"', '"wait_input"', '"same_as_wait_inputs"',
                     '"comparison_win32"', '"event_witness"', '"interior_clear_probe"', '"sole_signaled_at_return"', '"waiting_with_in_call_signals"', '"wait_return_qpc"',
                     '"first_clear"', '"event_qpc_frequency"', '"wait_result"',
                     '"wait_call_ms"', '"possible_latest_generations"', '"bounded_signals"', '"state_reason_le"', '"client_thread_id"',
                     '"plan_line_sha256"', '"native_calls"', '"waiting_samples"', '"sample_slot"', '"waiting_inside_call_samples"',
                     '"pending_probe_line"', '"owner_pid"', '"ntstatus"', '"information_class"', '"completion_key"',
                     '"port_open_line"', '"port_handle"', '"returned_port"', '"directory_handle"', '"overlapped"', '"disputed_dequeue_lines"', '"joined_packets"',
                     '"pending_flag_le"', '"nt_pending_before"', '"pending_before"', '"dequeue_line"', '"before_io_flag"',
                     '"pending_flag_pair"', '"paired_flag_samples"', '"waiting_then_returned_generation"', '"dequeues_with_flag_pair"',
                     '"line_sha256"', '"causing_request_generation"',
                     '"wait_all"', '"qualified_signaled_generations"', '"possible_unsignaled_generations"', '"post_wait_probe_line"', '"event_result"')
INVENTORY_WORK_SCHEMAS = ("kn.evidence_inventory_work.v1", "kn.evidence_inventory_window.v1", "kn.evidence_inventory_verification.v1",
                          "kn.evidence_inventory_build.v1", "kn.evidence_inventory_build_resume.v1", "kn.evidence_inventory_closure.v1")
# A saved gap report may be clipped in the middle of a row, without an opening brace.
STORE_GAP_FIELDS = ("gap_totals", "gap_rows_sha256", "gap_offset", "gap_rows_remaining", "next_gap_cursor", "gap_rows",
                    "publication_row", "catalog_family", "unreadable_catalogs", "uncaptured_references",
                    "input_gap", "declared_input", "local_input_row", "gap_peers", "peer_input_state", "peer_retention",
                    "peer_has_input_gap", "with_peer_match", "without_peer_match", "only_policy_matches", "matched_peer_paths",
                    "matched_peer_named_bytes", "policy_peer_paths", "policy_peer_named_bytes", "required_schema")
STORE_CHAIN_FIELDS = ("input_chain_rows", "input_chain_totals", "input_chain_rows_sha256", "next_input_chain_cursor",
                      "input_chain_offset", "input_chain_rows_remaining", "chain_links", "local_input_links",
                      "declaring_files", "input_chain_local", "input_chain_via_peers", "input_chain_blocked",
                      "chain_peer_choices", "chain_peer_paths", "chain_peer_named_bytes", "chain_max_depth",
                      "chain_max_peer_hops", "chain_gap_row", "input_chain_state", "chain_candidates", "chain_choice",
                      "chain_input_count", "input_chain_hops", "input_chain_depth", "publication_chain_hops",
                      "publication_chain_depth")
STORE_PATH_FIELDS = ("store_path_rows", "store_path_totals", "store_path_rows_sha256", "next_store_path_cursor",
                     "store_path_offset", "store_path_rows_remaining", "store_relative_path", "path_requirement_state",
                     "path_input_count", "path_pin_count", "path_variant_count", "path_provider_count",
                     "unsupported_path_inputs", "path_file_matches", "matched_path_requirements", "covers_path_requirements",
                     "path_conflicts", "path_conflict_field", "first_requirement", "other_requirement", "requirement_origin",
                     "requirement_value", "store_path_count", "path_declarations", "path_journal_pins", "covered_input_paths",
                     "conflicting_input_paths", "unmet_input_paths", "variant_file_paths", "input_paths_covered")
STORE_RECOVERY_FIELDS = ("recovered_collection_id", "recovered_from_stores", "recovered_index_entries",
                         "recovered_catalog_sha256", "recovered_artifacts_sha256", "recovered_counts",
                         "recovered_replay_path", "recovered_file_sha256", "recovered_replay_schema",
                         "recovered_replay_sha256", "recovered_journal_member", "recovery_input_status",
                         "recovered_journals", "recovered_replays", "recovery_copy_bytes", "recovered_local_links",
                         "recovered_recipe_sha256", "recovered_reference_sha256", "recovered_publication_sha256",
                         "recovered_assessment_sha256", "recovered_capture_collections", "recovered_reference_collections",
                         "recovered_claim_status", "recovered_sweep_complete", "recovered_named_bytes",
                         "recovered_claim_file_sha256", "recovered_claim_replay_sha256",
                         "recovered_capture_status", "recovered_source_status", "recovered_source_open_status",
                         "recovered_original_claim_matched", "recovered_source_collections",
                         "recovered_source_ledger_sha256", "recovered_source_coverage", "recovered_source_paths",
                         "recovered_source_selected", "recovered_source_unselected", "recovered_source_distinct",
                         "recovered_source_outcomes", "recovered_distinct_outcomes",
                         "recovered_source_unattributed", "recovered_archived_attempts",
                         "recovered_archived_claims",
                         "installed_snapshot_sha256", "installed_files", "installed_efs", "installed_index_entries",
                         "install_checkpoint_sha256", "install_checkpoint_recovered", "install_stage_id", "install_target_sha256",
                         "install_stage_policy_sha256", "install_record_policy_sha256",
                         "prepared_snapshot_sha256", "prepared_replay_paths", "copy_record_name_sha256",
                         "copy_efs_required", "copy_sources_sha256", "copy_survey_sha256", "copy_plan_sha256",
                         "copy_written_bytes", "copy_reused_bytes", "copy_completed_files", "copy_reused_files",
                         "copy_phase", "copy_total_files", "copy_total_bytes", "copy_partial_files",
                         "copy_partial_bytes", "copy_index_entries", "copy_total_index_entries",
                         "copy_retention_sha256", "source_retention", "recovered_retention", "retention_roots",
                         "retention_classes", "retention_failure_ledgers", "retention_priority",
                         "retention_paths", "retention_named_bytes", "closure_last_write_filetime",
                         "recovery_max_routine_bytes", "recovery_budget_stores", "recovery_store_retention_sha256",
                         "recovery_routine_bytes", "recovery_pool_routine_bytes", "recovery_budget_verified",
                         "prepared_irp_coverage", "recovered_irp_capture_sha256",
                         "recovered_irp_recorded_sha256", "recovered_irp_current_sha256",
                         "recovered_irp_reference_bytes", "recovered_irp_enumeration_complete",
                         "recovered_irp_scan_cancelled", "recovered_irp_readset_complete",
                         "recovered_irp_unstable", "recovered_irp_inspected", "recovered_irp_unknown_outcomes",
                         "recovered_irp_claims_emitted", "recovered_irp_claims_omitted",
                         "recovered_irp_qualified", "recovered_irp_unqualified", "recovered_irp_incomplete",
                         "recovered_irp_incomplete_reads", "recovered_irp_cancelled_scans",
                         "recovered_irp_qualified_requests", "recovered_irp_coverage", "recovered_irp_mode",
                         "recovered_irp_paths", "recovered_irp_selected", "recovered_irp_unselected",
                         "recovered_irp_distinct", "recovered_irp_distinct_files", "recovered_irp_unattributed",
                         "recovered_irp_recorded", "recovered_irp_references", "recovered_irp_path_totals",
                         "recovered_irp_capture_totals")
CASE_PACK_FIELDS = ("case_pack_reader_sha256", "case_pack_efs", "case_pack_sources", "case_pack_state",
                    "case_pack_sha256", "case_pack_reused_bytes", "case_pack_objects", "case_pack_object_bytes",
                    "case_pack_members", "case_pack_named_bytes", "case_pack_verified_snapshot_sha256",
                    "case_pack_verified_policy_sha256", "case_merged_closure", "case_source_snapshot_sha256",
                    "case_source_policy_sha256", "case_inventory_policy_sha256", "case_source_closure", "case_source_bytes",
                    "case_pack_images", "case_image_collection_id", "case_image_schema", "case_image_file_sha256",
                    "case_image_file_bytes", "case_image_recipe_sha256", "case_image_reference_sha256",
                    "case_image_reference_bytes", "case_image_policy_sha256", "case_image_claim_status",
                    "case_restore_stage_id", "case_restore_stage_policy_sha256", "case_restore_archive_policy_sha256",
                    "case_restore_record_policy_sha256", "case_restore_path_sha256", "case_restore_target_sha256",
                    "case_restore_efs", "case_restore_plan_sha256", "case_restore_total_bytes", "case_restore_written_bytes",
                    "case_restore_reused_bytes", "case_restore_completed_files", "case_restore_reused_files",
                    "case_restore_phase", "case_restore_total_files", "case_restore_complete_journals",
                    "case_restore_total_journals",
                    "case_image_replay_sha256", "case_pack_image_catalog_sha256", "case_pack_image_artifacts_sha256",
                    "case_acquisition_sha256", "case_acquisition_bytes", "case_acquisition_status",
                    "case_acquisition_initialization", "case_acquisition_open_status", "case_acquisition_policy_sha256",
                    "case_acquisition_replay_sha256", "case_acquisition_claim", "case_acquisition_count",
                    "case_acquisition_distinct", "case_acquisition_claims", "case_acquisition_outcomes",
                    "case_acquisition_distinct_outcomes",
                    "case_retention", "case_retention_sha256", "case_retention_verified", "case_max_routine_bytes",
                    "case_retention_roots", "case_routine_paths", "case_exclusive_routine_bytes", "case_retained_collection_id",
                    "case_active_copies", "case_legacy_cases", "case_legacy_ledgers", "case_retention_paths",
                    "case_retention_named_bytes", "case_routine_bytes",
                    "case_store_retention_sha256", "case_budget_stores", "case_pool_routine_bytes",
                    "case_pack_inputs", "case_input_sha256", "case_input_file_bytes", "case_input_policy_sha256",
                    "case_input_efs", "case_input_status", "case_input_closure", "case_input_source_offset",
                    "case_input_source_count", "case_input_image_offset", "case_input_image_count", "case_input_members",
                    "case_input_named_bytes", "case_input_objects", "case_input_object_bytes", "case_input_exclusive_objects",
                    "case_input_exclusive_bytes", "case_pack_input_file_bytes", "case_pack_shared_bytes",
                    "case_pack_cross_input_duplicate_bytes", "case_pack_within_input_duplicate_bytes",
                    "case_selected_input_number", "case_selected_input_sha256")
STORE_REPORT_FIELDS = (*CASE_PACK_FIELDS, *STORE_GAP_FIELDS, *STORE_CHAIN_FIELDS, *STORE_PATH_FIELDS, *STORE_RECOVERY_FIELDS,
                       "guarded_stores", "gc_peer_inventories", "routine_stores", "pooled_routine_named_byte_target",
                       "routine_named_bytes", "retention_sha256", "pooled_routine_named_bytes_before", "pooled_routine_named_bytes_after")
STORE_REPORT_MARKERS = ("kn.case_inventory_restore_plan.v1", "kn.case_inventory_restore_plan.v2",
                        "kn.case_inventory_restore_plan.v3", "kn.case_restore_retention.v1",
                        "kn.case_restore_retention.v2",
                        "kn.case_inventory_pack.v1", "kn.case_inventory_transfer.v1",
                        "kn.case_inventory_pack.v2", "kn.case_inventory_transfer.v2",
                        "kn.case_inventory_pack.v3", "kn.case_inventory_transfer.v3",
                        "kn.case_inventory_pack.v4", "kn.case_inventory_transfer.v4",
                        *INVENTORY_WORK_SCHEMAS, *(f'"{key}"' for key in STORE_REPORT_FIELDS),
                        "kn.evidence_gc_policy.v3", "kn.gc_preserve_peer_inputs.v1", "kn.evidence_retirement_policy.v3",
                        "kn.evidence_retirement.v3", "kn.retire_pooled_routine_excess.v1",
                        "kn.store_catalog_scan.v1", "kn.store_file_scan.v1", "kn.evidence_gc_result.v1", "kn.evidence_retirement_result.v1",
                        "kn.evidence_retirement_impact.v1", "kn.evidence_store_comparison.v1",
                        "kn.evidence_store_gaps.v1", "kn.evidence_store_chains.v1", "kn.evidence_store_paths.v1",
                        "kn.evidence_store_recovery.v1", "kn.evidence_store_install.v1", "kn.evidence_store_checkpoint.v1",
                        "kn.evidence_store_copy_plan.v1", "kn.evidence_store_checkpoint.v2", "kn.evidence_store_copy_plan.v2",
                        "kn.evidence_store_checkpoint.v3", "kn.evidence_store_copy_plan.v3",
                        "kn.evidence_store_checkpoint.v4", "kn.evidence_store_copy_plan.v4",
                        "knp1.", "knh1.", "kng1.", "knx1.", "kni1.",
                        "kncs1.", "kncr1.", "knfs1.", "knfr1.")
STORE_REPORT_RECORD = re.compile(r'"schema"\s*:\s*"kn\.store_(?:catalog|file)_scan\.v1"'
                                 r'|"schema"\s*:\s*"kn\.case_inventory_(?:(?:pack|transfer)\.v[1234]|restore_plan\.v[123])"(?=\s*(?:[,}]|$))'
                                 r'|"schema"\s*:\s*"kn\.case_restore_retention\.v[12]"(?=\s*(?:[,}]|$))'
                                 r'|"schema"\s*:\s*"kn\.evidence_inventory_(?:work|window|verification|closure|build(?:_resume)?)\.v1"(?=\s*(?:[,}]|$))'
                                 r'|"schema"\s*:\s*"kn\.evidence_(?:gc|retirement)_result\.v1"(?=\s*(?:[,}]|$))'
                                 r'|"schema"\s*:\s*"kn\.evidence_retirement_impact\.v1"(?=\s*(?:[,}]|$))|\bkni1\.[0-9]{1,5}\.[0-9a-f]{32,64}'
                                 r'|"schema"\s*:\s*"kn\.evidence_store_(?:checkpoint|copy_plan)\.v[234]"(?=\s*(?:[,}]|$))'
                                 r'|"schema"\s*:\s*"kn\.evidence_store_(?:comparison|gaps|chains|paths|recovery|install|checkpoint|copy_plan)\.v1"(?=\s*(?:[,}]|$))|\bkn[xghp]1\.[0-9]{1,6}\.[0-9a-f]{32,64}'
                                 r'|"schema"\s*:\s*"kn\.evidence_retirement(?:_policy)?\.v3"|"policy"\s*:\s*"kn\.retire_pooled_routine_excess\.v1"'
                                 r'|"schema"\s*:\s*"kn\.evidence_gc_policy\.v3"|"policy"\s*:\s*"kn\.gc_preserve_peer_inputs\.v1"'
                                 r'|"(?:' + '|'.join(STORE_REPORT_FIELDS) + r')"\s*:'
                                 r'|\bknc[sr]1\.[0-9]{1,5}\.[0-9a-f]{32,64}|\bknf[sr]1\.[0-9]{1,5}\.[0-9]{1,10}\.[0-9a-f]{32,64}',
                                 re.MULTILINE)
IMPACT_FIELDS = ("impact_rows", "impact_totals", "impact_rows_sha256", "retirement_authorized", "impact_rows_remaining",
                 "impact_offset", "next_impact_cursor", "artifact_row", "impact_reason", "declaration_depth", "unknown_referrer_possible",
                 "matched_referrer_rows", "mismatched_referrer_rows")
COMPARISON_FIELDS = ("comparison_sources", "comparison_rows", "comparison_totals", "comparison_rows_sha256",
                     "comparison_offset", "comparison_rows_remaining", "next_comparison_cursor", "directory_sha256",
                     "independent_replicas_established", "cross_store_replay_established", "strongest_active_class",
                     "repeated_within_store_bytes", "repeated_across_stores_bytes", "failure_ledger_paths",
                     "unresolved_hold_paths", "retired_only_paths", "artifact_rows")
STORE_RETENTION_MARKERS = (*(f'"{key}"' for key in IMPACT_FIELDS + COMPARISON_FIELDS), '"internal_referrers"',
                           '"output_id"', '"originals_sha256"', '"reused_entries"', '"raw_witness_prefix"', '"verification_seal"', '"file_namespace_sha256"', '"next_file_cursor"', '"file_receipt"', '"block_sha256"',
                           '"namespace_sha256"', '"next_scan_cursor"', '"scan_receipt"', '"input_matched"', '"uncommitted_approval_referrers"', '"approval_catalog"',
                           '"uncommitted_image_referrers"', '"image_catalog"', '"digest_basis"', '"irp_catalog"', '"irp_referrers"', '"root_committed"',
                           '"retired_original_matched"', '"retirement_sha256"', '"exclusive_nonledger"', '"exclusive_byte_limit"',
                           '"next_artifact_cursor"', '"artifact_page_status"', '"routine_paths"', '"routine_named_byte_target"',
                           '"routine_named_bytes_before"', '"named_bytes"', '"duplicate_case_files"', '"byte_mismatch_collections"')
STORE_RETENTION_FIELDS = tuple(frozenset(fields) for fields in (
    *((key,) for key in IMPACT_FIELDS + COMPARISON_FIELDS), ("shared_owner", "internal_referrers"),
    ("source_id", "output_id", "catalog_sha256"), ("chunk_sha256", "originals_sha256"), ("reused_entries", "verified_entries"),
    ("verified_through", "verification_seal"), ("verified_through", "raw_witness_prefix"), ("raw_witness_prefix", "verification_seal"),
    ("unique_bundles", "duplicate_case_files"), ("observed_canonical_bytes", "byte_mismatch_collections"),
    ("path", "sha256", "input_matched"), ("artifact", "uncommitted_approval_referrers"), ("artifact", "approval_catalog"),
    ("artifact", "uncommitted_image_referrers"), ("artifact", "image_catalog"), ("path", "expected_sha256", "digest_basis"),
    ("artifact", "irp_catalog"), ("artifact", "irp_referrers"), ("path", "expected_bytes", "root_committed"),
    ("retired_collections", "retired_original_matched"), ("retired_collection_id", "retirement_sha256"),
    ("exclusive_nonledger", "shared_nonledger", "failure_ledgers"), ("collection_id", "head_sha256", "exclusive_byte_limit"),
    ("namespace_sha256", "namespace_entries"), ("next_scan_cursor", "scan_receipt"),
    ("file_namespace_sha256", "namespace_entries"), ("next_file_cursor", "file_receipt"), ("file_offset", "block_sha256"),
    ("artifact_row_offset", "next_artifact_cursor"), ("artifact_page_status", "artifact_rows_remaining"),
    ("collection_id", "routine_paths", "exclusive_routine_bytes"), ("routine_named_bytes_before", "routine_named_bytes_after"),
    ("routine_named_byte_target", "exclusive_byte_limit", "catalog_sha256")))
COLLECTION_RETENTION_CLASSES = ("first_observation", "observation_gap", "unclassified", "routine_only", "empty")
OFFLINE_AI_SCHEMAS = ("kn.offline_evidence_review.v1", "kn.offline_evidence_request.v1", "kn.offline_evidence_explanation.v1",
                      "kn.offline_inference.v1", "kn.disclosure_investigation.v1", "kn.disclosure_claim_proposal.v1",
                      "kn.disclosure_investigation_plan.v1", "kn.irp_followup_request.v1", "kn.irp_followup_review.v1",
                      "kn.irp_followup_receipt.v1", "kn.irp_followup_verification.v1",
                      "kn.image_followup_request.v1", "kn.image_followup_review.v1",
                      "kn.image_followup_receipt.v1", "kn.image_followup_verification.v1",
                      "kn.followup_resolution.v1", "kn.followup_claim_proposal.v1",
                      "kn.journal_followup_request.v1", "kn.journal_followup_review.v1",
                      "kn.journal_followup_receipt.v1", "kn.journal_followup_publication.v1",
                      "kn.journal_followup_verification.v1", "kn.journal_followup_resolution.v1",
                      "kn.journal_followup_claim_proposal.v1",
                      "kn.offline_claim_request.v1", "kn.offline_claim_review.v1", "kn.offline_claim_assessment.v1",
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
                      "kn.claim_execution_registration.v2", "kn.claim_execution_offer.v2", "kn.offline_choice_receipt.v1",
                      "kn.claim_execution_registration.v3", "kn.claim_execution_offer.v3", "kn.claim_execution_return.v2",
                      "kn.claim_execution_registration.v4", "kn.claim_execution_offer.v4", "kn.claim_execution_round.v1",
                      "kn.claim_execution_registration.v5",
                      "kn.claim_execution_report.v2", "kn.claim_references_report.v2",
                      "kn.claim_execution_offer.v1", "kn.claim_execution_review.v1", "kn.claim_execution_admission.v1",
                      "kn.claim_execution_return.v1", "kn.claim_execution_result.v1", "kn.claim_execution_deferred.v1",
                      "kn.claim_execution_package.v1", "kn.claim_execution_report.v1",
                      "kn.wait_reference_manifest.v1", "kn.wait_reference_archive.v1", "kn.wait_reference_report.v1",
                      "kn.io_reference_journal.v1", "kn.io_reference_report.v1", "kn.wct_reference_report.v1",
                      "kn.claim_references_archive.v1", "kn.claim_references_report.v1")
DISCLOSURE_MARKERS = ('"recorded_claims"', '"source_semantic_sha256"', '"claims_possible"', "kn.minimized_irp_facts.v1", "kn.redaction_manifest.v2",
                      "kn.irp_capture.v1", "kn.irp_capture.v2", "kn.irp_claim_publication.v1", "kn.irp_claim_report.v1",
                      '"worker_sha256"', '"model_claims_verified"', '"facts_sha256"', '"proposed_verdict"',
                      '"affected_claims"', '"selected_claims"', '"investigation_sha256"', '"raw_replay_sha256"',
                      '"previous_verdict"', '"receipt_sha256"', '"restored_file_sha256"', '"restored_proof_sha256"',
                      '"original_check"', '"agrees_with_update"', '"revision_sha256"', '"all_revisions_verified"',
                      '"retained_sequences"', '"previous_evidence_ids"', '"max_restored_lines"',
                      '"trial_schema"', '"split_sha256"', '"development_plans_sha256"', '"development_originals"',
                      '"reviewer_sha256"', '"review_session"', '"review_receipt_sha256"', '"review_displays_sha256"',
                      '"review_started_ns"', '"review_finished_ns"', '"review_followup"', '"review_choice"',
                      '"review_elapsed_ns"', '"review_prompt_sha256"',
                      '"followup_rubric_sha256"', '"acceptable_followups"', '"followup_nonce"', '"followup_match"',
                      '"followup_attestation"', '"evaluator_sha256"', '"followup_rationale"',
                      '"followup_decided_utc"', '"followup_sealed_utc"', '"followup_draft_base64"', '"followup_draft_sha256"',
                      '"followup_known"', '"followup_agreement"', '"with_correct_verdict"',
                      '"first_checkpoints"', '"observation_packets"', '"review_set_sha256"', '"verified_observation_roles"',
                      '"review_conditions"', '"material_by_role"', '"four_reviewer_times"',
                      '"observed_minus_standard_gap_ns"', '"observed_minus_standard_ns"', '"known_final_pairs"', '"final_abstentions"',
                      '"review_observations"', '"review_observations_sha256"', '"review_measurement"',
                      '"observation_check"', '"observation_value"', '"observation_checks"',
                      '"paired_observations"', '"matched_over_available"', '"matched_and_correct_over_registered"',
                      '"investigation_choice"', '"investigation_note"', '"investigation_note_sha256"',
                      '"investigation_sha256"', '"investigation_state"', '"investigation_outcomes"',
                      '"investigation_elapsed_ns"', '"investigation_setup_ns"', '"investigation_response_ns"',
                      '"review_pair_complete"', '"investigation_final_choice"', '"investigation_combined_ns"', '"paired_combined_times"',
                      '"review_isolation_nonce"', '"review_packet_sha256"', '"review_packets"', '"review_displays"',
                      '"review_ready_ns"', '"review_setup_ns"', '"review_response_ns"',
                      '"paired_setup_times"', '"paired_response_times"',
                      '"review_assignment_sha256"', '"available_advice_rounds"', '"paired_reviews"',
                      '"paired_answers"', '"paired_followup_changes"', '"paired_known_answers"',
                      '"paired_review_times"', '"assisted_minus_unaided_ns"', '"assisted_only_correct"',
                      '"unaided_only_correct"', '"both_correct_with_advice"', '"unaided_ns"',
                      '"assisted_ns"', '"assisted_view"',
                      '"claim_report_sha256"', '"claim_group_reference"', '"claim_independence_groups"',
                      '"claim_sample_families"', '"fully_cpu_verified"', '"fully_verified_known"',
                      '"claim_corpus_sha256"', '"claim_evaluation_layer"', '"development_sample_families"',
                      '"evaluation_sample_families"', '"development_independence_groups"', '"evaluation_independence_groups"',
                      '"arms"', '"records_base64"', '"paired_correct"', '"source_sha256"', '"verified_correct_yield"',
                      '"matches_reference"', '"original_base64"', '"admission_sha256"', '"prompt_delivered"',
                      '"frame_hex"', '"worker_receipts"', '"choice_replayed"', '"replayed_cpu_choices"', '"image_matched"',
                      '"cost_plan"', '"peak_win32"', '"prefix_sha256"', '"by_first_arm"', '"arm2_minus_arm1"',
                      '"boot_sha256"', '"first_arm"', '"accounting"', '"read_operations"', '"window_ns"',
                      '"repeat_order"', '"both_receipts"', '"both_orders"', '"matches_independent_by_round"',
                      '"round_scores"', '"paired_costs"',
                      '"registration_sha256"', '"confirmed_brokers"', '"max_model_calls"', '"prompt_sha256"',
                      '"plan_sha256"', '"head_sha256"', '"owner_reference"', '"checkpoints_base64"',
                      '"adjudicated_claims"', '"paired_owner_correct"', '"paired_terminal_correct"',
                      '"terminal_reference"', '"terminal_outcome"', '"block_information"', '"actor_reference"',
                      '"independent_reference"', '"paired_fully_verified_sources"', '"decisions_sha256"', '"captures_base64"',
                      '"positive_exclusions"', '"frozen_deferral"',
                      '"observation_sha256"', '"fully_verified_sources"', '"matches_independent"', '"independent_scores"',
                      '"actor_transcripts"', '"paired_actor_correct"', '"directions"', '"owner_lines"', *OFFLINE_AI_SCHEMAS)
DISCLOSURE_FIELDS = tuple(frozenset(fields) for fields in (
    ("plan_sha256", "bindings"), ("operation", "request_sha256", "head_sha256", "journal_sha256"),
    ("manifest_base64", "checkpoints_base64"), ("owner_reference", "owner_evidence_id"),
    ("retained_operations", "adjudicated_claims"), ("owner_scores", "paired_owner_correct"),
    ("terminal_reference", "terminal_evidence_id"), ("terminal_scores", "paired_terminal_correct"),
    ("terminal_outcome", "win32_matches"), ("block_status", "block_information"),
    ("actor_reference", "actor_evidence_id"), ("actor_scores", "paired_actor_correct"),
    ("independent_reference", "independent_evidence_id"), ("source_base64", "captures_base64"),
    ("decisions_sha256", "challenge"), ("scope_qualified", "observation_sha256"),
    ("independent_scores", "paired_verified"), ("fully_verified_sources", "confirmed_verified_over_registered"),
    ("matches_independent", "frozen_verdict"), ("paired_fully_verified_sources", "paired_correct"),
    ("positive_exclusions", "adjudicated_claims"), ("frozen_deferral", "frozen_replay"),
    ("actor_transcripts", "journal_sha256"), ("directions", "reciprocal", "repeated"),
    ("wait_lines", "owner_lines"), ("state", "owner_lines"),
    ("file", "original_base64"), ("admission_sha256", "process", "assessment_sha256"),
    ("admission_sha256", "broker_confirmed"), ("prompt_delivered", "process_times", "image_binding"),
    ("broker_pid", "frame_hex"), ("registration_sha256", "worker_receipts"), ("token_ids", "choice_replayed"),
    ("cost_plan", "worker_receipts"), ("prefix_sha256", "position"), ("peak_win32", "peak_job_bytes"),
    ("by_first_arm", "paired"), ("arm2_minus_arm1", "eligible"),
    ("repeat_order", "slots"), ("both_receipts", "same_choice", "changed_choice"),
    ("both_orders", "arm2_minus_arm1"), ("matches_independent_by_round", "claim"),
    ("round_scores", "repeated"), ("paired_costs", "distinct_sources"),
    ("boot_sha256", "windows_build", "pointer_bits"), ("first_arm", "environment"),
    ("arm", "accounting", "measured", "metrics"), ("window_ns", "elapsed_ns", "peak_job_bytes"),
    ("win32", "active", "total", "user_100ns", "kernel_100ns", "read_operations", "write_operations"),
    ("confirmed_workers", "replayed_cpu_choices"), ("sandbox_verified", "image_matched", "created_100ns"),
    ("registration_sha256", "case", "arm"), ("confirmed_brokers", "execution_scope"),
    ("trial_schema",), ("split_sha256",), ("development_plans_sha256",), ("development_originals", "evaluation_originals"),
    ("reviewer_sha256",), ("review_session",), ("review_receipt_sha256",), ("review_displays_sha256",),
    ("review_started_ns",), ("review_finished_ns",), ("review_followup",), ("review_choice",),
    ("review_elapsed_ns",), ("review_prompt_sha256",),
    ("followup_rubric_sha256",), ("acceptable_followups",), ("followup_nonce",), ("followup_match",),
    ("followup_attestation",), ("evaluator_sha256",), ("followup_rationale",),
    ("followup_decided_utc",), ("followup_sealed_utc",), ("followup_draft_base64",), ("followup_draft_sha256",),
    ("followup_known",), ("followup_agreement",), ("with_correct_verdict",),
    ("first_checkpoints",), ("observation_packets",), ("review_set_sha256",), ("verified_observation_roles",),
    ("review_conditions",), ("material_by_role",), ("four_reviewer_times",),
    ("observed_minus_standard_gap_ns",), ("observed_minus_standard_ns",), ("known_final_pairs",), ("final_abstentions",),
    ("review_observations",), ("review_observations_sha256",), ("review_measurement",),
    ("observation_check",), ("observation_value",), ("observation_checks",),
    ("paired_observations",), ("matched_over_available",), ("matched_and_correct_over_registered",),
    ("investigation_choice",), ("investigation_note",), ("investigation_note_sha256",),
    ("investigation_sha256",), ("investigation_state",), ("investigation_outcomes",),
    ("investigation_elapsed_ns",), ("investigation_setup_ns",), ("investigation_response_ns",),
    ("review_pair_complete",), ("investigation_final_choice",), ("investigation_combined_ns",), ("paired_combined_times",),
    ("review_isolation_nonce",), ("review_packet_sha256",), ("review_packets",), ("review_displays",),
    ("review_ready_ns",), ("review_setup_ns",), ("review_response_ns",),
    ("paired_setup_times",), ("paired_response_times",),
    ("review_assignment_sha256",), ("available_advice_rounds",), ("paired_reviews",),
    ("paired_answers",), ("paired_followup_changes",), ("paired_known_answers",),
    ("paired_review_times",), ("assisted_minus_unaided_ns",), ("assisted_only_correct",),
    ("unaided_only_correct",), ("both_correct_with_advice",), ("unaided_ns",),
    ("assisted_ns",), ("assisted_view",),
    ("claim_report_sha256",), ("claim_group_reference",), ("claim_independence_groups",),
    ("claim_sample_families",), ("fully_cpu_verified",), ("fully_verified_known",),
    ("claim_corpus_sha256",), ("claim_evaluation_layer",), ("development_sample_families",), ("evaluation_sample_families",),
    ("development_independence_groups",), ("evaluation_independence_groups",),
    ("arms", "cases"), ("plan_base64", "records_base64"), ("paired_correct", "questions"),
    ("source_sha256", "claim", "reference"), ("verified_correct_yield", "known_answer_accuracy"),
    ("matches_reference", "result_present", "choice"),
    ("recorded_claims", "requests_retained", "qualified_replay"), ("original_capture_sha256", "recorded_claim_sha256", "source_semantic_sha256"),
    ("claims_possible", "claims_emitted", "supported", "not_applicable"),
    ("worker_sha256", "model_sha256", "facts_sha256", "prompt"), ("manifest_sha256", "facts_sha256", "model_claims_verified"),
    ("worker_sha256", "model_sha256", "generated_tokens", "text"),
    ("worker_sha256", "model_sha256", "prompt_sha256", "choice"),
    ("max_model_calls", "prompt_sha256", "choices"),
    ("manifest_sha256", "facts_sha256", "claims"), ("manifest_sha256", "facts_sha256", "hypotheses"),
    ("claim", "proposed_verdict", "result"), ("selected_claims", "inconclusive_claims", "stop_reason"),
    ("affected_claims", "evidence_ids", "requirement"), ("raw_replay_sha256", "publication_replay_sha256"),
    ("investigation_sha256", "publication_file_sha256", "original_capture_sha256"),
    ("original_file_sha256", "restored_file_sha256", "inputs_sha256"),
    ("original_proof_sha256", "restored_proof_sha256"),
    ("max_model_calls", "claim", "evidence", "choices"),
    ("prompt_sha256", "choice", "proposal", "investigation"),
    ("review_sha256", "receipt_sha256", "claims"), ("revision_sha256", "all_revisions_verified"),
    ("receipt_verified", "review_sha256", "receipt_sha256"), ("original_proposal_sha256", "investigation_sha256"),
    ("proposed_verdict", "result", "agrees_with_update"), ("original_check", "previous_verdict"),
    ("retained_sequences", "added_sequences", "preserved_tail_bytes"),
    ("affected_claims", "max_restored_lines", "original_sha256"),
    ("previous_evidence_ids", "restored_evidence_ids", "restored_verdict"),
    ("review_sha256", "receipt_sha256", "replay_status"),
    ("verified", "review_sha256", "receipt_sha256"), ("claim", "previous_verdict", "evidence_ids")))
IO_PORT_VALUE = re.compile(r'(?m)^[ \t]*(?:[,{][ \t]*)?"(?:overlapped|port_handle|directory_handle|returned_port|created_event|operation_event|checked_event|witness_handle|wait_input)"'
                           r'[ \t]*:[ \t]*"[1-9][0-9]{0,19}(?:"|$)')
IO_TIMING_FIELDS = tuple(frozenset(fields) for fields in (
    ("request_node_id", "condition_ids"), ("condition_id", "member_generations", "qualified_generations"),
    ("arguments_match", "call_tick_ms"), ("directory_identity", "observed_outcome"), ("node_id", "kind", "evidence"),
    ("policy", "generation", "receipt_sha256"), ("kind", "generation", "evidence_lines"),
    ("conflicting_generations", "disputed_wait_lines"), ("cancellation_bound", "packet_correspondence"),
    ("pool_projection",), ("pool_row_counts",), ("outstanding_at_round_end",), ("no_observed_free_by_birth_round",),
    ("round_end_qpc",), ("round_end_ns",), ("pool_groups",), ("pool_clock_rows",), ("actor_lifecycle_rows",), ("open_by_birth",),
    ("releases_by_birth_round",), ("birth_ns", "free_ns", "matching_rows"), ("byBirth", "pool_type"),
    *((field,) for field in POOL_AGE_FIELDS),
    ("by_birth_round", "steady"),
    ("notification_buffer_hex",), ("rename_info_hex",), ("file_id_info_hex",), ("final_name_utf16le",),
    ("changed_file_id_info_hex",), ("parent_id_info_hex",), ("file_id_le",), ("parent_file_id_le",), ("normalized_name_sha256",),
    ("wait_event_handle",), ("thread_reference", "file_reference"),
    ("open_marker", "close_marker"), ("directory_names", "actor_tid"), ("completion_and_ready_context",), ("kernel_dispatcher_object",),
    ("clock_offset_bounds",), ("directory_notifications",), ("scheduler_readers",), ("index_coverage", "directory_readers"),
    ("file_path_sha256",), ("manifest_records",), ("kernel_rename",),
    ("basic_submissions",), ("submit_begin_qpc",), ("submit_return_qpc",), ("native_outcomes",),
    ("manifest_directory_packet",), ("kernel_manifest_request",),
    ("ready_stack_win32",), ("wait_stack_reader",), ("stack_context_matches_rename_caller",), ("ready_minus_completion_qpc",),
    ("merged_etl_sha256",), ("stack_functions",), ("runtime_begin_rva",), ("merged_rsds",), ("stack_references",),
    ("stack_function_status",), ("merged_image_ids",), ("original_image", "merged_image"),
    ("watched_directories",), ("issuerCalls",), ("digest", "opening", "match"),
    ("driver_records",), ("dispatch_group_record",), ("driver_stack_win32",), ("driver_notifications",),
    ("driver_event_counts",), ("driver_match_id",), ("common_submission_offset_bounds",), ("dispatch_context",),
    ("packet_identity_record",),
    ("matching_file_ends",), ("file_end_counts",), ("driver_terminal_status",), ("driver_terminals",), ("bounded_information",), ("fileEnds",),
    ("terminal_association",), ("terminal_block",), ("terminal_port",), ("dispatch_result_pairs",), ("directory_results",),
    ("held_wait_objects",), ("held_source_sha256",), ("roster_line_sha256",), ("event_name_hex",), ("alias_probes",),
    ("event_ready_stack",), ("event_ready_functions",), ("event_ready_stack_observed",), ("ke_set_event_frames",),
    ("wait_latency",), ("latency_adapter",), ("wait_latency_status",), ("native_wait_qpc",), ("outside_selected_span_ticks",),
    ("blocked_before_rename_ticks",), ("rename_to_ready_ticks",), ("ready_queue_ticks",), ("wait_call_ticks",), ("outside_selected_span_tick_bounds",),
    ("native_page", "sdk_query", "interval"),
    ("pair_status_counts",), ("condition_groups",), ("sdk_requested_keys",), ("replay_report_sha256",),
    ("planned_pairs", "compared_pairs"), ("sdk_page_sha256", "sdk_rows"), ("watched_volumes", "selected_generation"),
    ("rename_delay",), ("rename_delay_pair_ms",), ("rename_delay_status",), ("requested_ms", "before_marker", "after_marker"),
    ("issuer_build_sha256",),
    ("arm_state_counts",), ("previous_end_sha256",), ("registered_condition",), ("registered_conditions",), ("admitted", "ended", "source_present"),
    ("requested_ms", "call_qpc", "markers"), ("rename_delay_call_ticks",), ("delay_marker_span_ticks",), ("blocked_outside_delay_ticks",),
    ("readying_actor",), ("signal_event_argument",), ("ready_minus_entry_qpc",), ("ready_inside_rename_for_all_marker_offsets",),
    ("ready_minus_return_qpc",), ("driver_completion_entry",), ("driver_completion_return",), ("kernel_frames_named",),
    ("named_frames",), ("frame_index", "image", "name"),
    ("retained", "access"), ("retained", "win32", "qpc"), ("basic_hex", "ntstatus"), ("witness", "original", "same", "win32"),
    ("clear_sample_qpc",), ("after_issuer_exit",),
    ("rename_actor_sha256",), ("rename_reference", "notify_information_class"),
    ("operation_event",), ("created_event",), ("checked_event",), ("witness_handle",), ("wait_input",),
    ("same_as_wait_inputs",), ("comparison_win32",), ("event_witness", "generations"), ("interior_clear_probe", "prior_signal_probe"),
    ("sole_signaled_at_return", "signaled_during_wait"), ("waiting_with_in_call_signals", "waiting_with_last_signal_generation"),
    ("wait_begin_qpc", "wait_return_qpc"), ("first_clear", "last_clear"), ("begin_qpc", "end_qpc", "wait_result", "win32"),
    ("event_qpc_frequency", "requests"),
    ("evidence_line", "tick_field", "tick_ms"), ("evidence_line", "start_tick_ms", "end_tick_ms"),
    ("signal_window", "submission_to_signal_ms"), ("signal_by_line", "clear_or_submission_from_line"),
    ("monitor_line", "through_line", "wait_call_ms"), ("possible_latest_generations", "proven_precedences"),
    ("bounded_signals", "right_censored", "accepted"),
    ("state_reason_le", "client_id_le"), ("thread_state", "client_thread_id"), ("plan_line_sha256", "samples"),
    ("native_calls", "thread_row"), ("thread_id", "thread_created", "owner_pid"), ("buffer_bytes", "returned_bytes", "ntstatus"),
    ("sample_slot", "touching_wait_lines"), ("sample_slot", "phase", "wait"), ("waiting_samples", "wait_line"),
    ("pending_probe_line", "submit_line"), ("waiting_inside_call_samples",), ("pointer_bytes", "information_class", "windows_version"),
    ("start_tick_ms", "managed_thread_state", "managed_wait_reason"),
    ("completion_key", "overlapped"), ("directory_handle", "overlapped"), ("returned_port", "directory_handle"),
    ("port_handle", "start", "ok"), ("port_open_line", "phase_line"), ("disputed_dequeue_lines", "packet_outcome"),
    ("joined_packets", "corroborated_results"),
    ("pending_flag_le",), ("nt_pending_before", "nt_pending_after"), ("pending_before", "pending_after"),
    ("dequeue_line", "pending"), ("before_io_flag", "after_io_flag"), ("pending_flag_pair", "sample_slot"),
    ("paired_flag_samples", "waiting_with_pending_samples"), ("waiting_then_returned_generation",), ("dequeues_with_flag_pair",),
    ("line_sha256", "generation", "byte_offset"), ("causing_request_generation", "scheduler_wait_object"),
    ("wait_all", "generations"), ("native_signaled_generations", "qualified_signaled_generations"),
    ("possible_unsignaled_generations", "prior_signaled_probe_lines"), ("post_wait_probe_line", "pending_probe_line"),
    ("event_result", "event_error", "win32_error", "bytes"),
))
WAIT_PLAN_SCHEMAS = ("kn.wait_investigation.v1", "kn.wait_claim_proposal.v1", "kn.wait_message_fixture.v1",
                     "kn.wait_process_series.v1", "kn.wait_process_series_assessment.v1",
                     "kn.wait_process_series.v2", "kn.wait_process_series_assessment.v2", "kn.mutex_actor.v1",
                     "kn.mutex_lifetimes.v1", "kn.mutex_wait_capture.v1", "kn.mutex_wait_assessment.v1",
                     "kn.mutex_wait_graph.v1", "kn.mutex_wait_graph_check.v1",
                     "kn.lock_wait_journal.v1", "kn.lock_wait_graph.v1", "kn.lock_wait_receipt.v1", "kn.lock_wait_graph_check.v1",
                     "kn.queue_wait_journal.v1", "kn.queue_wait_graph.v1", "kn.queue_wait_receipt.v1", "kn.queue_wait_graph_check.v1",
                     "kn.mutex_wait_receipt.v1", "kn.mutex_wait_source.v1", "kn.mutex_lifetimes.v2", "kn.mutex_actor.v2",
                     "kn.mutex_wait_assessment.v2", "kn.etl_switches.v7", "kn.scheduler_wait_overlap.v1", "kn.scheduler_wait_receipt.v1",
                     "kn.scheduler_wait_overlap.v2", "kn.scheduler_wait_receipt.v2",
                     "kn.scheduler_wait_overlap.v3", "kn.scheduler_wait_receipt.v3", "kn.system_memory_rows.v1",
                     "kn.scheduler_wait_overlap.v4", "kn.scheduler_wait_receipt.v4", "kn.hard_fault_rows.v1",
                     "kn.scheduler_wait_overlap.v5", "kn.scheduler_wait_receipt.v5", "kn.interrupt_rows.v1",
                     "kn.scheduler_wait_overlap.v6", "kn.scheduler_wait_receipt.v6", "kn.dispatch_slices.v1",
                     "kn.scheduler_wait_overlap.v7", "kn.scheduler_wait_receipt.v7",
                     "kn.scheduler_wait_overlap.v8", "kn.scheduler_wait_receipt.v8",
                     "kn.scheduler_wait_overlap.v9", "kn.scheduler_wait_receipt.v9",
                     "kn.scheduler_wait_overlap.v10", "kn.scheduler_wait_receipt.v10",
                     "kn.scheduler_wait_overlap.v11", "kn.scheduler_wait_receipt.v11",
                     "kn.scheduler_wait_overlap.v12", "kn.scheduler_wait_receipt.v12",
                     "kn.scheduler_wait_overlap.v13", "kn.scheduler_wait_receipt.v13",
                     "kn.scheduler_wait_overlap.v14", "kn.scheduler_wait_receipt.v14",
                     "kn.scheduler_wait_overlap.v15", "kn.scheduler_wait_receipt.v15",
                     "kn.scheduler_wait_overlap.v16", "kn.scheduler_wait_receipt.v16",
                     "kn.scheduler_wait_overlap.v17", "kn.scheduler_wait_receipt.v17", "kn.traceprocessor_disk_peers.v1",
                     "kn.scheduler_wait_overlap.v18", "kn.scheduler_wait_receipt.v18", "kn.traceprocessor_disk_service.v1",
                     "kn.network_activity.v1", "kn.network_activity_receipt.v1", "kn.etl_transfer_records.v1",
                     "kn.mutex_scheduler_owner.v1", "kn.mutex_scheduler_started.v1", "kn.mutex_scheduler_session.v1",
                     "kn.mutex_scheduler_receipt.v1", "kn.mutex_scheduler_cleanup.v1",
                     "kn.retained_mutex_waits.v1", "kn.retained_mutex_assessment.v1",
                     "kn.mutex_owner_waits.v1", "kn.mutex_owner_assessment.v1",
                     "kn.mutex_investigation.v1", "kn.mutex_claim_proposal.v1",
                     "kn.wait_object_investigation.v1", "kn.wait_object_claim_proposal.v1",
                     "kn.lab_wait_store.v1", "kn.lab_wait_checkpoint.v1", "kn.lab_wait_status.v1",
                     "kn.lab_wait_checkpoint.v2", "kn.lab_wait_status.v2", "kn.lab_wait_investigation.v2",
                     "kn.wait_object_graph.v1", "kn.wait_object_graph_check.v1",
                     "kn.wait_objects.v1", "kn.wait_objects.v2", "kn.wait_objects.v3",
                     "kn.wait_object_assessment.v1", "kn.wait_object_slot.v1", "kn.wait_object_slot_check.v1")
WAIT_PLAN_MARKERS = (*WAIT_PLAN_SCHEMAS, '"evidence_ids"', '"required_evidence_groups"', '"evaluated_views"', '"round"', '"process_created"',
                     '"slot_action"', '"planned_snapshots"', '"required_observation"', 'kn.wait_object_claim_policy.v1',
                     '"mutex_slot"', '"primary_mutex_waits"', '"preflight_begin_qpc"', '"requested_observations"',
                     '"store_sha256"', '"journal_base64"', '"probe_results"', '"expected_selection"',
                     '"max_signals"', '"intent_sha256"', '"parent_signal"', '"same_object_after"',
                     '"waiting_samples"', '"kernel_waker_identified"', '"interval_wait"', '"thread_close_win32"',
                     '"graph_scope"', '"graph_sha256"', '"condition_id"', '"object_lifetime"', '"member_slots"',
                     '"record_sha256"', '"json_pointers"', '"linked_parent_call"', '"source_node"', '"generation"',
                     '"active_edge_ids"', '"cycle_id"', '"valid_qpc"', '"wait_edge_id"', '"unqualified_ownership"',
                     '"instance"', '"mutex_try"', '"cycle_ids"', '"blocking_owner_ids"', '"try_line"', '"exclusive_try"', '"sample_line"',
                     '"request_id"', '"worker_limit"', '"worker"', '"required_workers"', '"completion_event"', '"thread_created"',
                     '"node_id"', '"attempt_pairs"', '"deadlock_excluded"', '"object_slot"',
                     '"approval_sha256"', '"engine_returned"', '"child"', '"role"', '"approval_bytes"',
                     '"observations_attempted"', '"recorded_observations"', '"observer_effects"',
                     '"allow_consume"', '"possible_effects"', '"for_challenge"', '"max_satisfied"', '"decision_line"',
                     '"supporting_facts"', '"next_observation"', '"receiver_created"', '"handler_entry_tick"',
                     '"peer_path_reason"', '"semantics"', '"overlapping_reciprocal_rounds"', '"mutex_names"',
                     '"same_objects"', '"outstanding_interval_qpc"', '"held_from"', '"attempt"', '"comparison"',
                     '"owning"', '"name_comparison"', '"native_name"', '"until_line"', '"lower_bound_ticks"',
                     '"event"', '"utf16le"', '"wait_lines"', '"held_from_qpc"', '"witness_id"', '"command_utf16le_sha256"',
                     '"selected_tid"', '"omitted_boundaries"', '"thread_records"', '"span_indices"', '"process_records"', '"actor_launches"',
                     '"episode_indices"', '"guarded_overlap_ticks"', '"waiting_waiting"', '"phase_window"', '"phase_windows"',
                     '"new_thread_id"', '"sdk_batch"', '"scheduler_phases"', '"sdk_queries"',
                     '"memory_record"', '"snapshot_row"', '"available_bytes"', '"available_below_bytes"',
                     '"scheduler_memory"', '"memory_query"', '"sampled_windows"', '"memory_record_count"',
                     '"scheduler_faults"', '"fault_fragment"', '"fault_fragments"', '"fault_interval"',
                     '"fault_table_row"', '"fault_indices"', '"left_only"', '"supporting_fragments"',
                     '"transition_fragments"', '"outside_fault_interiors_ticks"', '"selected_faults"',
                     '"scheduler_interrupts"', '"interrupt_record"', '"interrupt_activity_row"', '"interrupt_activity_rows"',
                     '"interrupt_at_ready"', '"supporting_interrupt_spans"', '"isr"', '"interrupt_span"', '"interrupt_spans"',
                     '"ready_outside_interrupt_ticks"', '"dispatch_interrupts"', '"interrupt_union_ticks"',
                     '"scheduler_dispatch"', '"dispatch_pairs"', '"dispatch_parts"', '"dispatch_part"', '"matching_pid"',
                     '"dispatch_slice_row"', '"dispatch_begin"', '"processor_row"', '"boundary_row"', '"scheduled_context"',
                     '"supporting_dispatch_parts"', '"interrupt_ticks_by_context"', '"any_ready_wall_ticks"',
                     '"scheduler_processes"', '"observed_process_generations"', '"requested_peers"', '"lifetimes"',
                     '"observed_process_qpc"', '"process_generation"', '"process_relation"', '"same_generation"',
                     '"overlap_by_process_ticks"', '"process_phase"',
                     '"scheduler_disk"', '"disk_fragments"', '"disk_queries"', '"issuer_binding"', '"disk_indices"',
                     '"scheduler_disk_peers"', '"peer_filter_qpc"', '"peer_requests"', '"later_unpaired_disk_ordinals"',
                     '"disk_peer_parts"', '"peer_parts"', '"selected_disk_index"', '"peer_part"', '"same_disk_groups"',
                     '"selected_disk_indices"', '"distinct_outside_requests"', '"peak_same_disk_requests"',
                     '"peer_class_ticks"', '"no_observed_peer"', '"supporting_peer_parts"', '"contrary_peer_parts"',
                     "outside_request_present_throughout_selected_disk_time",
                     '"scheduler_disk_service"', '"service_filter_qpc"', '"service_rows"', '"disk_service_duration"',
                     '"is_partial"', '"queue_at_init"', '"before_before"', '"reconstructed_queue"', '"service_minus_io_ns"',
                     '"service_matches_bound"', '"selected_service_rows"', '"queue_matches"', '"partial_service_requests"',
                     '"issue_queue_ticks"', '"mixed_at_issue"', '"empty_issue_rows"', '"busy_issue_rows"',
                     '"unconfirmed_issue_rows"', "another_request_at_every_selected_disk_initiation",
                     '"disk_fragment"', '"disk_union_ticks"', '"disk_state_ticks"', '"flush"', '"transition"', '"loss_marker_records"',
                     '"scheduler_files"', '"file_contexts"', '"operation_selectors"', '"file_disk_query"', '"file_queries"',
                     '"file_links"', '"context_indices"', '"file_coverage_ticks"', '"all_enclosed"', '"requests_without_file_context"',
                     '"fault_file_spans"', '"disk_fields"', '"disk_fault_overlap"', '"disk_verdict_ticks"', '"one_match"', '"file_reads"',
                     '"scheduler_file_lifetimes"', '"observed_file_opens"', '"lifetime_queries"', '"name_selectors"',
                     '"lifetime_selector"', '"lifetime_index"', '"fault_file_key_value"', '"active_lifetimes"',
                     '"lifetime_coverage"', '"shared_request_ticks"', '"lifetime_coverage_ticks"', '"all_bracketed"',
                     '"shared_open"', '"lifetime_bindings"',
                     '"scheduler_io_wake"', '"wake_episodes"', '"wake_queries"', '"wake_selector"', '"wake_candidates"',
                     '"wake_episode"', '"file_end_phase"', '"guarded_disk"', '"supporting_wake_candidates"',
                     '"scheduler_wake_path"', '"wake_paths"', '"wake_path"', '"ready_path_parts"', '"ready_dpc_record"',
                     '"ready_wall_ticks"', '"ready_dpc"', '"completion_dpc_order"', '"critical_path"', '"interrupt"',
                     '"scheduler_delay"', '"delay_parts"', '"delay_part"', '"delay_observations"', '"joint_observations"',
                     '"scheduler_resume"', '"resume_pairs"', '"remaining_qpc"', '"remaining_part"', '"resume_group"',
                     '"scheduler_fault_memory"', '"fault_memory_ms"', '"bracketed_faults"', '"unbracketed_faults"',
                     '"distinct_memory_pairs"', '"guarded_fault_ticks_by_sample_class"', '"before_fault"', '"after_fault"',
                     '"memory_pair"', '"nearest_ticks"', '"fault_indices"', '"below_samples"', '"all_below"',
                     '"supporting_memory_pairs"', '"contrary_memory_pairs"', '"mixed_memory_pairs"',
                     '"unbracketed_fault_indices"', "low_available_memory_around_faults",
                     '"resume_pair_indices"', '"remaining_context_ticks"', '"separation_ticks"', '"order_reversals"', '"ready_order"',
                     '"waiting_observation_ticks"', '"delay_part_indices"', '"neither_observed"', '"different_generation"',
                     '"contrary"',
                     '"network_activity"', '"transfer_reader_sha256"', '"activity_marks"', '"transfer_events"',
                     '"transfer_record"', '"transfer_link"', '"window_transfer_indices"', '"tcp_send"', '"stream"',
                     '"owner_sha256"', '"start_win32"', '"stop_win32"', '"retry_stop_win32"', '"process_bindings"', '"wait_lifetimes"',
                     '"unqualified_switch_ins"', '"waiting_overlaps"', '"payload_pid"', '"requested_utf16le"',
                     '"native_name_utf16le"', '"name_utf16le"', '"mutex_nodes"', '"mutex_node"', '"mutex_observation"',
                     '"held_through_qpc"', '"retained_slots"', '"qualified_sightings"', '"held_qpc"', '"query_qpc"',
                     '"pss_flags"', '"mutant"', '"owner_tid"', '"owner_observation"', '"snapshot_free_win32"', '"wct_begin_qpc"',
                     '"sample_qpc"', '"outer_qpc"', '"earlier_sample"', '"generation_bound_owners"', '"name_slot"', '"initial"', '"tick"',
                     '"current_count"', '"manual_reset"', '"native_satisfied_slots"', '"wait_all"', '"call_relation"', '"evidence_lines"',
                     '"comparison_indices"', '"first_observation"', '"line_sha256"', '"selected_by_wait"', '"matched"', '"json_pointer"')
WAIT_PLAN_FIELDS = tuple(frozenset(fields) for fields in (
    ("slot", "kind", "evidence_lines"), ("slot_action", "expected_after", "comparison"),
    ("slot", "policy", "receipt_sha256"), ("planned_snapshots", "recorded_snapshots", "qualified_snapshots"),
    ("claim", "required_observation"),
    ("mutex_slot", "selection_evidence"), ("mutex_slot", "kind", "evidence"), ("mutex_slot", "policy", "receipt_sha256"),
    ("mutex_slot", "candidate", "unobserved"), ("primary_mutex_waits", "primary_waits_with_owner"),
    ("allow_capture", "requested_observations"), ("preflight_begin_qpc", "preflight_end_qpc"),
    ("snapshot_attempts", "observations_attempted"), ("recorded_observations", "totals_confirmed"),
    ("observer_actions", "observer_effects"),
    ("store_sha256", "principal_sha256"), ("journal_base64", "journal_sha256"),
    ("probe_results", "probe_win32"), ("expected_selection", "expected_after"),
    ("max_signals", "max_thread_samples"), ("intent_sha256", "intent_qpc"), ("parent_signal", "effect_verified"),
    ("same_object_after", "previous_count"), ("waiting_samples", "gate_qpc"), ("kernel_waker_identified", "applied"),
    ("interval_wait", "sample", "begin_qpc"), ("thread_close_win32", "last_live"),
    ("graph_scope", "wait_relation_status"), ("graph_sha256", "matched"), ("condition_id", "member_slots"),
    ("object_lifetime", "call_interval"), ("member_slots", "owner_semantics"), ("source_node", "target_node", "edge_id"),
    ("record_sha256", "byte_offset", "byte_length"), ("evidence_id", "json_pointers"),
    ("linked_parent_call", "signal_outcome"), ("generation", "node_id", "role"),
    ("graph_scope", "attempt_pairs"), ("unqualified_ownership", "deadlock_excluded"),
    ("node_id", "actor", "generation"), ("node_id", "object_slot", "held_from_qpc"),
    ("active_edge_ids", "cycle_id"), ("cycle_id", "attempts"), ("wait_edge_id", "observations", "attempt"),
    ("actor", "instance", "mode", "action"), ("mutex_try", "exclusive_try"), ("active_edge_ids", "cycle_ids"),
    ("request_id", "run", "qpc"), ("request_id", "wait_results"), ("worker_limit", "fifo_instance"),
    ("worker", "timeout_ms", "evidence"), ("node_id", "worker", "tid"), ("node_id", "instance", "evidence"),
    ("cycle_id", "required_workers"), ("completion_event", "signal_qpc"),
    ("tid", "thread_created"),
    ("blocking_owner_ids", "wait_line"), ("try_line", "call_qpc"), ("sample_line", "waiting", "interior"),
    ("object_slot", "acquired_line", "actor"), ("valid_qpc", "lower_bound_ticks", "edge_ids"),
    ("role", "objects", "witness"), ("approval_sha256", "parent"), ("child", "image_binding"),
    ("engine_returned", "effect_verified"), ("approval_bytes", "approval_errno"),
    ("allow_consume", "max_satisfied"), ("challenge", "possible_effects"), ("for_challenge", "status"),
    ("possible_effects", "decision_line"), ("possible_effect", "max_satisfied"),
    ("current_count", "maximum_count"), ("manual_reset", "signaled"), ("native_satisfied_slots", "effects"),
    ("wait_all", "timeout_ms", "slots"), ("slot", "action", "evidence_lines"), ("slot", "property", "evidence_lines"),
    ("call_relation", "intent_line", "return_line"),
    ("comparison_indices", "comparison_line", "slots"), ("first_observation", "other_observation"),
    ("line_sha256", "byte_offset", "json_pointer"), ("selected_by_wait", "wait_status"), ("report_sha256", "matched", "slot"),
    ("json_pointer", "slots", "relation", "native"),
    ("id", "kind", "round", "evidence"), ("claim", "verdict", "evidence_ids"),
    ("claim", "verdict", "required_evidence_groups"), ("claim", "verdict", "supporting_facts"),
    ("claim", "proposed_verdict", "evidence_ids"), ("candidate", "unobserved", "next_observation"),
    ("evaluated_views", "required_views", "capture_bytes"), ("pid", "process_created", "tid", "thread_created"),
    ("receiver_tid", "receiver_created"), ("send_return_tick", "handler_entry_tick", "handler_leave_tick"),
    ("peer_path", "peer_path_reason"), ("semantics", "waiter", "target", "node_indices"),
    ("qualified_peer_paths", "overlapping_reciprocal_rounds"),
    ("timing", "receipt", "mutex_names"), ("node", "slot", "comparison"), ("witness_id", "same_objects"),
    ("slot", "held_from", "native_name"), ("ntstatus", "utf16le"),
    ("event", "object", "begin", "end", "result"), ("event", "object", "begin", "end", "ok"),
    ("event", "attempt", "qpc"), ("event", "owning", "qpc"), ("attempt", "outstanding_interval_qpc"),
    ("object", "acquired_line", "until_line"), ("round", "name_comparison", "retained_name"),
    ("attempts", "lower_bound_ticks", "qpc"),
    ("actor_sha256", "wait_lines", "owner_lines"), ("held_from_qpc", "held_until_qpc", "name_evidence"),
    ("round", "actor", "receipt", "reason"),
    ("witness_id", "boot_id", "qpc_hz"), ("witness_id", "journal_sha256", "wct_sha256"),
    ("command_utf16le_sha256", "before_qpc", "retired_by_qpc"), ("command_utf16le_sha256", "key_record", "payload_pid"),
    ("record_ordinal", "payload_pid", "command_utf16le_sha256"), ("record_ordinal", "payload_pid", "opcode", "logger_id", "raw_timestamp"),
    ("selected_tid", "selected_pid", "omitted_boundaries"), ("thread_records", "switch_out", "ready"),
    ("span_indices", "qpc", "lower_bound_ticks"), ("process_records", "offset_ticks", "logger"),
    ("new_thread_id", "match_ordinal", "record_ordinal"), ("episode_indices", "states", "qpc"),
    ("guarded_overlap_ticks", "classified_ticks"), ("waiting_waiting", "ready_ready"), ("phase_window", "qpc"),
    ("phase_windows", "overlapping_waits"), ("sdk_batch", "sdk_index"), ("scheduler_phases",),
    ("sdk_queries", "complete_thread_history_established"),
    ("memory_record", "page_counts"), ("snapshot_row", "commit_bytes"), ("available_bytes", "commit_bytes"),
    ("available_below_bytes", "unsampled_windows"), ("phase_windows", "sampled_windows"),
    ("scheduler_memory",), ("memory_query", "window_samples"), ("memory_record_count", "snapshot_count"),
    ("scheduler_faults",), ("fault_fragment", "memory_sample"), ("fault_fragment", "qpc"),
    ("scheduler_interrupts",), ("interrupt_record", "initial_qpc"), ("interrupt_activity_row", "exclusive_ns"),
    ("interrupt_activity_rows", "exclusive_fragments"), ("interrupt_at_ready", "dispatch_cpu"),
    ("dispatch_interrupts", "phase_window"), ("interrupt_union_ticks", "outside_observed_interrupts_ticks"),
    ("left_only", "right_only", "same_cpu", "distinct_cpus"), ("supporting_interrupt_spans", "contrary_ready_windows"),
    ("dpc", "isr", "outside"), ("phase_window", "ready_outside_interrupt_ticks"),
    ("interrupt_span", "qpc"), ("memory_sample", "interrupt_span"), ("interrupt_spans", "phase_windows"),
    ("scheduler_dispatch",), ("dispatch_parts", "phase_windows"), ("dispatch_parts", "phase_window"),
    ("dispatch_pairs", "episode"), ("dispatch_part", "interrupt_span"), ("matching_pid", "other_pid", "idle"),
    ("dispatch_begin", "dispatch_end"), ("switch_row", "processor_row", "incoming_tid"),
    ("boundary_row", "sequence", "logger_id", "qpc"), ("dispatch_slice_row", "residency", "generation_rows"),
    ("dispatch_slice_row", "incoming_tid", "start_qpc"), ("scheduled_context", "dispatch_pair"),
    ("supporting_dispatch_parts", "contrary_idle_parts"), ("any_ready_wall_ticks", "actors"),
    ("scheduler_processes",), ("observed_process_generations", "phase_windows"), ("requested_peers", "phase_links"),
    ("lifetimes", "pages", "pid", "tid"), ("observed_process_qpc", "process_records"),
    ("process_generation", "thread_records"), ("actor_bindings", "process_relation"), ("owner_binding", "process_relation"),
    ("overlap_by_process_ticks", "ready_by_process_ticks"), ("same_generation", "different_generation", "unresolved"),
    ("process_phase", "scheduled_processes"),
    ("scheduler_disk",), ("disk_fragments", "phase_windows"), ("disk_queries", "native_pages"),
    ("scheduler_disk_peers",), ("peer_filter_qpc",), ("peer_requests",), ("later_unpaired_disk_ordinals",),
    ("scheduler_disk_service",), ("service_filter_qpc",), ("disk_history", "service_rows"),
    ("io_duration", "disk_service_duration", "storport_duration"), ("nanoseconds", "is_partial"),
    ("queue_at_init", "queue_at_complete"), ("before_before", "before_after", "after_before", "after_after"),
    ("reconstructed_queue",), ("service_minus_io_ns",), ("service_matches_bound",), ("selected_service_rows",),
    ("service_requests", "queue_matches"), ("partial_service_requests",), ("issue_queue_ticks",),
    ("busy_at_issue", "mixed_at_issue"), ("empty_issue_rows",), ("busy_issue_rows",), ("unconfirmed_issue_rows",),
    ("disk_peer_parts",), ("peer_parts",), ("selected_disk_index",), ("peer_part",), ("same_disk_groups",),
    ("selected_disk_indices", "outside_table_rows"), ("distinct_outside_requests",), ("peak_same_disk_requests",),
    ("peer_class_ticks",), ("no_observed_peer", "selected_only", "outside_only", "both"),
    ("supporting_peer_parts",), ("contrary_peer_parts",),
    ("issuer_binding", "disk_query"), ("issuer_binding", "disk_filter_qpc"), ("disk_indices", "phase_window"),
    ("disk_fragment", "phase_window", "qpc"), ("disk_fragment", "fault_fragment", "shared_actors"),
    ("disk_union_ticks", "outside_observed_disk_ticks"), ("disk_state_ticks", "operation_union_ticks"),
    ("read", "write", "flush"), ("waiting", "transition", "ready"),
    ("source_sha256", "clock", "log_header", "loss_marker_records", "buffers_processed"),
    ("scheduler_files",), ("file_contexts", "disk_fragments"), ("file_queries", "operation_pages"),
    ("operation_selectors", "includes_faults"), ("file_disk_query", "issuer_binding"),
    ("file_links", "disk_fragment"), ("context_indices", "disks_without_context"), ("file_coverage_ticks", "actor"),
    ("all_enclosed", "some_enclosed", "none_enclosed"), ("requests_without_file_context", "actors"),
    ("fault_file_spans", "file_fragment"), ("disk_fields", "file_reads"), ("disk_fault_overlap", "read_pairs"),
    ("disk_verdict_ticks", "file_verdict_ticks"), ("one_match", "several_matches", "incomplete", "no_read"),
    ("scheduler_file_lifetimes",), ("observed_file_opens", "file_contexts"), ("lifetime_queries", "context_bindings"),
    ("name_selectors", "reader"), ("lifetime_selector", "file_generation"), ("lifetime_index", "file_context"),
    ("fault_file_key_value", "fault_read_pair"), ("active_lifetimes", "file_fragment"),
    ("lifetime_coverage", "file_generations"), ("shared_request_ticks", "unresolved_open_fragments"),
    ("lifetime_coverage_ticks", "actor"), ("all_bracketed", "some_bracketed", "none_bracketed"),
    ("shared_open", "separate_opens", "unresolved"), ("lifetime_bindings", "file_fragment"),
    ("scheduler_io_wake",), ("wake_episodes", "matched_wake_stacks"), ("wake_queries", "wake_limit"),
    ("wake_selector", "reader"), ("wake_candidates", "ready_record"), ("wake_episode", "disk_fragments"),
    ("file_end_phase", "dispatch_to_file_end_ticks"), ("guarded_disk", "unsplit_waiting"),
    ("supporting_wake_candidates", "contrary_wake_candidates"), ("wake_candidates", "wake_episodes"),
    ("scheduler_wake_path",), ("wake_paths", "wake_path_parts"), ("wake_path", "dispatch_observation"),
    ("ready_path_parts", "qpc"), ("ready_dpc_record", "completion_contexts"), ("ready_wall_ticks", "dispatch_ticks_by_actor"),
    ("ready_dpc", "other_dpc", "isr"), ("completion_dpc_order", "completion_cpu"), ("interrupt", "boundary"),
    ("critical_path", "processor_eligibility_established", "delay_cause_established"),
    ("scheduler_delay",), ("delay_parts",), ("delay_part", "phase_window"), ("delay_part", "memory_sample"),
    ("scheduler_resume",), ("resume_pairs", "order_reversals"), ("resume_pairs", "ready_parts"),
    ("scheduler_fault_memory",), ("fault_memory_ms",), ("bracketed_faults",), ("unbracketed_faults",),
    ("distinct_memory_pairs",), ("guarded_fault_ticks_by_sample_class",), ("memory_pair", "interior_samples"),
    ("before_fault", "after_fault"), ("memory_sample", "nearest_ticks", "farthest_ticks"),
    ("first_sample", "last_sample", "fault_indices"), ("below_samples", "at_or_above_samples"),
    ("all_below", "none_below", "mixed", "unresolved"), ("supporting_memory_pairs",),
    ("contrary_memory_pairs",), ("mixed_memory_pairs",), ("unbracketed_fault_indices",),
    ("remaining_pairs", "remaining_part"), ("resume_group", "remaining_context"), ("remaining_qpc", "remaining_ticks"),
    ("ready_order", "resume_order"), ("last_actor", "separation_ticks"), ("resume_pair_indices", "remaining_wall_ticks"),
    ("thread", "idle", "unresolved", "dpc", "isr"),
    ("delay_observations", "disk_fragment"), ("delay_observations", "wall_ticks"),
    ("joint_observations", "guarded_wall_ticks"), ("waiting_observation_ticks", "ready_observation_ticks"),
    ("delay_part_indices", "hypothesis"), ("neither_observed", "fault_only", "disk_only"),
    ("different_generation", "same_generation", "isr", "idle"),
    ("supporting", "contrary", "unresolved"),
    ("network_activity",), ("transfer_reader_sha256", "transfer_groups"), ("activity_marks", "transfer_marks"),
    ("stream", "record_ordinal", "pid", "raw_timestamp"), ("activity_mark", "transfer_record"),
    ("transfer_link", "process_sides"), ("transfer_events", "recorded_bytes"),
    ("transfer_events", "unplaced_transfers"), ("window_transfer_indices", "qpc"),
    ("tcp_send", "tcp_receive", "udp_send", "udp_receive"),
    ("fault_fragments", "phase_windows"), ("fault_interval", "episode"), ("fault_table_row", "fault_record"),
    ("fault_table_row", "io_100ns"), ("fault_indices", "phase_window"), ("left_only", "right_only", "both"),
    ("supporting_fragments", "contrary_fragments"), ("transition_fragments", "state_ticks"),
    ("outside_fault_interiors_ticks", "fault_union_ticks"), ("selected_faults", "fault_table_count"),
    ("owner_sha256", "session_sha256", "start_win32"), ("stop_win32", "retry_stop_win32", "final_query_win32"),
    ("owner_sha256", "session_handle"),
    ("requested_utf16le",), ("native_name_utf16le",), ("name_utf16le",),
    ("query_index", "mutex_node"), ("mutex_nodes", "begin_qpc", "end_qpc"),
    ("held_from_qpc", "held_through_qpc"), ("mutex_nodes", "selected_name_nodes", "qualified_sightings"),
    ("held_qpc",), ("query_qpc",),
    ("pss_flags", "pss_type"), ("owner_pid", "owner_tid", "abandoned"), ("snapshot_free_win32", "walk_win32"),
    ("wct_begin_qpc", "wct_end_qpc"), ("sample_qpc",), ("outer_qpc",), ("earlier_sample", "later_sample"),
    ("generation_bound_owners", "slot_samples"), ("name_slot", "input_win32", "compare_win32"),
    ("requested", "id", "pid", "created", "initial"), ("tick", "result", "error"),
    ("after", "limit", "reader"), ("unqualified_switch_ins", "lifetimes", "spans"), ("offset_ticks", "process_bindings", "overlaps"),
))
TRACE_CPU_FIELDS = ("trace_processors", "trace_cpuid", "cpuid_check_passed", "cpuid_evidence",
                    "cpu_masks_before", "cpu_masks_after", "leaf_1_ecx", "leaf_7_ebx", "leaf_14_ecx",
                    "leaf_80000001_ecx", "leaf_8000001b_eax")
DUMP_EVIDENCE_SCHEMAS = (*REBOOT_REPORT_SCHEMAS, "kn.crash_image.v1", "kn.crash_image.v2", "kn.crash_image.v3", "kn.crash_image.v4", "kn.crash_image.v5", "kn.crash_image.v6", "kn.crash_image.v7", "kn.dump_read.v2", "kn.dump_initialization.v1", "kn.dump_capability_probe.v1", "kn.crash_capability_probe.v1",
                         "kn.dump_image_capture.v1", "kn.dump_image_replay.v1")
ETL_COMPARISON_MARKERS = (*ETL_COMPARISON_SCHEMAS, '"retained_sha256"', '"before_sha256"', '"supported_descriptors"',
                          '"verdict"', '"process_state"', '"started_ns"', '"unresolved_opcode_names"', '"admission_id"',
                          '"admission_sha256"', '"planned_slots"', '"distinct_source_hashes"', '"agreement_per_planned"', '"acquisition"', '"prefix_sha256"', '"observed_sha256"',
                          '"corpus_base64"', '"supplied_source_partition"', '"by_independence_group"', '"sample_family"',
                          '"agreement_per_planned_group"', '"unselected_eligible_case_ids"', '"exited_100ns"', '"binary_sha256"',
                          '"candidate_minus_baseline_ns"', '"binaries"', '"pairs_per_slot"', '"compared_pairs_per_planned"',
                          '"fully_compared_groups_per_planned"', '"baseline"')
ETL_COMPARISON_FIELDS = tuple(frozenset(fields) for fields in (
    ("retained_sha256", "byte_count"), ("retained_sha256", "base64"),
    ("before_sha256", "after_sha256", "expected_sha256"), ("verdict", "native", "tracerpt"),
    ("created_100ns", "exited_100ns", "pid"), ("binary_sha256", "process_times", "role"),
    ("candidate_minus_baseline_ns", "attempts", "first"), ("source_sha256", "config_sha256", "binaries", "order"),
    ("pairs_per_slot", "tools", "tickets"), ("pairs_per_slot", "reader_order"), ("pair_status_counts", "compared_pairs_per_planned"),
    ("fully_compared_groups_per_planned", "selected_independence_groups"), ("source_sha256", "acquisition", "evidence", "comparison"),
    ("baseline", "candidate", "tracerpt"),
    ("supported_descriptors", "other_versions"), ("supported_descriptors", "unresolved_opcode_names"),
    ("process_state", "exit_code", "os_error"), ("state", "started_ns", "ended_ns", "os_error"),
    ("plan_sha256", "slot", "ticket", "admission_id"), ("admission_sha256", "tick_ns", "outcome"),
    ("observation", "prefix_sha256", "file_bytes"), ("domain", "role", "expected_sha256", "observed_sha256"),
    ("planned_slots", "plan_sha256"), ("distinct_source_hashes", "reader_statuses"),
    ("agreement_per_planned", "agreement_per_comparable"), ("source_sha256", "acquisition", "evidence", "pair"),
    ("corpus_base64",), ("unselected_eligible_case_ids",), ("by_independence_group", "unselected_corpus_cases"),
    ("agreement_per_planned_group", "agreement_per_comparable_group"),
    ("case_id", "sample_family", "partition", "independence_group"), ("supplied_source_partition", "case_id", "acquisition"),
))
DUMP_EVIDENCE_MARKERS = (*DUMP_EVIDENCE_SCHEMAS, *(f'"{field}"' for field in REBOOT_EVIDENCE_FIELDS), "same_recorded_bugcheck_report",
                         "wer_reports_describe_dump_stop", "storage_reset_between_saved_starts", "driver_name_in_opaque_section",
                         "whea_driver_range_in_returned_frames", "whea_driver_range_in_saved_stack_words",
                         "whea_publication_between_saved_starts", "same_whea_record_bytes_in_saved_log",
                         '"filetime_100ns"', '"property_count"', '"system_time_utc"',
                         *(f'"{field}"' for field in FAULT_SITE_FIELDS), '"entry_stride"', '"lookup_hr"',
                         '"reader"', '"leaf"', '"base"', "whea_driver_range_in_referenced_returns", "projected_code_matches_saved_bytes", "recorded_stack_matches_calculation", "recorded_stack_stable_across_image_sets", "recorded_stack_stable_across_pdb_sets", "same_signed_positions_to_zero_slots", "calculated_stack_transitions_match_reader", "calculated_return_positions_match_reader", "saved_window_matches_signed_reference", "reported_ip_bytes_in_saved_blocks", "saved_context_at_reported_instruction",
                         *(f'"{field}"' for field in EXCEPTION_CONTEXT_FIELDS), "exception_context_at_reported_instruction",
                         '"candidate_levels"', '"seek_win32_status"', '"first_file_sequence"', "saved_dump_probe", "saved_crash_probe",
                         '"physical_receipt"', '"payload_receipts"', '"before_identity_win32_status"', '"after_identity_win32_status"',
                         '"virtual_receipt"', '"read_set_confirmed"', '"virtual_read_set"', '"physical_links"',
                         '"recomputed_translations"', '"file_offsets_recomputed_from_header"',
                         '"opening_physical_digests"', '"opening_digests_checked_against_reads"',
                         '"expected_header_sha256"', '"range_evidence"', '"range_state"', '"span_sha256"', '"physical_read_sequence"', '"translation_reason"')
DISK_IO_MARKERS = (DISK_IO_SCHEMA, DISK_REQUEST_SCHEMA, *FILE_OPERATION_SCHEMAS, '"disk_event_ordinal"', '"high_res_response_ticks"', '"longest_response_ties"',
                   '"response_ticks_per_second"', '"decoded_disk_records"', '"cross_provider_join"', '"packet_first_ordinal"',
                   '"request_union_ticks"', '"switch_start_record"', '"gap_ticks"', '"matched_activities"', '"disk_requests_status"',
                   '"disk_scope"', '"native_pages"', '"packet_label"', '"begin_matches"', '"disk_table_row"', '"file_start_record"',
                   '"disk_rows_without_file_context"', '"matched_links"', '"file_operations_status"', '"file_record_reader_sha256"',
                   '"file_names_status"', '"key_label"', '"name_records_seen"', '"name_record"', '"file_name_scope"', '"name_page"',
                   '"file_disk_lifetimes"', '"file_disk_lifetimes_status"', '"request_wait_scope"', '"request_wait_order"',
                   '"wake_completions"', '"wake_completions_status"', '"wake_completion_scope"', '"dpc_completions"',
                   '"waiting_completions"', '"completion_count_status"', '"ordered_file_pairs"', '"ordered_pair_indices"',
                   '"uncertain_marker_order"', '"dpc_relation"', '"reported_tid_matches"', '"completion_counts"',
                   '"dpc_boundary"', '"completion_to_ready_ticks"', '"several_observed"',
                   '"disk_init"', '"disk_end"',
                   '"request_wait_ticks"', '"request_wait_records"', '"disk_rows_without_wait_overlap"', '"disk_init_to_switch_out"', '"switch_in_to_file_end"',
                   '"name_key_index"', '"name_spelling_sha256"',
                   '"open_path_utf16le"', '"open_path_sha256"', '"lifetime_witness"', '"packet_status"', '"matching_boundaries"',
                   '"pattern_utf16le"', '"pattern_sha256"', '"completion_header_tid"', '"issuer_dispatch"',
                   '"completion_extra_info"', '"ready_header_tid"', '"recorded_tid_interval"',
                   '"lifetime_passes"', '"payload_sha256"', '"create_record"', '"lifetime_status"',
                   '"file_disk_lifetime"', '"file_disk_candidate"', '"disk_packet_status"', '"file_key_to_disk_object"',
                   '"same_value_previous_end"', '"same_value_next_init"', '"requested_disk_init"', '"first_disk_conflict"',
                   '"table_row"', '"packet"', '"fault_io_status"', '"fault_query"', '"fault_file_object_value"', '"fault_disk_object_value"',
                   '"disk_overlap_ticks"', '"matching_disk_ticks"', '"waiting_before_ready"', '"faulting_tid"', '"initial"')
HARD_FAULT_FIELDS = tuple(frozenset(keys) for keys in (
    ("fault_ordinal", "record_ordinal"), ("initial_time_raw", "faulting_thread_id"),
    ("waiting_before_ready_ticks", "unclassified_off_cpu_ticks"), ("off_cpu_intervals", "split_off_cpu_intervals"),
    ("cross_thread_critical_path", "logical_task_identity"),
    ("elapsed_qpc_ticks", "timing_status"), ("timed_faults", "untimed_faults"),
    ("longest_fault_ties", "first_longest_fault"), ("decoded_hard_faults", "records_seen"),
    ("decoded_hard_faults", "unsupported_hard_fault_records"),
    ("thread_lifetime", "disk_request", "critical_path"),
    ("authenticated_thread_lifetime", "wait_cause", "critical_path"),
    ("requested_fault_ordinal", "thread_evidence"), ("on_cpu_ticks", "off_cpu_ticks"),
    ("requested_fault_ordinal", "source_status"),
    ("requested_start_record", "requested_stop_record"), ("activity_id", "record_ordinal"),
    ("fault_union_ticks", "window_ticks"), ("process_key_boundaries", "intervening_boundaries"),
    ("marker_ordinal", "event"), ("matched_markers", "decoded_activity_markers"),
    ("activity_duration", "observed_hard_fault_union"), ("baseline_ns", "candidate_ns"),
    ("candidate_minus_baseline_ns", "relative_change_percent"), ("start_event_id", "stop_event_id"),
    ("reader_sha256", "reader_schema"), ("report_sha256", "comparison_status"), ("stdout_sha256", "stdout_bytes"),
    ("equivalent_workload", "population_regression", "cause_of_change"),
    ("loaded_processing_modules", "provider_rows"), ("matched_rows", "row_limit"),
    ("table_row", "raw_timestamp"), ("matching_table_rows", "unqualified_clock_rows"),
    ("sdk_files_sha256", "executable_sha256"), ("native_page_sha256", "correspondence"),
    ("header_thread_id", "begin_raw", "end_raw"),
    ("evidence", "producer_authenticity", "logical_task_identity"),
    ("logical_task_identity", "wait_cause", "critical_path"),
    ("overlap_start_raw", "overlap_end_raw"), ("before_ready_ticks", "after_ready_ticks"),
    ("ready_flags", "record_ordinal"), ("old_thread_id", "record_ordinal"),
    ("payload_tid", "payload_pid", "record_ordinal"),
))
HARD_FAULT_MARKERS = (*FAULT_QUERY_SCHEMAS, *(f'"{key}"' for keys in HARD_FAULT_FIELDS for key in keys))
HANDOFF_FIELDS = tuple(frozenset(keys) for keys in (
    ("study_id", "slots"), ("ticket", "delay_ms"), ("write_brackets", "timer_call"), ("caller_result", "worker_result"),
    ("pid", "process_created"), ("retention", "ticket"), ("plan_sha256", "planned_pairs"), ("planned_arms", "retained_etls"),
    ("etl_sha256", "measurement"), ("wait_dependency", "scheduler_residency"),
    ("candidate_minus_baseline_ns", "order"), ("join_timer_overlap", "work_window_overlap"),
    ("longer", "shorter", "median_ns"), ("frequency", "ticks"), ("planned_pairs", "measured_pairs"),
    ("windows_version", "controller_pointer_bytes"), ("acquisition_id", "outcomes"),
    ("wait_result", "call"), ("result_record", "call_start_qpc"), ("caller_delay_call", "caller_delay_ms"),
    ("worker_signal_earliest_qpc", "worker_signal_latest_qpc"), ("start_to_caller_ticks", "exposed_worker_ticks"),
    ("last_prerequisites", "changes"), ("exposed_worker", "join_return_delay"), ("median_lower_ns", "median_upper_ns"),
    ("caller", "worker", "unresolved", "unavailable"), ("join_path_change_ns",), ("worker_timer_after_arrival_ticks",),
    ("worker_after_join_call_start_ticks",),
    ("timer_observer_tid",), ("timer_probe_count",), ("timer_signal_earliest_qpc", "timer_signal_latest_qpc"),
    ("timer_set_start_record", "timer_set_stop_record"), ("marker_start_qpc", "wait_result"),
    ("timer_path_change_ns",), ("timer_path_pairs",), ("before_timer_set", "timer_pending"), ("timer_pending_ticks",),
    ("timer_residency_change_ns",), ("timer_residency_pairs",), ("timer_residency_summary",),
    ("caller_contrast",), ("caller_blocks", "compared_blocks"), ("long_caller_ms",), ("caller_slot", "gap"),
    ("caller_level", "caller_delay_ms"), ("first_caller", "first_worker"), ("short_worker_pair", "long_worker_pair"),
    ("short_minus_long_ns",), ("exposure_evidence", "exposure_reason"), ("exposure_blocks",),
    ("measured_blocks", "interaction_ns"), ("by_first_caller",), ("by_first_worker",),
    ("critical_path_changes",), ("critical_path_basis",), ("path_phase_order",), ("path_pairs",), ("path_blocks",),
    ("path_sources",), ("path_slot",), ("path_gap",), ("missing_paths", "path_comparison"), ("path_change_ns",),
    ("max_offset_ns",), ("offset_witness",), ("partition_ticks",), ("path_exit_qpc",), ("path_set_qpc", "path_signal_qpc"),
    ("phase_leads",), ("tested_phase", "against_phase"), ("largest_change",), ("largest_by_phase",),
    ("supporting", "contrary", "unresolved"),
    ("caller_dispatch_record",), ("timer_arm_records",), ("overlap_support",), ("timer_causality_established",),
    ("last_timeout_record", "first_signal_record"), ("timer_return_record",), ("pending_in_join_ticks",),
    ("off_cpu_while_pending_ticks",), ("off_cpu_outside_pending_ticks",), ("off_cpu_while_pending",),
    ("handoff_payload",), ("handoff_payload_limit",), ("payload_bytes", "payload_hex"), ("cycle_time", "wait_reason_bitmap"),
    ("switch_delta", "cycle_delta"), ("disable_win32", "enable_win32"), ("worker_before", "worker_after"),
    ("off_cpu_lower_ticks", "off_cpu_upper_ticks"), ("witness_stop_records",), ("observer_tid", "stop_reason"),
    ("caller_residency", "worker_residency"), ("scheduling_pairs",), ("counter_assumption",), ("off_cpu_change_ns",),
    ("native_study_schema",), ("marker_links",), ("unlinked_table_rows",), ("phase_intervals",),
    ("record_ordinal", "matching_table_rows"), ("start_table_row", "stop_table_row"), ("elapsed_qpc_ticks", "native_elapsed_matches"),
    ("context_clock_type", "performance_counter_hz"), ("phase_change_ns",), ("traceprocessor_pairs",),
))
HANDOFF_MARKERS = (*HANDOFF_SCHEMAS, *(f'"{key}"' for keys in HANDOFF_FIELDS for key in keys))
DISK_IO_FIELDS = tuple(frozenset(fields) for fields in (
    ("disk_event_ordinal", "record_ordinal"), ("high_res_response_ticks", "reported_issuing_tid"),
    ("longest_response_ties", "initiations", "completions"), ("response_ticks_per_second", "operations"),
    ("decoded_disk_records", "records_seen"), ("cross_provider_join", "device_service_time", "request_generation"),
    ("packet_first_ordinal", "disk_ordinal"), ("packet_first_ordinal", "table_row"), ("request_union_ticks", "requests"),
    ("switch_start_record", "table_rows"), ("gap_ticks", "ready_record", "switch_out_record"),
    ("unassigned_events", "matched_activities"), ("disk_requests_status", "report_sha256"),
    ("disk_scope", "device_service_time"), ("sdk_query", "native_pages"), ("packet_label", "file_object_label"),
    ("begin_matches", "end_matches", "packet_conflict"), ("disk_table_row", "packet_value"),
    ("disk_rows_without_file_context", "contexts"), ("file_start_record", "disk_completion_record"),
    ("operation_ends", "matched_links"), ("file_operations_status", "report_sha256"),
    ("file_names_status",), ("key_label", "record_ordinal"), ("key_label", "name_status"),
    ("file_disk_lifetimes",), ("file_disk_lifetimes_status",), ("request_wait_scope",), ("request_wait_order",),
    ("wake_completions",), ("wake_completions_status",), ("wake_completion_scope",), ("dpc_completions",),
    ("waiting_completions",), ("completion_count_status",), ("ordered_file_pairs",), ("ordered_pair_indices",),
    ("uncertain_marker_order",), ("dpc_relation", "completion_record"), ("reported_tid_matches",),
    ("completion_counts", "matched_stacks"), ("dpc_boundary", "dpc_interior"), ("completion_to_ready_ticks",),
    ("several_observed", "one_observed"),
    ("request_wait_ticks",), ("request_wait_records",), ("disk_rows_without_wait_overlap",), ("disk_init_to_switch_out",), ("switch_in_to_file_end",),
    ("file_start", "disk_init", "switch_out"), ("disk_end", "ready", "switch_in", "file_end"),
    ("name_records_seen", "unresolved_keys"), ("name_record", "matches_file_key"), ("file_name_scope", "path_at_io"),
    ("name_page", "key_relation"),
    ("name_key_index", "operand_index"), ("name_spelling_sha256",),
    ("open_path_utf16le",), ("open_path_sha256",), ("lifetime_witness",), ("packet_status", "candidate_end"),
    ("pattern_utf16le",), ("pattern_sha256",), ("completion_header_tid", "completion_header_pid"),
    ("issuer_dispatch", "request_completion_observed"), ("completion_extra_info", "request_elapsed_qpc"),
    ("ready_header_tid", "ready_header_pid"), ("recorded_tid_interval", "switch_out"),
    ("matching_boundaries", "boundary_records"), ("lifetime_passes", "requested_file_start"),
    ("file_disk_lifetime",), ("file_disk_candidate",), ("disk_packet_status",), ("file_key_to_disk_object",),
    ("same_value_previous_end",), ("same_value_next_init",), ("requested_disk_init",), ("first_disk_conflict",),
    ("record_ordinal", "payload_sha256"), ("create_record", "close_record"), ("lifetime_status", "page_sha256"),
    ("file_record_reader_sha256", "package_sha256"), ("table_row", "operation", "start_ns", "stop_ns"),
    ("record", "tick", "tid", "packet", "object"), ("record", "tick", "tid", "initial", "object"),
    ("fault_io_status", "report_sha256"), ("fault_query", "native_pages"), ("disk_overlap_ticks", "matching_disk_ticks"),
    ("fault_disk_object_value", "disk_read_fields_match"), ("fault_file_object_value", "file_byte_range"),
    ("waiting_before_ready", "ready_to_dispatch", "on_cpu"), ("faulting_tid", "file_object_label", "initial_qpc"),
))
ETL_ROTATION_MARKERS = (*ETL_ROTATION_SCHEMAS, '"expected_inventory_sha256"', '"closed_controller_inventory_verified"',
                        '"final_ordinal"', '"etl_bytes"', '"observed_bytes"')
READY_ORIGIN_FIELDS = tuple(frozenset(keys) for keys in (
    ("trigger_record", "same_tick_trigger_records"), ("matching_stack_records", "unplaced_inline_records"),
    ("stack_payload_sha256", "stack_payload_bytes"), ("stack_payload_sha256", "frames"), ("frame_index", "payload_offset"),
    ("inline_frame_count", "indexed_frame_count"),
    ("image_before_record", "image_after_record"), ("before_rsds", "after_rsds"), ("rva", "guid", "age", "function"),
    ("requested_ready_record", "source_sha256"), ("source_cpu_context", "target_dispatch"),
    ("readying_tid", "readying_pid"), ("switch_in", "header_binding"), ("preceding_thread_event", "off_cpu_relation"),
    ("ready_total", "activity_total"), ("key", "source_tid", "direct"), ("previous_out", "switch_in_cpu"),
    ("requested_ready_records", "source_sha256"), ("failed_ready_record", "requested_ready_records"),
    ("thread_wait_ticks", "dpc_wait_ticks"), ("ready_position", "interval_ordinal"),
    ("source_running_overlap_ticks", "ready_transitions"), ("source_lifetimes", "off_cpu_intervals"),
    ("ready_table_rows", "cpu_slice_rows"), ("switch_out", "key", "source_tid"),
    ("schedule", "origins", "waits"), ("report_sha256", "activity_waits_status"),
    ("traceprocessor_counts", "summary"), ("source_overlap_end_raw", "source_overlap_start_raw"),
    ("observed_dpc_ns", "observed_isr_ns"), ("cpu_slice_row", "switch_in_record"),
    ("interrupt_activity_row", "fragment"), ("parent_start_ns", "fragment_count"), ("start_qpc", "start_ns", "cpu"),
    ("start_qpc", "stop_qpc", "processors"), ("start_qpc", "stop_qpc", "pid", "tid"),
    ("reference_qpc", "reference_ns"), ("activity_table_rows", "matched_fragments"),
    ("initial_qpc", "stop_qpc", "record_ordinal"), ("interrupt_overlap_status", "report_sha256"),
))
READY_ORIGIN_MARKERS = (*ACTIVITY_WAITS_SCHEMAS, '"requested_ready_record"', '"source_cpu_context"', '"readying_pid"', '"header_binding"',
                        '"same_tick_trigger_records"', '"matching_stack_records"', '"stack_payload_sha256"', '"payload_offset"',
                        '"inline_frame_count"',
                        '"image_before_record"', '"before_rsds"', '"function"',
                        '"off_cpu_relation"', '"ready_total"', '"source_tid"', '"switch_in_cpu"', '"requested_ready_records"',
                        '"thread_wait_ticks"', '"ready_position"', '"source_running_overlap_ticks"', '"source_lifetimes"',
                        '"ready_table_rows"', '"origins"', '"activity_waits_status"',
                        '"traceprocessor_counts"', '"source_overlap_start_raw"', '"observed_dpc_ns"', '"cpu_slice_row"',
                        '"interrupt_activity_row"', '"parent_start_ns"', '"start_qpc"', '"reference_qpc"', '"matched_fragments"',
                        '"initial_qpc"', '"interrupt_overlap_status"')
LOADER_WINDOW_MARKERS = tuple('"' + key + '"' for fields in LOADER_WINDOW_FIELDS for key in fields if key not in {"image", "address", "read"})
WHQL_EVIDENCE_FIELDS = ("whql_boot", "reported_whql_enforced", "retained_boot_reports", "whql_enforced_for_trace_boot",
                        "enforcing_reports", "non_enforcing_reports", "first_opposite_record_id", "first_opposite_event",
                        "first_unresolved_record_id", "first_unresolved_reason")
DRIVER_METADATA_FIELDS = ("driver_metadata", "requested_driver_name", "requested_loader_record", "candidate_loader_records",
                          "selected_loader", "recorded_signature_level", "recorded_signature_type", "merge_debug_identity", "driver_reference",
                          "merge_version", "loader_key_count", "version_resource_status", "fixed_file_version",
                          "recorded_binary_version", "bin_file_version", "first_fixed_version", "conflicting_fixed_version",
                          "capture_time_driver_sha256", "signer_at_load", "embedded_signature", "certificate_table_sha256",
                          "encoded_message_sha256", "signed_content_oid", "signed_image_digest_hex", "computed_image_digest_hex",
                          "image_digest_matches", "signer_certificate_sha256", "signer_subject_common_name", "cms_signature_valid",
                          "signed_attribute_layout_valid", "cms_verification_error", "sip_indirect_data_verified", "nested_signatures", "certificate_chain_trust",
                          "catalog_reference", "catalog_membership", "catalog_member_algorithm", "catalog_signature", "catalog_message_sha256",
                          "signed_ctl_sha256", "same_signed_ctl", "verified_member_rows", "member_witnesses", "first_unresolved_member",
                          "subject_identifier_sha256", "member_info_sha256", "member_subject_guid", "identifier_digest_hex",
                          "catalog_api_image_digest_hex", "pe_sip_image_digest_hex", "identifier_matches_image", "member_indirect_sha256")
CI_EVALUATION_FIELDS = ("ci_evaluation", "recorded_activity", "rendered_xml_utf16le_sha256", "recorded_file_kind", "manifest_fields",
                        "requested_driver_leaf_matches", "supplied_driver_flat_sha256_matches", "retained_activity_in_boot_window",
                        "declared_signatures", "reported_unsigned", "TotalSignatureCount", "PublisherTBSHash", "IssuerTBSHash", "SHA256 Flat Hash",
                        "VerificationError", "PublisherName", "IssuerName", "ValidatedSigningLevel", "successful_driver_load")
WININIT_FIELDS = ("credential_guard", "wininit_report", "config_value", "test_config_value", "auto_enabled_value", "manifest_level_value",
                 "configured_to_run_at_event", "test_mode_at_event", "auto_enabled_at_event", "isolated_process_start_succeeded",
                 "secure_kernel_running_at_event", "trace_window_reports", "secure_kernel_absence_reports", "uefi_read_failure_reports",
                 "credential_guard_running_at_trace_end", "record_reads_complete")
VBS_BOOT_FIELDS = ("vbs_boot_policy", "boot_status_value", "enable_disable_reason_value", "enable_disable_reason", "reason_indicates_enabled",
                   "vsm_policy_value", "vsm_policy_flags", "unknown_vsm_policy_bits", "system_record_interval", "checked_intermediate_records",
                   "boot_anchor_qualified", "linked_to_etl_boot", "vbs_enabled_as_reported_at_boot", "vbs_running_at_trace_end")
BCD_EVIDENCE_FIELDS = ("boot_configuration_audit", "kernel_debugger_attached_at_event", "kernel_debugger_attached_at_trace_end",
                       "unresolved_setting_count")
DRIVER_LOAD_FIELDS = ("driver_load_audit", "load_time_first_filetime", "load_time_last_filetime", "loaded_image_leaf",
                      "reported_image_hashes", "reported_signed", "reported_signed_text", "reported_signature", "reported_signature_status", "reported_sha256_matches_reference",
                      "signer_trusted_at_load", "etl_loader_instance_confirmed", "driver_resident_at_trace_end")
ETL_PLATFORM_MARKERS = ("kn.etl_capability_probe.v2", "kn.etl_platform.v1", "kn.etl_platform.v2", "kn.etl_platform.v3", "kn.etl_platform.v4",
                        "kn.etl_platform.v5", "kn.etl_ci_policy_load.v1", '"ci_policy_load"', '"policy_guid"', '"policy_hash_hex"', '"recorded_time_relation"',
                        "kn.etl_platform.v6", "kn.etl_whql_boot.v1", *('"' + key + '"' for key in WHQL_EVIDENCE_FIELDS),
                        "kn.etl_platform.v7", "kn.etl_platform.v8", "kn.etl_driver_metadata.v1", "kn.etl_driver_metadata.v2",
                        "kn.etl_platform.v9", "kn.etl_driver_metadata.v3", "kn.pe_embedded_signature.v1", "kn.pe_catalog_membership.v1",
                        "kn.etl_platform.v10", "kn.etl_ci_evaluation.v1", *('"' + key + '"' for key in CI_EVALUATION_FIELDS),
                        "kn.etl_platform.v11", "kn.etl_credential_guard.v1", *('"' + key + '"' for key in WININIT_FIELDS),
                        "kn.etl_platform.v12", "kn.etl_vbs_boot.v1", *('"' + key + '"' for key in VBS_BOOT_FIELDS),
                        "kn.etl_platform.v13", "kn.etl_boot_configuration.v1", *('"' + key + '"' for key in (*BCD_EVIDENCE_FIELDS, *BCD_SETTING_NAMES)),
                        "kn.etl_platform.v14", "kn.etl_driver_load.v1", *('"' + key + '"' for key in DRIVER_LOAD_FIELDS),
                        *('"' + key + '"' for key in DRIVER_METADATA_FIELDS),
                        "kn.etl_boot_revision.v1", "kn.etl_kernel_build.v1", "kn.etl_cpu_vendor.v1", '"common_vendor_id"', '"vendor_evidence"',
                        '"kernel_loader_records"', '"capture_time_pdb_sha256"',
                        '"single_header_matches_open_trace"', '"expected_source_evidence_sha256"', '"same_recorded_boot_start"', '"servicing_revision_at_boot"')
ETL_ROW_MARKERS = (*TRACE_QUERY_SCHEMAS, *LOADER_WINDOW_MARKERS, *READY_ORIGIN_MARKERS, *DISK_IO_MARKERS, *HARD_FAULT_MARKERS, *HANDOFF_MARKERS, *ETL_ROTATION_MARKERS, *ETL_PLATFORM_MARKERS, "kn.etl_capability_probe.v1", "saved_etl_probe", '"first_decoded_record"', '"first_payload_sha256"', '"statement_file_sha256"', '"trusted_key_sha256"', '"se_system_profile_privilege_enabled"', '"record_ordinal"', '"reported_etl_sha256"', '"expected_page_sha256"', '"event_keyword_decimal"',
                   '"source_after"', '"header_perf_frequency"', '"start_filetime"', '"sampled_thread_id"', '"paired_record_pid"', '"payload_tid"', '"image_base"',
                   '"recorded_file_name"', '"reported_rva"', '"before_record"', '"switch_ordinal"', '"new_thread_id"',
                   '"elapsed_ticks"', '"ready_records"', '"ready_flags"', '"thread_filter"', '"ready_to_switch_in_ticks"', 'kn.etl_switches.v', 'kn.etl_profile.v4', 'kn.etl_profile.v5', 'kn.etl_profile.v6', 'kn.etl_profile.v7', 'kn.etl_profile.v8', 'kn.etl_profile.v9', 'kn.etl_profile.v10', 'kn.etl_profile.v11', 'kn.etl_profile.v12',
                   '"profile_sha256"', '"logger_time_us"', '"creation_record"', '"binary_record"', '"byte_relation"',
                   '"load_events"', '"candidate_ranges"', '"method_start"', '"method_offset"', '"reported_clr_relation"', '"load_record"',
                   '"recorded_generation"', '"candidate_pid"', '"parent_pid"', '"start_record"', '"process_start_record"',
                   '"generation_scope"', '"opaque_key_comparison"', '"file_sha256"', '"reference_window"', '"file_location"',
                   '"default_base_relation"', '"file_offset"', '"max_window_bytes"', '"reference_sha256"', '"rsds_guid"', '"pdb_age"',
                   '"marker_count"', '"marker_records"', '"native_rsds"', '"reference_comparison"', '"merge_timestamp_equal"',
                   '"other_opcodes"', '"header_pid_conflicts"', '"group_mask_records"', '"profile_interval_records"',
                   '"group_masks"', '"profile_source_name"', '"payload_bytes"', '"group_mask_bracket"', '"reported_period_100ns"')

DUMP_EVIDENCE_FIELDS = tuple(frozenset(fields) for fields in (
    *((field,) for field in REBOOT_EVIDENCE_FIELDS),
    ("filetime_100ns", "property_count", "payload_sha256"),
    ("provider", "channel", "event_record_id", "system_time_utc"),
    *((field,) for field in FAULT_SITE_FIELDS),
    ("reader", "dump", "image"), ("leaf", "image_size", "checksum", "timestamp"),
    *((field,) for field in EXCEPTION_CONTEXT_FIELDS),
    ("table_offset", "declared_entries", "entry_stride"),
    ("lookup_hr", "parameters_hr"), ("index", "base", "size", "name"),
    ("expected_header_sha256", "digest_scope"), ("availability_scope", "range_evidence"),
    ("range_state", "captured_bytes", "unobserved_bytes"), ("range_offset", "state", "span_sha256"),
    ("physical_read_sequence", "native_status_domain", "win32_status"), ("range_offset", "translation_state", "translation_reason"),
    ("purpose", "candidate_levels", "file_offset", "requested_bytes"),
    ("purpose", "candidate_levels", "virtual_address", "requested_bytes"),
    ("parser_accepted", "first_file_sequence", "file_read_count"),
    ("seek_win32_status", "read_win32_status", "hash_input_bytes"),
    ("payload_receipts", "file_checks"), ("physical_receipt", "file_offset"),
    ("before_identity_matched", "before_identity_win32_status"),
    ("after_identity_matched", "after_identity_win32_status"),
    ("virtual_receipt", "physical_links"), ("virtual_read_set", "physical_read_set"),
    ("read_set_confirmed", "final_identity_matched"),
    ("recomputed_translations", "file_checks"), ("header_reparsed", "file_offsets_recomputed_from_header"),
    ("virtual_attempts", "physical_attempts"), ("original_dump_opened", "image_replay"),
    ("opening_physical_digests", "opening_digests_checked_against_reads"),
))
ETL_ROTATION_FIELDS = tuple(frozenset(fields) for fields in (
    ("expected_inventory_sha256", "trusted_key_sha256"), ("ordinal", "etl_bytes", "etl_sha256"),
    ("ordinal", "expected_bytes", "observed_bytes"), ("win32_status", "final_ordinal", "log_buffers_lost"),
    ("contiguous_inventory_verified", "closed_controller_inventory_verified"),
))
RETAINED_SCHEMAS = ("kn.process_primary_image_file.v1", "kn.timeline_image_archive.v1", "kn.timeline_image_backing.v1", "kn.timeline_image_backing_replay.v1", "kn.evidence_publication.v1", "kn.capture_clock_sample.v1", "kn.capture_clock_witness.v1", "kn.etl_canary.v1", "kn.etl_canary.v2", "kn.etl_canary.v3", "kn.etl_canary_replay.v1", "kn.etl_canary_replay.v2",
                    "kn.etl_canary_writer_witness.v1", "kn.etl_canary_observation.v1", "kn.etl_canary_observation.v2",
                    "kn.etl_canary_observation.v3", "kn.etl_canary_supervision.v1", "kn.etl_canary_supervision.v2",
                    "kn.managed_controller.v1", "kn.managed_sample_run.v1", "kn.managed_sample_replay.v1",
                    "kn.managed_controller.v2", "kn.managed_sample_run.v2", "kn.managed_sample_replay.v2",
                    "kn.managed_sample_run.v3", "kn.managed_sample_replay.v3",
                    "kn.managed_controller.v3", "kn.managed_version_run.v1",
                    "kn.managed_controller.v4", "kn.managed_reuse_run.v1",
                    "kn.managed_sample_run.v5", "kn.managed_sample_replay.v5",
                    "kn.managed_controller.v5", "kn.managed_unload_run.v1",
                    "kn.managed_sample_run.v6", "kn.managed_sample_replay.v6",
                    "kn.managed_controller.v6", "kn.managed_arithmetic_run.v1",
                    "kn.managed_sample_run.v7", "kn.managed_sample_replay.v7",
                    "kn.managed_sample_replay.v8",
                    "kn.managed_sample_run.v4", "kn.managed_sample_replay.v4",
                    "kn.etl_canary_replay.v3", "kn.etl_canary_replay.v4",
                    "kn.benchmark_retention.v1", "kn.benchmark_retained_report.v1", "kn.benchmark_original_recovery.v1",
                    "kn.process_image_source.v1", "kn.image_source_replay.v1", "kn.image_source_collection.v1", "kn.image_source_session.v1",
                    "kn.image_iat_reference.v1", "kn.minidump_iat_observation.v1", "kn.minidump_import_declaration.v1", "kn.minidump_iat_archive.v1", "kn.kmon_query_archive.v1",
                    "kn.benchmark_original_files.v1", "kn.benchmark_publisher_report.v1", "kn.benchmark_publisher_report.v2",
                    "kn.benchmark_target_scope.v1", "kn.benchmark_tuf_reference.v1", "kn.benchmark_tuf_reference.v2",
                    "kn.benchmark_tuf_reference.v3", "kn.benchmark_publisher_report.v3", "kn.publisher_history_result.v1",
                    "kn.benchmark_corpus.v2", "kn.benchmark_corpus.v3", "kn.benchmark_event_partition_report.v1",
                    "kn.benchmark_corpus.v4", "kn.benchmark_event_type_report.v1", "kn.windows_event_type.v1",
                    "kn.windows_event_reader_execution.v1", "kn.benchmark_event_reader_report.v1", "kn.benchmark_event_reader_capture.v1",
                    "kn.windows_event_host_plan.v1", "kn.windows_event_channel_export.v1", "kn.windows_event_reader_execution.v2",
                    "kn.windows_event_host_plan.v2", "kn.windows_event_channel_export.v2",
                    "kn.windows_event_submission.v1", "kn.benchmark_event_submission_capture.v1", "kn.benchmark_event_submission_report.v1",
                    "kn.benchmark_unique_events.v1", "kn.event_alert_burden_plan.v1", "kn.windows_event_subscription.v1",
                    "kn.event_alert_burden_capture.v1", "kn.event_alert_burden.v1",
                    "kn.hunt_process_burden.v1", "kn.hunt_process_burden_replay.v1", "kn.hunt_process_burden_capture.v1",
                    "kn.hunt_observation_publication.v1", "kn.hunt_observation_latency.v1", "kn.hunt_observation_plan.v1",
                    "kn.hunt_observation_registration.v1", "kn.hunt_observation_study.v1", "kn.hunt_observation_study_capture.v1",
                    "kn.hunt_observation_study_replay.v1", "kn.hunt_observation_recovery.v1",
                    "kn.hunt_observation_checkpoint.v1", "kn.hunt_observation_journal_replay.v1", "kn.hunt_observation_journal_extract.v1",
                    "kn.hunt_native_publication.v1", "kn.hunt_observation_checkpoint.v2",
                    "kn.hunt_clr_workload.v1", "kn.hunt_clr_workload_replay.v1",
                    "kn.hunt_clr_workload.v2", "kn.hunt_clr_workload_replay.v2",
                    "kn.hunt_clr_pairs_plan.v1", "kn.hunt_clr_pairs_arm.v1",
                    "kn.hunt_clr_pairs.v1", "kn.hunt_clr_pairs_replay.v1",
                    "kn.hunt_clr_pairs_capture.v1", "kn.hunt_clr_dispatch.v1",
                    "kn.hunt_clr_pairs_plan.v2", "kn.hunt_clr_pairs_arm.v2",
                    "kn.hunt_clr_pairs.v2", "kn.hunt_clr_pairs_replay.v2",
                    "kn.hunt_clr_pairs_capture.v2", "kn.hunt_clr_dispatch.v2",
                    "kn.hunt_game_plan.v1", "kn.hunt_game_arm.v1", "kn.hunt_game_cost.v1", "kn.hunt_game_cost_replay.v1",
                    "kn.game_frames_plan.v1", "kn.game_frames_arm.v1", "kn.game_frames_study.v1",
                    "kn.game_frames_replay.v1", "kn.game_frames_recovery.v1", "kn.game_frames_capture.v1",
                    "kn.game_rotation_plan.v1", "kn.game_rotation_arm.v1", "kn.game_rotation_study.v1",
                    "kn.game_rotation_checkpoint.v1", "kn.game_rotation_replay.v1", "kn.game_rotation_capture.v1",
                    "kn.game_rotation_recovery.v1",
                    "kn.defender_scan_plan.v1", "kn.defender_scan_plan.v2", "kn.defender_scan_plan.v3",
                    "kn.defender_scan_arm.v1", "kn.defender_scan_study.v1", "kn.defender_scan_replay.v1",
                    "kn.windows_event_export_capture.v1", "kn.windows_event_export_report.v1", "kn.benchmark_event_provenance_report.v1",
                    "kn.benchmark_publisher_report.v4", "kn.benchmark_publisher_report.v5",
                    "kn.benchmark_windows_reads.v1", "kn.benchmark_read_capture.v1", "kn.benchmark_read_capture.v2",
                    "kn.windows_file_read_observation.v1", "kn.windows_file_read_observer_plan.v1", "kn.benchmark_publisher_report.v6",
                    "kn.image_approval_provision.v1", "kn.saved_snapshot_diff.v1", "kn-live-dbg.timeline-reconcile.v1",
                    "kn.image_approval_policy.v2", "kn.image_approval_provision.v2", "kn.image_approval_archive_result.v1",
                    "kn.kmon_process_image_context.v1", "kn.kmon_query_input_reads.v1", "kn.temporal_input_reads.v1",
                    "kn.inherited_trace_input.v1", "kn.timeline_publisher_assessment.v1",
                    "kn.timeline_deployment_assessment.v1", "kn.image_deployment_rule.v1", "kn.timeline_windows_signature.v1")
RETAINED_SCHEMAS += ("kn.hunt_workload_costs.v1", "kn.hunt_workload_coverage.v1",
                     "kn.hunt_workload_coverage.v2", "kn.hunt_workload_costs.v2",
                     "kn.hunt_clr_checkpoint.v1", "kn.hunt_clr_checkpoint_receipt.v1",
                     "kn.hunt_clr_checkpoint_replay.v1", "kn.hunt_clr_checkpoint_dispatch.v1",
                     "kn.hunt_clr_reader_start.v1", "kn.hunt_clr_publication_replay.v1",
                     "kn.hunt_clr_progress_plan.v1", "kn.hunt_clr_progress.v1", "kn.hunt_clr_progress_receipt.v1", "kn.hunt_clr_progress_replay.v1",
                     "kn.hunt_clr_overhead_plan.v1",
                     "kn.hunt_workload_coverage.v3", "kn.hunt_workload_costs.v3",
                     "kn.page_queue_evidence.v1",
                     "kn.balanced_ceiling_plan.v1", "kn.balanced_ceiling_evaluation.v1",
                     "kn.registered_poll_intervals.v1", "kn.page_ceiling_exclusions.v1", "kn.page_ceiling_guard.v1",
                     "kn.page_ceiling_plan.v1", "kn.page_ceiling_snapshot.v1", "kn.page_ceiling_evaluation.v1")
RETAINED_MARKERS = (*RETAINED_SCHEMAS, '"original_file_identity"', "process-creation-image:", '"primary_image_file"', '"compare_creation_image"', '"process_creation_image"', "volume-file:", '"original_event_sha256"', '"file_object"', "image-mapping", "file-object-at-load", '"tiSessionLoss"', '"ti_session_loss_json"', '"ti_session_loss_sampled"', '"lastRequestFiletime"', '"kernelRingLoss"', '"kernel_ring_loss_status"', '"tiRecentRing"', '"missingSequences"', '"ti_ring_missing_sequences"', '"ti_generation_changes"', '"snapshotBootSource"', '"comparedEvents"', '"acquisition"', '"local_boot_receipt"', '"baseline_boot_source"', '"current_boot_source"', '"delegated_roles"', '"delegated_role_checks"', '"delegation_search"', '"role_check_indices"', '"delegated_role"', '"snapshot_link"',
                    '"kmon_process_context"', '"bundle_boot_pointer"', '"creation_filetime"', "allocation-query:",
                    '"input_reads"', '"retained_unread_sha256"', '"different_input_reads"', '"limit_bytes"',
                    '"read_gap"', '"historical_observation"', '"historical_read"', '"replay_read"', '"replay_stdout_sha256"', '"matching_input_roles"',
                    '"recipe_file_sha256"', '"comparison_sha256"', '"historical_context_status"', '"current_context_status"', '"removed_copy_files"',
                    '"lastPositiveTiSessionLoss"', '"readEarlierGeneration"', '"ti_session_loss_generation"',
                    '"ti_session_loss_status"', '"ti_read_earlier_generation"',
                    '"tiExcludedCallbacks"', '"lastTiCallbackLoss"', '"ti_callback_loss_generation"', '"ti_excluded_callbacks_json"', '"rtLostBuffer"',
                    '"ti_etw_header_json"', '"etwHeader"', '"processorIndex"',
                    '"lastReaderGap"', '"ti_ring_reader_gap_json"', '"outsideHistory"', '"byProcessor"',
                    '"requested_cpu"', '"write_win32"', '"rejected_on_cpu"', '"invalid_canary_records"', '"processor_index"', '"replay_complete"',
                    '"canary_placement"', '"canary_begin_qpc"', '"canary_end_qpc"', '"canary_raw_timestamp"',
                    '"canary_code"', '"canary_context"', '"canary_site_pc"', '"canary_window_sha256"',
                    '"canary_report_sha256"', '"delivered_markers"', '"contexts_replayed"',
                    '"rejected_writes_reported"', '"writer_lifetime_independently_verified"',
                    '"writer_witness_sha256"', '"writer_witness"', '"witness_ready_qpc"', '"witness_begin_qpc"', '"witness_end_qpc"',
                    '"observer_challenge"', '"observer_python_sha256"', '"observer_package_sha256"', '"observer_statement_sha256"',
                    '"supervisor_key_sha256"', '"observer_authentication"', '"supervisor_begin_qpc"', '"supervisor_end_qpc"',
                    '"supervisor_challenge"', '"supervisor_target"', '"supervisor_marker_qpc"',
                    '"collector_launch_verified"', '"target_lifetime_verified"',
                    '"observer_exit_filetime"', '"supervisor_signature_verified"', '"observer_runtime_attested"',
                    '"writer_lifetime_source"', '"supervisor_writer_ready_qpc"', '"supervisor_writer_exit_observed_qpc"',
                    '"nettrace_sha256"', '"managed_receipt_sha256"', '"sample_stacks_sha256"', '"nettrace_begin_qpc"',
                    '"nettrace_end_qpc"', '"capture_sequence"', '"leaf_pc"', '"target_thread_created"',
                    '"jit_code_hex"', '"jit_code_sha256"', '"jit_trace_sha256"', '"code_read_pair"',
                    '"code_window_sha256"', '"code_window_status"',
                    '"version_archive_sha256"', '"version_rejit_id"', '"jit_versions"', '"version_rounds"', '"version_witness"',
                    '"reuse_archive_sha256"', '"method_generations"', '"reuse_witness"', '"bodies_sha256"', '"method_generation"',
                    '"unload_archive_sha256"', '"unload_witness"', '"unload_issues"',
                    '"arithmetic_etl_sha256"', '"arithmetic_archive_sha256"', '"arithmetic_etl"', '"matching_observer_reads"',
                    '"merged_etl"', '"merged_profile"', '"merged_etl_signed"', '"matching_arithmetic_events"',
                    '"signed_reused_starts"', '"matched_profile_pairs"', '"profile_actor_bounds"',
                    '"profile_clock_checked"', '"shifted_event_timestamps"', '"max_event_delta_qpc"',
                    '"observation_intervals"', '"observation_window"', '"initial_max_gap_deltas"',
                    '"longest_unobserved_ms"', '"gap_from_reply"', '"gap_to_reply"',
                    '"native_ledger_ms"', '"dispatch_upper_bounds_ms"', '"ready_to_admission_ms"',
                    '"longest_gap_phase"', '"exceeded_by_phase"', '"admitted_after_limit"',
                    '"startup_schedule"', '"startup_study"', '"startup_measurement"', '"pace_event"',
                    '"spawn_event"', '"ready_to_group_confirmation_ms"', '"release_to_admission_ms"',
                    '"initial_wait_max_ms"', '"first_launch_to_last_confirmation_ms"', '"minuend_slot"',
                    '"steady_schedule"', '"steady_campaign"', '"steady_rounds"', '"phase_measurements"',
                    '"last_warmup_reply"', '"roster_change_ms"', '"admission_intervals_ms"', '"peak_revisit"',
                    '"recovery_schedule"', '"recovery_campaign"', '"recovery_markers"', '"original_trajectories"',
                    '"membership_rechecks"', '"longest_skip_censuses"', '"recovered_to_first_ms"',
                    '"original_gap_deltas_ms"', '"selection_by_tier"', '"removal_gap"', '"pids"',
                    '"entry_schedule"', '"entry_campaign"', '"entry_order"', '"entry_waits"', '"initial_crossings"',
                    '"original_deltas"', '"attach_event"', '"marker_to_admission_ms"', '"pressure_increase_ms"', '"parent"',
                    '"image_schedule"', '"image_campaign"', '"sweep_fixture_sha256"', '"sweep_file_id"', '"sweep_slices"',
                    '"sweep_passes"', '"image_begin_event"', '"observed_stop_qpc"', '"slice_completions"', '"begin_qpc"',
                    '"stop_crossing_ms"', '"burst_schedule"', '"burst_campaign"', '"burst_rounds"', '"burst_overlap"',
                    '"burst_verified"', '"drain_crossing_ms"', '"resident_peak_ms"',
                    '"pipeline_schedule"', '"pipeline_campaign"', '"pipeline_rounds"',
                    '"max_preparation_censuses"', '"preparation_censuses"', '"handoff_to_admission_ms"',
                    '"pipeline_overlap"', '"pipeline_verified"', '"launch_dispatch_intersections"',
                    '"admission_crossing_ms"',
                    '"admission_schedule"', '"admission_campaign"', '"admission_rounds"',
                    '"admission_batch_size"', '"batch_censuses"', '"admission_batches"',
                    '"first_before_full"', '"early_success_intersections"', '"newcomer_rank_deltas"',
                    '"removal_schedule"', '"removal_campaign"', '"removal_rounds"',
                    '"exit_witnesses"', '"stop_request_event"', '"drain_to_request_ms"',
                    '"request_to_ack_ms"', '"ack_to_confirmation_ms"', '"drain_to_last_sent_ms"',
                    '"drain_to_last_ack_ms"', '"drain_to_last_confirmation_ms"', '"confirmation_to_roster_ms"',
                    '"removal_overlap"', '"previous_to_drain_ms"', '"workload_controller_line"',
                    '"page_io_json"', '"page_publication_json"', '"read_end_to_close_us"', '"read_end_to_failed_return"',
                    '"capture_collection_id"', '"flush_end_to_close"', '"no_read_origin"', '"writer_return_us"',
                    '"artifact_io_json"', '"artifact_publication_json"', '"last_read_to_publication_us"',
                    '"primary_rename_us"', '"segment_accepted_us"', '"evidence_ledger_rename_us"',
                    '"image_ledger_rename_us"', '"closure_segment_accepted_us"', '"primary_in_transaction"',
                    '"last_read_to_incomplete_return"', '"rename_to_acceptance"', '"timed_reads"',
                    '"sweep_io_json"', '"sweep_publication_json"', '"trigger_read_set_id"',
                    '"interleaved_family"', '"interleaved_id"', '"interleaved_start_us"',
                    '"interleaved_end_us"', '"manifest_start_us"', '"manifest_end_us"',
                    '"manifest_rename_us"', '"interleaved_pages"', '"interleaved_bundles"',
                    '"manifest_service"', '"uncommitted_service"', '"pending_since_us"',
                    '"capture_backpressure_relieved"', '"capture_backpressure_timeouts"', '"capture_timing"',
                    '"capture_wait_outcomes"', '"capture_gap_us"', '"read_minus_dispatch_us"', '"before_dispatch_us"',
                    '"after_dispatch_us"', '"initial_queue_to_writer_us"', '"writer_to_last_queued_us"',
                    '"writer_to_last_close_us"', '"capture_read_to_queue_us"', '"after_dispatch_distribution"',
                    '"longest_after_dispatch"', '"selected_capture"', '"capture_comparison"', '"capture_pairs"',
                    '"capture_deltas"', '"prior_writer_page"', '"capture_totals"',
                    '"room_at_start_gaps"', '"room_at_start_us"', '"longest_with_room"',
                    '"writer_progress"', '"writer_pop_limit"', '"writer_progress_totals"',
                    '"before_first_pop_us"', '"first_to_last_relief_us"', '"same_drain_pops"',
                    '"checkpoint_pop"', '"relief_to_checkpoint_or_resume_us"', '"after_checkpoint_us"',
                    '"waits_reaching_checkpoint"', '"longest_writer_wait"', '"selected_writer_wait"',
                    '"writer_progress_comparison"', '"writer_progress_pairs"', '"writer_progress_deltas"',
                    '"writer_overruns"', '"through_first_pop"', '"through_resume"',
                    '"run_wait_crossing"', '"writer_wait_timeline"', '"wait_slices"',
                    '"page_crossing_slice"', '"run_wait_before_us"', '"first_pop_number"',
                    '"wait_offset_us"', '"wait_step"', '"slice_number"',
                    '"page_excess_us"', '"run_excess_us"', '"idle_after_turn"',
                    '"idle_part"', '"turn_kind"', '"request_number"',
                    '"diagnostic_idle_budget"', '"extended_drains"',
                    '"idle_diagnostic_drains"', '"admitted_to_last_decision"',
                    '"admitted_after_last_pop"', '"space_crossings"', '"selection_depth"',
                    '"last_pop_to_exit_us"', '"exit_to_last_decision_us"',
                    '"writer_runtime_profile"', '"writer_runtime_observations"', '"writer_runtime_enabled"',
                    '"worker_delivery_profile"', '"worker_delivery_observations"', '"worker_delivery_enabled"',
                    '"worker_activity_profile"', '"worker_activity_observations"', '"worker_activity_enabled"',
                    '"enclosing_delta"', '"inside_delta"', '"outside_pair_us"',
                    '"between_queries_us"', '"successful_inside"', '"boundary_read_us"',
                    '"claimed_rounds"', '"observer_read_us"',
                    '"queue_worker_delivery"', '"preparation_queue_us"', '"initial_metadata_queue_us"',
                    '"later_content_queue_us"', '"initial_content_queue_us"', '"later_metadata_queue_us"',
                    '"waiter_mask"', '"last_false_us"', '"release_to_run_us"',
                    '"release_to_wait_enter_us"',
                    '"queue_to_notify"', '"notify_to_release"', '"release_to_return"', '"return_to_pick"',
                    '"queue_writer_runtime"', '"writer_elapsed_us"', '"consumer_cycle_profile"', '"consumer_cycles"', '"consumer_cycle_observations"',
                    '"consumer_sampling_ms"', '"cycle_increases"', '"added_cycles"', '"state_copy_to_filter"',
                    '"consumer_state_profile"', '"state_readings"', '"scheduler_state"',
                    '"consumer_dispatch_profile"', '"dispatch_readings"', '"dispatch_totals"',
                    '"dispatch_attempts"', '"failed_dispatch_reads"', '"dispatch_coverage"',
                    '"profiled_dispatch_runs"', '"disabled_dispatch_runs"', '"adjacent_dispatch_pairs"',
                    '"counter_status"', '"dispatch_start_offset_us"', '"dispatch_end_offset_us"',
                    '"dispatch_win32"', '"shutdown_dispatch"', '"missing_shutdown_waits"',
                    '"first_excess_from_start_us"', '"late_writer_intersections"', '"with_dispatch_profile"',
                    '"with_dispatch_pair"', '"with_switch_increase"', '"increasing_dispatch_pairs"',
                    '"unchanged_dispatch_pairs"', '"fill_wake_intervals"',
                    '"consumer_state_sampling_ms"', '"state_counts"', '"state_boundary_queries"',
                    '"interior_state_samples"', '"state_observations"', '"state_queries"',
                    '"late_state_counts"', '"relative_to_notify"', '"late_wakes_with_state"',
                    '"late_wakes_without_state"',
                    '"last_record_dispatch"', '"dispatch_bracket_us"', '"exit_to_decision_parts_us"',
                    '"diagnostic_admissions"', '"shutdown_origin"', '"shutdown_origin_totals"',
                    '"shutdown_origin_comparison"', '"shutdown_origin_pairs"', '"shutdown_origin_deltas"',
                    '"refill_timing"', '"refill_totals"', '"extra_turn_refills"',
                    '"carried_into_idle"', '"through_extra_callback"', '"admitted_before_deadline"',
                    '"at_turn_end"', '"queued_before_deadline"', '"end_attempts"',
                    '"post_turn"', '"post_turn_totals"', '"post_turn_windows"',
                    '"post_turn_waits"', '"post_turn_comparison"', '"post_turn_pairs"',
                    '"post_turn_deltas"', '"turn_occupancy"', '"occupancy_totals"',
                    '"turn_state"', '"turn_depth_min"', '"turn_depth_max"',
                    '"after_deadline_before_wake"', '"throttled_before_deadline"', '"last_pop_refill"',
                    '"depth_after_pop"', '"throttle_phase"', '"pop_to_throttle_us"',
                    '"shutdown_crossing"', '"shutdown_crossings"',
                    '"crossing_phase"', '"turn_to_crossing_us"',
                    '"wake_depth_min"', '"wake_depth_max"',
                    '"above_before_deadline_us"', '"above_after_deadline_us"',
                    '"shutdown_excess"', '"surviving_admission"', '"admitted_minus_deadline_us"',
                    '"diagnostic_residence"', '"diagnostic_age_us"', '"diagnostic_wait_parts_us"',
                    '"diagnostic_budgets"', '"budget_expiry"', '"budget_overrun_us"',
                    '"expiry_phase"', '"expiry_phases"', '"overrun_parts_us"',
                    '"unlocked_overrun_min_us"', '"queue_at_expiry"', '"depth_before_tick"',
                    '"overrun_progress"', '"insertions_on_tick"', '"removals_on_tick"',
                    '"last_pop_number"', '"turn_number"', '"drain_number"',
                    '"budget_exits"', '"unmeasured_budget_slots"',
                    '"oldest_diagnostic"', '"drain_kind"', '"unknown_wake"',
                    '"diagnostic_waits"', '"first_post_kind"',
                    '"shutdown_boundaries"', '"survivors_before"', '"survivors_on"',
                    '"survivors_after"', '"first_excess_offset_us"', '"unclocked_slots"',
                    '"without_extra"', '"after_extra"',
                    '"late_queue"', '"late_queue_totals"', '"peak_waiting_pages"',
                    '"late_queue_comparison"', '"late_queue_pairs"', '"late_queue_deltas"',
                    '"page_wait_us"', '"shared_us"',
                    '"until_first_deadline_us"', '"deadline_to_wake_us"', '"wake_to_exit_us"',
                    '"before_windows_us"', '"between_windows_us"', '"exit_to_first_pop_us"',
                    '"unmatched_first_pop_us"', '"first_to_resume_us"', '"after_turns"',
                    '"end_windows"', '"waiting_windows"', '"matched_pages"',
                    '"page_cost_comparison"', '"page_cost_pairs"', '"page_cost_deltas"',
                    '"page_cost_totals"', '"page_file_us"', '"page_overrun"',
                    '"overrun_file_us"', '"overrun_waiting_us"', '"page_flush_us"',
                    '"first_setup_us"', '"later_setup_us"', '"late_page_count"',
                    '"wait_handoff_schema"', '"notice_handoff"', '"observed_at_wake"',
                    '"first_post"', '"notice_handoffs"', '"notice_relock_us"',
                    '"posts_during_relock"', '"notify_to_wake_us"', '"post_minus_writer_start_us"',
                    '"notify_minus_writer_start_us"', '"wake_minus_writer_start_us"',
                    '"admitted_after_image_selection"', '"cpu_bracket_us"', '"record_parts_us"',
                    '"terminal_record"', '"before_record_us"', '"after_record_us"',
                    '"persistence_queue_peak"', '"capture_backpressure_waits"', '"capture_backpressure_us"',
                    '"stop_before_us"', '"stop_after_us"', '"read_overlap"',
                    '"pending_overlap_us"', '"wait_during_service_us"', '"wait_outside_service_us"',
                    '"zero_length_reads"', '"read_calls_with_io"', '"waiting_with"',
                    '"capture_depth_before"', '"capture_accepted"', '"capture_rejected"',
                    '"active_wait_since_us"', '"receipt_rejected"', '"pressure_waits"',
                    '"pressure_sleep_us"', '"pressure_peak"', '"event_ready_us"',
                    '"first_wait_us"', '"event_start_us"', '"observed_wait_us"',
                    '"consumer_action_us"', '"close_to_hash"', '"close_to_return"',
                    '"push_start_us"', '"push_end_us"', '"reporting_intervals"',
                    '"missing_receipts"', '"reporting_coverage"', '"receipt_unknown"',
                    '"diagnostic_drain_json"', '"drain_summary"', '"drain_batches"',
                    '"drain_calls"', '"between_drains"', '"drain_start_us"',
                    '"depth_before_pop"', '"pop_number"', '"record_begin_us"',
                    '"relief_crossings"', '"consumer_wait"', '"wait_pops"',
                    '"wait_depth"', '"resume_pops"', '"relief_pop"',
                    '"wait_to_relief"', '"relief_to_resume"', '"drain_metrics"',
                    '"wait_decomposition"', '"wait_to_first_pop"', '"first_pop_to_relief"',
                    '"lock_to_unlock"', '"filter_to_release"',
                    '"exit_check_us"', '"pop_check_us"', '"first_check_us"', '"first_check_ms"', '"first_budget_exits"', '"to_first_check"',
                    '"worker_signals"', '"worker_waiters"', '"after_submit"', '"after_take"',
                    '"after_abandon"', '"after_cancel"', '"after_expiry"', '"metadata_apply"',
                    '"take_return_us"', '"matched_us"', '"disposition_us"', '"installed_us"',
                    '"slot_checked_us"', '"slot_open"', '"handoff_elapsed_ms"', '"apply_end_us"',
                    '"metadata_application"', '"metadata_parts_us"', '"remaining_setup_us"', '"apply_us"',
                    '"first_budget_check"', '"from_prepared"', '"budget_to_return"',
                    '"ring_publication"', '"ring_prepare"', '"ring_publish"',
                    '"ring_detach"', '"ring_unlock"', '"ring_retire"',
                    '"record_stage_ends_us"', '"record_cost"', '"record_stages"',
                    '"consumer_progress"', '"post_unlock_intervals"', '"post_unlock_progress"',
                    '"fill_observations"', '"fill_deadline_counts"', '"unused_fill_deadlines"',
                    '"fill_deadline_phase"', '"fill_notification"', '"fill_to_wake"',
                    '"first_fill_posts"', '"fills_during_relock"', '"fills_without_turn"',
                    '"insertion_minus_deadline_us"', '"post_minus_deadline_us"', '"notify_minus_deadline_us"',
                    '"wake_minus_deadline_us"', '"return_minus_deadline_us"', '"seen_minus_deadline_us"',
                    '"writer_insertions"', '"traversal_inserted"', '"traversal_insertions"',
                    '"writer_overlap_us"', '"writer_overlaps"', '"cycle_interval"',
                    '"between_cycle_reads"', '"between_reads_us"', '"equal_cycle_pairs"',
                    '"writer_insertions_between_equal_reads"', '"fill_runs"', '"unlock_runs"',
                    '"unlock_bounds"', '"post_unlock_min_us"', '"pops_with_insertion"',
                    '"through_unlock_us"', '"to_insertion_us"',
                    '"pop_handoff_schema"', '"pop_handoff"', '"exit_space_notice"',
                    '"pop_lock"', '"empty_pop_lock"', '"lock_request_us"',
                    '"lock_acquired_us"', '"pop_lock_parts_us"', '"empty_lock_parts_us"',
                    '"check_to_lock"', '"lock_acquisition"', '"acquired_to_removal"',
                    '"pop_lock_peaks"', '"last_pop_lock"', '"end_from_expiry_us"',
                    '"pop_return_us"', '"entry_check_us"', '"completion_check_us"',
                    '"completion_return_us"', '"deferred_crossing"', '"space_notice"',
                    '"pop_handoff_metrics"', '"writer_handoffs"', '"deferred_notice"',
                    '"previous_entry_us"', '"other_to_first_pop_us"', '"notice_bracket_us"',
                    '"before_record_parts_us"',
                    '"classification_schema"', '"classification_ends_us"', '"category_lookup"',
                    '"classification_metrics"', '"classification_parts_us"',
                    '"longest_classification"', '"wait_during_classification"',
                    '"prepare_ends_us"', '"record_thread_cpu"', '"prepare_parts"', '"record_cpu_samples"',
                    '"prepare_part_metrics"', '"longest_prepare"', '"wait_during_record"', '"record_preparation"',
                    '"before_100ns"', '"bracket_us"', '"watch_write"',
                    '"log_states"', '"first_utf8_hex"', '"saved_sha256"',
                    '"reference_format_us"', '"current_format_us"', '"record_stage_metrics"',
                    '"event_log_sha256"', '"print_queued"', '"flush_succeeded"',
                    '"consumer_entry_us"', '"status_checked_ms"', '"status_due_ms"',
                    '"post_drain_ends_us"', '"gap_stages"', '"consumer_gaps"',
                    '"drain_tail"', '"consumer_activities"', '"pipeline_status_events"',
                    '"after_drains"', '"gap_metrics"', '"wait_outside_stages"',
                    '"observation_delays"', '"caller_metrics"', '"status_costs"',
                    '"image_opportunities"', '"wait_depths"', '"image_delays"',
                    '"pre_image_calls"', '"queue_wait_returns"', '"image_drain_runs"',
                    '"analysis_turns"', '"ready_service"', '"selection_ms"',
                    '"stage_opportunities"', '"peer_ingested"', '"peer_dropped"',
                    '"scheduled_images"', '"analysis_load_runs"', '"dispatch_to_pop"',
                    '"preparation_waves"', '"preparation_delivery"', '"preparation_load_runs"',
                    '"compare_start_us"', '"ready_to_take_us"', '"metadata_preparation"', '"content_preparation"',
                    '"slot_checks"', '"slot_check_span_us"', '"slot_denials"',
                    '"analysis_idle_json"', '"signal_to_claim"', '"deadline_limited_turns"',
                    '"analysis_wait_lag_json"', '"analysis_wait_lag"', '"late_writer_intervals"',
                    '"late_wake_queues"', '"throttle_from_deadline_us"', '"notify_from_deadline_us"',
                    '"throttle_timing"', '"throttled_writer_us"', '"gate_lag_us"',
                    '"repeat_series"', '"repeat_summary"', '"repeat_pairs"',
                    '"development_screen"', '"excluded_recordings"', '"unrecorded_attempts"',
                    '"pressure_roster"', '"pressure_roster_sha256"', '"evaluation_plans"', '"development_snapshots"',
                    '"journal_steps"', '"commit_entry_us"', '"members_verified_us"',
                    '"transaction_check_start_us"', '"transaction_check_end_us"', '"member_checks"',
                    '"check_start_us"', '"check_end_us"', '"open_start_us"', '"open_end_us"',
                    '"stream_start_us"', '"stream_end_us"', '"digest_end_us"', '"document_end_us"',
                    '"verified_members"', '"verification_parts_us"', '"p99_verification_overlap_us"',
                    '"measured_verifications"', '"unmeasured_verification_slots"',
                    '"p99_read_to_close_us"', '"p99_overrun"', '"p99_deadlines"', '"late_p99_slots"',
                    '"ranked_startup_us"', '"ranked_job_gaps"', '"p99_late_service_us"',
                    '"p99_late_journal_us"', '"p99_late_verification_us"',
                    '"before_initial_image"', '"after_content_pickup"', '"before_initial_bundle"',
                    '"before_writer_launch"', '"after_writer_launch"',
                    '"stream_and_hash"', '"pinned_reference"', '"finish_member"',
                    '"segment_save_start_us"', '"segment_flush_start_us"', '"segment_flush_end_us"',
                    '"segment_save_end_us"', '"chunk_start_us"', '"chunk_save_start_us"',
                    '"chunk_flush_start_us"', '"chunk_flush_end_us"', '"chunk_save_end_us"',
                    '"chunk_verified_us"', '"writer_files"', '"flush_exposure"',
                    '"waiting_through_flush"', '"joined_during_flush"', '"queued_page_us"',
                    '"flush_work_us"', '"longest_flush"', '"largest_flush_exposure"',
                    '"selected_flush"', '"p99_writer_page"', '"journal_service"',
                    '"measured_journals"', '"unmeasured_journal_slots"', '"journal_attempts"',
                    '"service_parts_us"', '"journal_parts_us"', '"p99_service_overlap_us"',
                    '"p99_journal_overlap_us"', '"through_member_checks"', '"segment_before_flush"',
                    '"segment_flush"', '"segment_after_flush"', '"chunk_before_flush"',
                    '"chunk_flush"', '"chunk_after_flush"',
                    '"p99_queue_parts_us"', '"p99_queue_delta_us"', '"p99_queue_delta_sum_us"', '"backlog_reader_sha256"',
                    '"repeat_slots"', '"abba_blocks"', '"unmeasured_metrics"',
                    '"within_arm_span"', '"by_pair_order"', '"signed_changes"',
                    '"median_span"', '"candidate_ranges"', '"intact_blocks"',
                    '"p99_phase_delta_us"', '"p99_phase_us"', '"p99_phase_delta_sum_us"',
                    '"tied_pages"', '"median_delta"', '"candidate_range"',
                    '"late_writer_overlap"', '"lag_part"', '"after_deadline_us"',
                    '"intervals_with_profile"', '"intervals_with_state"', '"late_returns"',
                    '"total_lag_us"', '"max_lag_us"', '"skipped_lag_us"',
                    '"no_post_lag_us"', '"before_notify_lag_us"', '"after_notify_lag_us"',
                    '"relock_lag_us"',
                    '"poll_gaps"', '"poll_phases_us"', '"poll_excess_us"', '"past_poll_limit"',
                    '"observer_phases_us"', '"poll_progress"', '"poll_excess_by_phase_us"', '"poll_gap_summary"',
                    '"observer_detail_us"', '"observer_timing_us"', '"observer_timing_required"',
                    '"observer_timing_required_by_side"',
                    '"state_call"', '"sampler_wait"', '"past_sampler_period"', '"to_sampler_wait"',
                    '"earlier_first_reads"', '"wait_to_return_us"', '"maximum_extra_turns_per_window"',
                    '"idle_report"', '"idle_windows"', '"idle_timing"',
                    '"diagnostic_fill_depth"', '"fill_not_before_ms"', '"fill_idle"', '"fill_windows"', '"fill_turns"', '"fill_wakes"', '"queue_fill"',
                    '"diagnostic_not_before_ms"',
                    '"queue_refill"', '"fill_pops"', '"insert_to_post_us"', '"post_to_seen_us"',
                    '"post_to_poll_us"', '"woke_wait"',
                    '"backlog_policy"', '"entry_backlog"', '"entry_backlog_idle"',
                    '"entry_without_budget"', '"ordinary_drain_exit"', '"ordinary_pops"',
                    '"backlog_windows"', '"backlog_turns"', '"backlog_idle"', '"idle_entry_queue"',
                    '"backlog_turn_ms"', '"backlog_retry"', '"eligible_windows"', '"notice_turns"',
                    '"expired_windows"', '"retry_pops"', '"retry_windows"',
                    '"shutdown_queue"', '"shutdown_timing"', '"capture_result_sequence"',
                    '"last_receipt_sequence"', '"last_service_poll"', '"before_idle"', '"last_event_return"',
                    '"completion_poll"', '"capture_joined"', '"writer_joined"', '"after_drain"',
                    '"queue_depths"', '"last_ordinary_turn"', '"final_idle_window"', '"through_capture_join"',
                    '"through_writer_join"', '"final_cleanup"', '"after_last_callback"', '"late_capture_result"',
                    '"late_writer_receipt"', '"capture_join_us"', '"writer_join_us"',
                    '"completion_to_status_us"',
                    '"handoff_no_budget"', '"deferred_metadata_ticket"', '"deferred_metadata_claim"',
                    '"admission_intervals_us"', '"prior_bundle_us"', '"wait_for_admission_us"',
                    '"admit_to_metadata_us"', '"metadata_to_pickup_us"', '"pickup_to_request_us"', '"request_to_ready_us"', '"ready_to_first_read_us"',
                    '"idle_load_limits"', '"idle_load_attempts"', '"idle_load_results"',
                    '"idle_load_metrics"', '"idle_measurements"', '"idle_image_waves"',
                    '"idle_content_groups"', '"content_ready_phase"',
                    '"writer_interrupts"', '"held_file_hints"', '"image_check_ms"', '"before_us"', '"claimed_ms"',
                    '"end_wake_us"', '"end_wait_us"', '"end_relock_us"',
                    '"end_wait_late_us"', '"end_relock_late_us"', '"writer_end_parts"',
                    '"worker_dispatch"', '"preparation_dispatch"', '"preparation_stages_us"', '"longest_wave"',
                    '"queue_to_release_us"', '"release_to_pick_us"', '"pick_to_start_us"', '"sole_requests"', '"with_waiters"',
                    '"metadata_queue_us"', '"metadata_worker_us"', '"metadata_publish_us"', '"metadata_ready_to_take_us"',
                    '"content_queue_us"', '"content_worker_us"', '"content_publish_us"', '"content_ready_to_take_us"',
                    '"image_timing"', '"scheduled_reads"', '"writer_offsets_us"', '"prior_consumer_us"',
                    '"image_occupancy_us"', '"image_comparison"', '"image_pairs"', '"image_deltas"',
                    '"image_timing_totals"', '"before_prior_call_us"', '"in_prior_call_us"', '"prior_call_us"',
                    '"admit_after_start_us"', '"read_after_start_us"', '"page_after_start_us"',
                    '"end_wait_drains"', '"crossing_to_sample_us"', '"idle_to_writer_wait"', '"extra_drains"',
                    '"queue_pressure_parts_us"', '"writer_pressure_parts_us"',
                    '"page_queue_us"', '"page_queue_parts_us"', '"page_backlog_arms"',
                    '"page_backlog_slots"', '"own_dispatch_to_close_us"', '"writer_work_us"',
                    '"longest_read_to_close"', '"queue_over_limit"', '"read_to_queue_us"',
                    '"pressure_builds"', '"paired_sha256"', '"replay_sha256"', '"pressure_arms"',
                    '"pressure_pairs"', '"pressure_deltas"', '"pressure_totals"',
                    '"run_wait_us"', '"read_to_close_us"', '"read_to_close_p99_us"',
                    '"adjacent_waits"', '"adjacent_wait_us"', '"first_pop_us"',
                    '"pre_pop_before_us"', '"pre_pop_late_us"', '"pre_pop_other_us"',
                    '"pop_to_space_us"', '"max_writer_wait_us"', '"max_read_to_close_us"',
                    '"max_poll_gap_us"', '"max_page_to_read_us"', '"candidate_minus_baseline"',
                    '"writer_intervals"', '"writer_page"', '"wait_to_resume_us"',
                    '"to_first_relief_us"', '"between_reliefs_us"', '"additional_reliefs"',
                    '"last_relief_to_resume_us"', '"condition_intersections"', '"overlap_begin_us"',
                    '"overlap_end_us"', '"writer_start_minus_deadline_us"', '"consumer_return_lag_us"',
                    '"writer_wait_parts"', '"early_writer_claims"', '"early_writer_relief"',
                    '"page_pressure"', '"page_only_turns"', '"writer_check"', '"writer_idle"',
                    '"writer_wakeups"', '"wait_in_condition_us"', '"first_relief_in_turn"', '"pressure_turns"',
                    '"wait_to_claim_us"', '"raised_us"', '"first_crossing_us"',
                    '"blocking_waits"', '"window_tick_ms"', '"wait_requests"', '"checks_before"',
                    '"expired_at_entry"', '"return_lag_us"', '"post_turn_blocked_us"', '"post_turn_outside_us"',
                    '"wait_breakdown"', '"entry_delay_us"', '"wait_overrun_us"',
                    '"image_content_handoff_json"', '"content_handoff"', '"worker_handoff"', '"routed_recheck"',
                    '"pending_io"', '"clear"',
                    '"idle_writer"',
                    '"observer_query_failures"', '"overdue_observed_flushes"',
                    '"flush_io_queries"', '"overdue_io_queries"',
                    '"writer_flush_observer"', '"writer_enter_us"', '"writer_leave_us"', '"observer_joined_us"',
                    '"before_io"', '"after_io"', '"io_win32"', '"io_pending"', '"state_begin_us"',
                    '"state_end_us"', '"state_win32"', '"writer_state"', '"flush_views"', '"observed_flushes"',
                    '"unassigned_views"', '"usable_flush_views"', '"overdue_flush_views"',
                    '"flush_state_counts"', '"overdue_state_counts"', '"late_queue_union_us"',
                    '"late_queue_flush_us"',
                    '"reference_recheck"', '"recheck_exercised"', '"recheck_deferred_pairs"', '"recheck_elapsed_us"',
                    '"recheck_lookup_us"', '"recheck_compare_us"', '"recheck_prequeued"',
                    '"recheck_poll_lookup_us"', '"recheck_poll_compare_us"', '"recheck_poll_elapsed_us"',
                    '"recheck_deferred"', '"cached_open"', '"apply_to_compare_end_us"',
                    '"lookup_begin_us"', '"lookup_end_us"', '"cached_open_us"', '"open_begin_us"', '"compared_us"',
                    '"content_origins"', '"drain_to_request_us"', '"metadata_in_drain"',
                    '"end_to_ordinary_poll_us"', '"ordinary_poll_gap_us"', '"read_to_ordinary_poll_us"',
                    '"in_extra_turn"', '"extra_pops"', '"extra_images"', '"extra_peers"',
                    '"drain_end_us"', '"wait_crossings"', '"resume_crossings"',
                    '"relief_us"', '"resume_depth"', '"record_end_us"',
                    '"sent"', '"wait_start"', '"received"',
                    '"marker_to_first_batch_ms"', '"full_census_reply"', '"before_full_selection"',
                    '"cpu_profile_ordinal"', '"cpu_sample_qpc"', '"cpu_method_offset"',
                    '"eventpipe_ordinal"', '"eventpipe_qpc"', '"eventpipe_method_offset"',
                    '"arithmetic_jit_record"', '"arithmetic_load_record"', '"arithmetic_unload_record"', '"child_code_record"',
                    '"child_hash_agrees"', '"child_region_agrees"', '"thread_reuse_pairs"', '"first_eventpipe_ordinal"',
                    '"second_eventpipe_ordinal"', '"arithmetic_thread_samples"', '"sequence_point_ticks"', '"stack_interval"',
                    '"sampled_digest_change"',
                    '"thread_owner_pid"', '"thread_wait_before"', '"process_create_filetime_at_exit"', '"process_wait_after"', '"thread_wait_after"',
                    '"context_capture_begin_qpc"', '"context_capture_end_qpc"', '"canary_code_before"', '"canary_code_after"',
                    '"context_read_begin_qpc"', '"context_read_end_qpc"', '"controller_code_before"', '"controller_code_after"',
                    '"expected_exe_sha256"', '"site_rva"', '"contexts_checked"', '"ordered_context"',
                    '"sample_schedule"', '"sample_switch_source"', '"reported_sample_schedule"', '"conflicting_sample_record"',
                    '"sample_migration"', '"reported_sample_migration"', '"previous_switch_out"', '"previous_switch_out_record"',
                    '"image_load_phase"', '"clr_load_phase"', '"previous_cpu"', '"off_cpu_ticks"',
                    '"clr_history"', '"reported_clr_history"', '"ticks_since_load"', '"ticks_to_unload"',
                    '"clr_sample_pair"', '"reported_clr_sample_pair"', '"first_sample_ordinal"', '"second_sample_ordinal"',
                    '"same_method_id"', '"same_start"', '"same_thread_bracket"', '"same_scheduled_cpu"',
                    '"ticks_between_samples"', '"ticks_unload_to_load"', '"adjacent_at_start"',
                    '"arithmetic_windows"', '"sampled_reuse_pairs"', '"window_marker_record"', '"thread_samples_in_window"',
                    '"observed_reused_starts"', '"checked_reused_starts"', '"withheld_profile_samples"', '"pair_page_sha256"',
                    '"first_load_phase"', '"second_load_phase"', '"first_migration"', '"second_migration"',
                    *(f'"{key}"' for key in CLR_CODE_FIELDS),
                    '"previous_load_record"', '"previous_unload_record"', '"previous_same_method_id"', '"previous_covers_ip"',
                    '"next_load_record"', '"next_unload_record"', '"next_same_method_id"', '"next_covers_ip"',
                    '"reported_process_relation"', '"reported_process_generation"', '"reported_mapping_relation"',
                    '"reported_image_mapping"', '"process_end_record"', '"image_before_record"', '"image_after_record"',
                    '"ticks_since_switch_in"', '"ticks_to_switch_out"', '"processor_scope_ambiguous"',
                    '"writer_lifetime"', '"writer_release_qpc"', '"writer_exit_observed_qpc"',
                    '"thread_create_filetime_at_exit"', '"thread_exit_filetime"', '"start_query_win32"',
                    '"thread_create_filetime"', '"processor_map_matched"',
                    '"all_captures_bound"', '"witnessed_capture_order"', '"capture_witness_interval"', '"send_qpc"', '"minimum_gap_qpc"', '"source_ms"',
                    '"publication_receipt_status"', '"publication_receipt_sha256"', '"publication_order"', '"arrival_receipt_status"', '"arrival_receipt_sha256"', '"admission_recorder"', '"admission_boot_id"', '"arrival_basis"', '"event_clock_receipt"', '"event_clock_receipt_status"', '"event_clock_receipt_sha256"', '"event_clocks"', '"event_clock_order"', '"etw_delivery_receipt"', '"etw_delivery_receipt_status"', '"etw_delivery_receipt_sha256"', '"etw_delivery_key_conflict"', '"etw_delivery"', '"etw_delivery_relation"', '"subscriber_ring_epoch"', '"intervening_sequence_positions"', '"ring_order"', '"subscriber_generation"', '"ring_sequence"', '"reference_clock_origin"', '"source_event_clock"', '"surface_scan_clock"', '"reference_queue_clock"', '"verifier_clock_read"', '"clock_recorder"', '"clock_boot_id"', '"verifier_sample_order"', '"queue_sample_order"', '"surface_sample_order"', '"source_event_order"', '"latest_collector_qpc"', '"earliest_collector_qpc"', '"left_source_before_right_verifier"', '"right_source_before_left_verifier"', '"reference_filetime"', '"clock_error_100ns"', '"utc_conversion_error_100ns"', '"arrival_order"', '"arrival_tick_ms"', '"sample_time_order"', '"arrival_inferred"', '"index_epoch"', '"index_order"', '"arrival_receipt"', '"local_protection"', '"publisher_boot_id"', '"file_id_128"',
                    '"publisher_history"', '"checkpoint_sha256"', '"previous_checkpoint_sha256"', '"current_verification_time"',
                    '"rotated_online_roles"', '"previous_snapshot_entries"', '"current_snapshot_entries"', '"previous_version"',
                    '"previous_verification_time"', '"checkpoint_witness"', '"previous_failed_role"', '"failed_observation"',
                    '"publisher_file_sha256"', '"file_range_comparison"', '"range_replay"', '"publisher_file_verified"',
                    '"stored_capture_bytes"', '"declared_observed_bytes"', '"first_difference_offset"', '"distinct_comparisons"',
                    '"cases_decided_from_partial_captures"', '"read_acquisition"', '"capture_nonce"', '"collector_key_sha256"',
                    '"authenticated_scopes_per_planned_case"', '"packed_sha256"', '"opened_path_sha256"', '"volume_serial"', '"start_ns"',
                    '"collector_receipt_sha256"', '"repeat_ntstatus"', '"repeat_packed_sha256"', '"os_read_observation"',
                    '"observer_key_sha256"', '"corroborated_acquisitions_per_planned_case"', '"read_operations"', '"collector_file_truth"',
                    '"matching_attempt_results"', '"observer_key"', '"repeat_requested_bytes"', '"repeat_returned_bytes"',
                    '"sampled_process_read_operations"', '"sampled_process_read_bytes"',
                    '"spec_version"', '"terminating"', '"name_prefix"',
                    '"archive_requires_efs"', '"packing_reader_sha256"', '"original_report_reproduced"', '"original_windows_verification"', '"current_windows_verification"', '"original_status"', '"original_files"', '"referenced_objects"', '"missing_sha256"',
                    '"archived_attempts"', '"report_committed"', '"committed_source_report_path"', '"retained_collection_id"', '"claim_file_sha256"', '"requested_creation_filetime"', '"requested_filetime"', '"creation_filetime"', '"original_claim_matched"',
                    '"iat_slot_rva"', '"import_lookup_rva"', '"instruction_reread"',
                    '"slot_value_sha256"', '"slot_file_spans"', '"instruction_file_spans"', '"module_list_index"',
                    '"expected_dump_sha256"', '"pending_archive_sha256"', '"retained_prefix_bytes"',
                    '"declaration_fields"', '"declaration_spans"', '"reference_field_sha256"', '"field_offset"',
                    '"reference_import_name"', '"read_error_bytes"',
                    '"package_sha256"', '"publisher_truth"', '"trusted_root_sha256"', '"target_path"', '"snapshot"',
                    '"truth_ref_sha256"', '"valid_key_ids"', '"signed_hashes"', '"native_policy_sha256"',
                    '"policy_target"', '"source_approval_count"', '"publisher_reference_sha256"', '"source_policy_sha256"',
                    '"reference_bytes"', '"policy_epoch"', '"windows_publisher"', '"signature_policy"',
                    '"reference_signature"', '"signer_certificate_sha256"', '"catalog_member_sha256"', '"catalog_sha256"',
                    '"wintrust_status"', '"finished_utc"', '"root_updates"', '"root_rotation"', '"last_root_sha256"',
                    '"presented_updates"', '"verified_updates"', '"minimum_root_version"')
RETAINED_MARKERS += ('"image_file_query"', '"image_file_id_128"', '"image_file_volume_serial"', '"file_id_query"',
                     '"image_file_begin_utc"', '"image_file_end_utc"', '"image_file_ntstatus"', '"image_file_returned_bytes"',
                     '"retained_callback_file_object"', "volume-file")
IMAGE_STREAM_FIELDS = ("image_stream_reference_sha256", "image_stream_reference_bytes", "image_stream_read_begin_utc",
                       "image_stream_read_end_utc", "image_stream_compare_begin_utc", "image_stream_compare_end_utc",
                       "image_stream_comparison", "recorded_comparison", "reference_stream", "stream_comparison",
                       "image_stream_store_policy", "image_stream_store_policy_sha256", "image_stream_retained_utc",
                       "retention_verified", "reference_trust", "source_timeline_membership", "current_store_policy_sha256",
                       "package_requires_efs", "signed_target_stream_edge", "reference_sha512",
                       "capture_store_policy_sha256", "target_comparison", "kn_image_deployment", "deployment_authority",
                       "signed_deployment_rule", "policy_covered_stream_edge", "authority_expiry_filetime", "minimum_deployment_epoch",
                       "policy_availability_at_event", "signature_verified_stream_edge", "signature_scope", "trust_evaluated_at")
RETAINED_MARKERS += tuple(f'"{field}"' for field in IMAGE_STREAM_FIELDS) + (
    "stream-reference:", ".knstreamref", '"compared_file_stream"', '"supplied_sha256"', '"read_begin_utc"', '"verified_utc"')
EVENT_PARTITION_FIELDS = ("event_partition_check", "windows_event_record_id", "recorded_origin_sha256", "decoded_event_xml_sha256",
                          "allocated_records_scanned", "records_without_origin", "distinct_selected_origins", "development_distinct_origins",
                          "heldout_distinct_origins", "shared_origin_count", "shared_origin_examples", "development_artifact_sha256",
                          "heldout_artifact_sha256", "different_decoded_xml", "multiple_declared_groups",
                          "event_type_adjudication", "source_event_type", "source_truths_resolved", "binary_assessments_replayed",
                          "observed_event_type", "observation_verdict", "observed_type_matches_source", "submission_comparison", "submission_vs_source",
                          "event_reader_execution", "reader_stdout_matches_evidence", "declared_reader_matches", "reproduced_binary_assessments",
                          "confirmed_submitted_decisions", "historical_submission_execution_authenticated", "successful_process_exits",
                          "event_source_provenance", "reader_host_relation", "acquisition_plan_sha256", "exporter_key_sha256",
                          "host_identity_basis", "dns_name_sha256",
                          "event_submission", "registration_results_sha256", "signed_results_authenticated", "matches_signed_results",
                          "submission_query", "bound_binary_decisions", "unique_event_metrics", "distinct_recorded_events",
                          "repeated_case_rows", "alerted_events_by_truth", "observable_events_by_truth", "false_alerts_per_observable_negative_event",
                          "subscriber_stream_sha256", "opening_channel_status", "closing_channel_status", "collector_files_sha256",
                          "observed_awake_host_hours", "incidents_per_observed_host_hour", "activity_alert_counts",
                          "incidents_per_observed_process_hour", "hunt_observation_identity", "finding_rows_by_class",
                          "since_process_creation_ticks", "creation_tick_100ns", "earlier_unresolved_attempts", "report_publication_witnessed",
                          "journal_head_sha256", "reconstructed_package_sha256", "replayable_source_sha256", "publication_receipt_sha256", "checkpointed_pair_recovery",
                          "native_publication_sha256", "confirmed_native_publications", "receipt_utf8",
                          "event_emitter_authenticated", "host_enrollment")
EVENT_XML_NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"
EVENT_XML_ROOT = re.compile(r"""(?m)(?:^[ \t]*|\?>\s*|-->\s*)<(?:[\w.-]+:)?Event\s+[^<>]*?\bxmlns(?::[\w.-]+)?\s*=\s*['"]"""
                            + re.escape(EVENT_XML_NAMESPACE) + r"""['"]""")
RETAINED_MARKERS += tuple(f'"{field}"' for field in EVENT_PARTITION_FIELDS) + ("hunt-journal ", "hunt-native-publication ")
HUNT_JOURNAL_NOTICE = re.compile(r"\b(?:hunt-journal [0-9]{1,2} (?:registered|admitted|started|completed) [0-8]|hunt-native-publication [0-9a-f]{64}) [0-9a-f]{64}\b")
WRITER_QUEUE_FIELDS = (
    "overdue_requests", "overdue_request_totals", "overdue_flushes", "overdue_request_comparison",
    *(f"{group}_{phase}_us" for group in ("long_only", "short_only", "both")
      for phase in ("prepare", "write", "to_flush", "flush", "close", "report", "pressure",
                    "image_reads", "evidence_bundle", "manifest", "before_first_dispatch", "between_jobs")),
    "overdue_request_pairs", "overdue_request_deltas", "long_late_pages", "long_waiting_pages",
    "long_page_wait_us", "short_late_pages", "short_waiting_pages", "short_page_wait_us", "long_only_us",
    "short_only_us", "both_us", "long_flush_long_only_us", "long_flush_short_only_us", "long_flush_both_us",
    "short_flush_long_only_us", "short_flush_short_only_us", "short_flush_both_us",
    "final_queue_work", "complete_jobs", "complete_job_us", "partial_jobs", "partial_job_us",
    "zero_tick_jobs", "job_overlap_us", "mean_job_us", "count_term_us", "mean_term_us", "one_sided_us",
    "more_complete_jobs", "comparable_means", "higher_mean", "both_increased", "longer_job_overlap",
    "request_close", "request_close_comparison", "request_close_pairs", "by_short_close", "short_close_change",
    "until_last_read_us", "until_last_close_us", "last_page_stages_us", "waits_before_last_read_us",
    "prior_wait_overlap_us", "queued_same", "queued_other", "queue_without_pressure_us", "limit_overlap",
    "longer_last_page_stages", "longer_queue_parts", "longer_queue_without_pressure", "later_read_starts",
    "baseline_slot", "candidate_slot",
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
RETAINED_MARKERS += tuple(f'"{field}"' for field in WRITER_QUEUE_FIELDS)
WORKLOAD_COVERAGE_FIELDS = (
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
RETAINED_MARKERS += tuple(f'"{field}"' for field in WORKLOAD_COVERAGE_FIELDS)
RETAINED_FIELDS = tuple(frozenset(fields) for fields in (
    *((name,) for name in EVENT_PARTITION_FIELDS),
    *((name,) for name in IMAGE_STREAM_FIELDS),
    *((name,) for name in WORKLOAD_COVERAGE_FIELDS),
    ("reference_sha256", "read_begin_utc", "read_end_utc"), ("supplied_sha256", "supplied_bytes"), ("policy_sha256", "verified_utc"),
    ("image_file_query",), ("image_file_id_128",), ("image_file_volume_serial",), ("file_id_query",),
    ("image_file_begin_utc",), ("image_file_end_utc",), ("image_file_ntstatus",), ("image_file_returned_bytes",),
    ("kmon_process_context",), ("bundle_boot_pointer",), ("boot_id", "pid", "creation_filetime", "state"),
    ("input_reads",), ("retained_unread_sha256",), ("different_input_reads",), ("limit_bytes", "file_bytes", "bytes_read", "win32_error"),
    ("read_gap",), ("historical_observation",), ("historical_read",), ("replay_read",), ("replay_stdout_sha256",), ("matching_input_roles",),
    ("primary_image_file",), ("original_file_identity", "status_domain", "step"), ("original_event_sha256",), ("file_object", "image_base", "image_size"),
    ("archived_attempts", "archived_claims"), ("report_committed", "capture_status"), ("committed_source_report_path",),
    ("retained_collection_id", "active_copies"), ("report_sha256", "claim_file_sha256"),
    ("iat_slot_rva", "instruction_hex"), ("import_lookup_rva", "import_descriptor_rva"), ("instruction_reread", "byte_receipts"),
    ("slot_value_sha256",), ("slot_file_spans",), ("instruction_file_spans",), ("module_list_index", "basename", "coff_timestamp"),
    ("expected_dump_sha256", "expected_reference_sha256", "export"),
    ("packing_reader_sha256",), ("original_report_reproduced", "report_sha256"),
    ("recipe_file_sha256",), ("comparison_sha256", "member_count"), ("historical_context_status", "current_context_status"), ("removed_copy_files", "removed_copy_bytes"),
    ("pending_archive_sha256",), ("retained_prefix_bytes", "appended_bytes"),
    ("declaration_fields",), ("declaration_spans",), ("reference_field_sha256",),
    ("field_offset", "state", "bytes"), ("reference_import_name", "reference_module", "reference_ordinal"),
    ("different_bytes", "excluded_bytes", "read_error_bytes"),
    ("requested_pid", "requested_creation_filetime"), ("acquisition_id", "parent_acquisition_id", "requested_filetime"),
    ("pid", "creation_filetime", "win32_status"), ("capture_status", "original_claim_matched"),
    ("archive_requires_efs", "journal_head_sha256"), ("original_windows_verification",), ("current_windows_verification",),
    ("case_id", "original_status"), ("referenced_objects", "verified_objects"), ("missing_sha256",), ("original_files",),
    ("package_sha256", "results_sha256", "corpus_sha256"), ("package_sha256", "original_sha256", "original_bytes"),
    ("publisher_truth", "truth_reason"), ("trusted_root_sha256", "verification_time_utc"),
    ("target_path", "file_bytes", "missing"), ("target_path", "signed_hashes"), ("root", "snapshot", "timestamp", "targets"),
    ("truth_ref_sha256", "failed_role"), ("truth_ref_sha256", "metadata_links"), ("valid_key_ids", "threshold", "expires"),
    ("native_policy_sha256",), ("policy_target", "publisher_proof"), ("publisher_reference_sha256", "policy_target"),
    ("source_approval_count", "manifest_sha256"), ("source_policy_sha256", "policy_target_comparison"),
    ("manifest_sha256", "reference_sha256", "reference_bytes"), ("issuer", "policy_epoch", "not_before_filetime", "not_after_filetime"),
    ("windows_publisher",), ("signature_policy", "started_utc"), ("reference_signature", "issuer"),
    ("signer_certificate_sha256",), ("catalog_member_sha256",), ("catalog_sha256", "catalog_bytes"),
    ("wintrust_status",), ("win32_status", "finished_utc"),
    ("root_updates",), ("root_rotation",), ("last_root_sha256",), ("anchor_version", "presented_updates"),
    ("delegated_roles",), ("delegated_role_checks",), ("delegation_search",), ("role_check_indices",),
    ("publisher_history",), ("previous_checkpoint_sha256",), ("checkpoint_sha256",), ("current_verification_time",),
    ("rotated_online_roles",), ("previous_snapshot_entries",), ("current_snapshot_entries",), ("previous_verification_time",),
    ("checkpoint_witness",), ("previous_failed_role",), ("metadata_filename", "previous_version"), ("failed_observation",),
    ("publisher_file_sha256",), ("file_range_comparison",), ("range_replay",), ("publisher_file_verified",),
    ("stored_capture_bytes",), ("declared_observed_bytes",), ("first_difference_offset", "differing_bytes"),
    ("distinct_comparisons", "reused_comparisons"),
    ("cases_decided_from_partial_captures",), ("read_acquisition",), ("capture_nonce",), ("collector_key_sha256",),
    ("authenticated_scopes_per_planned_case",), ("packed_sha256",), ("opened_path_sha256",), ("volume_serial", "file_id"),
    ("local_boot_receipt",), ("baseline_boot_source",), ("current_boot_source",),
    ("tiSessionLoss",), ("ti_session_loss_json",), ("ti_session_loss_sampled",),
    ("sampleFiletime", "lastRequestFiletime", "identityMismatch"),
    ("lastPositiveTiSessionLoss",), ("readEarlierGeneration",), ("ti_read_earlier_generation",),
    ("ti_session_loss_status",), ("ti_session_loss_generation",),
    ("tiExcludedCallbacks",), ("lastTiCallbackLoss",), ("ti_callback_loss_generation",), ("ti_excluded_callbacks_json",),
    ("rtLostEvent", "rtLostBuffer", "rtLostFile"),
    ("ti_etw_header_json",), ("etwHeader", "taskId"), ("etwHeader", "task_id"), ("etwHeader", "timestamp"),
    ("providerGuid", "eventId", "processorNumber", "processorIndex"),
    ("providerGuid", "processorNumber", "processorIndex", "subscriptionGeneration"),
    ("lastReaderGap",), ("ti_ring_reader_gap_json",),
    ("firstSequence", "lastSequence", "outsideHistory"), ("outsideHistory", "withoutHeader", "byProcessor"),
    ("subscriptionGeneration", "loggerId", "processorIndex", "overflow", "cleared"),
    ("requested_cpu", "pin_win32"), ("rejected_on_cpu", "unplaced_rejections"), ("other_provider_records", "invalid_canary_records"),
    ("canary_placement",), ("canary_begin_qpc",), ("canary_end_qpc",), ("canary_raw_timestamp",),
    ("canary_code",), ("canary_context",), ("canary_site_pc",), ("canary_window_sha256",),
    ("canary_report_sha256",), ("delivered_markers",), ("contexts_replayed",),
    ("rejected_writes_reported",), ("writer_lifetime_independently_verified",),
    ("writer_witness_sha256",), ("writer_witness",), ("witness_ready_qpc",), ("witness_begin_qpc",), ("witness_end_qpc",),
    ("observer_challenge",), ("observer_python_sha256",), ("observer_package_sha256",), ("observer_statement_sha256",),
    ("supervisor_key_sha256",), ("observer_authentication",), ("supervisor_begin_qpc",), ("supervisor_end_qpc",),
    ("supervisor_challenge",), ("supervisor_target",), ("supervisor_marker_qpc",),
    ("collector_launch_verified",), ("target_lifetime_verified",),
    ("observer_exit_filetime",), ("supervisor_signature_verified", "observer_runtime_attested"),
    ("writer_lifetime_source",), ("supervisor_writer_ready_qpc",), ("supervisor_writer_exit_observed_qpc",),
    ("nettrace_sha256",), ("managed_receipt_sha256",), ("sample_stacks_sha256",), ("nettrace_begin_qpc",),
    ("nettrace_end_qpc",), ("capture_sequence", "stack_id", "leaf_pc"), ("target_thread_created", "target_thread_exited"),
    ("jit_code_hex",), ("jit_code_sha256",), ("jit_trace_sha256",), ("code_read_pair",),
    ("code_window_sha256",), ("code_window_status",),
    ("version_archive_sha256",), ("version_rejit_id",), ("jit_versions",), ("version_rounds",), ("version_witness",),
    ("reuse_archive_sha256",), ("method_generations",), ("reuse_witness",), ("bodies_sha256",), ("method_generation",),
    ("unload_archive_sha256",), ("unload_witness",), ("unload_issues",),
    ("arithmetic_etl_sha256",), ("arithmetic_archive_sha256",), ("arithmetic_etl",), ("matching_observer_reads",),
    ("merged_etl",), ("merged_profile",), ("merged_etl_signed",), ("matching_arithmetic_events",),
    ("signed_reused_starts",), ("matched_profile_pairs",), ("profile_actor_bounds",),
    ("profile_clock_checked",), ("shifted_event_timestamps",), ("max_event_delta_qpc",),
    ("observation_intervals",), ("observation_window",), ("initial_max_gap_deltas",),
    ("longest_unobserved_ms",), ("gap_from_reply",), ("gap_to_reply",),
    ("native_ledger_ms",), ("dispatch_upper_bounds_ms",), ("ready_to_admission_ms",),
    ("longest_gap_phase",), ("exceeded_by_phase",), ("admitted_after_limit",),
    ("startup_schedule",), ("startup_study",), ("startup_measurement",), ("pace_event",),
    ("spawn_event",), ("ready_to_group_confirmation_ms",), ("release_to_admission_ms",),
    ("initial_wait_max_ms",), ("first_launch_to_last_confirmation_ms",), ("minuend_slot",),
    ("steady_schedule",), ("steady_campaign",), ("steady_rounds",), ("phase_measurements",),
    ("last_warmup_reply",), ("roster_change_ms",), ("admission_intervals_ms",), ("peak_revisit",),
    ("recovery_schedule",), ("recovery_campaign",), ("recovery_markers",), ("original_trajectories",),
    ("membership_rechecks",), ("longest_skip_censuses",), ("recovered_to_first_ms",),
    ("original_gap_deltas_ms",), ("selection_by_tier",), ("removal_gap",), ("pids", "assigned", "at"),
    ("entry_schedule",), ("entry_campaign",), ("entry_order",), ("entry_waits",), ("initial_crossings",),
    ("original_deltas",), ("attach_event",), ("marker_to_admission_ms",), ("pressure_increase_ms",),
    ("kind", "key", "parent", "start", "end"), ("kind", "child", "parent", "image_file_id"),
    ("image_schedule",), ("image_campaign",), ("sweep_fixture_sha256",), ("sweep_file_id",), ("sweep_slices",),
    ("sweep_passes",), ("image_begin_event",), ("observed_stop_qpc",), ("slice_completions",),
    ("stop_crossing_ms",), ("burst_schedule",), ("burst_campaign",), ("burst_rounds",), ("burst_overlap",),
    ("burst_verified",), ("drain_crossing_ms",), ("resident_peak_ms",),
    ("pipeline_schedule",), ("pipeline_campaign",), ("pipeline_rounds",),
    ("max_preparation_censuses",), ("preparation_censuses",), ("handoff_to_admission_ms",),
    ("pipeline_overlap",), ("pipeline_verified",), ("launch_dispatch_intersections",),
    ("admission_crossing_ms",),
    ("admission_schedule",), ("admission_campaign",), ("admission_rounds",),
    ("admission_batch_size",), ("batch_censuses",), ("admission_batches",),
    ("first_before_full",), ("early_success_intersections",), ("newcomer_rank_deltas",),
    ("removal_schedule",), ("removal_campaign",), ("removal_rounds",),
    ("exit_witnesses",), ("stop_request_event",), ("drain_to_request_ms",),
    ("request_to_ack_ms",), ("ack_to_confirmation_ms",), ("drain_to_last_sent_ms",),
    ("drain_to_last_ack_ms",), ("drain_to_last_confirmation_ms",), ("confirmation_to_roster_ms",),
    ("removal_overlap",), ("previous_to_drain_ms",), ("workload_controller_line",),
    ("page_io_json",), ("page_publication_json",), ("read_end_to_close_us",),
    ("read_end_to_failed_return",), ("capture_collection_id",), ("flush_end_to_close",),
    ("no_read_origin",), ("writer_return_us",),
    ("artifact_io_json",), ("artifact_publication_json",), ("last_read_to_publication_us",),
    ("primary_rename_us",), ("segment_accepted_us",), ("evidence_ledger_rename_us",),
    ("image_ledger_rename_us",), ("closure_segment_accepted_us",), ("primary_in_transaction",),
    ("last_read_to_incomplete_return",), ("rename_to_acceptance",), ("timed_reads",),
    ("sweep_io_json",), ("sweep_publication_json",), ("trigger_read_set_id",),
    ("interleaved_family",), ("interleaved_id",), ("interleaved_start_us",),
    ("interleaved_end_us",), ("manifest_start_us",), ("manifest_end_us",),
    ("manifest_rename_us",), ("interleaved_pages",), ("interleaved_bundles",),
    ("manifest_service",), ("uncommitted_service",), ("pending_since_us",),
    ("capture_backpressure_relieved",), ("capture_backpressure_timeouts",), ("capture_timing",),
    ("capture_wait_outcomes",), ("capture_gap_us",), ("read_minus_dispatch_us",), ("before_dispatch_us",),
    ("after_dispatch_us",), ("initial_queue_to_writer_us",), ("writer_to_last_queued_us",), ("writer_to_last_close_us",),
    ("capture_read_to_queue_us",), ("after_dispatch_distribution",), ("longest_after_dispatch",), ("selected_capture",),
    ("capture_comparison",), ("capture_pairs",), ("capture_deltas",), ("prior_writer_page",), ("capture_totals",),
    ("room_at_start_gaps",), ("room_at_start_us",), ("longest_with_room",), ("writer_progress",),
    ("writer_pop_limit",), ("writer_progress_totals",), ("before_first_pop_us",),
    ("first_to_last_relief_us",), ("same_drain_pops",), ("checkpoint_pop",),
    ("relief_to_checkpoint_or_resume_us",), ("after_checkpoint_us",), ("waits_reaching_checkpoint",),
    ("longest_writer_wait",), ("selected_writer_wait",), ("writer_progress_comparison",),
    ("writer_progress_pairs",), ("writer_progress_deltas",),
    ("writer_overruns",), ("through_first_pop",), ("through_resume",),
    ("run_wait_crossing",), ("writer_wait_timeline",), ("wait_slices",),
    *((field,) for field in WRITER_QUEUE_FIELDS),
    ("page_crossing_slice",), ("run_wait_before_us",), ("first_pop_number",),
    ("wait_offset_us",), ("wait_step",), ("slice_number",),
    ("page_excess_us",), ("run_excess_us",), ("idle_after_turn",),
    ("idle_part",), ("turn_kind",), ("request_number",),
    ("diagnostic_idle_budget",), ("extended_drains",),
    ("idle_diagnostic_drains",), ("admitted_to_last_decision",),
    ("admitted_after_last_pop",), ("space_crossings",), ("selection_depth",),
    ("last_pop_to_exit_us",), ("exit_to_last_decision_us",),
    ("writer_runtime_profile",), ("writer_runtime_observations",), ("writer_runtime_enabled",),
    ("worker_delivery_profile",), ("worker_delivery_observations",), ("worker_delivery_enabled",),
    ("worker_activity_profile",), ("worker_activity_observations",), ("worker_activity_enabled",),
    ("enclosing_delta",), ("inside_delta",), ("outside_pair_us",),
    ("between_queries_us",), ("successful_inside",), ("boundary_read_us",),
    ("claimed_rounds",), ("observer_read_us",),
    ("queue_worker_delivery",), ("preparation_queue_us",), ("initial_metadata_queue_us",),
    ("later_content_queue_us",), ("initial_content_queue_us",), ("later_metadata_queue_us",),
    ("waiter_mask",), ("last_false_us",), ("release_to_run_us",),
    ("release_to_wait_enter_us",),
    ("queue_to_notify",), ("notify_to_release",), ("release_to_return",), ("return_to_pick",),
    ("queue_writer_runtime",), ("writer_elapsed_us",), ("consumer_cycle_profile",), ("consumer_cycles",), ("consumer_cycle_observations",),
    ("consumer_sampling_ms",), ("cycle_increases",), ("added_cycles",), ("state_copy_to_filter",),
    ("consumer_state_profile",), ("state_readings",), ("scheduler_state",),
    ("consumer_dispatch_profile",), ("dispatch_readings",), ("dispatch_totals",),
    ("dispatch_attempts",), ("failed_dispatch_reads",), ("dispatch_coverage",),
    ("profiled_dispatch_runs",), ("disabled_dispatch_runs",), ("adjacent_dispatch_pairs",),
    ("counter_status",), ("dispatch_start_offset_us",), ("dispatch_end_offset_us",),
    ("dispatch_win32",), ("shutdown_dispatch",), ("missing_shutdown_waits",),
    ("first_excess_from_start_us",), ("late_writer_intersections",), ("with_dispatch_profile",),
    ("with_dispatch_pair",), ("with_switch_increase",), ("increasing_dispatch_pairs",),
    ("unchanged_dispatch_pairs",), ("fill_wake_intervals",),
    ("consumer_state_sampling_ms",), ("state_counts",), ("state_boundary_queries",),
    ("interior_state_samples",), ("state_observations",), ("state_queries",),
    ("late_state_counts",), ("relative_to_notify",), ("late_wakes_with_state",),
    ("late_wakes_without_state",),
    ("last_record_dispatch",), ("dispatch_bracket_us",), ("exit_to_decision_parts_us",),
    ("diagnostic_admissions",), ("shutdown_origin",), ("shutdown_origin_totals",),
    ("shutdown_origin_comparison",), ("shutdown_origin_pairs",), ("shutdown_origin_deltas",),
    ("refill_timing",), ("refill_totals",), ("extra_turn_refills",),
    ("carried_into_idle",), ("through_extra_callback",), ("admitted_before_deadline",),
    ("at_turn_end",), ("queued_before_deadline",), ("end_attempts",),
    ("post_turn",), ("post_turn_totals",), ("post_turn_windows",),
    ("post_turn_waits",), ("post_turn_comparison",), ("post_turn_pairs",),
    ("post_turn_deltas",), ("turn_occupancy",), ("occupancy_totals",),
    ("turn_state",), ("turn_depth_min",), ("turn_depth_max",),
    ("after_deadline_before_wake",), ("throttled_before_deadline",), ("last_pop_refill",),
    ("depth_after_pop",), ("throttle_phase",), ("pop_to_throttle_us",),
    ("shutdown_crossing",), ("shutdown_crossings",),
    ("crossing_phase",), ("turn_to_crossing_us",),
    ("wake_depth_min",), ("wake_depth_max",),
    ("above_before_deadline_us",), ("above_after_deadline_us",),
    ("shutdown_excess",), ("surviving_admission",), ("admitted_minus_deadline_us",),
    ("diagnostic_residence",), ("diagnostic_age_us",), ("diagnostic_wait_parts_us",),
    ("diagnostic_budgets",), ("budget_expiry",), ("budget_overrun_us",),
    ("expiry_phase",), ("expiry_phases",), ("overrun_parts_us",),
    ("unlocked_overrun_min_us",), ("queue_at_expiry",), ("depth_before_tick",),
    ("overrun_progress",), ("insertions_on_tick",), ("removals_on_tick",),
    ("last_pop_number",), ("turn_number",), ("drain_number",),
    ("budget_exits",), ("unmeasured_budget_slots",),
    ("oldest_diagnostic",), ("drain_kind",), ("unknown_wake",),
    ("diagnostic_waits",), ("first_post_kind",),
    ("shutdown_boundaries",), ("survivors_before",), ("survivors_on",),
    ("survivors_after",), ("first_excess_offset_us",), ("unclocked_slots",),
    ("without_extra",), ("after_extra",),
    ("late_queue",), ("late_queue_totals",), ("peak_waiting_pages",),
    ("late_queue_comparison",), ("late_queue_pairs",), ("late_queue_deltas",),
    ("page_wait_us",), ("shared_us",),
    ("until_first_deadline_us",), ("deadline_to_wake_us",), ("wake_to_exit_us",),
    ("before_windows_us",), ("between_windows_us",), ("exit_to_first_pop_us",),
    ("unmatched_first_pop_us",), ("first_to_resume_us",), ("after_turns",),
    ("end_windows",), ("waiting_windows",), ("matched_pages",),
    ("page_cost_comparison",), ("page_cost_pairs",), ("page_cost_deltas",),
    ("page_cost_totals",), ("page_file_us",), ("page_overrun",),
    ("overrun_file_us",), ("overrun_waiting_us",), ("page_flush_us",),
    ("first_setup_us",), ("later_setup_us",), ("late_page_count",),
    ("wait_handoff_schema",), ("notice_handoff",), ("observed_at_wake",),
    ("first_post",), ("notice_handoffs",), ("notice_relock_us",),
    ("posts_during_relock",), ("notify_to_wake_us",), ("post_minus_writer_start_us",),
    ("notify_minus_writer_start_us",), ("wake_minus_writer_start_us",),
    ("admitted_after_image_selection",), ("cpu_bracket_us",), ("record_parts_us",),
    ("terminal_record",), ("before_record_us",), ("after_record_us",),
    ("persistence_queue_peak",), ("capture_backpressure_waits",), ("capture_backpressure_us",),
    ("stop_before_us",), ("stop_after_us",), ("read_overlap",),
    ("pending_overlap_us",), ("wait_during_service_us",), ("wait_outside_service_us",),
    ("zero_length_reads",), ("read_calls_with_io",), ("waiting_with",),
    ("capture_depth_before",), ("capture_accepted",), ("capture_rejected",),
    ("active_wait_since_us",), ("receipt_rejected",), ("pressure_waits",),
    ("pressure_sleep_us",), ("pressure_peak",), ("event_ready_us",),
    ("first_wait_us",), ("event_start_us",), ("observed_wait_us",),
    ("consumer_action_us",), ("close_to_hash",), ("close_to_return",),
    ("push_start_us",), ("push_end_us",), ("reporting_intervals",),
    ("missing_receipts",), ("reporting_coverage",), ("receipt_unknown",),
    ("diagnostic_drain_json",), ("drain_summary",), ("drain_batches",),
    ("drain_calls",), ("between_drains",), ("drain_start_us",),
    ("depth_before_pop",), ("pop_number",), ("record_begin_us",),
    ("relief_crossings",), ("consumer_wait",), ("wait_pops",),
    ("wait_depth",), ("resume_pops",), ("relief_pop",),
    ("wait_to_relief",), ("relief_to_resume",), ("drain_metrics",),
    ("wait_decomposition",), ("wait_to_first_pop",), ("first_pop_to_relief",),
    ("lock_to_unlock",), ("filter_to_release",),
    ("exit_check_us",), ("pop_check_us",), ("first_check_us",), ("first_check_ms",), ("first_budget_exits",), ("to_first_check",),
    ("worker_signals",), ("worker_waiters",), ("after_submit",), ("after_take",),
    ("after_abandon",), ("after_cancel",), ("after_expiry",), ("metadata_apply",),
    ("take_return_us",), ("matched_us",), ("disposition_us",), ("installed_us",),
    ("slot_checked_us",), ("slot_open",), ("handoff_elapsed_ms",), ("apply_end_us",),
    ("metadata_application",), ("metadata_parts_us",), ("remaining_setup_us",), ("apply_us",),
    ("first_budget_check",), ("from_prepared",), ("budget_to_return",),
    ("ring_publication",), ("ring_prepare",), ("ring_publish",),
    ("ring_detach",), ("ring_unlock",), ("ring_retire",),
    ("record_stage_ends_us",), ("record_cost",), ("record_stages",),
    ("consumer_progress",), ("post_unlock_intervals",), ("post_unlock_progress",),
    ("fill_observations",), ("fill_deadline_counts",), ("unused_fill_deadlines",),
    ("fill_deadline_phase",), ("fill_notification",), ("fill_to_wake",),
    ("first_fill_posts",), ("fills_during_relock",), ("fills_without_turn",),
    ("insertion_minus_deadline_us",), ("post_minus_deadline_us",), ("notify_minus_deadline_us",),
    ("wake_minus_deadline_us",), ("return_minus_deadline_us",), ("seen_minus_deadline_us",),
    ("writer_insertions",), ("traversal_inserted",), ("traversal_insertions",),
    ("writer_overlap_us",), ("writer_overlaps",), ("cycle_interval",),
    ("between_cycle_reads",), ("between_reads_us",), ("equal_cycle_pairs",),
    ("writer_insertions_between_equal_reads",), ("fill_runs",), ("unlock_runs",),
    ("unlock_bounds",), ("post_unlock_min_us",), ("pops_with_insertion",),
    ("through_unlock_us",), ("to_insertion_us",),
    ("pop_handoff_schema",), ("pop_handoff",), ("exit_space_notice",),
    ("pop_lock",), ("empty_pop_lock",), ("lock_request_us",),
    ("lock_acquired_us",), ("pop_lock_parts_us",), ("empty_lock_parts_us",),
    ("check_to_lock",), ("lock_acquisition",), ("acquired_to_removal",),
    ("pop_lock_peaks",), ("last_pop_lock",), ("end_from_expiry_us",),
    ("pop_return_us",), ("entry_check_us",), ("completion_check_us",),
    ("completion_return_us",), ("deferred_crossing",), ("space_notice",),
    ("pop_handoff_metrics",), ("writer_handoffs",), ("deferred_notice",),
    ("previous_entry_us",), ("other_to_first_pop_us",), ("notice_bracket_us",),
    ("before_record_parts_us",),
    ("classification_schema",), ("classification_ends_us",), ("category_lookup",),
    ("classification_metrics",), ("classification_parts_us",),
    ("longest_classification",), ("wait_during_classification",),
    ("prepare_ends_us",), ("record_thread_cpu",), ("prepare_parts",), ("record_cpu_samples",),
    ("prepare_part_metrics",), ("longest_prepare",), ("wait_during_record",), ("record_preparation",),
    ("before_100ns", "after_100ns"), ("elapsed_100ns", "bracket_us"), ("thread_100ns", "bracket_us"),
    ("display_policy", "watch_write"),
    ("log_states",), ("first_utf8_hex",), ("saved_sha256",),
    ("reference_format_us",), ("current_format_us",), ("record_stage_metrics",),
    ("event_log_sha256",), ("print_queued",), ("flush_succeeded",),
    ("consumer_entry_us",), ("status_checked_ms",), ("status_due_ms",),
    ("post_drain_ends_us",), ("gap_stages",), ("consumer_gaps",),
    ("drain_tail",), ("consumer_activities",), ("pipeline_status_events",),
    ("after_drains",), ("gap_metrics",), ("wait_outside_stages",),
    ("observation_delays",), ("caller_metrics",), ("status_costs",),
    ("image_opportunities",), ("wait_depths",), ("image_delays",),
    ("pre_image_calls",), ("queue_wait_returns",), ("image_drain_runs",),
    ("analysis_turns",), ("ready_service",), ("selection_ms",),
    ("stage_opportunities",), ("peer_ingested",), ("peer_dropped",),
    ("scheduled_images",), ("analysis_load_runs",), ("dispatch_to_pop",),
    ("preparation_waves",), ("preparation_delivery",), ("preparation_load_runs",),
    ("compare_start_us",), ("ready_to_take_us",), ("metadata_preparation",), ("content_preparation",),
    ("slot_checks",), ("slot_check_span_us",), ("slot_denials",),
    ("analysis_idle_json",), ("signal_to_claim",), ("deadline_limited_turns",),
    ("analysis_wait_lag_json",), ("analysis_wait_lag",), ("late_writer_intervals",),
    ("late_wake_queues",), ("throttle_from_deadline_us",), ("notify_from_deadline_us",),
    ("throttle_timing",), ("throttled_writer_us",), ("gate_lag_us",),
    ("repeat_series",), ("repeat_summary",), ("repeat_pairs",),
    ("development_screen",), ("excluded_recordings",), ("unrecorded_attempts",),
    ("pressure_roster",), ("pressure_roster_sha256",), ("evaluation_plans",), ("development_snapshots",),
    ("journal_steps",), ("commit_entry_us",), ("members_verified_us",),
    ("transaction_check_start_us",), ("transaction_check_end_us",), ("member_checks",),
    ("check_start_us",), ("check_end_us",), ("open_start_us",), ("open_end_us",),
    ("stream_start_us",), ("stream_end_us",), ("digest_end_us",), ("document_end_us",),
    ("verified_members",), ("verification_parts_us",), ("p99_verification_overlap_us",),
    ("measured_verifications",), ("unmeasured_verification_slots",),
    ("p99_read_to_close_us",), ("p99_overrun",), ("p99_deadlines",), ("late_p99_slots",),
    ("ranked_startup_us",), ("ranked_job_gaps",), ("p99_late_service_us",),
    ("p99_late_journal_us",), ("p99_late_verification_us",),
    ("before_initial_image",), ("after_content_pickup",), ("before_initial_bundle",),
    ("before_writer_launch",), ("after_writer_launch",),
    ("stream_and_hash",), ("pinned_reference",), ("finish_member",),
    ("segment_save_start_us",), ("segment_flush_start_us",), ("segment_flush_end_us",),
    ("segment_save_end_us",), ("chunk_start_us",), ("chunk_save_start_us",),
    ("chunk_flush_start_us",), ("chunk_flush_end_us",), ("chunk_save_end_us",),
    ("chunk_verified_us",), ("writer_files",), ("flush_exposure",),
    ("waiting_through_flush",), ("joined_during_flush",), ("queued_page_us",),
    ("flush_work_us",), ("longest_flush",), ("largest_flush_exposure",),
    ("selected_flush",), ("p99_writer_page",), ("journal_service",),
    ("measured_journals",), ("unmeasured_journal_slots",), ("journal_attempts",),
    ("service_parts_us",), ("journal_parts_us",), ("p99_service_overlap_us",),
    ("p99_journal_overlap_us",), ("through_member_checks",), ("segment_before_flush",),
    ("segment_flush",), ("segment_after_flush",), ("chunk_before_flush",),
    ("chunk_flush",), ("chunk_after_flush",),
    ("p99_queue_parts_us",), ("p99_queue_delta_us",), ("p99_queue_delta_sum_us",), ("backlog_reader_sha256",),
    ("repeat_slots",), ("abba_blocks",), ("unmeasured_metrics",),
    ("within_arm_span",), ("by_pair_order",), ("signed_changes",),
    ("median_span",), ("candidate_ranges",), ("intact_blocks",),
    ("p99_phase_delta_us",), ("p99_phase_us",), ("p99_phase_delta_sum_us",),
    ("tied_pages",), ("median_delta",), ("candidate_range",),
    ("late_writer_overlap",), ("lag_part",), ("after_deadline_us",),
    ("intervals_with_profile",), ("intervals_with_state",), ("late_returns",),
    ("total_lag_us",), ("max_lag_us",), ("skipped_lag_us",),
    ("no_post_lag_us",), ("before_notify_lag_us",), ("after_notify_lag_us",),
    ("relock_lag_us",),
    ("poll_gaps",), ("poll_phases_us",), ("poll_excess_us",), ("past_poll_limit",),
    ("observer_phases_us",), ("poll_progress",), ("poll_excess_by_phase_us",), ("poll_gap_summary",),
    ("observer_detail_us",), ("observer_timing_us",), ("observer_timing_required",),
    ("observer_timing_required_by_side",),
    ("state_call",), ("sampler_wait",), ("past_sampler_period",), ("to_sampler_wait",),
    ("earlier_first_reads",), ("wait_to_return_us",), ("maximum_extra_turns_per_window",),
    ("idle_report",), ("idle_windows",), ("idle_timing",),
    ("diagnostic_fill_depth",), ("fill_not_before_ms",), ("fill_idle",), ("fill_windows",), ("fill_turns",), ("fill_wakes",), ("queue_fill",), ("queue_refill",),
    ("diagnostic_not_before_ms",),
    ("fill_pops",), ("insert_to_post_us",), ("post_to_seen_us",), ("post_to_poll_us",), ("woke_wait",),
    ("backlog_policy",), ("entry_backlog",), ("entry_backlog_idle",),
    ("entry_without_budget",), ("ordinary_drain_exit",), ("ordinary_pops",),
    ("backlog_windows",), ("backlog_turns",), ("backlog_idle",), ("idle_entry_queue",), ("backlog_turn_ms",),
    ("backlog_retry",), ("eligible_windows",), ("notice_turns",), ("expired_windows",), ("retry_pops",),
    ("retry_windows",),
    ("shutdown_queue",), ("shutdown_timing",), ("capture_result_sequence",), ("last_receipt_sequence",),
    ("last_service_poll",), ("before_idle",), ("last_event_return",), ("completion_poll",), ("capture_joined",),
    ("writer_joined",), ("after_drain",), ("queue_depths",), ("last_ordinary_turn",), ("final_idle_window",),
    ("through_capture_join",), ("through_writer_join",), ("final_cleanup",), ("after_last_callback",),
    ("late_capture_result",), ("late_writer_receipt",), ("capture_join_us",), ("writer_join_us",),
    ("completion_to_status_us",),
    ("handoff_no_budget",), ("deferred_metadata_ticket",), ("deferred_metadata_claim",),
    ("admission_intervals_us",), ("prior_bundle_us",), ("wait_for_admission_us",),
    ("admit_to_metadata_us",), ("metadata_to_pickup_us",), ("pickup_to_request_us",), ("request_to_ready_us",), ("ready_to_first_read_us",),
    ("idle_load_limits",), ("idle_load_attempts",), ("idle_load_results",),
    ("idle_load_metrics",), ("idle_measurements",), ("idle_image_waves",),
    ("idle_content_groups",), ("content_ready_phase",),
    ("writer_interrupts",), ("held_file_hints",), ("image_check_ms",),
    ("before_us", "late_us"), ("claimed_ms", "checked_ms"),
    ("end_wake_us",), ("end_wait_us",), ("end_relock_us",),
    ("end_wait_late_us",), ("end_relock_late_us",), ("writer_end_parts",),
    ("worker_dispatch",), ("preparation_dispatch",), ("preparation_stages_us",), ("longest_wave",),
    ("queue_to_release_us",), ("release_to_pick_us",), ("pick_to_start_us",), ("sole_requests",), ("with_waiters",),
    ("metadata_queue_us",), ("metadata_worker_us",), ("metadata_publish_us",), ("metadata_ready_to_take_us",),
    ("content_queue_us",), ("content_worker_us",), ("content_publish_us",), ("content_ready_to_take_us",),
    ("image_timing",), ("scheduled_reads",), ("writer_offsets_us",), ("prior_consumer_us",),
    ("image_occupancy_us",), ("image_comparison",), ("image_pairs",), ("image_deltas",), ("image_timing_totals",),
    ("before_prior_call_us",), ("in_prior_call_us",), ("prior_call_us",), ("admit_after_start_us",),
    ("read_after_start_us",), ("page_after_start_us",),
    ("end_wait_drains",), ("crossing_to_sample_us",), ("idle_to_writer_wait",), ("extra_drains",),
    ("queue_pressure_parts_us",), ("writer_pressure_parts_us",),
    ("page_queue_us",), ("page_queue_parts_us",), ("page_backlog_arms",),
    ("page_backlog_slots",), ("own_dispatch_to_close_us",), ("writer_work_us",),
    ("longest_read_to_close",), ("queue_over_limit",), ("read_to_queue_us",),
    ("pressure_builds",), ("paired_sha256",), ("pressure_arms",),
    ("pressure_pairs",), ("pressure_deltas",), ("pressure_totals",),
    ("run_wait_us",), ("read_to_close_us",), ("read_to_close_p99_us",),
    ("adjacent_waits",), ("adjacent_wait_us",), ("first_pop_us",),
    ("pre_pop_before_us",), ("pre_pop_late_us",), ("pre_pop_other_us",),
    ("pop_to_space_us",), ("max_writer_wait_us",), ("max_read_to_close_us",),
    ("max_poll_gap_us",), ("max_page_to_read_us",), ("candidate_minus_baseline",),
    ("writer_intervals",), ("writer_page",), ("wait_to_resume_us",),
    ("to_first_relief_us",), ("between_reliefs_us",), ("additional_reliefs",),
    ("last_relief_to_resume_us",), ("condition_intersections",), ("overlap_begin_us",),
    ("overlap_end_us",), ("writer_start_minus_deadline_us",), ("consumer_return_lag_us",),
    ("writer_wait_parts",), ("early_writer_claims",), ("early_writer_relief",),
    ("page_pressure",), ("page_only_turns",), ("writer_check",), ("writer_idle",),
    ("writer_wakeups",), ("wait_in_condition_us",), ("first_relief_in_turn",), ("pressure_turns",),
    ("wait_to_claim_us",), ("raised_us",), ("first_crossing_us",),
    ("blocking_waits",), ("window_tick_ms",), ("wait_requests",), ("checks_before",),
    ("expired_at_entry",), ("return_lag_us",), ("post_turn_blocked_us",), ("post_turn_outside_us",),
    ("wait_breakdown",), ("entry_delay_us",), ("wait_overrun_us",),
    ("image_content_handoff_json",), ("content_handoff",), ("worker_handoff",), ("routed_recheck",),
    ("state", "pending_io", "samples"), ("pending", "clear", "unavailable"),
    ("idle_writer",),
    ("observer_query_failures",), ("overdue_observed_flushes",),
    ("flush_io_queries",), ("overdue_io_queries",),
    ("writer_flush_observer",), ("writer_enter_us",), ("writer_leave_us",), ("observer_joined_us",),
    ("before_io",), ("after_io",), ("io_win32",), ("io_pending",), ("state_begin_us",), ("state_end_us",),
    ("state_win32",), ("writer_state",), ("flush_views",), ("observed_flushes",), ("unassigned_views",),
    ("usable_flush_views",), ("overdue_flush_views",), ("flush_state_counts",), ("overdue_state_counts",),
    ("late_queue_union_us",), ("late_queue_flush_us",),
    ("reference_recheck",), ("recheck_exercised",), ("recheck_deferred_pairs",), ("recheck_elapsed_us",),
    ("recheck_lookup_us",), ("recheck_compare_us",), ("recheck_prequeued",),
    ("recheck_poll_lookup_us",), ("recheck_poll_compare_us",), ("recheck_poll_elapsed_us",),
    ("recheck_deferred",), ("cached_open",), ("apply_to_compare_end_us",),
    ("lookup_begin_us",), ("lookup_end_us",), ("cached_open_us",), ("open_begin_us",), ("compared_us",),
    ("content_origins",), ("drain_to_request_us",), ("metadata_in_drain",),
    ("end_to_ordinary_poll_us",), ("ordinary_poll_gap_us",), ("read_to_ordinary_poll_us",),
    ("in_extra_turn",), ("extra_pops",), ("extra_images",), ("extra_peers",),
    ("drain_end_us",), ("wait_crossings",), ("resume_crossings",),
    ("relief_us",), ("resume_depth",), ("record_end_us",),
    ("kind", "key", "request", "sent", "begin_qpc", "end_qpc"),
    ("kind", "key", "request", "ack", "wait_start", "received", "confirmed"),
    ("marker_to_first_batch_ms",), ("full_census_reply",), ("before_full_selection",),
    ("kind", "begin_qpc", "end_qpc", "start", "end"),
    ("cpu_profile_ordinal",), ("cpu_sample_qpc",), ("cpu_method_offset",),
    ("eventpipe_ordinal",), ("eventpipe_qpc",), ("eventpipe_method_offset",),
    ("arithmetic_jit_record",), ("arithmetic_load_record",), ("arithmetic_unload_record",), ("child_code_record",),
    ("child_hash_agrees",), ("child_region_agrees",), ("thread_reuse_pairs",), ("first_eventpipe_ordinal",),
    ("second_eventpipe_ordinal",), ("arithmetic_thread_samples",), ("sequence_point_ticks",), ("stack_interval",),
    ("sampled_digest_change",),
    ("thread_owner_pid", "thread_wait_before"), ("process_create_filetime_at_exit",), ("process_wait_after", "thread_wait_after"),
    ("context_capture_begin_qpc",), ("context_capture_end_qpc",), ("canary_code_before",), ("canary_code_after",),
    ("context_read_begin_qpc",), ("context_read_end_qpc",), ("controller_code_before", "controller_code_after"),
    ("expected_exe_sha256", "exe_sha256"), ("site_rva", "image_base"), ("contexts_checked", "ordered_context"),
    ("sample_schedule",), ("sample_switch_source",), ("reported_sample_schedule",), ("conflicting_sample_record",),
    ("sample_migration",), ("reported_sample_migration",), ("previous_switch_out",), ("previous_switch_out_record",),
    ("image_load_phase",), ("clr_load_phase",), ("previous_cpu",), ("off_cpu_ticks",),
    ("clr_history",), ("reported_clr_history",), ("ticks_since_load",), ("ticks_to_unload",),
    ("clr_sample_pair",), ("reported_clr_sample_pair",), ("first_sample_ordinal",), ("second_sample_ordinal",),
    ("same_method_id",), ("same_start",), ("same_thread_bracket",), ("same_scheduled_cpu",),
    ("ticks_between_samples",), ("ticks_unload_to_load",), ("adjacent_at_start",),
    ("arithmetic_windows",), ("sampled_reuse_pairs",), ("window_marker_record",), ("thread_samples_in_window",),
    ("observed_reused_starts",), ("checked_reused_starts",), ("withheld_profile_samples",), ("pair_page_sha256",),
    ("first_load_phase",), ("second_load_phase",), ("first_migration",), ("second_migration",),
    *((key,) for key in CLR_CODE_FIELDS),
    ("previous_load_record",), ("previous_unload_record",), ("previous_same_method_id",), ("previous_covers_ip",),
    ("next_load_record",), ("next_unload_record",), ("next_same_method_id",), ("next_covers_ip",),
    ("reported_process_relation",), ("reported_process_generation",), ("reported_mapping_relation",),
    ("reported_image_mapping",), ("process_start_record", "process_end_record"), ("image_before_record", "image_after_record"),
    ("ticks_since_switch_in", "ticks_to_switch_out"), ("processor_scope_ambiguous", "unknown_switch_tid"),
    ("writer_lifetime",), ("writer_release_qpc",), ("writer_exit_observed_qpc",),
    ("thread_create_filetime_at_exit",), ("thread_exit_filetime",),
    ("start_query_win32", "exit_query_win32", "owner_pid", "thread_id"),
    ("owner_pid", "thread_id", "process_create_filetime", "thread_create_filetime"),
    ("process_create_filetime", "thread_create_filetime", "writer_pid"),
    ("qpc_clock_matched", "processor_map_matched", "file_counts_matched"),
    ("write_win32", "cpu_before", "cpu_after"), ("logger_id", "processor_index", "processor_number"),
    ("etl_sha256", "etl_bytes", "replay_complete"),
    ("all_captures_bound", "statement_sha256"), ("source_ms", "send_qpc", "receive_qpc"),
    ("request_id", "source_ms", "local_boot_id"),
    ("capture_witness_interval",), ("witnessed_capture_order",), ("minimum_gap_qpc", "maximum_gap_qpc"),
    ("publication_receipt_status",), ("publication_receipt_sha256",), ("publication_order",), ("arrival_receipt_status",), ("arrival_receipt_sha256",), ("admission_recorder",), ("admission_boot_id",), ("arrival_basis",), ("event_clock_receipt",), ("event_clock_receipt_status",), ("event_clock_receipt_sha256",), ("event_clocks",), ("event_clock_order",), ("etw_delivery_receipt",), ("etw_delivery_receipt_status",), ("etw_delivery_receipt_sha256",), ("etw_delivery_key_conflict",), ("etw_delivery",), ("etw_delivery_relation",), ("subscriber_ring_epoch",), ("intervening_sequence_positions",), ("ring_order",), ("subscriber_generation",), ("ring_sequence",), ("reference_clock_origin",), ("source_event_clock",), ("surface_scan_clock",), ("reference_queue_clock",), ("verifier_clock_read",), ("clock_recorder",), ("clock_boot_id",), ("verifier_sample_order",), ("queue_sample_order",), ("surface_sample_order",), ("source_event_order",), ("latest_collector_qpc",), ("earliest_collector_qpc",), ("left_source_before_right_verifier",), ("right_source_before_left_verifier",), ("reference_filetime",), ("clock_error_100ns",), ("utc_conversion_error_100ns",), ("arrival_order",), ("arrival_tick_ms",), ("sample_time_order",), ("arrival_inferred",), ("index_epoch",), ("index_order",), ("arrival_receipt",), ("local_protection",),
    ("publisher_scope", "publisher_boot_id"), ("volume_serial", "file_id_128"),
    ("kernelRingLoss",), ("kernel_ring_loss_status",),
    ("tiRecentRing",), ("missingSequences", "generationChanges", "cursorResets"),
    ("ti_ring_missing_sequences",), ("ti_generation_changes", "ti_cursor_resets"),
    ("snapshotBootSource",), ("comparedEvents", "localTargetEvents"), ("acquisition", "eventId", "source"),
    ("collector_receipt_sha256",), ("repeat_ntstatus",), ("repeat_packed_sha256",), ("os_read_observation",),
    ("observer_key_sha256",), ("corroborated_acquisitions_per_planned_case",), ("position", "read_operations", "read_bytes"),
    ("collector_file_truth",), ("matching_attempt_results", "repeated_content_matches"), ("observer_key",),
    ("repeat_requested_bytes",), ("repeat_returned_bytes",), ("sampled_process_read_operations",), ("sampled_process_read_bytes",),
    ("start_ns", "end_ns", "transferred"),
    ("parent_role", "delegated_role"), ("snapshot_link", "metadata_sha256"),
    ("_type", "spec_version", "targets"), ("keyids", "threshold", "terminating"),
    ("keyids", "threshold", "name_prefix", "bit_length"),
    ("presented_updates", "verified_updates"), ("verified_updates", "last_root_version"), ("minimum_root_version", "failed_role"),
))
DETACHED_FIELD_SETS = LOADER_WINDOW_FIELDS + RETAINED_FIELDS + READY_ORIGIN_FIELDS + WAIT_PLAN_FIELDS + DUMP_EVIDENCE_FIELDS + ETL_ROTATION_FIELDS + tuple(frozenset(fields) for fields in (
    ("captured_sha256", "captured_bytes", "reads", "status"),
    ("observation", "decoded", "unsupported", "first_decoded_record"),
    ("first_payload_bytes", "first_payload_sha256"),
    ("type_guid", "revision", "offset", "length", "sha256"),
    ("notify_type", "creator", "revision", "record_id"),
    ("bank", "status", "valid", "matches_stop_status"),
    ("requested_record_id", "log_sha256", "same_stop_tuple"),
    ("valid_bits", "physical_address", "physical_address_mask", "error_type"),
    ("relation", "node_indices", "thread_created", "target_tid", "target_created"),
    ("kind", "round", "evidence", "target_tid", "target_created"),
    ("waiter_tid", "waiter_created", "wait_semantics", "target_tid", "target_created"),
    ("sample_ordinal", "record_ordinal", "raw_timestamp", "instruction_pointer", "sampled_thread_id"),
    ("record_ordinal", "raw_timestamp", "event", "payload_pid", "payload_tid"),
    ("relation", "paired_record_pid", "before", "after"),
    ("record_ordinal", "raw_timestamp", "payload_pid", "image_base", "image_size"),
    ("image_checksum", "pe_timestamp", "recorded_file_name"),
    ("relation", "candidate_ranges", "reported_rva", "witnesses"),
    ("before_record", "after_record"),
    ("switch_ordinal", "record_ordinal", "raw_timestamp", "cpu"),
    ("raw_payload_hex", "record_ordinal", "raw_timestamp", "cpu"),
    ("new_thread_id", "old_thread_id", "new_priority", "old_priority"),
    ("new_thread_id", "old_thread_id", "old_wait_reason"),
    ("relation", "elapsed_ticks", "previous_switch"),
    ("relation", "elapsed_ticks", "previous_thread_event"),
    ("relation", "ready_records", "dispatchable_records"),
    ("payload_tid", "ready_flags", "adjust_increment"),
    ("record_ordinal", "raw_timestamp", "logger_id", "payload_tid", "kind"),
    ("thread_filter", "matched_switches"),
    ("ready_to_switch_in_ticks", "switch_out_to_ready_ticks"),
    ("payload_pid", "start_record"),
    ("candidate_pid", "relation", "before_record"),
    ("recorded_generation", "opaque_key_comparison"),
    ("parent_pid", "session_id", "payload_pid", "exit_status"),
    ("relation", "process_start_record", "reported_rva"),
    ("load_events", "rundown_events", "unsupported_events"),
    ("candidate_ranges", "method_offset", "witnesses"),
    ("method_start", "method_id", "module_id"),
    ("reported_clr_relation", "reported_clr_method"),
    ("load_record", "unload_record", "method_offset"),
    ("profile_sha256", "code_log_sha256"), ("logger_time_us", "sampled_pc"), ("creation_record", "mapped_start"),
    ("binary_record", "body_sha256"), ("byte_relation", "code_record_bytes"),
    ("generation_scope", "decoded_events", "defunct_events"),
    ("file_sha256", "file_bytes", "max_window_bytes"),
    ("file_sha256", "file_bytes", "file_name"),
    ("source_sha256", "reference_sha256", "win32_status"),
    ("loader_fields", "file_location", "reference_window"),
    ("image_size", "image_checksum", "default_base_relation"),
    ("file_offset", "byte_count", "sha256"),
    ("rsds_guid", "pdb_age"),
    ("marker_count", "marker_records"),
    ("loader_count", "native_rsds"),
    ("relation", "reference_comparison"),
    ("rsds_guid_equal", "pdb_age_equal"),
    ("other_opcodes", "header_pid_conflicts"),
    ("statement_file_sha256", "trusted_key_sha256"),
    ("role", "se_system_profile_privilege_enabled", "session_id"),
    ("native_schema", "reported_etl_sha256"),
    ("reported_etl_sha256", "file_sha256"),
    ("expected_page_sha256", "replayed_page_sha256"),
    ("source_after", "decoded_samples", "records_seen"),
    ("sequence", "record_ordinal", "tick", "ip"),
    ("kind", "raw_type", "header_perf_frequency"),
    ("start_filetime", "events_lost", "buffers_written"),
    ("group_mask_records", "profile_interval_records"),
    ("group_masks", "kernel_event_version"),
    ("profile_source", "new_interval_raw", "old_interval_raw"),
    ("header_flags", "payload_bytes", "record_ordinal", "raw_timestamp"),
    ("group_mask_bracket",),
    ("reported_period_100ns", "collection_start_record"),
    ("record_ordinal", "header_process_id", "payload_pid", "image_base"),
))
EVIDENCE_OBJECT_START = re.compile(r'(?m)^[ \t,]*(\{)\s*"')
PROCESS_SCAN_SCHEMAS = ("kn.process_cid_attempts.v1", "kn.process_discovery.v1", "kn.candidate_batch.v1",
                        "kn.candidate_outcomes.v1",
                        "kn.candidate_revisits.v1", "kn.candidate_gaps.v1")
PROCESS_SCAN_MARKERS = (*PROCESS_SCAN_SCHEMAS, '"arrival_reservation"', '"arrival_reservation_json"', '"single_cost"',
                        '"cid_attempts"', '"setup_reads"', '"nonempty_visited"', '"classification"',
                        '"owner_projection"', '"eligible_by_mask"', '"candidate_revisits_json"',
                        '"candidate_gaps_json"', '"repeat_successes"', '"observed_once"', '"candidate_batch_json"',
                        '"success_revisits"', '"candidate_slots"', '"candidate_outcomes_json"',
                        '"exit_and_zero_threads"', '"reconciled_flags_unavailable"', '"candidate_sessions"', '"jsonl_hex"',
                        '"missing_supplements"', '"supplement_rows"', '"rotation_sha256"',
                        '"scan_schedule"', '"timed_scans"', '"max_dispatch_gap_ms"', '"by_dispatch"',
                        '"during_preparation"', '"after_start_without_calls"', '"after_start_with_calls"')
PROCESS_SCAN_FIELDS = (
    frozenset(("arrival_reservation_json",)), frozenset(("arrival_reservation",)),
    frozenset(("entered", "reserved", "paired", "single_cost")),
    frozenset(("cid_attempts",)), frozenset(("setup_reads", "maximum_attempts")),
    frozenset(("sequence", "outcome", "reads", "classification")),
    frozenset(("nonempty_visited", "unclassified", "system_seen")),
    frozenset(("owner_projection",)), frozenset(("eligible_by_mask", "reserved_by_mask")),
    frozenset(("candidate_revisits_json",)), frozenset(("candidate_gaps_json",)),
    frozenset(("candidate_batch_json",)), frozenset(("timed_successes", "success_revisits", "left_observed")),
    frozenset(("candidate_slots", "batch_rows", "inventory_incomplete")),
    frozenset(("candidate_outcomes_json",)), frozenset(("exit_and_zero_threads", "zero_threads")),
    frozenset(("reconciled_flags_unavailable", "reconciled_transition")),
    frozenset(("candidate_sessions",)), frozenset(("faults", "events", "jsonl_hex")),
    frozenset(("missing_supplements", "supplement_rows", "missing_context")),
    frozenset(("rotation_sha256",)),
    frozenset(("scan_schedule",)),
    frozenset(("timed_scans", "period_ms", "max_dispatch_gap_ms")),
    frozenset(("by_dispatch", "during_preparation", "after_start_without_calls", "after_start_with_calls")),
    frozenset(("revisited", "repeat_successes")),
    frozenset(("retained", "waiting_for_first", "observed_once", "revisited")),
)
IMAGE_PERMISSION_SCHEMAS = ("kn.image_permission_queries.v1", "kn.image_permission_queries.v2",
                            "kn.image_permission_queries.v3", "kn.image_permission_queries.v4",
                            "kn.image_permission_queries.v5", "kn.image_permission_series.v1",
                            "kn.native_connection_test.v1",
                            "kn.native_connection_test.v2", "kn.native_connection_probe.v1")
IMAGE_PERMISSION_FIELDS = (
    frozenset(("native_connection",)),
    frozenset(("open_win32_status",)),
    frozenset(("version_query", "session_query")),
    frozenset(("delivered", "win32_status", "returned_bytes", "reply")),
    frozenset(("abi", "major", "minor", "max_transfer_bytes", "flags")),
    frozenset(("owner_pid", "current_pid", "open_handle_count")),
    frozenset(("image_permission_queries_json",)),
    frozenset(("root_revalidated", "entry_read_status_available")),
    frozenset(("reply_valid", "translated_bytes", "all_user", "any_nx")),
    frozenset(("closed_before_submission", "call_intervals_overlap")),
    frozenset(("process_recheck",)),
    frozenset(("entry_recheck",)),
    frozenset(("entry_pairs_matched", "translation_calls")),
    frozenset(("declared_executable", "positions_remaining")),
    frozenset(("retry_page", "image_bytes")),
    frozenset(("ns", "lookups", "translations", "slice")),
    frozenset(("cycles", "calls_per_cycle", "median_ns", "p95_ns")),
    frozenset(("walk_receipt",)),
    frozenset(("walk_status", "entry_reads")),
    frozenset(("level", "copy_attempted", "ntstatus", "transferred_bytes")),
    frozenset(("result", "lookup", "creation_read", "start_ms", "end_ms")),
)
IMAGE_PERMISSION_MARKERS = (*IMAGE_PERMISSION_SCHEMAS, '"image_permission_queries_json"',
                            '"native_connection"', '"open_win32_status"', '"session_query"',
                            '"returned_bytes"', '"max_transfer_bytes"', '"open_handle_count"',
                            '"entry_read_status_available"', '"reply_valid"', '"call_intervals_overlap"',
                            '"process_recheck"', '"entry_recheck"', '"entry_pairs_matched"', '"translations"', '"calls_per_cycle"',
                            '"declared_executable"', '"positions_remaining"', '"retry_page"',
                            '"creation_read"', '"walk_receipt"', '"walk_status"', '"ntstatus"')
NESTED_EVIDENCE_OBJECT_START = re.compile(r'(\{)\s*"')
JSON_SPACE = re.compile(r'[ \t\r\n]*')


DETACHED_SCHEMAS = (*RETAINED_SCHEMAS, *WAIT_PLAN_SCHEMAS, *DUMP_EVIDENCE_SCHEMAS, *TRACE_QUERY_SCHEMAS, "kn.etl_switches.v1", "kn.etl_switches.v2", "kn.etl_switches.v3",
                    "kn.etl_profile.v4", "kn.etl_profile.v5", "kn.etl_profile.v6", "kn.etl_profile.v7", "kn.etl_profile.v8", "kn.etl_profile.v9", "kn.etl_profile.v10", "kn.etl_profile.v11", "kn.etl_profile.v12")


def reserved_query_line(text):
    if "kn.mcp_query_reservation.v1" in text and "operation_id" in text:
        # The resource is a flat object, sometimes quoted inside an MCP
        # content item. A partial log may end before the object's closing brace.
        plain = text.replace(r'\"', '"')
        for obj in re.finditer(r'\{[^{}]*', plain):
            if (re.search(r'"schema"\s*:\s*"kn\.mcp_query_reservation\.v1"', obj[0]) and
                    re.search(r'"operation_id"\s*:\s*"[0-9a-f]', obj[0])):
                return plain.count("\n", 0, obj.start()) + 1
    if '"timeline.query"' in text:
        # Decode escaped argument keys as the listener does. The ID must
        # belong to this call, not to a separate operations.get.
        decoder = json.JSONDecoder()
        for start in re.finditer(r'\{\s*"(?:name|arguments|_meta)"\s*:', text):
            try:
                params, _ = decoder.raw_decode(text, start.start())
            except (ValueError, RecursionError):
                continue
            args = params.get("arguments")
            if (params.get("name") == "timeline.query" and isinstance(args, dict) and
                    isinstance(args.get("operation_id"), str) and re.fullmatch("[0-9a-f]{32}", args["operation_id"])):
                return text.count("\n", 0, start.start()) + 1
    return None


def detached_evidence_object(text, offset, decoder, field_sets, schemas) -> bool:
    # Count keys in one object. Exporters may reorder them or stop during its final value.
    keys = set()
    retention_class = False
    pos = JSON_SPACE.match(text, offset + 1).end()
    try:
        while text.startswith('"', pos):
            key, pos = decoder.raw_decode(text, pos)
            pos = JSON_SPACE.match(text, pos).end()
            if not text.startswith(":", pos):
                break
            keys.add(key)
            if any(fields <= keys for fields in field_sets) or (retention_class and "paths" in keys and "named_bytes" in keys):
                return True
            pos = JSON_SPACE.match(text, pos + 1).end()
            # Paired plans carry a per-file map here. Older public reports use a single string.
            if key == "replay_sha256" and text.startswith("{", pos):
                return True
            value, pos = decoder.raw_decode(text, pos)
            if key == "class" and value in COLLECTION_RETENTION_CLASSES:
                retention_class = True
                if "paths" in keys and "named_bytes" in keys:
                    return True
            if key == "scope" and value in ("saved_dump_probe", "saved_etl_probe", "saved_crash_probe"):
                return True
            if key == "candidate" and value in ("low_available_memory_around_faults",
                                                "outside_request_present_throughout_selected_disk_time",
                                                "another_request_at_every_selected_disk_initiation",
                                                "wer_reports_describe_dump_stop", "storage_reset_between_saved_starts", "driver_name_in_opaque_section",
                                                "whea_driver_range_in_returned_frames", "whea_driver_range_in_saved_stack_words",
                                                "whea_publication_between_saved_starts", "same_whea_record_bytes_in_saved_log",
                                                "whea_driver_range_in_referenced_returns", "projected_code_matches_saved_bytes", "recorded_stack_matches_calculation", "recorded_stack_stable_across_image_sets", "recorded_stack_stable_across_pdb_sets", "same_signed_positions_to_zero_slots", "calculated_stack_transitions_match_reader", "calculated_return_positions_match_reader", "saved_window_matches_signed_reference", "reported_ip_bytes_in_saved_blocks", "saved_context_at_reported_instruction", "exception_context_at_reported_instruction",
                                                "allocation_live_at_age_in_each_steady_round"):
                return True
            if key == "schema" and value in schemas:
                return True
            pos = JSON_SPACE.match(text, pos).end()
            if not text.startswith(",", pos):
                break
            pos = JSON_SPACE.match(text, pos + 1).end()
    except (ValueError, RecursionError):
        pass
    return False


def detached_evidence_line(text: str) -> int | None:
    if any(field in text for field in ('"overlapped"', '"port_handle"', '"directory_handle"', '"returned_port"',
                                       '"created_event"', '"operation_event"', '"checked_event"', '"witness_handle"', '"wait_input"')):
        value = IO_PORT_VALUE.search(text)
        if value:
            return text.count("\n", 0, value.start()) + 1
    patterns = [(EVIDENCE_OBJECT_START, DETACHED_FIELD_SETS, DETACHED_SCHEMAS)]
    if any(tag in text for tag in PROCESS_SCAN_MARKERS):
        patterns.append((NESTED_EVIDENCE_OBJECT_START, PROCESS_SCAN_FIELDS, PROCESS_SCAN_SCHEMAS))
    if any(tag in text for tag in IMAGE_PERMISSION_MARKERS):
        patterns.append((NESTED_EVIDENCE_OBJECT_START, IMAGE_PERMISSION_FIELDS, IMAGE_PERMISSION_SCHEMAS))
    if any(schema in text for schema in LOADER_SCHEMAS) or any(tag in text for tag in LOADER_WINDOW_MARKERS):
        patterns.append((NESTED_EVIDENCE_OBJECT_START, LOADER_WINDOW_FIELDS, LOADER_SCHEMAS))
    if any(tag in text for tag in STORE_RETENTION_MARKERS):
        patterns.append((NESTED_EVIDENCE_OBJECT_START, STORE_RETENTION_FIELDS, ()))
    if any(tag in text for tag in DISCLOSURE_MARKERS):
        patterns.append((NESTED_EVIDENCE_OBJECT_START, DISCLOSURE_FIELDS, OFFLINE_AI_SCHEMAS))
    if any(tag in text for tag in READY_ORIGIN_MARKERS):
        patterns.append((NESTED_EVIDENCE_OBJECT_START, READY_ORIGIN_FIELDS, ("kn.etl_switches.v5", *ACTIVITY_WAITS_SCHEMAS)))
    if any(tag in text for tag in DISK_IO_MARKERS):
        patterns.append((NESTED_EVIDENCE_OBJECT_START, DISK_IO_FIELDS, (DISK_IO_SCHEMA, DISK_REQUEST_SCHEMA)))
    if any(tag in text for tag in HARD_FAULT_MARKERS):
        patterns.append((NESTED_EVIDENCE_OBJECT_START, HARD_FAULT_FIELDS, FAULT_QUERY_SCHEMAS))
    if any(tag in text for tag in HANDOFF_MARKERS):
        patterns.append((NESTED_EVIDENCE_OBJECT_START, HANDOFF_FIELDS, HANDOFF_SCHEMAS))
    if any(tag in text for tag in IO_TIMING_MARKERS):
        patterns.append((NESTED_EVIDENCE_OBJECT_START, IO_TIMING_FIELDS, IO_LIFETIME_SCHEMAS))
    if any(tag in text for tag in ETL_ROTATION_MARKERS):
        patterns.append((NESTED_EVIDENCE_OBJECT_START, ETL_ROTATION_FIELDS, ETL_ROTATION_SCHEMAS))
    if any(tag in text for tag in ETL_COMPARISON_MARKERS):
        patterns.append((NESTED_EVIDENCE_OBJECT_START, ETL_COMPARISON_FIELDS, ETL_COMPARISON_SCHEMAS))
    if any(tag in text for tag in DUMP_EVIDENCE_MARKERS):
        patterns.append((NESTED_EVIDENCE_OBJECT_START, DUMP_EVIDENCE_FIELDS, DUMP_EVIDENCE_SCHEMAS))
    if any(tag in text for tag in WAIT_PLAN_MARKERS):
        patterns.append((NESTED_EVIDENCE_OBJECT_START, WAIT_PLAN_FIELDS, WAIT_PLAN_SCHEMAS))
    if any(tag in text for tag in RETAINED_MARKERS):
        patterns.append((NESTED_EVIDENCE_OBJECT_START, RETAINED_FIELDS, RETAINED_SCHEMAS))
    decoder = json.JSONDecoder()
    for pattern, fields, schemas in patterns:
        for match in pattern.finditer(text):
            offset = match.start(1)
            if detached_evidence_object(text, offset, decoder, fields, schemas):
                return text.count("\n", 0, offset) + 1
    return None


def inspect(name: str, data: bytes, allow_private_symbols: bool = False) -> list[dict]:
    findings = []
    reported_name = name
    for pattern in RULES.values():
        reported_name = pattern.sub("[redacted]", reported_name)
    def add(rule: str, line: int | None = None) -> None:
        item = {"path": reported_name, "rule": rule, "line": line}
        if item not in findings:
            findings.append(item)
    if reported_name != name:
        add("sensitive-filename")
    bad_path = path_rule(name)
    if bad_path:
        add(bad_path)
    # A partially written or renamed acquisition still contains private executable and process evidence.
    if (data.startswith(PRIVATE_ARCHIVE_HEADERS) or data.startswith(b"\x14\0\0\0!FastSerialization.1") or
            (data.startswith((b"KNE1", b"KNE2", b"KNE3", b"KNE4", b"KNE5", b"KNE6")) and data[8:16] == b"Nettrace") or
            data.startswith((b"KMS1", b"KJV1", b"KJR1", b"KJU1", b"KJA1"))):
        add("private-evidence-bundle")
        return findings
    if data.startswith((b"KNETLBC1", b"KNETLBB1", b"KNCORP1\0", b"KNEVSUB1")) or (data.startswith(b"PK\x03\x04") and data.startswith((b"owned-module-manifest.json", b"handoff-plan.json"), 30)):
        add("private-benchmark-package")
        return findings
    if any(data.startswith(arch + tag) for arch in (b"x64\0", b"ia32\0", b"arm64\0") for tag in (b"C", b"M", b"G")):
        add("private-v8-code-log")
        return findings
    if data.startswith((b"ElfFile\0", b"ElfChnk\0")):
        add("private-windows-event-log")
        return findings
    # ETL's first WMI buffer may contain a 32- or 64-bit system trace header.
    # Check the header buffer type and the Trace/Header record together.
    if (len(data) >= 80 and data[54:56] == b"\x04\x00" and
            data[74:76] in (b"\x01\xc0", b"\x02\xc0") and data[78:80] == b"\x00\x00" and
            512 <= int.from_bytes(data[:4], "little") <= 16 << 20):
        add("private-etl-buffer")
        return findings
    if data.startswith((b"PAGEDU64", b"PAGEDUMP")) and (len(data) == 8 or b"\0" in data[8:256]):
        add("private-crash-dump")
        return findings
    if data.startswith(b"MDMP") and (b"MDMP\x93\xa7".startswith(data) or data[4:6] == b"\x93\xa7" or b"\0" in data[4:32]):
        add("private-user-minidump")
        return findings
    if data.startswith(b"CPER") and ((len(data) <= 10 and bytes.fromhex("1002ffffffff").startswith(data[4:])) or
                                     b"\0" in data[4:128] or data[6:10] == b"\xff" * 4):
        add("private-whea-record")
        return findings
    if data.startswith(b"\x02\x82" * 4) or b"\x02\x82" * 8 in data:
        add("private-intel-pt")
        return findings
    if data.startswith(b"KNPA") and (data in (b"KNPA", b"KNPA\x01") or b"\0" in data[4:64]):
        add("private-pending-io-trace")
        return findings
    if data.startswith(b"KNIT") and (data in (b"KNIT", b"KNIT\x01", b"KNIT\x02", b"KNIT\x03", b"KNIT\x04") or b"\0" in data[4:64]):
        add("private-pending-io-trace")
        return findings
    if data.startswith(b"KNSYMIDX"):
        add("private-symbol-index")
    if data.startswith(b"KNMCPJ1\0"):
        add("private-operation-journal")
    private_symbols = Path(name).suffix.lower() == ".pdb"
    if private_symbols and not allow_private_symbols:
        add("private-symbol-file")
    binary = b"\0" in data[:8192] and not data.startswith((b"\xff\xfe", b"\xfe\xff"))
    if ((data.startswith(b"SQLite format 3\0") and data[68:72] == b"KNMC") or
            (binary and any(marker in data for marker in (b'{"schema":"kn.owned_module_plan.v1",',
                                                         b'{"schema":"kn.owned_module_plan.v2",',
                                                         b'{"schema":"kn.owned_module_plan.v3",',
                                                         b'{"schema":"kn.owned_module_plan.v4",',
                                                         b'{"schema":"kn.owned_module_plan.v5",',
                                                         b'{"schema":"kn.owned_module_plan.v6",',
                                                         b'{"schema":"kn.owned_module_plan.v7",',
                                                         b'{"schema":"kn.owned_module_plan.v8",',
                                                         b'{"schema":"kn.owned_module_plan.v9",',
                                                         b'{"schema":"kn.owned_module_plan.v10",',
                                                         b'{"schema":"kn.owned_module_plan.v11",',
                                                         b'{"schema":"kn.owned_module_plan.v12",',
                                                         b'{"schema":"kn.owned_module_attempt_receipt.v1",')))):
        add("private-benchmark-campaign")
        return findings
    view = data
    if binary:
        # Some Windows exporters omit the UTF-16 BOM. Keep the original bytes for binary rules.
        for encoding, lane, bom in (("utf-16-le", 1, b"\xff\xfe"), ("utf-16-be", 0, b"\xfe\xff")):
            prefix = data[lane:128:2]
            if (len(prefix) >= 8 and prefix.count(0) * 4 >= len(prefix) * 3 and
                    (DEBUGGER_STACK_TEXT.search(data.decode(encoding, errors="replace")) or
                     any(tag.encode(encoding) in data for tag in (*CLR_WINDOW_TAGS, "kn.etl_clr_windows.v", "kn.paired_idle_plan.",
                                                                  "kn.mcp_query_reservation.v1", '"timeline.query"',
                                                                  EVENT_XML_NAMESPACE, *CRASH_SCHEMAS, *PENDING_TRACE_MARKERS, "kn.etl_profile.v", "kn.etl_switches.v",
                                                                  "kn.wait_", "ey", "ew", "Files Processed:", *IO_TIMING_MARKERS, *STORE_REPORT_MARKERS, *STORE_RETENTION_MARKERS, *DISCLOSURE_MARKERS, *ETL_COMPARISON_MARKERS, *ETL_ROW_MARKERS, *DUMP_EVIDENCE_MARKERS, *IMAGE_PERMISSION_MARKERS, *PROCESS_SCAN_MARKERS, *WAIT_PLAN_MARKERS, *RETAINED_MARKERS, '"snapshot_sha256"', '"target_created"', '"begin_qpc"',
                                                                 "KNDBG_GAME_MANIFEST", "game_reported_registry_slot_v1", "v8-version,", "code-creation,", "tick,0x", "code-move,", "code-delete,", "code-source-info,", "code-disassemble,", "Provider", "Data", "ReportId", "AttachedFiles", "StorePath", "param1", "param2", "param3", '"system_time_utc"', '"requested_record_id"', '"virtual"', '"captured_sha256"', '"type_guid"',
                                                                  '"notify_type"', '"matches_stop_status"', '"physical_address_mask"')))):
                view = bom + data
                break
    for text in text_views(view):
        stack_match = DEBUGGER_STACK_TEXT.search(text)
        if stack_match:
            add("private-debugger-stack", text.count("\n", 0, stack_match.start())+1)
        # The resource carries JSON inside a JSON string. A captured query can
        # also contain the ID before the first response has arrived.
        if not binary or view is not data:
            line = reserved_query_line(text)
            if line:
                add("private-evidence-bundle", line)
        # Snapshot and recovery summaries can consist only of a digest.
        # A source expression that computes the value contains the same key.
        if (not binary or view is not data) and '"snapshot_sha256"' in text:
            match = re.search(r'"snapshot_sha256"\s*:\s*"', text)
            if match:
                add("private-evidence-bundle", text.count("\n", 0, match.start()) + 1)
        if "hunt-journal " in text or "hunt-native-publication " in text:
            notice = HUNT_JOURNAL_NOTICE.search(text)
            if notice:
                add("private-evidence-bundle", text.count("\n", 0, notice.start()) + 1)
        if (not binary or view is not data) and EVENT_XML_NAMESPACE in text and EVENT_XML_ROOT.search(text):
            add("private-windows-event-log")
        if (not binary or view is not data) and any(tag in text for tag in ("volume-file", "stream-reference:", ".knstreamref", "compared_file_stream", "retained_callback_file_object", "process-creation-image:", "allocation-query:", "compare_creation_image", "process_creation_image")):
            match = re.search(r'\bvolume-file:[0-9]{1,20}:[0-9a-f]{32}\b|'
                              r'\bstream-reference:[0-9a-f]{64}:[0-9a-f]{64}\b|\b[0-9a-f]{64}\.knstreamref\b|"scope"\s*:\s*"compared_file_stream"|'
                              r'(?:node kind=volume-file label=|"label"\s*:\s*")[0-9]{1,20}:[0-9a-f]{32}:[0-9a-f]{64}\b|'
                              r'"scope"\s*:\s*"retained_callback_file_object"|'
                              r'\ballocation-query:[0-9a-f]{64}\b|'
                              r'\bprocess-creation-image:(?:[0-9a-f]{32}|[0-9a-f]{64}):[0-9]+:[0-9]+\b|'
                              r'"step"\s*:\s*"compare_creation_image"|"scope"\s*:\s*"process_creation_image"', text)
            if match:
                add("private-evidence-bundle", text.count("\n", 0, match.start()) + 1)
        if (not binary or view is not data) and ("image-mapping" in text or "file-object-at-load" in text):
            match = re.search(r'(?m)(?:^[ \t]*node kind=(?:image-mapping|file-object-at-load) label=|'
                              r'\b(?:image-mapping|file-object-at-load):|'
                              r'"kind"\s*:\s*"(?:image-mapping|file-object-at-load)"\s*,\s*"label"\s*:\s*")[0-9a-f]{64}\b', text)
            if match:
                add("private-evidence-bundle", text.count("\n", 0, match.start()) + 1)
        if (not binary or view is not data) and any(marker in text for marker in PENDING_TRACE_MARKERS):
            match = PENDING_TRACE_RECORD.search(text)
            if match:
                add("private-evidence-bundle", text.count("\n", 0, match.start()) + 1)
        if (not binary or view is not data) and any(marker in text for marker in STORE_REPORT_MARKERS):
            match = STORE_REPORT_RECORD.search(text)
            if match:
                add("private-evidence-bundle", text.count("\n", 0, match.start()) + 1)
        if "Files Processed:" in text and re.search(r"(?m)^[ \t]*Files Processed:\r?\n[ \t]+(?:[^\r\n]+\.etl(?:\r?$)|[^\r\n]+\r?\nTotal Buffers Processed[ \t]+[0-9]+)", text, re.I):
            add("private-tracerpt-summary")
        if "KNDBG_GAME_MANIFEST" in text and re.search(r"(?m)^[ \t]*KNDBG_GAME_MANIFEST[ \t]+[12][ \t]*\r?$", text):
            add("private-game-manifest")
        if "game_reported_registry_slot_v1" in text and re.search(r'(?m)^[ \t]*(?:[\[{][^\r\n]*)?"lifetime_source"\s*:\s*"game_reported_registry_slot_v1"', text):
            add("private-evidence-bundle")
        if (not binary or view is not data) and V8_RAW_RECORD.search(text):
            add("private-v8-profile")
        if (not binary or view is not data) and any(tag in text for tag in CLR_WINDOW_TAGS):
            if CLR_WINDOW_DATA.search(text):
                add("private-evidence-bundle")
        if (not binary or view is not data) and ("ey" in text or "ew" in text):
            offset = capture_jws_offset(text)
            if offset is not None:
                add("private-evidence-bundle", text.count("\n", 0, offset) + 1)
        if (not binary or view is not data) and "<" in text and CI_SIGNING_XML_FIELD.search(text):
            add("private-code-integrity-event")
        if (not binary or view is not data) and "<" in text and WININIT_XML_FIELD.search(text):
            add("private-wininit-event")
        if (not binary or view is not data) and "<" in text and VBS_BOOT_XML_FIELD.search(text):
            add("private-kernel-boot-event")
        if (not binary or view is not data) and "Data" in text and BCD_XML_FIELD.search(text):
            add("private-security-audit-event")
        if (not binary or view is not data) and "Data" in text and SYSMON_LOAD_FIELD.search(text):
            add("private-sysmon-event")
        if (not binary or view is not data) and ('"message_id"' in text or '"value"' in text) and BCD_JSON_SETTING.search(text):
            add("private-runtime-probe")
        if (not binary or view is not data) and "Provider" in text and re.search(
                r'(?im)(?:^|>)[ \t\r\n]*<(?:[\w.-]+:)?(?:Event|Provider)\b', text):
            provider = EVENT_EXPORT_PROVIDER.search(text)
            if provider:
                if provider["ci"]:
                    add("private-code-integrity-event")
                elif provider["wininit"]:
                    add("private-wininit-event")
                elif provider["vbsboot"]:
                    add("private-kernel-boot-event")
                elif provider["security"]:
                    add("private-security-audit-event")
                elif provider["sysmon"]:
                    add("private-sysmon-event")
                else:
                    add("private-whea-event" if provider["whea"] else "private-reboot-event")
        if (not binary or view is not data) and "Data" in text and WER_EVENT_FIELD.search(text):
            add("private-reboot-event")
        if (not binary or view is not data) and "same_recorded_bugcheck_report" in text:
            candidate = re.search(r'(?m)(?:^|[{,])\s*"candidate"\s*:\s*"same_recorded_bugcheck_report"', text)
            if candidate:
                add("private-evidence-bundle", text.count("\n", 0, candidate.start()) + 1)
        if (not binary or view is not data) and any(m in text for m in ("trace_cpu_probe", *TRACE_CPU_FIELDS)):
            marker = re.search(r'(?m)^[ \t]*(?:[\[{][^\r\n]*?)?"(?:scope"\s*:\s*"trace_cpu_probe"|'
                               r'schema"\s*:\s*"kn\.trace_cpu_probe\.v1"|(?:'
                               + "|".join(TRACE_CPU_FIELDS) + r')"\s*:)', text)
            if marker:
                add("private-runtime-probe", text.count("\n", 0, marker.start()) + 1)
        if (not binary or view is not data) and any(m in text for m in (
                "saved_etl_probe", "kn.etl_capability_probe.v1", "saved_dump_probe", "kn.dump_capability_probe.v1", "saved_crash_probe", "kn.crash_capability_probe.v1", *ETL_PLATFORM_MARKERS)):
            # Outer scope and detached probe metadata can survive a truncated export.
            marker = re.search(r'(?m)^[ \t]*(?:\{[^\r\n]*?)?"(?:scope"\s*:\s*"saved_(?:etl|dump|crash)_probe"|'
                               r'schema"\s*:\s*"kn\.(?:etl_capability_probe\.v[12]|etl_platform\.v(?:[1-9]|1[0-4])|etl_boot_revision\.v1|etl_kernel_build\.v1|etl_cpu_vendor\.v1|etl_ci_policy_load\.v1|etl_ci_evaluation\.v1|etl_credential_guard\.v1|etl_vbs_boot\.v1|etl_boot_configuration\.v1|etl_driver_load\.v1|etl_whql_boot\.v1|etl_driver_metadata\.v[1-3]|pe_embedded_signature\.v1|pe_catalog_membership\.v1|(?:dump|crash)_capability_probe\.v1)"|'
                               r'(?:single_header_matches_open_trace|expected_source_evidence_sha256|same_recorded_boot_start|servicing_revision_at_boot|kernel_loader_records|capture_time_pdb_sha256|common_vendor_id|vendor_evidence|ci_policy_load|policy_guid|policy_hash_hex|recorded_time_relation|'
                               + "|".join((*WHQL_EVIDENCE_FIELDS, *DRIVER_METADATA_FIELDS, *CI_EVALUATION_FIELDS, *WININIT_FIELDS, *VBS_BOOT_FIELDS, *BCD_EVIDENCE_FIELDS, *DRIVER_LOAD_FIELDS)) + r')"\s*:)', text)
            if marker:
                add("private-runtime-probe", text.count("\n", 0, marker.start()) + 1)
        # Capture contents remain private even if the extension was changed.
        if text.lstrip().startswith("{"):
            try:
                document = json.loads(text)
                schema = document.get("schema") if isinstance(document, dict) else None
                if (schema == "kn.capabilities.v1" and
                        (document.get("target_probed") is not False or document.get("scope") in ("runtime_probe", "saved_etl_probe", "saved_dump_probe", "saved_crash_probe", "trace_cpu_probe") or "probe" in document)):
                    add("private-runtime-probe")
                if isinstance(schema, str) and (schema in BENCHMARK_RECORD_SCHEMAS or schema in {
                    "kmon.bundle.v1", "kmon.bundle.v2", "kmon.evidence.v1", "kmon.evidence.v2", "kn.temporal_facts.v1", "kn.evidence_publication.v1", "kn.evidence_arrival.v1", "kn.evidence_mapping.v1", "kn.evidence_allocation.v1", "kn.evidence_event_time.v1", "kn.evidence_etw_delivery.v1", "kmon.evidence_session.v1",
                    "kn.evidence_inventory.v1", "kn.evidence_inventory_chunk.v1", *INVENTORY_WORK_SCHEMAS, "kn.observation_read.v1", "kn.read_set.v1", "kn.type_schema.v1",
                    "kn.evidence_session.v1", "kn.evidence_journal_segment.v1", "kn.evidence_journal_recovery.v1",
                    "kn.evidence_journal_index.v1", "kn.evidence_journal_index_chunk.v1", "kn.evidence_store_inventory.v1",
                    "kn.evidence_gc_policy.v1", "kn.evidence_gc_policy.v2", "kn.evidence_gc_policy.v3", "kn.evidence_retirement_policy.v1", "kn.evidence_retirement_policy.v2", "kn.evidence_retirement_policy.v3", "kn.evidence_retirement.v1", "kn.evidence_retirement.v2", "kn.evidence_retirement.v3", "kn.evidence_collection_retention.v1", "kn.evidence_retirement_result.v1", "kn.evidence_gc_operation.v1", "kn.evidence_gc_intent.v1", "kn.evidence_gc_receipt.v1", "kn.evidence_gc_result.v1", "kn.image_retention.v1", "kn.image_read_drops.v1", "kn.evidence_private_store.v1", "kn.evidence_privacy.v1",
                    "kn.minimized_image_facts.v1", "kn.minimized_irp_facts.v1", "kn.redaction_manifest.v1", "kn.redaction_manifest.v2", "kn.disclosure_package.v1", "kn.disclosure_review.v1", "kn.disclosure_transfer_intent.v1", "kn.disclosure_transfer_result.v1", *OFFLINE_AI_SCHEMAS,
                    "kn.irp_capture.v1", "kn.irp_capture.v2", "kn.irp_replay.v1", "kn.irp_capture_session.v1", "kn.irp_retention.v1", "kn.irp_retention_keys.v1", "kn.irp_claim_report.v1", "kn.irp_claim_publication.v1", "kn.routed_reads.v1", "kn.image_reads.v1", "kn.image_reads.v2", "kn.image_reads.v3", "kn.image_read_session.v1",
                    "kn.image_slice.v1", "kn.image_slice.v2", "kn.image_slice_proof.v1", "kn.image_slice_inputs.v1", "kn.image_slice_replay.v1",
                    "kn.image_sweep.v1", "kn.image_sweep_replay.v1", "kn.image_sweep_proof.v1", "kn.image_sweep_graph.v1",
                    "kn.translation_receipt.v1", *IMAGE_PERMISSION_SCHEMAS, "kn.dump_read.v1", "kn.dump_read.v2", "kn.dump_initialization.v1", "kn.dump_image_capture.v1", "kn.dump_image_replay.v1", *CRASH_SCHEMAS,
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
                    *PAIRED_IDLE_PLAN_SCHEMAS, "kn.consumer_states.v2",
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
                    "kn.evidence_graph.v1", "kn-live-dbg.hidden-process.v1", "kn.process_reads.v1", "kn.process_inventory_reads.v1", *PROCESS_SCAN_SCHEMAS, "kn.process_supplement_reads.v1", "kn.process_scan_budget.v1", "kn.execution_evidence.v1", "kn.irp_observation.v1",
                    "kn.execution_trace.v1", "kn.execution_trace_query.v1", *TRACE_QUERY_SCHEMAS, "kn.etl_profile.v1", "kn.etl_profile.v2", "kn.etl_profile.v3", "kn.etl_profile.v4", "kn.etl_profile.v5", "kn.etl_profile.v6", "kn.etl_profile.v7", "kn.etl_profile.v8", "kn.etl_profile.v9", "kn.etl_profile.v10", "kn.etl_profile.v11", "kn.etl_profile.v12", "kn.etl_switches.v1", "kn.etl_switches.v2", "kn.etl_switches.v3", "kn.mcp_operation.v1",
                    *IO_LIFETIME_SCHEMAS, *PENDING_TRACE_MARKERS,
                    "kn.wait_chain.v1", "kn.wait_assessment.v1", "kn.wait_series.v1", "kn.wait_series_assessment.v1", "kn.wait_diagnosis.v1", *WAIT_PLAN_SCHEMAS,
                    "kn.benchmark_corpus.v1", "kn.benchmark_results.v1", "kn.benchmark_report.v1", *RETAINED_SCHEMAS
                }):
                    add("private-evidence-bundle")
            except (ValueError, RecursionError):
                pass
        # Reports can be logged with a preamble, reordered by a JSON exporter or cut during a write.
        if ((not binary or view is not data) and "kn.paired_idle_plan." in text and
                not any(f["rule"] == "private-evidence-bundle" for f in findings)):
            marker = PAIRED_IDLE_PLAN_MEMBER.search(text)
            if marker:
                add("private-evidence-bundle", text.count("\n", 0, marker.start(1)) + 1)
        if ((not binary or view is not data) and ("kn.io_lifetime" in text or "kn.io_thread_wait" in text or "kn.pending_io_trace" in text or any(tag in text for tag in CRASH_SCHEMAS) or "kn.etl_profile" in text or "kn.etl_switches" in text or any(tag in text for tag in TRACE_QUERY_SCHEMAS)) and
                not any(f["rule"] == "private-evidence-bundle" for f in findings)):
            marker = re.search(r'(?m)^[ \t]*\{\s*"schema"\s*:\s*"kn\.(?:io_lifetime(?:_assessment|_timing|_port(?:_assessment)?|_wait_all(?:_assessment|_timing)?)?\.v1|io_thread_wait(?:(?:s|_capture)(?:_receipt)?|_witness|_all_(?:capture|study))\.v1|pending_io_(?:trace\.v[123456789]|callers\.v[123]|launch\.v1|graph(?:_check)?\.v[123])|crash_diagnosis\.v[123]|(?:whea|reboot)_event_comparison\.v1|v8_profile_query\.v1|etl_profile\.v[123456789]|etl_switches\.v[123]|etl_disk_io\.v1|etl_hard_faults\.v[123]|etl_activity_markers\.v1|etl_activity_comparison(?:_receipt)?\.v[12]|traceprocessor_activity_(?:rows|markers)\.v1|etl_activity_waits(?:_receipt)?\.v[12345678]|etl_(?:operation|fault_file)_records\.v1|traceprocessor_(?:interrupt_window|disk_requests|file_operations)\.v1|owned_etl_handoff\.v[1234]|etl_handoff_markers\.v1|etl_handoff_(?:plan|study)(?:_receipt)?\.v[1234]|etl_handoff_study(?:_receipt)?\.v[56]|etl_handoff_capture(?:_receipt)?\.v1|execution_trace_query\.v2|etl_page_replay\.v[12]|etl_capture_statement\.v1|etl_rotation_(?:set|inventory)\.v1)"\s*(?:[,}]|$)', text)
            if marker:
                add("private-evidence-bundle", text.count("\n", 0, marker.start()) + 1)
            else:
                for number, line in enumerate(text.splitlines(), 1):
                    if not line.lstrip().startswith("{") or not ("kn.io_lifetime" in line or "kn.io_thread_wait" in line or "kn.pending_io_trace" in line or any(tag in line for tag in CRASH_SCHEMAS) or "kn.etl_profile" in line or "kn.etl_switches" in line or any(tag in line for tag in TRACE_QUERY_SCHEMAS)):
                        continue
                    try:
                        row = json.loads(line)
                    except (ValueError, RecursionError):
                        continue
                    if isinstance(row, dict) and row.get("schema") in (*TRACE_QUERY_SCHEMAS, *IO_LIFETIME_SCHEMAS, *PENDING_TRACE_SCHEMAS, *CRASH_SCHEMAS, "kn.etl_profile.v1", "kn.etl_profile.v2", "kn.etl_profile.v3", "kn.etl_profile.v4", "kn.etl_profile.v5", "kn.etl_profile.v6", "kn.etl_profile.v7", "kn.etl_profile.v8", "kn.etl_profile.v9", "kn.etl_profile.v10", "kn.etl_profile.v11", "kn.etl_profile.v12", "kn.etl_switches.v1", "kn.etl_switches.v2", "kn.etl_switches.v3"):
                        add("private-evidence-bundle", number)
                        break
        if ((not binary or view is not data) and '"virtual"' in text and
                not any(f["rule"] == "private-evidence-bundle" for f in findings)):
            frame = re.search(r'(?m)^[ \t,]*\{\s*"ip"\s*:\s*"0x[0-9a-f]+"\s*,\s*"sp"\s*:\s*"0x[0-9a-f]+"'
                              r'\s*,\s*"return"\s*:\s*"0x[0-9a-f]+"\s*,\s*"virtual"\s*:\s*(?:true|false)\s*,\s*"module"\s*:', text)
            if frame:
                add("private-evidence-bundle", text.count("\n", 0, frame.start()) + 1)
        if (not binary or view is not data) and any(key in text for key in
                ('"captured_sha256"', '"type_guid"', '"notify_type"', '"matches_stop_status"', '"physical_address_mask"', '"system_time_utc"', '"requested_record_id"', '"target_created"', *ETL_ROW_MARKERS, *DUMP_EVIDENCE_MARKERS, *IMAGE_PERMISSION_MARKERS, *PROCESS_SCAN_MARKERS, *WAIT_PLAN_MARKERS, *RETAINED_MARKERS, *ETL_COMPARISON_MARKERS, *IO_TIMING_MARKERS, *STORE_RETENTION_MARKERS, *DISCLOSURE_MARKERS)):
            line = detached_evidence_line(text)
            if line is not None:
                add("private-evidence-bundle", line)
        # WCT output may be redirected or cut between individually flushed rounds.
        if (not binary or view is not data) and ("kn.wait_" in text or '"begin_qpc"' in text) and not any(f["rule"] == "private-evidence-bundle" for f in findings):
            record = re.search(r'(?m)^[ \t]*\{\s*"schema"\s*:\s*"kn\.wait_(?:chain|assessment|diagnosis|series(?:_assessment)?)\.v1"\s*(?:[,}]|$)', text)
            if not record:
                record = re.search(r'(?m)^[ \t]*,?[ \t]*\{[ \t]*"pause"\s*:[^\r\n]*?"receipt"\s*:\s*'
                                   r'\{\s*"schema"\s*:\s*"kn\.wait_chain\.v1"', text)
            if not record and '"begin_qpc"' in text:
                record = re.search(r'(?m)^[ \t]*,?[ \t]*\{[ \t]*"pause"\s*:\s*(?:null|\{[^\r\n]*?\})\s*,\s*'
                                   r'"begin_qpc"\s*:\s*(?:null|"[0-9]+")\s*,\s*"end_qpc"\s*:', text)
            if record:
                add("private-evidence-bundle", text.count("\n", 0, record.start()) + 1)
        # The workload emits one tagged object per reply. A transcript can
        # include multiple replies, a log banner or a partially written tail.
        if not binary and "kn.owned_module_" in text and not any(f["rule"] == "private-evidence-bundle" for f in findings):
            partial = BENCHMARK_RECORD_START.search(text)
            if partial:
                add("private-evidence-bundle", text.count("\n", 0, partial.start()) + 1)
        if not binary and "kn.owned_module_workload.v1" in text and not any(f["rule"] == "private-evidence-bundle" for f in findings):
            record = re.search(r'(?m)^[ \t]*\{[ \t]*"schema"[ \t]*:[ \t]*"kn\.owned_module_workload\.v1"[ \t]*,'
                               r'[ \t]*"(?:payload|passed)"[ \t]*:[ \t]*(?:\{|true\b|false\b)', text)
            if record:
                add("private-evidence-bundle", text.count("\n", 0, record.start()) + 1)
        for rule, pattern in RULES.items():
            for match in pattern.finditer(text):
                add(rule, None if binary else text.count("\n", 0, match.start()) + 1)
        if RSA_XML.search(text):
            add("private-rsa-xml")
        for match in ENV_SECRET.finditer(text):
            value = match[1].strip().strip("\"'")
            if value not in PLACEHOLDERS:
                add("environment-secret", None if binary else text.count("\n", 0, match.start()) + 1)
        for match in PROFILE_PATH.finditer(text):
            if match[1].lower() not in EXAMPLE_USERS and not (private_symbols and allow_private_symbols):
                add("personal-profile-path", None if binary else text.count("\n", 0, match.start()) + 1)
    return findings


def git(root: Path, *args: str) -> bytes:
    # Do not copy stderr, which may contain private paths or credentials, into a report.
    return subprocess.check_output(["git", "-C", str(root), *args], stderr=subprocess.PIPE)


def is_reparse(file: Path) -> bool:
    return file.is_symlink() or bool(getattr(file.lstat(), "st_file_attributes", 0) &
                                    getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def inspect_stream(name, stream, allow_private_symbols=False):
    header = stream.read(8)
    basename = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if (header in PRIVATE_ARCHIVE_HEADERS or header.startswith(b"MDMP\x93\xa7") or
            basename.startswith((".kniat-recover-", ".kniatarchive.pending-", ".knqueryarchive.pending-", ".knapprovalarchive.pending-"))):
        # These signatures or reserved names already reject the file, even for a torn write.
        # Count the full extent without buffering the dump or recovery copy.
        # Windows may report an anonymous Git pipe as seekable and return the buffered position.
        try:
            info = os.fstat(stream.fileno())
        except (AttributeError, OSError):
            info = None
        size = info.st_size if info is not None and stat.S_ISREG(info.st_mode) else len(header) + sum(
            len(block) for block in iter(lambda: stream.read(1 << 20), b""))
        return size, inspect(name, header, allow_private_symbols)
    data = header + stream.read()
    return len(data), inspect(name, data, allow_private_symbols)


def inputs(root: Path, index: bool, tree: bool, read=lambda name, stream: stream.read()):
    if tree:
        for file in sorted(root.rglob("*")):
            if is_reparse(file):
                raise ValueError("reparse point in package input")
            if file.is_file():
                name = file.relative_to(root).as_posix()
                with file.open("rb") as stream:
                    yield name, read(name, stream)
    elif index:
        for entry in git(root, "ls-files", "--stage", "-z").split(b"\0"):
            if not entry:
                continue
            metadata, name = entry.split(b"\t", 1)
            mode, oid, stage = metadata.split()
            if stage != b"0" or mode not in (b"100644", b"100755"):
                raise ValueError("unmerged or non-regular index input")
            name = name.decode("utf-8")
            command = ["git", "-C", str(root), "cat-file", "blob", oid.decode("ascii")]
            with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
                result = read(name, process.stdout)
                process.stdout.close()
                if process.wait():
                    raise ValueError("index blob unavailable")
            yield name, result
    else:
        names = git(root, "ls-files", "--cached", "--others", "--exclude-standard", "-z")
        for name in sorted(set(names.decode("utf-8").split("\0")) - {""}):
            file = root / name
            if not file.exists() and not file.is_symlink():
                continue  # tracked deletion in the current working tree
            if any(is_reparse(p) for p in (file, *file.parents) if p != root and root in p.parents) or not file.resolve().is_relative_to(root):
                raise ValueError("reparse point in working-tree input")
            if file.is_file():
                with file.open("rb") as stream:
                    yield name, read(name, stream)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--index", action="store_true")
    mode.add_argument("--tree", action="store_true")
    mode.add_argument("--package-path-rules", action="store_true",
                      help="print the release pre-copy filename rules without inspecting any files")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--allow-private-symbols", action="store_true",
                        help="permit PDB files and their source-path metadata; still check credentials")
    args = parser.parse_args()
    if args.package_path_rules:
        if args.root or args.report or args.allow_private_symbols:
            parser.error("--package-path-rules cannot be combined with inspection options")
        print(json.dumps({"schema": "kn.publication_path_rules.v1", "directory": PRIVATE_PARENT.pattern,
                          "file": "|".join(pattern.pattern for _, pattern in PRIVATE_FILE_RULES)}))
        return 0
    root = args.root or Path(__file__).resolve().parents[1]
    result = {"mode": "tree" if args.tree else "index" if args.index else "working-tree",
              "files": 0, "bytes": 0, "findings": []}
    try:
        if not root.is_dir():
            raise ValueError("input root is not a directory")
        def scan(name, stream):
            return inspect_stream(name, stream, args.allow_private_symbols)
        for _, (size, findings) in inputs(root.resolve(), args.index, args.tree, scan):
            result["files"] += 1
            result["bytes"] += size
            result["findings"].extend(findings)
        if args.tree and result["files"] == 0:
            raise ValueError("empty package input")
    except (OSError, ValueError, subprocess.CalledProcessError):
        # Never report success after an unreadable/unsupported input.
        print("Public-content check failed: an input could not be inspected.")
        return 2
    result["passed"] = not result["findings"]
    rendered = json.dumps(result, ensure_ascii=True, indent=2) + "\n"
    if args.report:
        args.report.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
