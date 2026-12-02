"""Reject plausible file terminals that do not belong to the observed notification."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from io_rename_terminals import compare_terminals, dispatch_result_pairs
from io_rename_driver import nested_return_order


def event(number, status=None):
    return dict(record_ordinal=number, raw_timestamp=str(10*number), pointer_bytes=8, logger_id=1,
                payload_sha256=format(number, "064x"), ntstatus=status)


def example():
    note = dict(file_provider_win32=0)
    outcomes = [dict(kind="result", generation=1, ok=True, error=None, returned=312),
                dict(kind="cancel", generation=2, ok=True, error=None, returned=None),
                dict(kind="result", generation=2, ok=False, error=995, returned=None)]
    ctx = dict(selected_generation=1, returned=312, outcomes=outcomes)
    rows, ends, watches = [], [], []
    for generation, root, call, leave, status, info in ((1, 10, 40, 50, 0, 312), (2, 20, 60, 70, 0xc0000120, 0)):
        for n in (root, call, leave):
            rows.append(dict(event=event(n), dispatch_group_record=root, packet_identity_record=root))
        for i, provider in enumerate(("classic", "manifest"), 1):
            ends.append(dict(event=event(call+i, status), provider=provider, packet_identity_record=root, bounded_information=info))
        watches.append(dict(generation=generation, dispatch_group_record=root, returned_completion=dict(call_record=call, return_record=leave)))
    page = dict(source_status="read", unplaced_file_ends=[0, 0], file_end_limit=False, driver_records=rows,
                matching_file_ends=ends, end_marker=event(100))
    return note, ctx, dict(status="both_notifications_dispatched", driver_page=page, watched_requests=watches)


class Terminals(unittest.TestCase):
    def setUp(self):
        self.note, self.ctx, self.driver = example()
        self.page = self.driver["driver_page"]

    def result(self, history=None):
        return compare_terminals(self.note, self.ctx, self.driver, history)["status"]

    def test_nested_returns_with_one_clock_tick(self):
        rows = [dict(event=event(n), cpu=1, driver_match_id=m) for n, m in ((5, 1), (6, 2), (7, 2), (8, 1))]
        self.assertEqual(nested_return_order(*rows, allow_tied=False), "distinct_qpc")
        rows[3]["event"]["raw_timestamp"] = rows[2]["event"]["raw_timestamp"]
        self.assertEqual(nested_return_order(*rows, allow_tied=True), "same_cpu_returns_at_one_qpc")
        self.assertIsNone(nested_return_order(*rows, allow_tied=False))
        for k, v in (("cpu", 2), ("driver_match_id", 2)):
            changed = deepcopy(rows)
            changed[3][k] = v
            self.assertIsNone(nested_return_order(*changed, allow_tied=True))
        for k, v in (("logger_id", 3), ("record_ordinal", 6), ("raw_timestamp", "69")):
            changed = deepcopy(rows)
            changed[3]["event"][k] = v
            self.assertIsNone(nested_return_order(*changed, allow_tied=True))

    def test_both_providers_and_one_provider(self):
        self.assertEqual(self.result(), "both_file_terminals_observed")
        self.page["matching_file_ends"] = [r for r in self.page["matching_file_ends"] if r["provider"] == "classic"]
        self.assertEqual(self.result(), "both_file_terminals_observed")

    def test_reused_address_after_completion(self):
        for row in self.page["matching_file_ends"][:2]:
            row["event"] = event(80, 0)
        self.assertEqual(self.result(), "file_terminals_partial")
        terminal = self.page["matching_file_ends"][1]["event"]
        history = dict(status="completed_directory_notification", requests=[dict(generation=1, completion=terminal)])
        self.assertEqual(self.result(history), "both_file_terminals_observed")

    def test_conflicting_verified_manifest_history(self):
        history = dict(status="completed_directory_notification", requests=[dict(generation=1, completion=event(80, 0))])
        self.assertEqual(self.result(history), "file_terminals_partial")
        self.page["matching_file_ends"] = []
        result = compare_terminals(self.note, self.ctx, self.driver, history)
        self.assertEqual(result["requests"][0]["status"], "manifest_terminal_not_on_driver_packet")
        self.assertEqual(result["requests"][1]["status"], "terminal_not_identified")

    def test_pending_disagreement_and_wrong_generation(self):
        for key, value in (("status", 0x103), ("info", 124), ("token", 20)):
            with self.subTest(key=key):
                page = deepcopy(self.page)
                for row in page["matching_file_ends"][:2]:
                    if key == "status":
                        row["event"]["ntstatus"] = value
                    elif key == "info":
                        row["bounded_information"] = value
                    else:
                        row["packet_identity_record"] = value
                item = dict(self.driver, driver_page=page)
                self.assertEqual(compare_terminals(self.note, self.ctx, item, None)["status"], "file_terminals_partial")
        self.page["matching_file_ends"][0]["bounded_information"] = 313
        self.assertEqual(self.result(), "file_terminals_partial")

    def test_duplicate_and_partial_data(self):
        self.page["matching_file_ends"].append(deepcopy(self.page["matching_file_ends"][0]))
        self.assertEqual(self.result(), "file_terminals_partial")
        self.page["matching_file_ends"].pop()
        self.page["unplaced_file_ends"][1] = 1
        self.assertEqual(self.result(), "driver_packets_unqualified")
        self.page["unplaced_file_ends"][1] = 0
        self.page["file_end_limit"] = True
        self.assertEqual(self.result(), "driver_packets_unqualified")

    def test_dispatch_result_pair_requires_both_original_lines_and_agreeing_file_evidence(self):
        requests = []
        for watch in self.driver["watched_requests"]:
            g = watch["generation"]
            sub = watch["submission"] = dict(line=2*g, line_sha256=format(g, "064x"))
            watch["returned_completion"]["routine_records"] = [watch["returned_completion"]["call_record"]+1]
            final = next(r for r in self.ctx["outcomes"] if r["generation"] == g and r["kind"] == "result")
            final.update(line=12*g, sha256=format(g+20, "064x"))
            requests.append(dict(generation=g, submit=dict(line=sub["line"], sha256=sub["line_sha256"]),
                                 result=dict(line=final["line"], sha256=final["sha256"]), ntstatus=0 if g == 1 else 0xc0000120,
                                 information="312" if g == 1 else "0", completion_packet=None))
        direct = dict(status="both_original_results_observed", requests=requests)
        files = compare_terminals(self.note, self.ctx, self.driver, None)
        def pair():
            return dispatch_result_pairs(self.ctx, self.driver, direct, files)
        self.assertEqual([p["generation"] for p in pair()], [1, 2])
        self.page["matching_file_ends"][0]["bounded_information"] = 311
        self.assertIsNone(pair())
        files["requests"] = []
        self.assertEqual(len(pair()), 2)
        requests[0]["result"] = requests[1]["result"]
        self.assertIsNone(pair())


if __name__ == "__main__":
    unittest.main()
