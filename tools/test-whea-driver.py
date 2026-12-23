"""Exercise the opt-in, byte-only WHEA and triage-name comparison on owned small dumps."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
import unittest

W = runpy.run_path(str(Path(__file__).with_name("test-whea-record.py")))
record, small_dump, sha = W["record"], W["small_dump"], W["sha"]
opaque = W["OPAQUE"]
leaf = "FixtureProvider.sys"
stem = leaf[:-4]
wide = stem.upper().encode("utf-16-le") + b"\0\0"


def driver(sections=None, flags=8, source=16, attrs=8, **kwargs):
    if sections is None:
        sections = [(opaque, b"\x01\x01" + wide, 1)]
    return small_dump(record(sections, flags=flags), source=source, attrs=attrs, **kwargs)


class DriverText(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="kn-driver-text-")
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "kernel \u0394.dmp"

    def run_dump(self, binary, code=0, flags=("--whea-driver",), pin=None):
        self.path.write_bytes(binary)
        c = subprocess.run([EXE, "--crash-diagnose", self.path, "--sha256", pin or sha(binary), *flags],
                           capture_output=True, timeout=30)
        self.assertEqual(c.returncode, code, (c.stderr[:180], c.stdout[:240]))
        self.assertEqual(self.path.read_bytes(), binary)
        if code == 2:
            self.assertFalse(c.stdout)
            self.assertIn(b"--whea-driver", c.stderr)
            return
        self.assertFalse(c.stderr)
        return json.loads(c.stdout)

    def compare(self, binary, status="compared"):
        ok = status == "compared"
        doc = self.run_dump(binary, int(not ok))
        self.assertEqual(doc["schema"], "kn.crash_diagnosis.v11")
        self.assertEqual(doc["dump_sha256"], sha(binary))
        self.assertFalse(doc["source_authenticated"])
        self.assertNotIn("whea_record", doc)
        assessment = doc["assessment"]
        self.assertIsNone(assessment["attributed_cause"])
        self.assertFalse(assessment["host_crash_verified"])
        self.assertEqual(assessment["unwind_quality"], "unverified")
        x = doc["whea_driver"]
        self.assertEqual(x["status"], status)
        self.assertEqual(x["driver_comparison_scope"], "stored_bytes_only")
        self.assertFalse(x["section_format_decoded"] or x["reporting_driver_verified"])
        hits = x["driver_text_matches"]
        self.assertEqual(isinstance(hits, list), ok)
        self.assertEqual(isinstance(x["driver_frame_comparison"], dict), ok)
        if not ok:
            self.assertEqual(x["driver_stack_words"]["status"], "text_comparison_unavailable")
            self.assertNotIn("driver_stack_hits", x["driver_stack_words"])
            row, = [h for h in assessment["hypotheses"] if h["candidate"] == "whea_driver_range_in_returned_frames"]
            self.assertEqual((row["state"], row["support"], row["contrary"]), ("unresolved", [], []))
            self.assertIn("/whea_driver/status", row["missing"])
        h, = [row for row in assessment["hypotheses"] if row["candidate"] == "driver_name_in_opaque_section"]
        self.assertEqual(h["state"], ("same_text_observed" if hits else "no_match_in_scope") if ok else "unresolved")
        self.assertEqual(bool(h["support"]), bool(hits))
        self.assertEqual(bool(h["contrary"]), ok and not hits)
        for ptr in h["support"] + h["contrary"] + h["missing"]:
            at = doc
            for key in ptr[1:].split("/"):
                at = at[key]
            self.assertIsNotNone(at)
        if ok:
            self.assertEqual(x["module_inventory"]["triage_directory"]["status"], "matched")
            self.assertTrue(x["module_inventory"]["loaded_list_complete"])
            self.assertEqual(x["eligible_driver_count"], 1)
        return x

    def test_recover_original_section_and_module_bytes(self):
        sections = [(opaque, stem.encode() + b"\x01\0", 1), (opaque, b"\xff\xff" + wide * 2, 1)]
        raw = record(sections, flags=8)
        binary = driver(sections)
        x = self.compare(binary)
        self.assertEqual(x["opaque_sections_compared"], 2)
        r = x["whea_driver_record"]
        self.assertEqual(r["captured_sha256"], sha(raw))
        self.assertEqual(r["qualifiers"], ["device_driver_source"])
        hits = x["driver_text_matches"]
        self.assertEqual([(m["opaque_section_index"], m["section_byte_offset"]) for m in hits],
                         [(0, 0), (1, 2), (1, 2 + len(wide))])
        for m in hits:
            i = m["opaque_section_index"]
            pos, size = struct.unpack_from("<II", raw, 128 + i * 72)
            section = r["sections"][i]
            self.assertEqual(section["decode"], "opaque")
            self.assertIsNone(section["fields"])
            self.assertEqual(section["sha256"], sha(raw[pos:pos+size]))
            self.assertEqual(m["record_byte_offset"], pos + m["section_byte_offset"])
            start, n = m["record_byte_offset"], m["text_bytes"]
            self.assertLessEqual(start + n, pos + size)
            codec = "ascii" if i == 0 else "utf-16-le"
            self.assertEqual(m["encoding"], "ascii_prefix" if i == 0 else "utf16le_zero_terminated")
            self.assertEqual(raw[start:start+n].decode(codec), m["driver_stem_text"])
            self.assertEqual(m["driver_stem_text"].lower(), stem.lower())
            self.assertEqual(m["triage_entry_offset"], 0x6090)
            name_at, = struct.unpack_from("<I", binary, m["triage_entry_offset"])
            self.assertEqual(name_at, m["triage_name_offset"])
            count, = struct.unpack_from("<I", binary, name_at)
            self.assertEqual(binary[name_at+4:name_at+4+count*2].decode("utf-16-le"), m["image_leaf"])
            self.assertEqual(m["image_leaf"], leaf)
            base, _, span = struct.unpack_from("<QQI", binary, m["triage_entry_offset"] + 0x38)
            self.assertEqual((m["base"], m["size"]), (hex(base), span))

    def test_frame_ranges_and_missing_coverage(self):
        # Derive expected membership from the saved directory, independently of DbgEng names and order.
        binary = driver([(opaque, wide * 2, 1)], attrs=0x1008)
        base, _, size = struct.unpack_from("<QQI", binary, 0x6090 + 0x38)
        kernel, = struct.unpack_from("<Q", binary, 0x6000 + 0x38)
        ip = kernel + 0x1000
        end = base + size
        for first, rest, confirmed, overlaps, limited in (
                (base, [end - 1], 2, 2, False),
                (ip, [base + 32], 2, 1, False),
                (ip, [ip + 32], 2, 0, False),
                (end, [ip], 1, 0, False),
                (ip, [end], 1, 0, False),
                (base + 32, [end], 1, 1, False),
                (ip, [ip + i * 16 for i in range(1, 35)], 32, 0, True)):
            with self.subTest(first=hex(first), second=hex(rest[0]), limited=limited):
                data = binary.copy()
                struct.pack_into("<Q", data, 0x348 + 0xf8, first)
                self.assertLess(len(rest) * 8, W["DELTA"])
                struct.pack_into(f"<{len(rest)}Q", data, 0x8000, *rest)
                doc = self.run_dump(data)
                x, stack = doc["whea_driver"], doc["dbgeng"]
                self.assertEqual(x["unknown_attribute_bits"], "0x1000")
                self.assertEqual(len(x["driver_text_matches"]), 2)
                self.assertIs(x["module_inventory"]["top_range_confirmed"], None if first == end else True)
                frames = stack["frames"]
                self.assertIs(stack["frame_limit_reached"], limited)
                self.assertEqual([int(f["ip"], 16) for f in frames], [first, *rest][:32])
                result = x["driver_frame_comparison"]
                partial = limited or confirmed < len(frames)
                self.assertEqual(result["status"], "partial" if partial else "compared")
                self.assertEqual((result["confirmed_frame_count"], result["overlap_frame_count"]),
                                 (confirmed, overlaps))
                rows = result["driver_frame_rows"]
                self.assertEqual(len(rows), len(frames))
                for i, (row, frame) in enumerate(zip(rows, frames)):
                    self.assertEqual(row["frame_index"], i)
                    addr = int(frame["ip"], 16)
                    if addr == end:
                        self.assertEqual(row["frame_range_status"], "outside_inventory")
                        self.assertIsNone(row["driver_text_indices"])
                        continue
                    self.assertEqual(row["frame_range_status"], "confirmed")
                    expected = [0, 1] if base <= addr < end else []
                    self.assertEqual(row["driver_text_indices"], expected)
                    for k in expected:
                        hit = x["driver_text_matches"][k]
                        m = frame["module"]["range"]
                        self.assertEqual((m["index"], m["base"], m["size"]),
                                         (hit["loaded_index"], hex(base), size))
                a = doc["assessment"]
                self.assertIsNone(a["attributed_cause"])
                self.assertEqual(a["unwind_quality"], "unverified")
                hypotheses = {h["candidate"]: h for h in a["hypotheses"]}
                component = hypotheses["component_present_at_stop"]
                self.assertEqual(component["state"], "unresolved" if first == end else "mapped_frame_observed")
                if first != end:
                    self.assertIn("/whea_driver/module_inventory/top_range_confirmed", component["support"])
                h = hypotheses["whea_driver_range_in_returned_frames"]
                self.assertEqual(h["state"], "same_range_observed" if overlaps else
                                 "unresolved" if partial else "no_overlap_in_returned_frames")
                self.assertEqual(bool(h["support"]), bool(overlaps))
                self.assertEqual(bool(h["contrary"]), not partial and not overlaps)
                self.assertEqual("/whea_driver/driver_frame_comparison/status" in h["missing"], partial)
                for ptr in h["support"] + h["contrary"] + h["missing"]:
                    at = doc
                    for key in ptr[1:].split("/"):
                        at = at[key]
                    self.assertIsNotNone(at)

    def test_empty_text_cannot_refute_a_frame_match(self):
        doc = self.run_dump(driver([(opaque, b"OTHER", 1)]))
        x = doc["whea_driver"]
        self.assertEqual(x["driver_text_matches"], [])
        self.assertEqual(x["driver_frame_comparison"]["status"], "compared")
        h, = [item for item in doc["assessment"]["hypotheses"]
              if item["candidate"] == "whea_driver_range_in_returned_frames"]
        self.assertEqual((h["state"], h["support"], h["contrary"]), ("unresolved", [], []))
        self.assertIn("/whea_driver/driver_text_matches", h["missing"])

    def stack_words(self, binary, status="compared"):
        doc = self.run_dump(binary)
        x = doc["whea_driver"]
        self.assertEqual(x["status"], "compared")
        words = x["driver_stack_words"]
        self.assertEqual(words["status"], status)
        self.assertFalse(words["unwind_verified"] or words["driver_execution_verified"])
        self.assertIsNone(doc["assessment"]["attributed_cause"])
        h, = [r for r in doc["assessment"]["hypotheses"]
              if r["candidate"] == "whea_driver_range_in_saved_stack_words"]
        if status == "compared":
            offset, size = struct.unpack_from("<II", binary, 0x2028)
            self.assertEqual((words["stack_file_offset"], words["stack_byte_count"]), (offset, size))
            self.assertEqual(words["stack_block_sha256"], sha(binary[offset:offset + size]))
            self.assertEqual(words["stack_tail_bytes"], size % 8)
            self.assertEqual(words["excluded_record_words"] + words["compared_stack_words"], size // 8)
            self.assertEqual(len(words["driver_stack_hits"]) + words["omitted_stack_hits"],
                             words["matching_stack_words"])
            hit = bool(words["matching_stack_words"])
            self.assertEqual(h["state"], "range_in_stored_words" if hit else "no_match_in_compared_words")
            self.assertEqual((bool(h["support"]), bool(h["contrary"])), (hit, not hit))
        else:
            self.assertNotIn("driver_stack_hits", words)
            self.assertNotIn("stack_block_sha256", words)
            self.assertEqual((h["state"], h["support"], h["contrary"]), ("unresolved", [], []))
        for ptr in h["support"] + h["contrary"] + h["missing"]:
            at = doc
            for key in ptr[1:].split("/"):
                at = at[key]
            self.assertIsNotNone(at)
        return words

    def test_stack_words_are_not_unwound_frames(self):
        binary = driver([(opaque, wide * 2, 1)], attrs=0x1008)
        base, _, size = struct.unpack_from("<QQI", binary, 0x6090 + 0x38)
        word = base + 0x350
        # One returned caller, two range boundaries, two misses and an identical word beyond the trace.
        struct.pack_into("<7Q", binary, 0x8000, word, 0, base, base + size - 1, base + size, base - 1, word)
        struct.pack_into("<Q", binary, 0x8051, word)  # not aligned to the start
        x = self.stack_words(binary)
        self.assertEqual(x["compared_stack_words"], W["DELTA"] // 8)
        self.assertEqual((x["matching_stack_words"], x["driver_return_word_hits"]), (4, 1))
        self.assertEqual(x["driver_stack_hits"], [
            dict(stack_word_offset=pos, driver_text_indices=[0, 1], return_frame_indices=[1] if not pos else [])
            for pos in (0, 16, 24, 48)])
        self.assertEqual(x["return_slot_checks"], [
            dict(return_frame_index=1, return_slot_status="word_matches_return", stack_word_offset=0)])
        self.assertEqual((x["compared_return_slots"], x["matching_return_slots"]), (1, 1))
        self.assertNotIn(hex(word), json.dumps(x))

    def test_stack_excludes_record_and_partial_words(self):
        # Place a real in-range word inside the opaque record and a second one in the final partial slot.
        base = W["TRIAGE"]["DRIVER"]
        body = b"\x01\x01" + wide
        raw = record([(opaque, body + bytes(24), 1)], flags=8)
        start, = struct.unpack_from("<I", raw, 128)
        pos = (start + len(body) + 7) & ~7
        struct.pack_into("<Q", raw, pos, base)
        binary = small_dump(raw, source=16, attrs=8)
        tail = (W["DELTA"] + len(raw) + 7) & ~7
        struct.pack_into("<Q", binary, 0x8000 + tail, base)
        for extra in (7, 8):
            struct.pack_into("<I", binary, 0x202c, tail + extra)
            x = self.stack_words(binary)
            self.assertEqual(x["excluded_record_words"], (len(raw) + 7) // 8)
            self.assertEqual(x["matching_stack_words"], int(extra == 8))
            self.assertEqual(x["driver_return_word_hits"], 0)
            if extra == 8:
                self.assertEqual(x["driver_stack_hits"][0]["stack_word_offset"], tail)

    def test_stack_unmapped_caller_hides_no_words(self):
        binary = driver()
        base = W["TRIAGE"]["DRIVER"]
        struct.pack_into("<3Q", binary, 0x8000, base + 0x4000, 0, base + 1)
        x = self.stack_words(binary)
        self.assertEqual(x["return_slot_checks"], [
            dict(return_frame_index=1, return_slot_status="caller_range_unconfirmed", stack_word_offset=None)])
        self.assertEqual((x["compared_return_slots"], x["matching_return_slots"]), (0, 0))
        self.assertEqual((x["matching_stack_words"], x["driver_return_word_hits"]), (1, 0))

    def test_stack_layout_and_capture_limits(self):
        binary = driver()
        struct.pack_into("<I", binary, 0x348 + 0x30, 0)
        self.stack_words(binary, "stack_context_unavailable")
        binary = driver()
        struct.pack_into("<Q", binary, 0x2048, W["SP"] - 8)
        struct.pack_into("<Q", binary, 0x48, W["ADDRESS"] - 8)
        self.stack_words(binary, "stack_origin_conflict")
        binary = driver()
        size, = struct.unpack_from("<I", binary, 0x202c)
        binary[0x70c0:0x70c0+size] = binary[0x8000:0x8000+size]
        struct.pack_into("<I", binary, 0x2028, 0x70c0)  # overlaps counted-name table
        self.stack_words(binary, "invalid_stack_extent")
        binary = driver()
        struct.pack_into("<I", binary, 0x202c, 65536)
        self.assertEqual(self.stack_words(binary)["stack_byte_limit"], 65536)
        struct.pack_into("<I", binary, 0x202c, 65537)
        self.stack_words(binary, "stack_byte_limit")
        self.stack_words(driver([(opaque, b"OTHER", 1)]), "no_driver_text")

    def test_stack_row_limit_preserves_counts(self):
        binary = driver()
        struct.pack_into("<I", binary, 0x202c, 8192)
        for count in (128, 130):
            struct.pack_into(f"<{count}Q", binary, 0x8500, *([W["TRIAGE"]["DRIVER"]] * count))
            x = self.stack_words(binary)
            self.assertEqual(x["stack_hit_limit"], 128)
            self.assertEqual(x["matching_stack_words"], count)
            self.assertEqual(x["omitted_stack_hits"], count - 128)
            self.assertEqual([row["stack_word_offset"] for row in x["driver_stack_hits"]],
                             list(range(0x500, 0x900, 8)))

    def test_unknown_flags_remain_visible_and_do_not_upgrade_other_modes(self):
        binary = driver(attrs=0x1008)
        old = self.run_dump(binary, flags=("--whea",))
        self.assertEqual(old["schema"], "kn.crash_diagnosis.v2")
        self.assertEqual(old["whea_record"]["status"], "unqualified_dump_attributes")
        self.assertEqual(old["whea_record"]["reads"], [])
        observed = self.run_dump(binary)
        x = self.compare(binary)
        self.assertEqual(x["unknown_attribute_bits"], "0x1000")
        self.assertEqual(len(x["driver_text_matches"]), 1)
        self.assertIsNone(observed["header"]["live_dump"])
        self.assertIsNone(observed["header"]["offline_generated"])
        hypotheses = {row["candidate"]: row for row in observed["assessment"]["hypotheses"]}
        self.assertEqual(hypotheses["whea_reported_condition"]["state"], "code_recorded_only")
        self.assertIn("/whea_driver/unknown_attribute_bits", hypotheses["driver_name_in_opaque_section"]["missing"])
        self.assertNotIn("fatal_error_reported_at_stop", hypotheses)

    def test_only_the_record_at_parameter_two_can_supply_text(self):
        named = record([(opaque, wide, 1)], flags=8)
        other = record([(opaque, b"OTHER", 1)], flags=8)
        for target, decoy, hits in [(named, other, 1), (other, named, 0)]:
            with self.subTest(hits=hits):
                binary = small_dump(target, source=16, attrs=8)
                # Include two competing records, one on either side of the real record.
                for offset in (0x7400, 0xb000):
                    binary[offset:offset+len(decoy)] = decoy
                self.assertEqual(binary.count(b"CPER"), 3)
                x = self.compare(binary)
                self.assertEqual(x["whea_driver_record"]["captured_sha256"], sha(target))
                self.assertEqual(len(x["driver_text_matches"]), hits)

    def test_no_substrings_alignment_or_cross_section_matches(self):
        mem = bytearray(73)
        mem[8:8+len(wide)] = wide
        bodies = [b"pre" + stem.encode(), stem.encode() + b".sys", b"x" + wide, wide[:-1],
                  b"q\0" + wide, wide[:-2] + b"q\0\0\0", wide[:8], wide[8:], b"\0" * 8]
        x = self.compare(driver([(opaque, body, 1) for body in bodies] + [(W["MEMORY"], mem, 1)]))
        self.assertEqual(x["opaque_sections_compared"], len(bodies))
        self.assertEqual(x["driver_text_matches"], [])

    def test_no_read_without_the_driver_stop_and_eligible_dump(self):
        for kwargs, status in [({"source": 5}, "different_stop_source"),
                               ({"code": 0x50}, "different_stop_source"),
                               ({"attrs": 0x1000}, "unsupported_dump_attributes"),
                               ({"attrs": 0x1018}, "unsupported_dump_attributes"),
                               ({"attrs": 0x28}, "unsupported_dump_attributes"),
                               ({"attrs": 0x108}, "unsupported_dump_attributes"),
                               ({"attrs": 0x208}, "unsupported_dump_attributes")]:
            with self.subTest(kwargs=kwargs):
                x = self.compare(driver(**kwargs), status)
                self.assertEqual(x["whea_driver_record"]["reads"], [])
                self.assertEqual(x["whea_driver_record"]["status"], "not_attempted")
                self.assertIsNone(x["module_inventory"])

    def test_source_disagreement_and_unusable_record(self):
        for kwargs, reason in [({"flags": 0}, "driver_flag_missing"),
                               ({"flags": 10}, "other_record_qualifiers"),
                               ({"flags": 12}, "other_record_qualifiers"),
                               ({"captured": 27}, "record_unavailable"),
                               ({"address": 0}, "record_unavailable")]:
            with self.subTest(kwargs=kwargs):
                x = self.compare(driver(**kwargs), reason)
                self.assertIsNone(x["module_inventory"])
        bad = driver()
        struct.pack_into("<I", bad, 0x8000 + W["DELTA"] + 128, 130)
        self.assertEqual(self.compare(bad, "record_unavailable")["whea_driver_record"]["status"],
                         "invalid_section_extent")
        self.compare(driver(W["sample"]()[:1]), "no_opaque_sections")

    def test_reject_damaged_name_table_and_repeated_names(self):
        for offset, value in [(0x2038, 0x6000), (0x203c, 100), (0x203c, 0xffffffff)]:
            with self.subTest(offset=offset, value=value):
                bad = driver()
                struct.pack_into("<I", bad, offset, value)
                self.compare(bad, "invalid_name_table")
        bad = driver()
        struct.pack_into("<I", bad, 0x6000, 0x7060)
        self.compare(bad, "ambiguous_driver_name")

    def test_distinct_bases_must_also_be_disjoint(self):
        # The two raw extents can agree with DbgEng and still overlap.
        for span, expected in [(0x4000, "compared"), (0x3fff, "ambiguous_module_range"),
                               (0x200, "ambiguous_module_range")]:
            with self.subTest(span=span):
                binary = driver()
                base, = struct.unpack_from("<Q", binary, 0x6090 + 0x38)
                struct.pack_into("<Q", binary, 0x6000 + 0x38, base + span)
                self.compare(binary, expected)

    def test_match_limit_cannot_publish_a_partial_list(self):
        for n in [64, 65]:
            x = self.compare(driver([(opaque, wide*n, 1)]), "compared" if n == 64 else "match_limit_exceeded")
            self.assertEqual(x["match_limit"], 64)
            if n == 64:
                self.assertEqual(len(x["driver_text_matches"]), 64)
            else:
                self.assertIsNone(x["driver_text_matches"])

    def test_cli_pin_and_exclusive_grammar(self):
        binary = driver()
        d = self.run_dump(binary, 1, pin="a" * 64)
        self.assertEqual((d["status"], d["schema"]), ("digest_mismatch", "kn.crash_diagnosis.v11"))
        self.assertNotIn("whea_driver", d)
        for other in ("--whea", "--whea-driver", "--fault-site", "--reboot-log"):
            self.run_dump(binary, 2, flags=("--whea-driver", other))
        c = subprocess.run([EXE, "--help"], capture_output=True, timeout=30)
        self.assertEqual(c.returncode, 0)
        self.assertIn(b"--whea-driver", c.stdout)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    EXE = parser.parse_args().exe.resolve()
    unittest.main(argv=["test-whea-driver"], verbosity=2)
