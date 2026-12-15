"""Raw Intel PT controls built independently of either native decoder."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(note):
    return json.dumps(note, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def tsc(tick):
    return b"\x19" + tick.to_bytes(7, "little")


def fup(offset):
    return b"\xdd" + struct.pack("<Q", 0x100000 + offset)


def tip(offset, compression=6, base=0x100000):
    width = {1: 2, 2: 4, 3: 6, 4: 6, 6: 8}[compression]
    return bytes([0x0d | compression << 5]) + struct.pack("<Q", base + offset)[:width]


def stream(tnt=b"\x06", end=6, *, start=0, begin_tick=77, end_tick=99):
    return (b"\x02\x82"*8 + b"\x02\x43" + (0x100).to_bytes(6, "little") + tsc(begin_tick) +
            b"\x99\x01" + fup(start) + b"\x02\x23" + tnt + tsc(end_tick) + fup(end) + b"\x01\x02\x83")


def segment(raw, code=b"\x75\x02" + b"\x90"*5, end=6):
    source = dict(id="owned", producer="controlled", kind="saved_context", target_id="target",
                  boot_id="boot", vm_id="vm", vtl="0", architecture="amd64", clock_domain="intel_pt_tsc",
                  ticks_per_second="3000000000", first_tick="1", last_tick="120", records_lost="0")
    space = dict(id="p", domain="user", pid="11", process_create_time="13", root_identity="4096", epoch="1",
                 paging_levels="4")
    version = dict(id="v1", space="p", base=str(0x100000), bytes_hex=code.hex(), sha256=sha(code),
                   first_tick="77", last_tick="99")
    sample = dict(sequence="1", tick="77", cpu="0", space="p", tid="21", thread_create_time="31",
                  ip=str(0x100000), code_version="v1")
    context = dict(schema="kn.execution_trace.v1", source=source, address_spaces=[space], code_versions=[version],
                   samples=[sample, dict(sample, sequence="2", tick="99", ip=str(0x100000 + end))], loss_intervals=[])
    return dict(schema="kn.intel_pt_segment.v1", pt_stream_sha256=sha(raw), pt_vm_mode="root",
                pt_cpu=dict(vendor="GenuineIntel", family="6", model="94", stepping="3"), context=context)


class ReplayInput(unittest.TestCase):
    def setUp(self):
        owned = tempfile.TemporaryDirectory(prefix="PT replay ")
        self.addCleanup(owned.cleanup)
        self.directory = Path(owned.name)
        self.trace = self.directory / "raw recording.knpt"
        self.meta = self.directory / "timing.knptmeta"

    def execute(self, args, rc, **more):
        p = subprocess.run([EXE, *args], cwd=self.directory, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=45, **more)
        self.assertEqual(p.returncode, rc, (p.returncode, p.stderr[:200], p.stdout[:300]))
        if rc == 2:
            self.assertFalse(p.stdout)
            self.assertNotIn(str(self.directory).encode(), p.stderr)
        else:
            self.assertFalse(p.stderr)
        return p.stdout

    def args(self, raw, note):
        doc = note if isinstance(note, bytes) else encode(note)
        self.trace.write_bytes(raw)
        self.meta.write_bytes(doc)
        return ["--segment", self.meta, "--sha256", sha(doc), "--pt", self.trace]


class Replay(ReplayInput):
    def replay(self, raw, note, gap=None, *, repeat=False):
        args = self.args(raw, note)
        rc = int(gap is not None)
        data = self.execute(args, rc)
        receipt = json.loads(data)
        self.assertEqual(receipt["schema"], "kn.intel_pt_replay.v1")
        self.assertIsNone(receipt["matched"])
        self.assertTrue(data.endswith(b"}\n"))
        body = data.partition(b',"report":')[2][:-2]
        self.assertEqual(sha(body), receipt["report_sha256"])
        report = receipt["report"]
        self.assertEqual(report, json.loads(body))
        self.assertEqual(report["schema"], "kn.intel_pt_flow.v1")
        self.assertEqual(report["pt_stream_sha256"], sha(raw))
        self.assertEqual(report["segment_sha256"], args[3])
        self.assertEqual(report["pt_decoder_sha256"], EXE_PIN)
        self.assertEqual(report["pt_stream_bytes"], str(len(raw)))
        self.assertEqual(report["verified_level"], "unqualified")
        self.assertEqual(report["pt_reported_level"], "X3" if not gap else "unqualified")
        for flag in ("runtime_mapping_verified", "execution_observed", "collector_authenticated",
                     "control_flow_observed", "write_observed", "actor_attributed", "live_backend_opened",
                     "continuous_execution"):
            self.assertIs(report[flag], False, flag)
        self.assertEqual(report["sideband"]["schema"], "kn.execution_trace_query.v1")
        self.assertFalse(report["sideband"]["raw_decoder_used"])
        self.assertEqual(report["sideband"]["file_sha256"], sha(encode(note["context"])))
        self.assertNotIn("bytes_hex", str(report))
        self.assertEqual(report["gap"], gap)
        if gap:
            self.assertEqual(report["status"], "partial")
            self.assertEqual(report["pt_steps"], [])
        else:
            self.assertEqual(report["status"], "decoded")
            self.assertEqual(report["pt_checked_bytes"], str(len(raw)))
            self.assertTrue(report["decoder_isolated"] and report["raw_decoder_used"])
            self.assertEqual(report["pt_cross_check"], "matched")
            self.assertTrue(all(s["qualified_reported_level"] == "X1" for s in report["sideband"]["samples"]))
        if repeat:
            again = self.execute([*args, "--check-report", sha(body)], rc)
            self.assertEqual(json.loads(again), dict(receipt, matched=True))
            mismatch = self.execute([*args, "--check-report", "0"*64], 1)
            self.assertEqual(json.loads(mismatch), dict(receipt, matched=False))
        self.assertEqual(self.trace.read_bytes(), raw)
        self.assertEqual(sha(self.meta.read_bytes()), args[3])
        return report

    def test_capabilities_and_private_worker_modes(self):
        self.assertIn(b"--check-report", self.execute(["--help"], 0))
        cap = json.loads(self.execute(["--capabilities"], 0))
        self.assertEqual(cap["saved_segment"], "compiled")
        self.assertEqual(cap["max_stream_bytes"], 65536)
        self.assertEqual(cap["host_pt"], "not_probed")
        self.assertEqual(cap["live_collection"], "unsupported")
        self.assertEqual(cap["vmi"], "unsupported")
        for mode in ("--pt-worker", "--pt-check"):
            self.execute([mode, "0"*64, "1"], 2, stdin=subprocess.DEVNULL)

    def test_conditional_branches_and_nested_context(self):
        for bit, offsets, direction in [(6, [0, 4, 5], "taken"), (4, [0, 2, 3, 4, 5], "not_taken")]:
            raw = stream(bytes([bit]))
            note = segment(raw)
            note["context"]["source"]["producer"] = "controlled 시험"
            report = self.replay(raw, note, repeat=True)
            self.assertEqual(report["pt_checked_packets"], "11")
            self.assertEqual(report["sideband"]["source"]["producer"], "controlled 시험")
            expected = [dict(ip=str(0x100000 + i), pt_code_offset=str(i), size="2" if not i else "1",
                             kind=direction if not i else "other", pt_decision="0" if not i else None)
                        for i in offsets]
            self.assertEqual(report["pt_steps"], expected)

    def test_end_ip_revisited_before_the_last_decision(self):
        # The asynchronous stop points back to an earlier IP. All preceding
        # TNT outcomes must be consumed before this visit can end the walk.
        for end in (0, 1):
            for count in range(1, 4):
                with self.subTest(end=end, count=count):
                    raw = stream(bytes([((1 << (count+1))-1) << 1]), end)
                    code = b"\x90"*end + b"\x75\xfe\x90"
                    report = self.replay(raw, segment(raw, code, end))
                    self.assertEqual([int(s["pt_code_offset"]) for s in report["pt_steps"]],
                                     list(range(end)) + [end]*count)

    def test_real_tnt_widths_loop_direct_branch_and_compressed_end(self):
        # A backwards conditional branch executes twice. The second decision exits the loop.
        for tnt in (b"\x0c", b"\x06\x04", b"\x02\xa3\x06"+bytes(5)):
            raw = stream(tnt, 3)
            report = self.replay(raw, segment(raw, b"\x75\xfe\x90\x90", 3))
            self.assertEqual([(s["pt_code_offset"], s["kind"], s["pt_decision"]) for s in report["pt_steps"]],
                             [("0", "taken", "0"), ("0", "not_taken", "1"), ("2", "other", None)])
        raw = stream(b"")
        raw = raw[:-12] + b"\x3d\x06\x00" + raw[-3:]
        report = self.replay(raw, segment(raw, b"\xeb\x02" + b"\x90"*5))
        self.assertEqual([(s["pt_code_offset"], s["kind"]) for s in report["pt_steps"]],
                         [("0", "jump"), ("4", "other"), ("5", "other")])

    def test_every_short_tnt_decision_sequence(self):
        for count in range(1, 7):
            # A forward JNE conditionally skips one NOP at each site.
            code = b"\x75\x01\x90"*count + b"\x90\x90"
            end = len(code)-1
            for mask in range(1 << count):
                with self.subTest(count=count, mask=mask):
                    bits = f"{mask:0{count}b}"
                    raw = stream(bytes([((1 << count) | mask) << 1]), end)
                    report = self.replay(raw, segment(raw, code, end))
                    expected = []
                    for i, bit in enumerate(bits):
                        expected.append((3*i, "taken" if bit == "1" else "not_taken", str(i)))
                        if bit == "0":
                            expected.append((3*i+2, "other", None))
                    expected.append((end-1, "other", None))
                    self.assertEqual([(int(row["pt_code_offset"]), row["kind"], row["pt_decision"])
                                      for row in report["pt_steps"]], expected)

    def test_root_mode_and_padding(self):
        raw = stream()
        guest = raw[:18] + b"\x01" + raw[19:45] + b"\0\0" + raw[45:]
        note = segment(guest)
        note["pt_vm_mode"] = "non_root"
        self.assertEqual(self.replay(guest, note)["pt_checked_packets"], "13")
        self.replay(raw, segment(raw), repeat=True)

    def test_indirect_targets_and_packet_offsets(self):
        for opcode, kind in ((b"\xff\xe0", "indirect_jump"), (b"\xff\x20", "indirect_jump"),
                             (b"\x41\xff\xd0", "indirect_call"), (b"\xff\x10", "indirect_call")):
            for compression in (1, 2, 3, 4, 6):
                with self.subTest(kind=kind, opcode=opcode, compression=compression):
                    packet = tip(4, compression)
                    raw = stream(b"\0" + packet)
                    report = self.replay(raw, segment(raw, opcode.ljust(7, b"\x90")))
                    rows = report["pt_steps"]
                    self.assertEqual([r["pt_code_offset"] for r in rows], ["0", "4", "5"])
                    self.assertEqual(rows[0], dict(kind=kind, size=str(len(opcode)), ip=str(0x100000),
                                                 pt_code_offset="0", pt_target_ip=str(0x100004), pt_decision=None,
                                                 pt_tip_offset="46", pt_tip_bytes=str(len(packet))))
                    self.assertNotIn("pt_target_ip", rows[1])

    def test_return_target_and_compressed_return(self):
        # A near call reaches a RET at offset 4. The return skips that RET via a direct jump.
        code = b"\xff\xd0\xeb\x02\xc3\x90\x90"
        for suffix, kind in ((tip(2, 1), "return_tip"), (b"\x06", "return_tnt")):
            raw = stream(tip(4) + suffix)
            rows = self.replay(raw, segment(raw, code), repeat=True)["pt_steps"]
            self.assertEqual([(r["pt_code_offset"], r["kind"]) for r in rows],
                             [("0", "indirect_call"), ("4", kind), ("2", "jump")])
            ret = rows[1]
            self.assertEqual(ret["pt_target_ip"], str(0x100002))
            if kind == "return_tip":
                self.assertEqual((ret["pt_tip_offset"], ret["pt_tip_bytes"], ret["pt_decision"]), ("54", "3", None))
            else:
                self.assertNotIn("pt_tip_offset", ret)
                self.assertEqual(ret["pt_decision"], "0")

    def test_target_history_across_address_boundaries(self):
        # The first TIP crosses a 64 KiB boundary. The next TIP and the
        # final FUP retain upper bits from the latest IP packet.
        code = b"\xff\xe0\x90\x90\xff\xe0\x90\x90"
        for base, domain in ((0x10fffc, "user"), (0xffff80000000fffc, "kernel"), (0x1fffffffc, "user")):
            for compression in (2, 3, 4, 6):
                with self.subTest(domain=domain, compression=compression):
                    body = tip(4, compression, base) + tip(6, 1, base)
                    start = b"\x7d" + struct.pack("<Q", base)[:6]
                    raw = stream(body, 7).replace(fup(0), start).replace(fup(7), b"\x3d\x03\x00")
                    note = segment(raw, code, 7)
                    ctx = note["context"]
                    ctx["address_spaces"][0]["domain"] = domain
                    ctx["code_versions"][0]["base"] = str(base)
                    for sample, delta in zip(ctx["samples"], (0, 7)):
                        sample["ip"] = str(base + delta)
                    if base == 0x1fffffffc and compression == 2:
                        # A low-32-bit update cannot advance the high dword.
                        self.replay(raw, note, "code_version_unresolved")
                        continue
                    rows = self.replay(raw, note)["pt_steps"]
                    self.assertEqual([s.get("pt_target_ip") for s in rows], [str(base+4), str(base+6), None])
                    self.assertEqual([s.get("pt_tip_offset") for s in rows],
                                     ["43", str(43 + len(body) - 3), None])

    def test_interleaved_tnt_and_tip_order(self):
        code = bytes.fromhex("750190ffd07501eb037500c390")
        raw = stream(b"\x06" + tip(9) + b"\x14", 12)
        rows = self.replay(raw, segment(raw, code, 12))["pt_steps"]
        self.assertEqual([(r["pt_code_offset"], r["kind"], r["pt_decision"]) for r in rows],
                         [("0", "taken", "0"), ("3", "indirect_call", None), ("9", "not_taken", "1"),
                          ("11", "return_tnt", "2"), ("5", "not_taken", "3"), ("7", "jump", None)])
        self.assertEqual((rows[1]["pt_tip_offset"], rows[3]["pt_target_ip"]), ("46", str(0x100005)))
        for shuffled in (tip(9) + b"\x06\x14", b"\x06\x14" + tip(9)):
            raw = stream(shuffled, 12)
            report = json.loads(self.execute(self.args(raw, segment(raw, code, 12)), 1))["report"]
            self.assertEqual((report["status"], report["pt_steps"], report["pt_reported_level"]),
                             ("partial", [], "unqualified"))

    def test_target_gaps_never_supply_a_path(self):
        jump = bytes.fromhex("ffe09090909090")
        call = bytes.fromhex("ffd0eb02c39090")
        for body, code, gap in (
                (b"\x0d", jump, "branch_target_unresolved"), (b"\xad", jump, "invalid_packet"),
                (b"", jump, "decode_failed"), (tip(-1), jump, "code_version_unresolved"),
                (tip(7), jump, "code_version_unresolved"), (b"\x06", jump, "decode_failed"),
                (tip(4) + b"\x04", call, "decode_failed"), (tip(4), call, "decode_failed"),
                (tip(4) + tip(2) + tip(6), call, "code_version_unresolved"),
                (b"\x06", bytes.fromhex("c3909090909090"), "decode_failed"),
                (b"\x06", bytes.fromhex("e800000000c390"), "decode_failed"),
                (tip(6), bytes.fromhex("ff289090909090"), "unsupported_flow")):
            with self.subTest(body=body, code=code):
                raw = stream(body)
                self.replay(raw, segment(raw, code), gap)
        for opcode, kind in ((b"\xff\xe0", "indirect_jump"), (b"\xc3", "return_tip")):
            raw = stream(tip(6))
            rows = self.replay(raw, segment(raw, opcode.ljust(7, b"\x90")))["pt_steps"]
            self.assertEqual([(s["kind"], s["pt_target_ip"]) for s in rows], [(kind, str(0x100006))])

    def test_nested_return_compression_limit(self):
        for depth, pops in ((2, 2), (64, 64), (65, 64), (65, 65)):
            # Each direct call skips over a RET and saves its address.
            code = bytes.fromhex("e801000000c3") * depth + b"\xc3"
            end = 6 * (depth - pops) + 5
            taken = b"".join(b"\x02\xa3" + ((1 << (min(47, pops-i) + 1))-1).to_bytes(6, "little")
                             for i in range(0, pops, 47))
            raw = stream(taken, end)
            gap = "decode_failed" if pops > 64 else None
            rows = self.replay(raw, segment(raw, code, end), gap)["pt_steps"]
            if gap is None:
                self.assertEqual([r["kind"] for r in rows], ["call"] * depth + ["return_tnt"] * pops)
                self.assertEqual([int(r["pt_target_ip"]) - 0x100000 for r in rows[depth:]],
                                 [6*i+5 for i in range(depth-1, depth-pops-1, -1)])

    def test_tip_limit_and_repeated_destinations(self):
        for count in (4096, 4097):
            raw = stream(tip(0, 1) * (count - 1) + tip(6, 1))
            rows = self.replay(raw, segment(raw, b"\xff\xe0" + b"\x90"*5),
                               None if count == 4096 else "decoder_limit")["pt_steps"]
            if count == 4096:
                self.assertEqual([int(r["pt_tip_offset"]) for r in rows], list(range(45, 45 + 3 * count, 3)))
                self.assertEqual(rows[-1]["pt_target_ip"], str(0x100006))

    def test_disable_ip_can_be_a_nonterminal_tip_destination(self):
        raw = stream(tip(2) + tip(4) + tip(2), 2)
        rows = self.replay(raw, segment(raw, b"\xff\xe0"*3, 2))["pt_steps"]
        self.assertEqual([r["pt_code_offset"] for r in rows], ["0", "2", "4"])
        self.assertEqual([int(r["pt_target_ip"]) - 0x100000 for r in rows], [2, 4, 2])

    def test_call_to_next_does_not_hide_the_previous_return(self):
        code = bytes.fromhex("e80100000090e800000000c20800")
        raw = stream(b"\x06", 5)
        rows = self.replay(raw, segment(raw, code, 5))["pt_steps"]
        self.assertEqual([r["kind"] for r in rows], ["call", "call", "return_tnt"])
        self.assertEqual(rows[-1]["pt_target_ip"], str(0x100005))

    def test_unavailable_identity_clock_and_losses(self):
        raw = stream()
        for key, value, reason in [
            ("cpu", "1", "cpu_migration_or_unknown"), ("cpu", None, "cpu_migration_or_unknown"),
            ("tid", "22", "lifetime_unresolved"), ("thread_create_time", "33", "lifetime_unresolved"),
            ("tick", "77", "clock_unresolved"), ("code_version", None, "code_version_unresolved")]:
            with self.subTest(key=key, value=value):
                note = segment(raw)
                note["context"]["samples"][1][key] = value
                self.assertFalse(self.replay(raw, note, reason)["decoder_isolated"])
        for key, value, reason in [
            ("vtl", None, "unsupported_vtl"), ("vtl", "1", "unsupported_vtl"),
            ("clock_domain", "qpc", "clock_unresolved"), ("records_lost", "1", "trace_loss"),
            ("records_lost", None, "trace_loss")]:
            note = segment(raw)
            note["context"]["source"][key] = value
            self.assertFalse(self.replay(raw, note, reason)["raw_decoder_used"])
        note = segment(raw)
        note["context"]["loss_intervals"].append(dict(first_tick="99", last_tick="110", reason="gap"))
        self.replay(raw, note, "trace_loss", repeat=True)
        note["context"]["loss_intervals"][0]["first_tick"] = "100"
        self.replay(raw, note)

    def test_code_versions_remap_and_reuse(self):
        raw = stream()
        note = segment(raw)
        context = note["context"]
        version = context["code_versions"][0]
        context["code_versions"].append(dict(version, id="v2", first_tick="99", last_tick="110"))
        self.replay(raw, note, "code_version_unresolved")
        context["code_versions"][1]["first_tick"] = "100"
        self.replay(raw, note)
        context["samples"][1]["code_version"] = "v2"
        self.replay(raw, note, "code_version_unresolved")
        note = segment(raw)
        note["context"]["code_versions"][0]["last_tick"] = "98"
        self.replay(raw, note, "code_version_unresolved")
        note = segment(raw)
        note["context"]["address_spaces"].append(dict(note["context"]["address_spaces"][0], id="new", epoch="2"))
        note["context"]["samples"][1]["space"] = "new"
        self.replay(raw, note, "address_space_unresolved")
        # Re-hashing the bytes cannot authorize a branch outside the available version.
        self.replay(raw, segment(raw, b"\x75\x09" + b"\x90"*5), "code_version_unresolved")

    def test_cpu_and_packet_identity(self):
        raw = stream()
        for field, value in (("vendor", "AuthenticAMD"), ("model", "255")):
            note = segment(raw)
            note["pt_cpu"][field] = value
            report = self.replay(raw, note, "unsupported_cpu")
            self.assertFalse(report["raw_decoder_used"])
        note = segment(raw)
        note["pt_vm_mode"] = "non_root"
        self.replay(raw, note, "address_space_unresolved")
        note = segment(raw)
        note["context"]["address_spaces"][0]["root_identity"] = "8192"
        self.replay(raw, note, "address_space_unresolved")
        for i, value, gap in [(25, 76, "clock_unresolved"), (47, 100, "clock_unresolved"),
                              (33, 2, "mode_unresolved"), (35, 1, "boundary_mismatch"),
                              (55, 5, "boundary_mismatch")]:
            with self.subTest(offset=i):
                changed = raw[:i] + bytes([value]) + raw[i+1:]
                self.replay(changed, segment(changed), gap)

    def test_decoder_disagreement_discards_every_step(self):
        raw = stream()
        # libipt ignores a reserved MODE bit. The separate packet reader rejects it.
        changed = raw[:33] + b"\x09" + raw[34:]
        report = self.replay(changed, segment(changed), "independent_decode_disagreement", repeat=True)
        self.assertEqual(report["pt_cross_check"], "disagreed")

    def test_no_resync_overflow_extra_or_truncated_packets(self):
        raw = stream()
        for bad, reason in [(raw+raw, "trace_discontinuity"), (raw+b"\0", "trace_discontinuity"),
                            (raw[:-1], "invalid_packet"), (raw[:-2], "trace_discontinuity"),
                            (raw[:45]+b"\x02\xf3"+raw[45:], "trace_overflow"),
                            (raw[:16]+raw[24:], "address_space_unresolved"),
                            (raw[:32]+raw[34:], "mode_unresolved"),
                            (b"\0"+raw, "missing_sync"), (stream(b""), "decode_failed")]:
            with self.subTest(reason=reason, size=len(bad)):
                report = self.replay(bad, segment(bad), reason)
                self.assertTrue(report["decoder_isolated"])
                self.assertEqual(report["pt_cross_check"], "not_run")

    def test_budget_and_final_packet_boundary(self):
        raw = stream(b"")
        self.replay(raw, segment(raw, b"\xeb\xfe" + b"\x90"*5), "decoder_limit")
        for count in (4095, 4096, 4097):
            decisions = "1"*(count-1) + "0"
            tnt = b"".join(b"\x02\xa3" + int("1" + decisions[i:i+47], 2).to_bytes(6, "little")
                           for i in range(0, count, 47))
            loop = stream(tnt, 3)
            gap = None if count == 4095 else "decoder_limit"
            report = self.replay(loop, segment(loop, b"\x75\xfe\x90\x90", 3), gap)
            if gap is None:
                self.assertEqual(len(report["pt_steps"]), 4096)
        raw = stream(b"\0"*(8192 - 11)+b"\x06")
        self.assertEqual(self.replay(raw, segment(raw))["pt_checked_packets"], "8192")
        raw = stream(b"\0"*(8193 - 11)+b"\x06")
        self.replay(raw, segment(raw), "decoder_limit")

    def test_pin_format_and_delivery(self):
        raw = stream()
        note = segment(raw)
        args = self.args(raw, note)
        self.trace.write_bytes(stream(b"\x04"))
        self.execute(args, 2)
        self.trace.write_bytes(raw)
        self.execute([*args, "--check-report", "bad"], 2)
        self.execute([*args, "--pt", self.trace], 2)
        self.execute([*args[:3], "f"*64, *args[4:]], 2)
        with self.meta.open("ab") as writable:
            p = subprocess.run([EXE, *args], stdout=writable, stderr=subprocess.PIPE, timeout=30)
            self.assertEqual(p.returncode, 2)
        self.assertEqual(self.meta.read_bytes(), encode(note))
        with self.trace.open("ab"):
            self.execute(args, 2)
        note["context"]["code_versions"][0]["bytes_hex"] = "00"
        self.execute(self.args(raw, note), 2)
        self.execute(self.args(bytes(65537), segment(bytes(65537))), 2)
        self.execute(self.args(b"", segment(b"")), 2)
        encoded = encode(segment(raw))
        for data in (b"\xef\xbb\xbf"+encoded, b"\xff", encoded+b"x", encoded[:-1],
                     b'{"context":{},'+encoded[1:], encode(dict(segment(raw), extra=True)), bytes((2 << 20)+1)):
            self.execute(self.args(raw, data), 2)


def resumed(parts=None):
    # One PSB, a disable/re-enable pair between successive versions, one STOP.
    if parts is None:
        parts = [(b"\x75\x02"+b"\x90"*5, b"\x06", 0, 6),
                 (b"\x75\x03"+b"\x90"*5, b"\x06", 0, 6)]
    code, body, start, end = parts[0]
    raw = stream(body, end, start=start)[:-2]
    note = segment(raw, code, end)
    note["schema"] = "kn.intel_pt_segment.v2"
    ctx = note["context"]
    ctx["samples"][0]["ip"] = str(0x100000 + start)
    for i, (code, body, start, end) in enumerate(parts[1:], 1):
        begin = 77 + 33*i
        stop = begin + 22
        raw += tsc(begin) + b"\xd1" + struct.pack("<Q", 0x100000+start) + body + tsc(stop) + fup(end) + b"\x01"
        version = "v" + str(i+1)
        ctx["source"]["last_tick"] = str(stop)
        ctx["code_versions"].append(dict(ctx["code_versions"][0], id=version, first_tick=str(begin),
                                          last_tick=str(stop), bytes_hex=code.hex(), sha256=sha(code)))
        for seq, tick, addr in ((2*i+1, begin, start), (2*i+2, stop, end)):
            ctx["samples"].append(dict(ctx["samples"][0], sequence=str(seq), tick=str(tick),
                                       ip=str(0x100000+addr), code_version=version))
    raw += b"\x02\x83"
    note["pt_stream_sha256"] = sha(raw)
    return raw, note


class ResumedReplay(ReplayInput):
    def report(self, raw, note, *, gap="tracing_disabled", repeat=False, signed=None):
        args = self.args(raw, note) + (signed or [])
        output = self.execute(args, 1)
        receipt = json.loads(output)
        self.assertEqual(receipt["schema"], "kn.intel_pt_replay.v3")
        digest = sha(output.partition(b',"report":')[2][:-2])
        self.assertEqual(receipt["report_sha256"], digest)
        if repeat:
            self.assertEqual(json.loads(self.execute(args+["--check-report", digest], 1)), dict(receipt, matched=True))
            self.assertEqual(json.loads(self.execute(args+["--check-report", "0"*64], 1)), dict(receipt, matched=False))
        report = receipt["report"]
        self.assertEqual(report["schema"], "kn.intel_pt_flow.v3")
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["pt_steps"], [])
        self.assertEqual(report["pt_stream_sha256"], sha(raw))
        self.assertEqual(report["segment_sha256"], sha(encode(note)))
        self.assertEqual(report["pt_decoder_sha256"], EXE_PIN)
        self.assertEqual(report["pt_reported_level"], "unqualified")
        self.assertEqual(report["verified_level"], "unqualified")
        self.assertEqual(report["pt_window_count"], str(len(note["context"]["samples"])//2))
        self.assertTrue(report["sideband"]["query_complete"])
        self.assertEqual(len(report["sideband"]["samples"]), len(note["context"]["samples"]))
        for key in ("collector_authenticated", "runtime_mapping_verified", "execution_observed",
                    "write_observed", "continuous_execution", "actor_attributed", "live_backend_opened"):
            self.assertIs(report[key], False)
        self.assertEqual("pt_statement" in report, bool(signed))
        if gap:
            self.assertEqual(report["gap"], gap)
        if gap == "tracing_disabled":
            self.assertEqual(report["pt_cross_check"], "matched")
            self.assertEqual(report["pt_checked_bytes"], str(len(raw)))
            self.assertEqual(len(report["pt_windows"]), len(note["context"]["samples"])//2)
        else:
            self.assertNotEqual(report["gap"], "tracing_disabled")
            self.assertEqual(report["pt_windows"], [])
        return report

    def test_same_ip_uses_exact_code_before_and_after_resume(self):
        raw, note = resumed()
        report = self.report(raw, note, repeat=True)
        first, second = report["pt_windows"]
        self.assertEqual([step["pt_code_offset"] for step in first["pt_steps"]], ["0", "4", "5"])
        self.assertEqual([step["pt_code_offset"] for step in second["pt_steps"]], ["0", "5"])
        self.assertIsNone(first["pt_resume_offset"])
        self.assertIsNone(first["pt_unobserved_ticks"])
        self.assertEqual(first["pt_disable_offset"], "63")
        self.assertEqual(second["pt_resume_offset"], "72")
        self.assertEqual(second["pt_disable_offset"], "99")
        self.assertEqual(second["pt_unobserved_ticks"], "11")
        for i, row in enumerate((first, second)):
            version = note["context"]["code_versions"][i]
            self.assertEqual(row["pt_code_version"], version["id"])
            self.assertEqual(row["pt_code_sha256"], version["sha256"])
            self.assertEqual(row["pt_from_tick"], version["first_tick"])
            self.assertEqual(row["pt_to_tick"], version["last_tick"])
            self.assertEqual(row["pt_steps"][0]["pt_decision"], str(i))
            self.assertEqual(row["pt_reported_level"], "X3")
            self.assertEqual(row["verified_level"], "unqualified")
            self.assertFalse(row["continuous_execution"])

    def test_sideband_shape_and_capture_identity(self):
        raw, note = resumed()
        cap = json.loads(self.execute(["--capabilities"], 0))
        self.assertEqual((cap["resumed_format"], cap["max_windows"], cap["max_image_bytes"]),
                         (note["schema"], 8, 7776))
        self.execute(self.args(raw, dict(note, schema="kn.intel_pt_segment.v1")), 2)
        self.execute(self.args(stream(), dict(segment(stream()), schema=note["schema"])), 2)
        note["context"]["samples"].pop()
        self.execute(self.args(raw, note), 2)
        for field, value, gap in (("tick", "99", "clock_unresolved"), ("cpu", "1", "cpu_migration_or_unknown"),
                                  ("cpu", None, "cpu_migration_or_unknown"), ("tid", "22", "lifetime_unresolved"),
                                  ("thread_create_time", "32", "lifetime_unresolved"),
                                  ("code_version", None, "code_version_unresolved"),
                                  ("code_version", "v1", "code_version_unresolved")):
            with self.subTest(field=field, value=value):
                raw, note = resumed()
                note["context"]["samples"][2][field] = value
                self.assertFalse(self.report(raw, note, gap=gap)["decoder_isolated"])
        for case in ("loss", "sequence", "clock"):
            raw, note = resumed()
            ctx = note["context"]
            if case == "loss":
                ctx["loss_intervals"] = [dict(first_tick="104", last_tick="105", reason="dropped")]
            elif case == "sequence":
                ctx["samples"][-1]["sequence"] = "5"
                self.execute(self.args(raw, note), 2)
                ctx["source"]["records_lost"] = "1"
                self.assertFalse(self.report(raw, note, gap="trace_loss")["raw_decoder_used"])
                ctx["samples"][-1]["sequence"] = "6"
                self.execute(self.args(raw, note), 2)
                ctx["source"]["records_lost"] = "2"
            else:
                ctx["source"]["clock_domain"] = "qpc"
            gap = "clock_unresolved" if case == "clock" else "trace_loss"
            self.assertFalse(self.report(raw, note, gap=gap)["raw_decoder_used"])

    def test_versions_must_cover_one_whole_enabled_window(self):
        for slot, field, tick in ((0, "last_tick", 98), (1, "first_tick", 111), (1, "last_tick", 131),
                                  (0, "last_tick", 110), (1, "first_tick", 99)):
            raw, note = resumed()
            note["context"]["code_versions"][slot][field] = str(tick)
            result = self.report(raw, note, gap="code_version_unresolved")
            self.assertFalse(result["decoder_isolated"])
        raw, note = resumed()
        versions = note["context"]["code_versions"]
        versions.append(dict(versions[0], id="between", first_tick="100", last_tick="109"))
        self.report(raw, note)
        versions[-1].update(first_tick="112", last_tick="113")
        self.report(raw, note, gap="code_version_unresolved")
        # Replacing only the second version changes just that path.
        raw, note = resumed()
        first = self.report(raw, note)
        code = b"\x75\x01" + b"\x90"*5
        note["context"]["code_versions"][1]["bytes_hex"] = code.hex()
        self.execute(self.args(raw, note), 2)
        note["context"]["code_versions"][1]["sha256"] = sha(code)
        second = self.report(raw, note)
        self.assertEqual(first["pt_windows"][0], second["pt_windows"][0])
        self.assertEqual([s["pt_code_offset"] for s in second["pt_windows"][1]["pt_steps"]], ["0", "3", "4", "5"])

    def test_raw_resume_requires_both_clocks_full_ip_and_packet_order(self):
        raw, note = resumed()
        for name, bad in (("missing disable", raw[:63] + raw[64:]),
                          ("omitted tsc", raw[:64] + raw[72:]),
                          ("repeated tsc", raw[:64] + raw[64:72] + raw[64:]),
                          ("different tick", raw[:64] + tsc(111) + raw[72:]),
                          ("wrong enable ip", raw[:73] + b"\x01" + raw[74:]),
                          ("compressed enable", raw[:72] + b"\x31\0\0" + raw[81:]),
                          ("tip in place of enable", raw[:72] + b"\xcd" + raw[73:]),
                          ("early stop", raw[:64] + b"\x02\x83" + raw[64:]),
                          ("truncated", raw[:-3]), ("overflow", raw[:64] + b"\x02\xf3" + raw[64:]),
                          ("extra mode", raw[:72] + b"\x99\x01" + raw[72:]),
                          ("last tick", raw[:82]+tsc(130)+raw[90:]),
                          ("wrong disable ip", raw[:55] + b"\x05" + raw[56:]),
                          ("missing window", stream()), ("extra window", resumed([(b"\x90"*7, b"", 0, 6)]*3)[0])):
            with self.subTest(name=name):
                result = self.report(bad, dict(note, pt_stream_sha256=sha(bad)), gap=None)
                self.assertTrue(result["decoder_isolated"])
        changed = raw[:33] + b"\x09" + raw[34:]
        result = self.report(changed, dict(note, pt_stream_sha256=sha(changed)),
                             gap="independent_decode_disagreement")
        self.assertEqual(result["pt_cross_check"], "disagreed")
        padded = raw[:64] + b"\0"*3 + raw[64:72] + b"\0"*5 + raw[72:]
        result = self.report(padded, dict(note, pt_stream_sha256=sha(padded)))
        self.assertEqual(result["pt_windows"][1]["pt_resume_offset"], "80")

    def test_reenable_address_resets_the_compressed_target_base(self):
        raw, note = resumed([(b"\x75\x02"+b"\x90"*5, b"\x06", 0, 6),
                             (b"\xff\xe0"+b"\x90"*5, tip(6, 1), 0, 6)])
        new_base = 0x700020000
        rewritten = raw[:73] + struct.pack("<Q", new_base) + raw[81:-12] + b"\x3d\x06\0" + raw[-3:]
        ctx = note["context"]
        ctx["code_versions"][1]["base"] = str(new_base)
        ctx["samples"][2]["ip"] = str(new_base)
        ctx["samples"][3]["ip"] = str(new_base+6)
        note["pt_stream_sha256"] = sha(rewritten)
        second = self.report(rewritten, note)["pt_windows"][1]
        self.assertEqual(len(second["pt_steps"]), 1)
        step = second["pt_steps"][0]
        self.assertEqual(step["kind"], "indirect_jump")
        self.assertEqual((step["ip"], step["pt_target_ip"]), (str(new_base), str(new_base+6)))
        self.assertEqual((step["pt_tip_offset"], step["pt_tip_bytes"]), ("81", "3"))

    def test_tnt_cannot_move_across_disabled_region(self):
        raw, note = resumed()
        # Both recordings carry two taken decisions, but one is on the wrong side.
        for bad in (raw[:45]+b"\x0e"+raw[46:81]+raw[82:], raw[:45]+raw[46:81]+b"\x0e"+raw[82:]):
            self.report(bad, dict(note, pt_stream_sha256=sha(bad)), gap=None)

    def test_post_resume_targets_and_returns_have_local_history(self):
        code = bytes.fromhex("ffd0eb02c39090")
        call = (code, tip(4), 0, 4)
        raw, note = resumed([call, (code, b"\x06", 4, 2)])
        self.report(raw, note, gap=None)
        raw, note = resumed([call, (code, tip(2, 1), 4, 2)])
        report = self.report(raw, note)
        a, b = report["pt_windows"]
        self.assertEqual((a["pt_steps"][0]["kind"], b["pt_steps"][0]["kind"]), ("indirect_call", "return_tip"))
        self.assertEqual(b["pt_steps"][0]["pt_target_ip"], str(0x100002))
        self.assertEqual(int(b["pt_steps"][0]["pt_tip_offset"]), raw.index(tip(2, 1)))
        raw, note = resumed([call, (code, tip(4)+b"\x06", 0, 6)])
        row = self.report(raw, note)["pt_windows"][1]
        self.assertEqual([s["kind"] for s in row["pt_steps"]], ["indirect_call", "return_tnt", "jump"])

    def test_window_and_image_limits_apply_to_the_whole_recording(self):
        def run(lengths, gap="tracing_disabled"):
            raw, note = resumed([(b"\x90"*n, b"", 0, 6) for n in lengths])
            return self.report(raw, note, gap=gap)
        self.assertEqual(len(run([7]*8)["pt_windows"]), 8)
        raw, note = resumed([(b"\x90"*7, b"", 0, 6)]*9)
        self.execute(self.args(raw, note), 2)
        run([4096, 3680])
        self.assertFalse(run([4096, 3681], "decoder_limit")["decoder_isolated"])
        raw, note = resumed([(b"\x90"*4096, b"", 0, 6)]*8)
        ctx = note["context"]
        ctx["code_versions"] = [dict(ctx["code_versions"][0], last_tick=ctx["source"]["last_tick"])]
        for sample in ctx["samples"]:
            sample["code_version"] = "v1"
        self.assertEqual(len(self.report(raw, note)["pt_windows"]), 8)

    def test_aggregate_step_and_packet_budgets(self):
        code = b"\xff\xe0"+b"\x90"*5
        for n in (2047, 2048):
            raw, note = resumed([(code, tip(0, 1)*k + tip(6, 1), 0, 6) for k in (2047, n)])
            if n == 2047:
                windows = self.report(raw, note)["pt_windows"]
                self.assertEqual([len(w["pt_steps"]) for w in windows], [2048, 2048])
            else:
                self.report(raw, note, gap="decoder_limit")
        raw, note = resumed()
        padded = raw[:64] + b"\0"*(8192-17) + raw[64:]
        result = self.report(padded, dict(note, pt_stream_sha256=sha(padded)))
        self.assertEqual(result["pt_checked_packets"], "8192")
        bad = padded[:64]+b"\0"+padded[64:]
        self.report(bad, dict(note, pt_stream_sha256=sha(bad)), gap="decoder_limit")


class SignedReplay(ReplayInput):
    session = "925774f8-5004-4e79-b360-b4682fa7312f"
    header = dict(alg="ES256", typ="kn.intel_pt_statement.v1+jws")

    @classmethod
    def setUpClass(cls):
        signer = runpy.run_path(str(Path(__file__).with_name("test-etl-capture-statement.py")))["Signer"]
        owned = tempfile.TemporaryDirectory(prefix="PT statement keys ")
        cls.addClassCleanup(owned.cleanup)
        cls.controller = signer(OPENSSL, Path(owned.name) / "controller")
        cls.other = signer(OPENSSL, Path(owned.name) / "other")

    def setUp(self):
        super().setUp()
        self.statement = self.directory / "capture controller.knptstatement"
        self.raw = stream()
        self.note = segment(self.raw)
        self.base = self.args(self.raw, self.note)
        self.auth = ["--statement", self.statement, "--controller", self.controller.point,
                     "--session", self.session]

    def claims(self, context=None):
        source = self.note["context"]["source"]
        data = self.meta.read_bytes()
        return dict(schema="kn.intel_pt_statement.v1", role="capture_controller", session_id=self.session,
                    source_id=source["id"], producer=source["producer"], target_id=source["target_id"],
                    boot_id=source["boot_id"], vm_id=source["vm_id"], segment_sha256=sha(data),
                    segment_bytes=str(len(data)), pt_stream_sha256=sha(self.raw), pt_stream_bytes=str(len(self.raw)),
                    context_sha256=sha(context if context is not None else encode(self.note["context"])))

    def sign(self, claims=None, header=None):
        token = self.controller.token(self.claims() if claims is None else claims,
                                      self.header if header is None else header)
        self.statement.write_bytes(token)
        return token

    def reject(self, auth=None):
        self.execute(self.base + (self.auth if auth is None else auth), 2)

    def verified(self, gap=None):
        token = self.statement.read_bytes()
        args = self.base + self.auth
        rc = int(gap is not None)
        data = self.execute(args, rc)
        self.assertNotIn(token.strip(), data)
        self.assertNotIn(self.controller.point.encode(), data.lower())
        receipt = json.loads(data)
        self.assertEqual(receipt["schema"], "kn.intel_pt_replay.v2")
        body = data.partition(b',"report":')[2][:-2]
        self.assertEqual(sha(body), receipt["report_sha256"])
        report = receipt["report"]
        self.assertEqual(report["schema"], "kn.intel_pt_flow.v2")
        self.assertEqual(report["pt_statement"], dict(capture_controller_statement_authenticated=True,
                         statement_file_sha256=sha(token), session_id=self.session,
                         trusted_key_sha256=sha(bytes.fromhex(self.controller.point))))
        self.assertEqual(report["gap"], gap)
        self.assertEqual(report["verified_level"], "unqualified")
        self.assertFalse(report["sideband"]["collector_authenticated"])
        for field in ("collector_authenticated", "runtime_mapping_verified", "execution_observed",
                      "write_observed", "control_flow_observed", "actor_attributed", "live_backend_opened"):
            self.assertIs(report[field], False, field)
        self.assertEqual(json.loads(self.execute(args + ["--check-report", sha(body)], rc)),
                         dict(receipt, matched=True))
        self.assertEqual(self.statement.read_bytes(), token)
        return receipt

    def test_signed_and_unsigned_results_remain_distinct(self):
        self.assertIn(b"--controller", self.execute(["--help"], 0))
        token = self.sign()
        signed = self.verified()
        self.assertEqual([s["pt_code_offset"] for s in signed["report"]["pt_steps"]], ["0", "4", "5"])
        unsigned = json.loads(self.execute(self.base, 0))
        report = signed["report"].copy()
        del report["pt_statement"]
        self.assertEqual(dict(report, schema="kn.intel_pt_flow.v1"), unsigned["report"])
        for args, current, other in ((self.base, unsigned, signed), (self.base + self.auth, signed, unsigned)):
            mismatched = self.execute(args + ["--check-report", other["report_sha256"]], 1)
            self.assertEqual(json.loads(mismatched), dict(current, matched=False))
        self.auth[3] = self.controller.point.upper()
        self.assertEqual(self.verified(), signed)
        self.statement.write_bytes(token + b"\r\n")
        self.assertNotEqual(self.verified()["report_sha256"], signed["report_sha256"])

    def test_valid_signatures_with_different_claims(self):
        claims = self.claims()
        for field in claims:
            with self.subTest(field=field):
                wrong = dict(claims)
                if field.endswith("_sha256"):
                    wrong[field] = "0"*64
                elif field.endswith("_bytes"):
                    wrong[field] = str(int(claims[field]) + 1)
                elif field == "role":
                    wrong[field] = "archive_witness"
                elif field == "session_id":
                    wrong[field] = "a" + self.session[1:]
                else:
                    wrong[field] += "x"
                self.sign(wrong)
                self.reject()
        missing = dict(claims)
        del missing["producer"]
        for doc in (missing, dict(claims, key=self.other.point), dict(claims, segment_bytes=len(self.meta.read_bytes())),
                    dict(claims, pt_stream_bytes="0" + claims["pt_stream_bytes"]),
                    b'{"role":"capture_controller",' + encode(claims)[1:],
                    b'{"\\u0072ole":"capture_controller",' + encode(claims)[1:]):
            self.sign(doc)
            self.reject()
        for value in (self.session.upper(), self.session.replace("-", ""), "00000000-0000-0000-0000-000000000000"):
            self.sign(dict(claims, session_id=value))
            self.reject(self.auth[:-1] + [value])

    def test_external_authority_session_and_required_options(self):
        self.sign()
        for options in (self.auth[:-1] + ["b" + self.session[1:]], self.auth[:3] + [self.other.point] + self.auth[4:],
                        self.auth[:3] + ["04" + "00"*64] + self.auth[4:], self.auth[:3] + ["ff"] + self.auth[4:],
                        self.auth[:2], self.auth[:4], self.auth[2:], self.auth + self.auth,
                        self.auth[:2] + self.auth[4:] + self.auth[2:4], self.auth + ["--check-report", "x"]):
            self.reject(options)
        with self.statement.open("r+b"):
            self.reject()
        self.verified()
        self.statement.unlink()
        self.reject()

    def test_bad_jws_and_cross_protocol_substitution(self):
        for header in (dict(self.header, alg="none"), dict(self.header, typ="kn.etl_capture_statement.v1+jws"),
                       dict(self.header, jwk=self.controller.point), b'{"alg":"ES256",' + encode(self.header)[1:]):
            self.sign(header=header)
            self.reject()
        token = self.sign()
        prefix, signature = token.rsplit(b".", 1)
        for data in (b"", token[:-1], token + b"=", token + b"\n\n", token + b"\r", token + b".",
                     b" " + token, prefix + b"." + (b"A" if signature[:1] != b"A" else b"B") + signature[1:],
                     token[:-1] + b"B", token.ljust(8193, b" ")):
            self.statement.write_bytes(data)
            self.reject()
        self.statement.write_bytes(token + b"\n")
        self.verified()

    def test_original_statement_cannot_follow_repinned_evidence(self):
        self.sign()
        for raw, note in ((self.raw, segment(self.raw, code=b"\x75\x02\x91" + b"\x90"*4)),
                          (stream(b"\x04"), segment(stream(b"\x04"))), (self.raw, encode(self.note) + b"\n")):
            self.base = self.args(raw, note)
            self.execute(self.base, 0)
            self.reject()

    def test_decoded_statement_size_limits(self):
        def sized(doc, size):
            return encode(doc)[:-1].ljust(size - 1) + b"}"

        for header_bytes, claim_bytes in ((513, 4096), (512, 4097), (512, 4096)):
            self.sign(sized(self.claims(), claim_bytes), sized(self.header, header_bytes))
            if header_bytes > 512 or claim_bytes > 4096:
                self.reject()
            else:
                self.verified()

    def test_signed_target_cannot_move_to_another_valid_destination(self):
        for target in (4, 5):
            self.raw = stream(tip(target))
            self.note = segment(self.raw, b"\xff\xe0" + b"\x90"*5)
            self.base = self.args(self.raw, self.note)
            if target == 5:
                self.execute(self.base, 0)
                self.reject()
            self.sign()
            result = self.verified()
            self.assertEqual(result["report"]["pt_steps"][0]["pt_target_ip"], str(0x100000 + target))
        self.raw = stream(b"\x0d")
        self.note = segment(self.raw, b"\xff\xe0" + b"\x90"*5)
        self.base = self.args(self.raw, self.note)
        self.sign()
        report = self.verified("branch_target_unresolved")["report"]
        self.assertEqual(report["pt_steps"], [])
        self.assertFalse(report["execution_observed"])

    def test_preserve_context_bytes_and_declared_loss(self):
        self.note["context"]["source"].update(records_lost="1", producer="시험")
        original = encode(self.note["context"])
        pretty = json.dumps(self.note["context"], ensure_ascii=False, indent=1).encode()
        self.base = self.args(self.raw, encode(self.note).replace(original, pretty))
        self.sign()
        self.reject()
        self.sign(self.claims(pretty))
        report = self.verified("trace_loss")["report"]
        self.assertEqual(report["pt_steps"], [])
        self.assertEqual(report["pt_reported_level"], "unqualified")
        self.assertFalse(report["decoder_isolated"])
        self.assertEqual(report["sideband"]["file_sha256"], sha(pretty))


class SeriesReplay(ReplayInput):
    def setUp(self):
        super().setUp()
        self.index = self.directory / "ordered records.knptseries"
        self.packed = self.directory / "all streams.knpt"

    @staticmethod
    def part(i, *, body=b"\x06", code=b"\x75\x02" + b"\x90"*5, start=0, end=6):
        a, b = 77 + 22*i, 99 + 22*i
        raw = stream(body, end, start=start, begin_tick=a, end_tick=b)
        note = segment(raw, code, end)
        ctx = note["context"]
        ctx["source"]["last_tick"] = "1000"
        ctx["code_versions"][0].update(first_tick=str(a), last_tick=str(b))
        for sample, seq, tick, ip in zip(ctx["samples"], (2*i+1, 2*i+2), (a, b), (start, end)):
            sample.update(sequence=str(seq), tick=str(tick), ip=str(0x100000+ip))
        return raw, note

    def pair(self):
        code = bytes.fromhex("750290909090909090")
        return [self.part(0, code=code), self.part(1, body=b"", code=code, start=6, end=8)]

    def arrange(self, parts):
        self.parts = parts
        self.files = []
        for i, (raw, note) in enumerate(parts):
            meta, pt = self.directory / f"part {i}.knptmeta", self.directory / f"part {i}.knpt"
            meta.write_bytes(encode(note) + b"\r\n")
            pt.write_bytes(raw)
            self.files.append((meta, pt))
        self.packed.write_bytes(b"".join(raw for raw, _ in parts))
        self.inventory = dict(schema="kn.intel_pt_series.v1", pt_stream_sha256=sha(self.packed.read_bytes()),
                              pt_segments=[dict(segment_sha256=sha(m.read_bytes()), pt_stream_bytes=str(p.stat().st_size))
                                           for m, p in self.files])
        self.index.write_bytes(encode(self.inventory))

    def command(self, packed=False, auth=None, inventory=None):
        args = ["--series", self.index, "--sha256", sha(self.index.read_bytes())]
        if auth:
            args += ["--controller", auth[0], "--session", auth[1]]
        if inventory:
            args += ["--series-statement", inventory, "--statement-sha256", sha(inventory.read_bytes())]
        if packed:
            args += ["--packed-pt", self.packed]
        for i, (meta, pt) in enumerate(self.files):
            args += ["--segment", meta]
            if not packed:
                args += ["--pt", pt]
            if auth:
                args += ["--statement", auth[2][i]]
        return args

    def result(self, rc, *, packed=False, auth=None, repeat=False, inventory=None):
        args = self.command(packed, auth, inventory)
        version = "v2" if inventory else "v1"
        data = self.execute(args, rc)
        self.assertNotIn(str(self.directory).encode(), data)
        self.assertNotIn(b"bytes_hex", data)
        receipt = json.loads(data)
        self.assertEqual(receipt["schema"], "kn.intel_pt_series_replay." + version)
        self.assertIsNone(receipt["matched"])
        body = data.partition(b',"report":')[2][:-2]
        self.assertEqual(sha(body), receipt["report_sha256"])
        report = receipt["report"]
        self.assertEqual(report["schema"], "kn.intel_pt_series_flow." + version)
        self.assertEqual(report["status"], "partial" if rc else "decoded")
        self.assertEqual(report["pt_series_sha256"], sha(self.index.read_bytes()))
        self.assertEqual(report["pt_stream_sha256"], self.inventory["pt_stream_sha256"])
        self.assertEqual(report["pt_decoder_sha256"], EXE_PIN)
        self.assertEqual(report["pt_all_statements_authenticated"], bool(auth))
        self.assertEqual(report["verified_level"], "unqualified")
        for key in ("continuous_execution", "execution_observed", "collector_authenticated",
                    "runtime_mapping_verified", "write_observed", "actor_attributed", "live_backend_opened"):
            self.assertIs(report[key], False, key)
        self.assertIs(report["pt_series_order_authenticated"], bool(inventory))
        if inventory:
            self.assertEqual(report["pt_series_statement"],
                             dict(capture_controller_statement_authenticated=True, session_id=auth[1],
                                  statement_file_sha256=sha(inventory.read_bytes()),
                                  trusted_key_sha256=sha(bytes.fromhex(auth[0]))))
        else:
            self.assertNotIn("pt_series_statement", report)
        self.assertNotIn("pt_steps", report)
        members = report["pt_segments"]
        self.assertEqual(len(members), len(self.files))
        self.assertEqual(len(report["pt_boundaries"]), len(members)-1)
        combined = self.packed.read_bytes() if packed else None
        offset = 0
        for i, ((meta, pt), entry) in enumerate(zip(self.files, members)):
            row = entry["report"]
            raw = self.parts[i][0]
            self.assertEqual(combined[offset:offset+len(raw)] if packed else pt.read_bytes(), raw)
            self.assertEqual(entry["index"], str(i))
            self.assertEqual(entry["pt_stream_offset"], str(offset))
            self.assertEqual(row["pt_stream_sha256"], sha(raw))
            self.assertEqual(row["segment_sha256"], sha(meta.read_bytes()))
            self.assertEqual(row["pt_statement"]["session_id"] if auth else None, auth[1] if auth else None)
            self.assertEqual(row["pt_stream_bytes"], str(len(raw)))
            self.assertFalse(row["continuous_execution"])
            self.assertEqual(row["verified_level"], "unqualified")
            if row["gap"]:
                self.assertEqual(row["pt_steps"], [])
            offset += len(raw)
        self.assertEqual(report["pt_stream_bytes"], str(offset))
        self.assertEqual(report["pt_decoded_count"], str(sum(r["report"]["status"] == "decoded" for r in members)))
        if repeat:
            self.assertEqual(json.loads(self.execute(args + ["--check-report", sha(body)], rc)),
                             dict(receipt, matched=True))
            self.assertEqual(json.loads(self.execute(args + ["--check-report", "0"*64], 1)),
                             dict(receipt, matched=False))
        return report

    def test_packed_and_split_match_individual_replays(self):
        self.arrange(self.pair())
        report = self.result(0, repeat=True)
        self.assertEqual(report, self.result(0, packed=True))
        self.assertEqual(report["pt_boundaries"][0]["pt_boundary_issues"], [])
        for (meta, pt), case in zip(self.files, report["pt_segments"]):
            single = json.loads(self.execute(["--segment", meta, "--sha256", sha(meta.read_bytes()), "--pt", pt], 0))
            self.assertEqual(case["report"], single["report"])
            self.assertEqual(case["report_sha256"], single["report_sha256"])

    def test_prepare_index_from_independently_pinned_members(self):
        self.arrange(self.pair())
        args = ["--prepare-series"]
        for meta, stream_file in self.files:
            args += ["--segment", meta, "--sha256", sha(meta.read_bytes()), "--pt", stream_file]
        original = self.index.read_bytes()
        prepared = self.execute(args, 0)
        self.assertEqual(prepared, original + b"\n")
        self.index.write_bytes(prepared)
        self.result(0, packed=True)
        for bad in (args[:7], args[:7] + args[1:7], args + args[1:7]*7, args + ["--check-report", "0"*64],
                    args[:-3] + ["0"*64] + args[-2:], args[:-1] + [self.files[0][1]]):
            self.execute(bad, 2)
        with self.files[1][0].open("r+b"):
            self.execute(args, 2)
        self.assertEqual(self.execute(args, 0), prepared)

    def test_only_matching_scope_can_share_a_timeline(self):
        for key in ("id", "producer", "target_id", "boot_id", "vm_id", "clock_domain", "ticks_per_second"):
            with self.subTest(key=key):
                parts = self.pair()
                parts[1][1]["context"]["source"][key] += "1"
                self.arrange(parts)
                self.execute(self.command(), 2)

    def test_time_order_and_sample_gaps_are_not_continuity(self):
        parts = self.pair()
        parts.reverse()
        self.arrange(parts)
        report = self.result(1, repeat=True)
        self.assertEqual(report["pt_decoded_count"], "2")
        boundary = report["pt_boundaries"][0]
        self.assertEqual(boundary["pt_boundary_issues"], ["clock_conflict", "sequence_conflict", "ip_changed"])
        self.assertIsNone(boundary["pt_unobserved_ticks"])
        self.assertIsNone(boundary["pt_missing_samples"])
        self.assertFalse(boundary["continuous_execution"])
        parts = [self.part(0), self.part(2)]
        parts[0][1]["context"]["loss_intervals"] = [dict(first_tick="100", last_tick="120", reason="gap")]
        self.arrange(parts)
        boundary = self.result(1, packed=True)["pt_boundaries"][0]
        self.assertEqual(boundary["pt_boundary_issues"], ["time_gap", "trace_loss", "sequence_gap", "ip_changed"])
        self.assertEqual((boundary["pt_unobserved_ticks"], boundary["pt_missing_samples"]), ("22", "2"))
        parts = self.pair()
        for sample, seq in zip(parts[0][1]["context"]["samples"], (2**64-2, 2**64-1)):
            sample["sequence"] = str(seq)
        self.arrange(parts)
        boundary = self.result(1)["pt_boundaries"][0]
        self.assertEqual(boundary["pt_boundary_issues"], ["sequence_conflict"])
        self.assertIsNone(boundary["pt_missing_samples"])

    def test_mapping_and_lifetime_changes_keep_separate_paths(self):
        for field, value, issue in (("epoch", "2", "address_space_changed"), ("pid", "13", "address_space_changed"),
                                    ("process_create_time", "14", "address_space_changed"),
                                    ("paging_levels", "5", "address_space_changed"), ("cpu", "1", "cpu_changed_or_unknown"),
                                    ("tid", "33", "thread_changed"), ("thread_create_time", "32", "thread_changed")):
            with self.subTest(field=field):
                parts = self.pair()
                context = parts[1][1]["context"]
                rows = context["samples"] if field in context["samples"][0] else context["address_spaces"]
                for row in rows:
                    row[field] = value
                self.arrange(parts)
                report = self.result(1)
                self.assertEqual(report["pt_decoded_count"], "2")
                self.assertEqual(report["pt_boundaries"][0]["pt_boundary_issues"], [issue])

    @staticmethod
    def version(part, name):
        context = part[1]["context"]
        context["code_versions"][0]["id"] = name
        for sample in context["samples"]:
            sample["code_version"] = name

    def test_mapping_reuse_and_contradictory_code(self):
        parts = [self.part(0), self.part(2, code=b"\x75\x02" + b"\x90"*6)]
        self.arrange(parts)
        conflict = self.result(1)
        for member in conflict["pt_segments"]:
            self.assertEqual(member["report"]["gap"], "code_version_conflict")
            self.assertFalse(member["report"]["decoder_isolated"])
        # The same VA in a new epoch is not the old mapping.
        space = parts[1][1]["context"]["address_spaces"][0]
        space["epoch"] = "2"
        self.arrange(parts)
        report = self.result(1)
        self.assertEqual(report["pt_decoded_count"], "2")
        self.assertIn("address_space_changed", report["pt_boundaries"][0]["pt_boundary_issues"])
        space["epoch"] = "1"
        self.version(parts[1], "next")
        self.arrange(parts)
        report = self.result(1, packed=True)
        self.assertEqual(report["pt_decoded_count"], "2")
        self.assertIn("code_version_changed", report["pt_boundaries"][0]["pt_boundary_issues"])
        # Version windows are inclusive. The later version now covers tick 99.
        parts[1][1]["context"]["code_versions"][0]["first_tick"] = "99"
        self.arrange(parts)
        report = self.result(1)
        self.assertEqual([m["report"]["gap"] for m in report["pt_segments"]], ["code_version_conflict", None])

    def test_nonadjacent_evidence_can_withhold_a_path(self):
        parts = [self.part(i) for i in range(3)]
        source = parts[2][1]["context"]
        source["source"]["records_lost"] = "1"
        source["loss_intervals"] = [dict(first_tick="77", last_tick="78", reason="gap")]
        self.arrange(parts)
        report = self.result(1, packed=True)
        self.assertEqual([m["report"]["gap"] for m in report["pt_segments"]], ["trace_loss", None, "trace_loss"])
        self.assertEqual(report["pt_decoded_count"], "1")
        source["loss_intervals"] = []
        self.version(parts[2], "other")
        source["code_versions"][0]["first_tick"] = "77"
        self.arrange(parts)
        report = self.result(1)
        self.assertEqual([m["report"]["gap"] for m in report["pt_segments"]],
                         ["code_version_conflict", "code_version_conflict", "trace_loss"])

    def test_return_history_does_not_cross_a_segment(self):
        code = bytes.fromhex("ffd0eb02c39090")
        first = self.part(0, body=tip(4), code=code, end=4)
        self.arrange([first, self.part(1, code=code, start=4, end=2)])
        report = self.result(1, packed=True, repeat=True)
        self.assertEqual(report["pt_boundaries"][0]["pt_boundary_issues"], ["member_partial"])
        self.assertEqual(report["pt_segments"][0]["report"]["pt_steps"][0]["kind"], "indirect_call")
        self.assertEqual(report["pt_segments"][1]["report"]["gap"], "decode_failed")
        self.arrange([first, self.part(1, body=tip(2), code=code, start=4, end=2)])
        self.assertEqual(self.result(0)["pt_segments"][1]["report"]["pt_steps"][0]["kind"], "return_tip")

    def test_member_slices_and_decoder_failures_are_local(self):
        healthy = [self.part(i) for i in range(3)]
        raw, note = healthy[1]
        for damaged, gap in ((raw[:-2], "trace_discontinuity"), (raw + b"\0", "trace_discontinuity"),
                             (raw[:33] + b"\x09" + raw[34:], "independent_decode_disagreement")):
            parts = [healthy[0], (damaged, dict(note, pt_stream_sha256=sha(damaged))), healthy[2]]
            self.arrange(parts)
            report = self.result(1, packed=True)
            self.assertEqual([m["report"]["gap"] for m in report["pt_segments"]], [None, gap, None])
            self.assertEqual(report["pt_decoded_count"], "2")

    def test_index_limits_and_range_coverage(self):
        cap = json.loads(self.execute(["--capabilities"], 0))
        self.assertEqual((cap["saved_series"], cap["max_segments"], cap["max_series_stream_bytes"]),
                         ("compiled", 8, 524288))
        self.assertIn(b"--packed-pt", self.execute(["--help"], 0))
        self.execute(["--pt-worker", "0"*64, "0", "1", "1"], 2)
        self.execute(["--pt-check", "0"*64, "0", "1", "1"], 2)
        for count in (0, 1, 9):
            self.arrange([self.part(i) for i in range(count)])
            self.execute(self.command(packed=True), 2)
        parts = []
        for i in range(8):
            raw, note = self.part(i)
            padded = raw + bytes(65536 - len(raw))
            parts.append((padded, dict(note, pt_stream_sha256=sha(padded))))
        self.arrange(parts)
        report = self.result(1, packed=True)
        self.assertEqual(report["pt_stream_bytes"], str(524288))
        self.assertEqual(report["pt_segment_count"], "8")
        self.assertTrue(all(m["report"]["gap"] == "trace_discontinuity" for m in report["pt_segments"]))
        self.packed.write_bytes(self.packed.read_bytes() + b"\0")
        self.execute(self.command(packed=True), 2)
        parts[7] = self.part(7)
        self.arrange(parts)
        report = self.result(1, packed=True)
        self.assertEqual(report["pt_decoded_count"], "1")
        self.assertEqual(report["pt_segments"][-1]["pt_stream_offset"], str(7*65536))
        self.assertEqual(report, self.result(1))

    def test_index_shape_and_omissions_reject_the_whole_request(self):
        self.arrange(self.pair())
        valid = self.index.read_bytes()
        pins = self.inventory["pt_segments"]
        duplicate = encode(dict(pt_segments=[]))[:-1]
        malformed = [b"\xef\xbb\xbf" + valid, valid + b"!", valid.ljust(8193), duplicate + b"," + valid[1:],
                     encode(dict(self.inventory, extra=True)), encode(dict(self.inventory, schema="other")),
                     encode(dict(self.inventory, pt_stream_sha256="0"*64)),
                     encode(dict(self.inventory, pt_segments=pins[::-1]))]
        for field, value in (("segment_sha256", pins[0]["segment_sha256"]), ("segment_sha256", "0"*64),
                             ("pt_stream_bytes", 65), ("pt_stream_bytes", "01"), ("pt_stream_bytes", "0"),
                             ("pt_stream_bytes", "65537"), ("pt_stream_bytes", "18446744073709551616"),
                             ("pt_stream_bytes", "66"), ("path", "not-allowed")):
            malformed.append(encode(dict(self.inventory, pt_segments=[pins[0], dict(pins[1], **{field: value})])))
        for n, contents in enumerate(malformed):
            with self.subTest(case=n):
                self.index.write_bytes(contents)
                self.execute(self.command(), 2)
                self.execute(self.command(packed=True), 2)
        self.index.write_bytes(valid.ljust(8192))
        self.result(0)
        args = self.command()
        self.index.write_bytes(valid)
        self.execute(args, 2)
        args = self.command()
        for wrong in (args[:-4], args + args[-4:], args[:4] + args[8:] + args[4:8],
                      args + ["--check-report", "short"], args + ["--statement", self.index],
                      args[:4] + ["--packed-pt", self.packed] + args[4:], self.command(packed=True)[:-2]):
            self.execute(wrong, 2)
        self.arrange([self.part(0), self.part(0)])
        self.execute(self.command(), 2)

    def test_rehashed_combined_stream_cannot_override_member_pins(self):
        self.arrange(self.pair())
        original = self.packed.read_bytes()
        bad = original[:45] + b"\x04" + original[46:]
        self.packed.write_bytes(bad)
        self.execute(self.command(packed=True), 2)
        self.inventory["pt_stream_sha256"] = sha(bad)
        self.index.write_bytes(encode(self.inventory))
        self.execute(self.command(packed=True), 2)
        self.files[0][1].write_bytes(bad[:66])
        self.execute(self.command(), 2)
        self.arrange(self.pair())
        self.files[1][0].write_bytes(self.files[1][0].read_bytes() + b" ")
        self.execute(self.command(packed=True), 2)

    def test_busy_input_and_recovery(self):
        self.arrange(self.pair())
        baseline = self.result(0)
        for path in (self.index, self.files[1][0], self.packed, self.files[1][1]):
            with path.open("r+b"):
                self.execute(self.command(packed=path == self.packed), 2)
        self.assertEqual(self.result(0, packed=True), baseline)
        self.files[1][1].unlink()
        self.execute(self.command(), 2)
        self.assertEqual(self.result(0, packed=True), baseline)

    def test_large_series_receipt_preserves_all_member_steps(self):
        loop = tip(0, 1) * 4095 + tip(6, 1)
        self.arrange([self.part(i, body=loop, code=b"\xff\xe0" + b"\x90"*5) for i in range(4)])
        report = self.result(1, packed=True)
        self.assertGreater(len(encode(report)), 2*1024*1024)
        self.assertEqual([len(m["report"]["pt_steps"]) for m in report["pt_segments"]], [4096]*4)
        self.assertTrue(all(b["pt_boundary_issues"] == ["ip_changed"] for b in report["pt_boundaries"]))

    def sign_members(self):
        signer = runpy.run_path(str(Path(__file__).with_name("test-etl-capture-statement.py")))["Signer"]
        controller = signer(OPENSSL, self.directory / "keys")
        session = SignedReplay.session
        statements = []
        declarations = []
        for i, ((raw, note), (meta, _)) in enumerate(zip(self.parts, self.files)):
            record = self.directory / f"controller {i}.knptstatement"
            claims = dict(session_id=session, role="capture_controller", schema="kn.intel_pt_statement.v1",
                          boot_id="boot", vm_id="vm", target_id="target", source_id="owned", producer="controlled",
                          segment_sha256=sha(meta.read_bytes()), segment_bytes=str(meta.stat().st_size),
                          pt_stream_sha256=sha(raw), pt_stream_bytes=str(len(raw)),
                          context_sha256=sha(encode(note["context"])))
            record.write_bytes(controller.token(claims, header=SignedReplay.header))
            statements.append(record)
            declarations.append(claims)
        return controller, [controller.point, session, statements], declarations

    series_header = dict(alg="ES256", typ="kn.intel_pt_series_statement.v1+jws")

    def declaration(self, auth, positions=None, count=None, stop="completed"):
        positions = positions or range(1, len(self.files)+1)
        return dict(schema="kn.intel_pt_series_statement.v1", role="capture_controller", session_id=auth[1],
                    pt_series_sha256=sha(self.index.read_bytes()), pt_capture_stop=stop,
                    pt_capture_segment_count=str(count if count is not None else len(self.files)),
                    pt_capture_members=[dict(pt_capture_ordinal=str(n), statement_file_sha256=sha(path.read_bytes()))
                                        for n, path in zip(positions, auth[2])])

    def attest(self, controller, claims, header=None):
        path = self.directory / "series controller.knptstatement"
        path.write_bytes(controller.token(claims, header=header or self.series_header))
        return path

    def test_signed_resumed_recording_inside_controller_inventory(self):
        raw, note = resumed()
        self.arrange([(raw, note), self.part(3)])
        c, auth, _ = self.sign_members()
        record = self.attest(c, self.declaration(auth))
        report = self.result(1, auth=auth, inventory=record)
        self.assertEqual(self.result(1, packed=True, auth=auth, inventory=record), report)
        self.assertEqual(report["pt_decoded_count"], "1")
        self.assertEqual(report["pt_missing_segments"], "0")
        self.assertIn("member_partial", report["pt_boundaries"][0]["pt_boundary_issues"])
        self.assertIn("code_version_changed", report["pt_boundaries"][0]["pt_boundary_issues"])
        member = report["pt_segments"][0]
        m, p = self.files[0]
        args = ["--segment", m, "--sha256", sha(m.read_bytes()), "--pt", p, "--statement", auth[2][0],
                "--controller", auth[0], "--session", auth[1]]
        standalone = json.loads(self.execute(args, 1))
        self.assertEqual(standalone["schema"], "kn.intel_pt_replay.v3")
        self.assertEqual(standalone["report_sha256"], member["report_sha256"])
        self.assertEqual(standalone["report"], member["report"])
        self.assertTrue(standalone["report"]["pt_statement"]["capture_controller_statement_authenticated"])
        self.assertEqual(standalone["report"]["gap"], "tracing_disabled")
        self.assertEqual(len(standalone["report"]["pt_windows"]), 2)
        changed = b"\x75\x01"+b"\x90"*5
        note["context"]["code_versions"][1].update(bytes_hex=changed.hex(), sha256=sha(changed))
        m.write_bytes(encode(note))
        args[3] = sha(m.read_bytes())
        self.execute(args, 2)
        self.assertEqual(json.loads(self.execute(args[:6], 1))["report"]["pt_windows"][1]["pt_code_sha256"],
                         sha(changed))

    def test_conflict_in_later_window_blocks_the_recording(self):
        for reason in ("code_version_conflict", "trace_loss"):
            raw, note = resumed()
            next_part = self.part(3)
            extra = next_part[1]["context"]
            if reason == "trace_loss":
                extra["loss_intervals"] = [dict(first_tick="115", last_tick="116", reason="missing")]
            else:
                extra["code_versions"].append(dict(extra["code_versions"][0], id="different",
                                                   first_tick="115", last_tick="116"))
            self.arrange([(raw, note), next_part])
            report = self.result(1, packed=True)
            a, b = [row["report"] for row in report["pt_segments"]]
            self.assertEqual(a["gap"], reason)
            self.assertEqual(a["pt_windows"], [])
            self.assertFalse(a["decoder_isolated"])
            self.assertEqual(b["status"], "decoded")

    def test_order_bound_to_original_controller_inventory(self):
        self.assertIn(b"--series-statement", self.execute(["--help"], 0))
        self.assertEqual(json.loads(self.execute(["--capabilities"], 0))["series_statement_format"],
                         "kn.intel_pt_series_statement.v1")
        self.arrange(self.pair())
        controller, auth, _ = self.sign_members()
        record = self.attest(controller, self.declaration(auth))
        report = self.result(0, auth=auth, inventory=record, repeat=True)
        self.assertEqual(self.result(0, packed=True, auth=auth, inventory=record), report)
        previous = self.result(0, auth=auth)
        self.assertEqual(previous["pt_boundaries"], report["pt_boundaries"])
        for i, (member, old) in enumerate(zip(report["pt_segments"], previous["pt_segments"])):
            self.assertEqual(member, dict(old, pt_capture_ordinal=str(i+1)))
        self.assertEqual(report["pt_missing_ranges"], [])
        self.assertEqual(report["pt_missing_segments"], "0")
        self.assertEqual(report["pt_capture_segment_count"], "2")
        self.assertEqual(report["pt_capture_stop"], "completed")
        self.assertFalse(previous["pt_series_order_authenticated"])

    def test_new_selection_cannot_drop_or_reorder_original_members(self):
        parts = self.pair() + [self.part(2)]
        self.arrange(parts)
        controller, auth, _ = self.sign_members()
        record = self.attest(controller, self.declaration(auth))
        self.result(1, auth=auth, inventory=record)
        for order in ((0, 1), (1, 0, 2), (0, 2), (1, 2)):
            with self.subTest(order=order):
                self.arrange([parts[i] for i in order])
                selected = [*auth[:2], [auth[2][i] for i in order]]
                result = self.result(0 if order == (0, 1) else 1, auth=selected)
                self.assertTrue(result["pt_all_statements_authenticated"])
                for packed in (False, True):
                    self.execute(self.command(packed, selected, record), 2)
        self.arrange(parts)
        self.result(1, packed=True, auth=auth, inventory=record)

    def test_capture_ordinal_gaps_and_interrupted_stop_never_disappear(self):
        self.arrange(self.pair())
        c, auth, _ = self.sign_members()
        maximum = 2**64-1
        cases = [([1, 2], 2, "interrupted", []),
                 ([2, 3], 3, "completed", [(1, 1)]),
                 ([1, 2], 4, "completed", [(3, 4)]),
                 ([2, 5], 8, "interrupted", [(1, 1), (3, 4), (6, 8)]),
                 ([1, maximum], maximum, "completed", [(2, maximum-1)]),
                 ([maximum-2, maximum-1], maximum, "completed", [(1, maximum-3), (maximum, maximum)])]
        for positions, count, stop, missing in cases:
            with self.subTest(positions=positions, count=count, stop=stop):
                record = self.attest(c, self.declaration(auth, positions, count, stop))
                report = self.result(1, auth=auth, inventory=record, repeat=(stop == "interrupted"))
                self.assertEqual(report["pt_decoded_count"], "2")
                self.assertEqual(report["pt_capture_stop"], stop)
                self.assertEqual(report["pt_capture_segment_count"], str(count))
                self.assertEqual(report["pt_missing_segments"], str(count-2))
                self.assertEqual(report["pt_missing_ranges"], [dict(first=str(a), last=str(b)) for a, b in missing])
                self.assertEqual([m["pt_capture_ordinal"] for m in report["pt_segments"]], list(map(str, positions)))
                issues = ["capture_segment_gap"] if positions[1]-positions[0] > 1 else []
                self.assertEqual(report["pt_boundaries"][0]["pt_boundary_issues"], issues)
                self.assertEqual(report["pt_boundaries"][0]["pt_missing_samples"], "0")

    def test_approved_series_statement_file_is_mandatory_and_leased(self):
        self.arrange(self.pair())
        c, auth, _ = self.sign_members()
        claims = self.declaration(auth)
        record = self.attest(c, claims)
        approved = self.command(False, auth, record)
        at = approved.index("--series-statement")
        member = approved.index("--statement")
        for bad in (self.command(inventory=record), approved[:at+2]+approved[at+4:], approved[:at+3]+["0"*64]+approved[at+4:],
                    approved[:at+3]+["bad"]+approved[at+4:], approved[:at]+approved[at:at+4]+approved[at:],
                    approved[:member]+approved[member+2:], approved[:-2], approved[:at]+approved[at+4:]+approved[at:at+4]):
            self.execute(bad, 2)
        with record.open("r+b"):
            self.execute(approved, 2)
        success = self.execute(approved, 0)
        original = record.read_bytes()
        record.write_bytes(original+b"\r\n")
        self.execute(approved, 2)
        accepted = self.result(0, auth=auth, inventory=record)
        self.assertNotEqual(accepted["pt_series_statement"], json.loads(success)["report"]["pt_series_statement"])
        record.write_bytes(original)
        self.assertEqual(success, self.execute(approved, 0))
        # A valid alternative declaration for the same key, session and index cannot use the original pin.
        self.attest(c, dict(claims, pt_capture_stop="interrupted"))
        self.execute(approved, 2)
        self.result(1, auth=auth, inventory=record)
        record.unlink()
        self.execute(approved, 2)

    def test_member_and_index_bytes_bound_to_independently_signed_order(self):
        self.arrange(self.pair())
        c, auth, _ = self.sign_members()
        record = self.attest(c, self.declaration(auth))
        for path in [self.index, *auth[2]]:
            with self.subTest(name=path.name):
                original = path.read_bytes()
                path.write_bytes(original + b"\n")
                self.result(0, auth=auth)
                self.execute(self.command(False, auth, record), 2)
                path.write_bytes(original)
        # Even a matching statement hash cannot replace individual member verification.
        auth[2][-1].write_bytes(auth[2][0].read_bytes())
        record = self.attest(c, self.declaration(auth))
        self.execute(self.command(True, auth, record), 2)

    def test_complete_inventory_cannot_restore_a_lost_path(self):
        parts = self.pair()
        parts[1][1]["context"]["source"]["records_lost"] = "1"
        self.arrange(parts)
        controller, auth, _ = self.sign_members()
        record = self.attest(controller, self.declaration(auth))
        report = self.result(1, auth=auth, inventory=record, repeat=True)
        self.assertEqual(report["pt_missing_segments"], "0")
        self.assertEqual(report["pt_missing_ranges"], [])
        self.assertEqual(report["pt_decoded_count"], "1")
        self.assertEqual(report["pt_boundaries"][0]["pt_boundary_issues"], ["member_partial"])
        self.assertEqual(report["pt_segments"][1]["report"]["gap"], "trace_loss")
        self.assertEqual(report["pt_segments"][1]["report"]["pt_cross_check"], "not_run")

    def test_unbound_inventory_claims_and_header_rejected(self):
        self.arrange(self.pair())
        c, auth, _ = self.sign_members()
        claims = self.declaration(auth)
        rows = claims["pt_capture_members"]
        invalid = [dict(claims, **{key: value}) for key, value in (
            ("schema", "kn.intel_pt_statement.v1"), ("role", "archive_witness"), ("extra", True),
            ("session_id", "a"+auth[1][1:]), ("pt_series_sha256", "0"*64),
            ("pt_capture_stop", "unknown"), ("pt_capture_segment_count", 2),
            ("pt_capture_segment_count", "1"), ("pt_capture_segment_count", "02"),
            ("pt_capture_segment_count", str(2**64)), ("pt_capture_members", rows[::-1]),
            ("pt_capture_members", rows[:1]), ("pt_capture_members", rows+rows[:1]))]
        for field, value in (("pt_capture_ordinal", "0"), ("pt_capture_ordinal", "1"), ("pt_capture_ordinal", "3"),
                             ("pt_capture_ordinal", "02"), ("pt_capture_ordinal", 2), ("pt_capture_ordinal", str(2**64)),
                             ("statement_file_sha256", "0"*64), ("extra", "1")):
            invalid.append(dict(claims, pt_capture_members=[rows[0], dict(rows[1], **{field: value})]))
        invalid += [{k: v for k, v in claims.items() if k != omit} for omit in claims]
        invalid += [encode(dict(pt_capture_stop="completed"))[:-1] + b"," + encode(claims)[1:],
                    encode(claims).ljust(4097), b"\xef\xbb\xbf" + encode(claims)]
        for i, payload in enumerate(invalid):
            with self.subTest(i=i):
                self.execute(self.command(i % 2, auth, self.attest(c, payload)), 2)
        for header in (SignedReplay.header, dict(self.series_header, kid="untrusted"),
                       dict(self.series_header, alg="none"), encode(self.series_header).ljust(513)):
            self.execute(self.command(True, auth, self.attest(c, claims, header)), 2)
        signer = runpy.run_path(str(Path(__file__).with_name("test-etl-capture-statement.py")))["Signer"]
        other = signer(OPENSSL, self.directory / "other")
        self.execute(self.command(False, auth, self.attest(other, claims)), 2)
        self.execute(self.command(False, auth, auth[2][0]), 2)
        record = self.attest(c, encode(claims).ljust(4096), encode(self.series_header).ljust(512))
        self.result(0, auth=auth, inventory=record)
        original = record.read_bytes()
        start = original.rfind(b".") + 1
        for bad in (original[:start] + (b"B" if original[start:start+1] == b"A" else b"A") + original[start+1:],
                    original[:-1], original + b"=", original.ljust(8193), original+b"\n\n"):
            record.write_bytes(bad)
            self.execute(self.command(True, auth, record), 2)

    def test_controller_signer_interoperates_with_openssl_and_reader(self):
        self.arrange([self.part(i) for i in range(8)])
        controller, auth, _ = self.sign_members()
        slots = [1, 3, 4, 5, 6, 7, 8, 2**64-1]
        expected = self.declaration(auth, slots, slots[-1], "interrupted")
        member_log = [dict(Ordinal=str(slot), StatementSha256=sha(path.read_bytes()))
                      for slot, path in zip(slots, auth[2])]
        script = self.directory / "exercise.ps1"
        script.write_text(r"""
param($Helper, $SessionId, $IndexPin)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$key = [Security.Cryptography.ECDsa]::Create()
$wrong = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP384)
try {
    $key.ImportFromPem([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'keys/ephemeral.pem')))
    $log = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'slots.json') -Raw | ConvertFrom-Json -AsHashtable
    $request = @{
        SigningKey = $key
        SessionId = $SessionId
        SeriesSha256 = $IndexPin
        CaptureStop = 'interrupted'
        CaptureSegmentCount = [UInt64]::MaxValue.ToString()
        Members = $log
    }
    $item = & $Helper @request
    [IO.File]::WriteAllBytes((Join-Path $PSScriptRoot 'issued.knptstatement'), $item.Statement)
    $item.ControllerPoint
    $item.StatementSha256
    $badOrdinal = @{Ordinal = '03'; StatementSha256 = $log[1].StatementSha256}
    $sameDigest = @{Ordinal = '3'; StatementSha256 = $log[0].StatementSha256}
    $spoofed = @{Ordinal = '3'; StatementSha256 = $log[1].StatementSha256; Count = 2}
    foreach ($change in @(@{SigningKey = $wrong}, @{CaptureStop = 'Completed'}, @{SessionId = [Guid]::Empty},
                          @{SeriesSha256 = 'a'*63}, @{CaptureSegmentCount = '18446744073709551616'},
                          @{CaptureSegmentCount = '8'}, @{Members = $log[0]}, @{Members = $log + $log},
                          @{Members = @($log[0], $sameDigest)}, @{Members = @($log[0], $badOrdinal)},
                          @{Members = @($log[0], $spoofed)}, @{Members = @($log[1], $log[0])})) {
        $bad = $request.Clone()
        foreach ($name in $change.Keys) { $bad[$name] = $change[$name] }
        try { $null = & $Helper @bad }
        catch { continue }
        throw 'Controller accepted a bad declaration'
    }
}
finally {
    $key.Dispose()
    $wrong.Dispose()
}
""", encoding="utf-8")
        (self.directory / "slots.json").write_bytes(encode(member_log))
        record = self.directory / "issued.knptstatement"
        signer = Path(__file__).resolve().with_name("New-IntelPtSeriesStatement.ps1")
        run = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-File", script, signer, auth[1],
                              sha(self.index.read_bytes())], cwd=self.directory, capture_output=True, timeout=60)
        self.assertEqual(run.returncode, 0, run.stderr[:480])
        self.assertEqual(run.stdout.decode("ascii").splitlines(), [controller.point, sha(record.read_bytes())])
        header, payload, signature = record.read_bytes().split(b".")
        def decode64(data):
            return base64.urlsafe_b64decode(data + b"=" * (-len(data) % 4))
        self.assertEqual(json.loads(decode64(header)), self.series_header)
        self.assertEqual(json.loads(decode64(payload)), expected)
        raw = decode64(signature)
        self.assertEqual(len(raw), 64)
        der = b""
        for scalar in (raw[:32], raw[32:]):
            value = scalar.lstrip(b"\0") or b"\0"
            if value[0] & 128:
                value = b"\0" + value
            der += bytes((2, len(value))) + value
        sig = self.directory / "issued.der"
        sig.write_bytes(bytes((48, len(der))) + der)
        verified = subprocess.run([OPENSSL, "dgst", "-sha256", "-verify", controller.public, "-signature", sig],
                                  input=header + b"." + payload, capture_output=True, timeout=30)
        self.assertEqual(verified.returncode, 0, verified.stderr[:240])
        report = self.result(1, packed=True, auth=auth, inventory=record)
        self.assertEqual(report["pt_capture_stop"], "interrupted")
        self.assertEqual(report["pt_decoded_count"], "8")
        self.assertEqual(report["pt_missing_segments"], str(slots[-1] - 8))
        self.assertEqual(report["pt_missing_ranges"], [dict(first="2", last="2"), dict(first="9", last=str(slots[-1]-1))])

    def test_all_inputs_stay_leased_until_publication(self):
        self.check_publication(False)

    def test_inventory_stays_leased_until_publication(self):
        self.check_publication(True)

    def check_publication(self, require_order):
        loop = tip(0, 1) * 4095 + tip(6, 1)
        self.arrange([self.part(i, body=loop, code=b"\xff\xe0" + b"\x90"*5) for i in range(4)])
        controller, auth, _ = self.sign_members()
        inventory = self.attest(controller, self.declaration(auth)) if require_order else None
        receipts = []
        for packed in (False, True):
            paths = [self.index, *auth[2], *(meta for meta, _ in self.files)]
            if inventory:
                paths.append(inventory)
            paths += [self.packed] if packed else [pt for _, pt in self.files]
            before = [sha(path.read_bytes()) for path in paths]
            for path in paths:
                with path.open("r+b"):
                    pass
            # A receipt larger than the pipe keeps WriteFile pending. Observe
            # the first byte before challenging the original leases.
            with ThreadPoolExecutor(max_workers=1) as pool, subprocess.Popen(
                    [EXE, *self.command(packed, auth, inventory)], cwd=self.directory, bufsize=0,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                try:
                    first = pool.submit(proc.stdout.read, 1).result(timeout=60)
                    self.assertEqual(first, b"{")
                    self.assertIsNone(proc.poll())
                    for path in paths:
                        with self.assertRaises(PermissionError), path.open("r+b"):
                            pass
                    self.assertIsNone(proc.poll())
                    rest, errors = proc.communicate(timeout=45)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=10)
            self.assertEqual((proc.returncode, errors), (1, b""))
            self.assertGreater(len(rest), 2*1024*1024)
            receipt = json.loads(first + rest)
            self.assertEqual(receipt["report"]["pt_decoded_count"], "4")
            self.assertTrue(receipt["report"]["pt_all_statements_authenticated"])
            self.assertIs(receipt["report"]["pt_series_order_authenticated"], require_order)
            self.assertEqual(receipt["report_sha256"], sha(rest.partition(b',"report":')[2][:-2]))
            receipts.append(receipt["report_sha256"])
            for path in paths:
                with path.open("r+b"):
                    pass
            self.assertEqual([sha(path.read_bytes()) for path in paths], before)
        self.assertEqual(receipts[0], receipts[1])

    def test_every_signature_and_expected_session_are_required(self):
        self.arrange(self.pair())
        controller, auth, declarations = self.sign_members()
        _, session, statements = auth
        signed = self.result(0, auth=auth, repeat=True)
        self.assertEqual(self.result(0, packed=True, auth=auth), signed)
        for (meta, pt), path, entry in zip(self.files, statements, signed["pt_segments"]):
            args = ["--segment", meta, "--sha256", sha(meta.read_bytes()), "--pt", pt, "--statement", path,
                    "--controller", controller.point, "--session", session]
            one = json.loads(self.execute(args, 0))
            self.assertEqual(entry["report_sha256"], one["report_sha256"])
            self.assertEqual(entry["report"], one["report"])
        self.execute(self.command(auth=auth)[:-2], 2)
        self.execute(self.command(auth=[controller.point, "a"+session[1:], statements]), 2)
        self.execute(self.command(auth=[controller.point, session, statements[::-1]]), 2)
        for path in statements:
            with path.open("r+b"):
                self.execute(self.command(packed=True, auth=auth), 2)
        statements[-1].write_bytes(controller.token(dict(declarations[-1], session_id="a" + session[1:]),
                                                   header=SignedReplay.header))
        self.execute(self.command(auth=auth), 2)
        self.execute(self.command(packed=True, auth=auth), 2)
        self.assertFalse(self.result(0)["pt_all_statements_authenticated"])


def openssl_path():
    exe = shutil.which("openssl.exe")
    if exe:
        return Path(exe)
    git = shutil.which("git.exe")
    if git:
        bundled = Path(git).resolve().parents[1] / "usr" / "bin" / "openssl.exe"
        if bundled.is_file():
            return bundled
    raise FileNotFoundError("Specify the OpenSSL executable with --openssl")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--openssl", type=Path)
    args, rest = parser.parse_known_args()
    EXE = args.exe.resolve(strict=True)
    EXE_PIN = sha(EXE.read_bytes())
    OPENSSL = (args.openssl or openssl_path()).resolve(strict=True)
    unittest.main(argv=[sys.argv[0], *rest], verbosity=2)
