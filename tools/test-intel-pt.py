"""Raw Intel PT controls built independently of either native decoder."""
import argparse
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


def stream(tnt=b"\x06", end=6):
    return (b"\x02\x82"*8 + b"\x02\x43" + (0x100).to_bytes(6, "little") + tsc(77) +
            b"\x99\x01" + fup(0) + b"\x02\x23" + tnt + tsc(99) + fup(end) + b"\x01\x02\x83")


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
