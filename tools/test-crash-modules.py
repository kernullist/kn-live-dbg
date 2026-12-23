"""Check signed cross-module projections with local test images and generated dump bytes."""
import argparse
import io
from pathlib import Path
import json
import os
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest

from crash_image_reference import ReferenceImage, Unavailable
from crash_paired_paths import compare_paths, reader_terminal
from crash_unwind import Functions, reader_divergence


HERE = Path(__file__).resolve().parent
TEST = runpy.run_path(str(HERE / "test-crash-image.py"))
WINDOW = TEST["WINDOW"]
FAULT = WINDOW["FAULT"]
BASE = FAULT["KERNEL"]
SECOND = BASE+0x10000000
EXTERNAL = FAULT["IMAGE"]+0x300
ENTRY = 0x6120
digest = TEST["digest"]
ZERO = "0"*64


def fixed(data):
    opt = struct.unpack_from("<I", data, 60)[0]+24
    return TEST["fixed_function"](data, opt)[:2]


def fixture(slices="full", *, cross=True):
    ip = BASE+START
    ret = SECOND+CALLER
    b = FAULT["dump"](instruction=ip)
    struct.pack_into("<Q", b, 0x440, ip)
    struct.pack_into("<I", b, 0x2034, 3)
    for row, start, name_at, name, image in ((0x6000, BASE, 0x7000, "ntoskrnl.exe", KERNEL),
                                            (ENTRY, SECOND, 0x70c0, CONFIG.driver.name, DRIVER)):
        opt = struct.unpack_from("<I", image, 60)[0]+24
        struct.pack_into("<I", b, row, name_at)
        struct.pack_into("<QQ", b, row+56, start, start+0x200)
        for at, field in ((72, 56), (128, 64), (136, -16)):
            b[row+at:row+at+4] = image[opt+field:opt+field+4]
        value = name.encode("utf-16-le")
        assert len(value)+4 <= 64
        struct.pack_into("<I", b, name_at, len(name))
        b[name_at+4:name_at+4+len(value)] = value
    struct.pack_into("<QQQ", b, 0x5000, ret if cross else EXTERNAL, ip, EXTERNAL)
    pieces = [(ip, 0xa000, KERNEL[POS:POS+16])]
    if slices != "none":
        data = bytearray(DRIVER[RAW:RAW+16])
        if slices == "different":
            data[-1] ^= 1
        pieces.append((ret, 0xa100, data[:7]))
        if slices != "partial":
            pieces.append((ret+7, 0xa200, data[7:]))
        if slices == "conflict":
            data[2] ^= 1
            pieces.append((ret, 0xa300, data))
    return WINDOW["blocks"](pieces, b)



def whea_fixture(*, separate=False, missing=False):
    driver = WINDOW["DRIVER"]
    stem = "UnrelatedDevice" if missing else CONFIG.driver.stem
    wide = stem.upper().encode("utf-16-le")+b"\0\0"
    section = driver["opaque"]
    b = driver["driver"]([(section, stem.encode()+b"\0", 1), (section, wide*2, 1)])
    original = fixture()
    for start, end in ((0x440, 0x448), (0x1038, 0x103c), (0x2030, 0x2040), (0x2078, 0x2080),
                       (0x6000, 0x7100), (0x9000, 0xa210)):
        b[start:end] = original[start:end]
    b[0x8000:0x8018] = original[0x5000:0x5018]
    if separate:
        # Two nonadjacent file slices of the same virtual record, outside the stack.
        n = struct.unpack_from("<I", b, 0x202c)[0]-driver["W"]["DELTA"]
        struct.pack_into("<I", b, 0x202c, 0x80)
        addr = driver["W"]["ADDRESS"]
        start = 0x8000+driver["W"]["DELTA"]
        struct.pack_into("<I", b, 0x207c, 5)
        for i, (offset, end) in enumerate(((0, 137), (137, n))):
            dest = 0xb000+i*0x400
            b[dest:dest+end-offset] = b[start+offset:start+end]
            struct.pack_into("<QII", b, 0x9030+i*16, addr+offset, dest, end-offset)
        b[start:start+n] = bytes(n)
    return b


def chain_image(depth=2):
    """File-backed parser control in memory only. Its contents are never submitted for signature validation."""
    data = bytearray(DRIVER)
    opt = struct.unpack_from("<I", data, 60)[0]+24
    directory = opt+112+3*8
    rva, size = struct.unpack_from("<II", data, directory)
    disk = ReferenceImage(data).extent(rva, size)[0]
    assert size > 2048 and depth <= 17
    struct.pack_into("<I", data, directory+4, 12*depth)
    start = CALLER
    for i in range(depth):
        struct.pack_into("<III", data, disk+i*12, start+32*i, start+32*i+32, rva+512+32*i)
        pos = disk+512+32*i
        if i == 0:
            data[pos:pos+6] = bytes([2, 4, 1, 0, 4, 0x42])
        else:
            data[pos:pos+8] = bytes([0x22, 0, 2, 0, 0, 0x34, 2, 0])
            data[pos+8:pos+20] = data[disk+12*(i-1):disk+12*i]
    return data, disk, disk+512+32*(depth-1), start+32*(depth-1)


class ChainedRecords(unittest.TestCase):
    def test_reader_slot_bounds(self):
        sp = 0x10000
        saved = struct.pack("<QQQ", SECOND, BASE, EXTERNAL)

        def compare(next_sp, *, excluded=(), ip=SECOND, ret=SECOND):
            frames = [{"ip": hex(BASE), "sp": hex(sp), "return": hex(ret)},
                      {"ip": hex(ip), "sp": next_sp}]
            return reader_divergence(frames, 0, BASE, sp, sp+16, EXTERNAL, sp, saved, excluded)

        for offset in (0, -8, 9, 32):
            r = compare(hex(sp+offset))
            self.assertEqual(r["reader_slot_status"], "invalid_stack_position")
            self.assertNotIn("reader_slot_sha256", r)
        r = compare(hex(sp+16), excluded=[(sp+1, sp+2)])
        self.assertEqual(r["reader_slot_status"], "overlaps_saved_record")
        self.assertNotIn("reader_slot_offset", r)
        for ip, ret in ((SECOND, BASE), (BASE, SECOND), (BASE, BASE)):
            r = compare(hex(sp+8), ip=ip, ret=ret)
            self.assertEqual(r["reader_slot_status"], "word_conflict")
            self.assertEqual(r["reader_slot_matches_next_ip"], ip == SECOND)
            self.assertEqual(r["reader_slot_matches_return"], ret == SECOND)
        r = compare(hex(sp+8), excluded=[(sp+8, sp+16)])
        self.assertEqual(r["reader_slot_status"], "different_saved_slot")
        self.assertEqual(r["reader_slot_sha256"], digest(saved[:8]))

    def test_parent_once_and_limits(self):
        for depth in (2, 3, 16):
            data, disk, pos, ip = chain_image(depth)
            table = Functions(ReferenceImage(data))
            with self.assertRaisesRegex(Unavailable, "chained_unwind"):
                table.position(ip)
            row = table.position(ip, chains=True)
            self.assertEqual(row["unwind_stack_adjustment"], 40)
            self.assertEqual(row["unwind_record_sha256"], digest(data[pos:pos+20]))
            parents = row["unwind_parents"]
            self.assertEqual([p["runtime_entry_offset"] for p in parents],
                             [disk+12*i for i in reversed(range(depth-1))])
            self.assertTrue(all(p["unwind_ip_rva"] is None for p in parents))
            self.assertEqual(sum(p["unwind_stack_adjustment"] for p in parents), 40)
        data, disk, pos, ip = chain_image(17)
        with self.assertRaisesRegex(Unavailable, "unwind_chain_limit"):
            Functions(ReferenceImage(data)).position(ip, chains=True)

    def test_rejected_chains(self):
        for case, reason in (("cycle", "cyclic_unwind_chain"), ("tuple", "unconfirmed_unwind_parent"),
                             ("extra", "secondary_stack_change"), ("flags", "unsupported_unwind_flags"),
                             ("frame", "frame_register_required")):
            with self.subTest(case=case), self.assertRaisesRegex(Unavailable, reason):
                data, disk, pos, ip = chain_image(3)
                if case == "cycle":
                    data[pos-24:pos-12] = data[disk+24:disk+36]
                elif case == "tuple":
                    data[pos+12] ^= 1
                elif case == "extra":
                    data[pos+5] = 0x42
                elif case == "flags":
                    data[pos] |= 8
                else:
                    data[disk+515] = 5
                Functions(ReferenceImage(data)).position(ip, chains=True)

    def test_odd_count_alignment(self):
        data, disk, pos, ip = chain_image()
        data[pos+12:pos+24] = data[pos+8:pos+20]
        data[pos+2] = 3
        data[pos+5] = 0x35
        data[pos+8:pos+12] = bytes([0, 0, 0xab, 0xcd])
        row = Functions(ReferenceImage(data)).position(ip, chains=True)
        self.assertEqual(row["unwind_record_length"], 24)
        self.assertEqual(row["unwind_stack_adjustment"], 40)


def linked_function():
    """Independent oracle for a V2 save group with a single allocation and pushes in the parent."""
    image = ReferenceImage(DRIVER)
    addr, size = image.directories[3]
    disk, _ = image.extent(addr, size)
    entries = set(struct.iter_unpack("<III", DRIVER[disk:disk+size]))
    for lo, end, info in sorted(entries):
        pos, _ = image.extent(info, 4)
        tag, prolog, n, fp = DRIVER[pos:pos+4]
        if tag != 34 or prolog or fp or end-lo < 16 or not n or n % 2:
            continue
        saved = DRIVER[pos+4:pos+4+n*2]
        if not all(saved[j] == 0 and saved[j+1] & 15 == 4 for j in range(0, len(saved), 4)):
            continue
        parent = struct.unpack_from("<III", DRIVER, pos+4+n*2)
        if parent not in entries:
            continue
        index, _ = image.extent(parent[2], 4)
        ver, _, count, frame = DRIVER[index:index+4]
        if ver != 2 or frame:
            continue
        tags = list(DRIVER[index+5:index+4+2*count:2])
        while tags and tags[0] & 15 == 4:
            tags = tags[2:]
        if not tags or tags[0] & 15 != 2 or not all(t & 15 == 0 for t in tags[1:]):
            continue
        return lo, 8*((tags[0] >> 4)+len(tags)), index
    raise ValueError("supply a driver containing a chained AMD64 save group")


class Modules(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="kn multi ")
        self.addCleanup(temp.cleanup)
        self.dump = Path(temp.name) / "saved \u0394.dmp"

    def command(self, b, catalog=False):
        self.dump.write_bytes(b)
        args = [sys.executable, "-E", "-s", "-B", "-X", "utf8", HERE/"compare-crash-image.py",
                "--unwind-modules", "--mode", "fault", "--exe", CONFIG.exe, "--exe-sha256", READER_PIN,
                "--dump", self.dump, "--dump-sha256", digest(b), "--image", CONFIG.image,
                "--image-sha256", digest(KERNEL), "--signer-sha256", CONFIG.signer_sha256]
        if catalog:
            return args+["--caller-catalog-image", CONFIG.driver, digest(DRIVER), CONFIG.catalog_signer_sha256,
                         CONFIG.catalog, CATALOG_PIN]
        return args+["--caller-image", CONFIG.driver, digest(DRIVER), CONFIG.driver_signer_sha256]

    def check(self, args, reason=None):
        data = self.dump.read_bytes()
        proc = subprocess.run(args, capture_output=True, timeout=120)
        self.assertFalse(proc.stderr, proc.stderr[:128])
        d = json.loads(proc.stdout)
        self.assertEqual(d["schema"], "kn.crash_image.v3")
        self.assertEqual(d.get("reason"), reason, d["status"])
        self.assertEqual(d["status"], "unresolved" if reason else "unwind_prefix_agrees")
        self.assertEqual(proc.returncode, int(bool(reason)))
        self.assertEqual(self.dump.read_bytes(), data)
        self.assertNotIn(str(self.dump), proc.stdout.decode())
        self.assertFalse(d["instruction_execution_verified"] or d["loaded_image_identity_verified"])
        self.assertIsNone(d["attributed_cause"])
        for obj in (d["assessment"], d.get("unwind_code_assessment", {}), d.get("whea_return_assessment", {})):
            for group in ("support", "contrary", "missing"):
                for pointer in obj.get(group, []):
                    self.assertIsNotNone(WINDOW["follow"](d, pointer))
        return d

    def top_command(self, data, *, caller=True):
        args = self.command(data)
        args[args.index("fault")] = "top"
        return args if caller else args[:args.index("--caller-image")]

    def pair_command(self, left, right, *, caller=True):
        other = self.dump.with_name("second \u03b2.dmp")
        other.write_bytes(right)
        return self.top_command(left, caller=caller)+["--peer-dump", other, digest(right)]

    def paired(self, left, right, status, *, caller=True, wrong_pin=False):
        cmd = self.pair_command(left, right, caller=caller)
        if wrong_pin:
            cmd[-1] = ZERO
        proc = subprocess.run(cmd, capture_output=True, timeout=210)
        self.assertEqual(proc.stderr, b"")
        doc = json.loads(proc.stdout)
        self.assertEqual(doc["schema"], "kn.crash_image.v7")
        self.assertEqual(doc["status"], status, doc.get("reason"))
        self.assertEqual(proc.returncode, int(status != "projected_paths_agree"))
        self.assertFalse(doc["instruction_execution_verified"] or doc["loaded_image_identity_verified"]
                         or doc["source_authenticated"])
        self.assertIsNone(doc["attributed_cause"])
        children = doc["paired_crash_reports"]
        self.assertEqual(len(children), 2)
        for child, path, data in zip(children, (self.dump, cmd[-2]), (left, right)):
            self.assertEqual(child["schema"], "kn.crash_image.v3")
            self.assertNotIn(path.name, proc.stdout.decode("utf-8"))
            self.assertEqual(path.read_bytes(), data)
        for result in [doc, *children]:
            for key in ("support", "contrary", "missing"):
                for pointer in result["assessment"][key]:
                    self.assertIsNotNone(WINDOW["follow"](result, pointer))
        return doc["paired_projection"], children

    @staticmethod
    def terminal(**kwargs):
        b = whea_fixture(**kwargs)
        struct.pack_into("<Q", b, 0x8010, 0)
        return b

    def test_pair_relocated_module(self):
        left, right = self.terminal(), self.terminal(separate=True)
        for off in (ENTRY+56, ENTRY+64, 0x8000, 0x9010, 0x9020):
            struct.pack_into("<Q", right, off, struct.unpack_from("<Q", right, off)[0]+0x30000000)
        results = []
        for a, b in ((left, right), (right, left)):
            path, children = self.paired(a, b, "projected_paths_agree")
            self.assertEqual([d["reason"] for d in children], ["zero_return_slot"]*2)
            self.assertEqual([d["crash_input_pins"]["dump"] for d in children], [digest(a), digest(b)])
            self.assertEqual(path["paired_stop"], "matched_to_zero_slots")
            self.assertEqual(path["paired_matching_positions"], 3)
            self.assertEqual(path["paired_matching_returns"], 2)
            self.assertEqual(path["paired_named_returns"], 1)
            self.assertEqual(path["paired_unknown_names"], 0)
            rows = path["paired_crash_positions"]
            self.assertEqual([r["paired_rvas"] for r in rows], [[START]*2, [CALLER]*2, [START]*2])
            self.assertEqual(rows[1]["paired_image_roles"], ["caller_0"]*2)
            results.append(path)
        self.assertEqual(results[0], results[1])

    def test_pair_identity_and_terminal_controls(self):
        _, runs = self.paired(self.terminal(), self.terminal(separate=True), "projected_paths_agree")
        proof = runs[0]["reference_unwind"]
        frames = [{}, {}, {"return": "0x0"}]
        self.assertEqual(reader_terminal(proof, frames), "agrees")
        self.assertEqual(reader_terminal(proof, frames+[{}]), "conflict")
        self.assertEqual(reader_terminal(proof, frames[:2]), "unavailable")
        for value, state, status in (("0x100", "conflict", "unwind_conflict"), (None, "unavailable", "unresolved")):
            frames[2]["return"] = value
            terminal = reader_terminal(proof, frames)
            self.assertEqual(terminal, state)
            doc = dict(status="unresolved", paired_crash_reports=runs, paired_reader_terminals=["agrees", terminal])
            self.assertEqual(compare_paths(doc), 1)
            self.assertEqual(doc["status"], status)
        for change in ("image", "kind", "rva", "reader"):
            with self.subTest(change=change):
                pair = json.loads(json.dumps(runs))
                step = pair[1]["reference_unwind"]["unwind_steps"][0]
                if change == "image":
                    pair[1]["crash_input_pins"]["caller_0"] = ZERO
                elif change == "kind":
                    step["unwind_machine_frame"] = {}
                elif change == "rva":
                    step["unwind_caller_rva"] += 1
                else:
                    pair[1]["status"] = "unwind_conflict"
                doc = dict(status="unresolved", paired_crash_reports=pair, paired_reader_terminals=["agrees"]*2)
                self.assertEqual(compare_paths(doc), 1)
                self.assertEqual(doc["status"], "unwind_conflict" if change == "reader" else "projected_paths_differ")
                self.assertEqual(doc["paired_projection"]["paired_matching_positions"], 3 if change == "reader" else 1)

    def test_pair_changed_return_no_rejoin(self):
        right = self.terminal(separate=True)
        struct.pack_into("<Q", right, 0x8000, BASE+START)
        path, children = self.paired(self.terminal(), right, "projected_paths_differ")
        self.assertEqual(path["paired_stop"], "different_position")
        self.assertEqual([len(d["reference_unwind"]["unwind_steps"]) for d in children], [2, 2])
        self.assertEqual(path["paired_matching_positions"], 1)
        self.assertEqual(path["paired_matching_returns"], 0)
        self.assertEqual(len(path["paired_crash_positions"]), 2)

    def test_pair_unreferenced_and_shorter(self):
        a, b = whea_fixture(), whea_fixture(separate=True)
        for caller, n in ((True, 3), (False, 1)):
            path, children = self.paired(a, b, "unresolved", caller=caller)
            self.assertEqual(path["paired_matching_positions"], n)
            self.assertEqual(path["paired_stop"], "missing_reference")
            self.assertEqual([d["status"] for d in children], ["unwind_prefix_agrees"]*2)
        struct.pack_into("<Q", b, 0x8008, 0)
        path, _ = self.paired(self.terminal(), b, "unresolved")
        self.assertEqual(path["paired_stop"], "missing_position")
        self.assertEqual(path["paired_matching_returns"], 1)

    def test_pair_empty_and_missing_text(self):
        a, b = self.terminal(), self.terminal(missing=True)
        path, _ = self.paired(a, b, "projected_paths_agree")
        self.assertEqual(path["paired_unknown_names"], 2)
        self.assertEqual(path["paired_named_returns"], 0)
        for item in (a, b):
            struct.pack_into("<Q", item, 0x8000, 0)
        path, _ = self.paired(a, b, "unresolved")
        self.assertEqual(path["paired_stop"], "no_matching_returns")

    def test_pair_preserves_local_failures(self):
        a, b = self.terminal(), self.terminal(separate=True)
        path, children = self.paired(a, b, "unresolved", wrong_pin=True)
        self.assertEqual(children[1]["reason"], "dump_pin_mismatch")
        self.assertNotIn("crash_reader_exit", children[1])
        self.assertEqual(path["paired_matching_positions"], 0)
        a[0xa100] ^= 1
        path, children = self.paired(a, b, "unresolved")
        self.assertEqual(children[0]["reason"], "projected_code_difference")
        self.assertEqual(children[1]["reason"], "zero_return_slot")
        self.assertEqual(path["paired_stop"], "missing_position")

    def test_pair_rejects_alias_and_invalid_options(self):
        left, right = self.terminal(), self.terminal(separate=True)
        cmd = self.pair_command(left, right)
        before = cmd[:-3]
        for bad in (cmd[:-1]+["bad-pin"], cmd[:-1]+[digest(left).upper()], cmd+cmd[-3:],
                    cmd+["--debugger-log", cmd[-2], cmd[-1]], [w for w in cmd if w != "--unwind-modules"],
                    ["fault" if w == "top" else w for w in cmd]):
            proc = subprocess.run(bad, capture_output=True, timeout=15)
            self.assertEqual((proc.returncode, proc.stdout), (2, b""))
            self.assertNotIn(b"bad-pin", proc.stderr)
        alias = self.dump.with_suffix(".link")
        os.link(cmd[-2], alias)
        with alias.open("ab", buffering=0) as sink:
            for stream in ("stdout", "stderr"):
                opts = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                opts[stream] = sink
                self.assertEqual(subprocess.run(cmd, timeout=15, **opts).returncode, 2)
        self.assertEqual(alias.read_bytes(), right)
        self.check(before, "zero_return_slot")

    def test_whea_driver_returns(self):
        for separate in (False, True):
            with self.subTest(separate=separate):
                b = whea_fixture(separate=separate)
                d = self.check(self.top_command(b))
                w = d["whea_return_comparison"]
                self.assertEqual(w["status"], "compared")
                self.assertFalse(w["driver_execution_verified"] or w["reporting_driver_verified"])
                self.assertEqual(len(w["driver_record_slices"]), 2 if separate else 1)
                pieces = []
                for p in w["driver_record_slices"]:
                    pos = p["window_file_offset"]
                    part = b[pos:pos+p["window_slice_size"]]
                    self.assertEqual(digest(part), p["window_slice_sha256"])
                    pieces.append(part)
                record = b"".join(pieces)
                self.assertEqual(digest(record), w["driver_record_sha256"])
                self.assertEqual(len(w["driver_text_matches"]), 3)
                for hit in w["driver_text_matches"]:
                    pos = hit["record_byte_offset"]
                    text = record[pos:pos+hit["text_bytes"]]
                    self.assertEqual(digest(text), hit["driver_text_sha256"])
                    self.assertEqual(hit["triage_entry_offset"], ENTRY)
                self.assertEqual([r["driver_text_indices"] for r in w["projected_return_rows"]], [[0, 1, 2], [], []])
                self.assertEqual(w["referenced_driver_returns"], 1)
                self.assertEqual(w["range_only_driver_returns"], 0)
                self.assertEqual(w["reader_driver_frame_overlaps"], 1)
                self.assertEqual(d["whea_return_assessment"]["support"], ["/whea_return_comparison/projected_return_rows/0"])
                self.assertEqual(d["whea_return_assessment"]["state"], "same_range_observed")
                self.assertNotIn("reader_divergence", d["reference_unwind"])

    def test_whea_range_without_reference(self):
        d = self.check(self.top_command(whea_fixture(), caller=False))
        w = d["whea_return_comparison"]
        self.assertEqual(w["referenced_driver_returns"], 0)
        self.assertEqual(w["range_only_driver_returns"], 1)
        self.assertEqual(w["projected_return_rows"][0]["driver_text_indices"], [0, 1, 2])
        self.assertFalse(w["projected_return_rows"][0]["caller_image_supplied"])
        self.assertEqual(d["whea_return_assessment"]["support"], [])
        self.assertEqual(d["whea_return_assessment"]["state"], "unresolved")

    def test_whea_no_name(self):
        d = self.check(self.top_command(whea_fixture(missing=True)))
        w = d["whea_return_comparison"]
        self.assertEqual(w["reason"], "no_driver_text")
        self.assertNotIn("projected_return_rows", w)
        self.assertEqual(d["whea_return_assessment"]["state"], "unresolved")
        self.assertFalse(d["whea_return_assessment"]["support"] or d["whea_return_assessment"]["contrary"])

    def test_whea_rejects_changed_evidence(self):
        compare = runpy.run_path(str(HERE/"compare-crash-image.py"))
        b = whea_fixture(separate=True)
        d = self.check(self.top_command(b))
        with self.dump.open("rb") as f:
            cmd = [CONFIG.exe, "--mode", "offline", "--crash-diagnose", "-", "--sha256", digest(b), "--whea-driver"]
            original = subprocess.run(cmd, stdin=f, check=True, capture_output=True, timeout=60)
        driver = json.loads(original.stdout)["whea_driver"]
        proof, location = d["reference_unwind"], d["crash_module_location"]

        def recheck(binary, source):
            return compare["driver_returns"](io.BytesIO(binary), location, source, proof, {ENTRY, 0x6000})

        self.assertEqual(recheck(b, driver), d["whea_return_comparison"])
        for kind, expected in (("gap", "unconfirmed_record_slices"), ("collision", "unconfirmed_record_slices"),
                               ("byte", "error_record_conflict"), ("name", "driver_entry_conflict"),
                               ("section", "driver_section_conflict"), ("negative", "driver_section_conflict"),
                               ("encoding", "driver_text_conflict")):
            with self.subTest(kind=kind):
                altered = bytearray(b)
                source = json.loads(original.stdout)["whea_driver"]
                if kind == "gap":
                    struct.pack_into("<I", altered, 0x903c, 136)
                elif kind == "collision":
                    altered[0xb000+137] = altered[0xb400] ^ 1
                    struct.pack_into("<I", altered, 0x903c, 138)
                elif kind == "byte":
                    altered[0xb400+60] ^= 1
                elif kind == "name":
                    altered[0x70c4] ^= 1
                elif kind == "negative":
                    source["driver_text_matches"][0]["text_bytes"] = -1
                elif kind == "section":
                    source["driver_text_matches"][1]["opaque_section_index"] = 0
                else:
                    source["driver_text_matches"][0]["encoding"] = "utf16le_zero_terminated"
                result = recheck(altered, source)
                self.assertEqual(result["reason"], expected)
                self.assertNotIn("projected_return_rows", result)

    def test_signed_driver_chain(self):
        lo, adjustment, parent = linked_function()
        b = fixture("none")
        struct.pack_into("<Q", b, 0x5000, SECOND+lo)
        struct.pack_into("<Q", b, 0x5008+adjustment, EXTERNAL)
        cmd = self.command(b)
        proc = subprocess.run(cmd, capture_output=True, timeout=120)
        self.assertEqual((proc.returncode, proc.stderr), (1, b""))
        d = json.loads(proc.stdout)
        self.assertEqual(d["status"], "unwind_conflict")
        u = d["reference_unwind"]
        self.assertEqual(u["unwind_stop"], "different_loaded_module")
        first, second = u["unwind_steps"]
        self.assertTrue(first["reader_transition_agrees"])
        self.assertFalse(second["reader_transition_agrees"])
        self.assertEqual(second["unwind_slot_offset"], 8+adjustment)
        self.assertNotIn("whea_return_comparison", d)
        conflict = u["reader_divergence"]
        self.assertEqual(conflict["unwind_step_index"], 1)
        self.assertEqual(conflict["reader_slot_status"], "different_saved_slot")
        self.assertEqual(conflict["reader_slot_offset"], 8)
        self.assertEqual(conflict["reader_slot_sha256"], digest(b[0x5008:0x5010]))
        self.assertTrue(conflict["reader_slot_matches_return"] and conflict["reader_slot_matches_next_ip"])
        self.assertFalse(conflict["reader_next_sp_matches_slot"])
        self.assertIn("/reference_unwind/reader_divergence", d["assessment"]["contrary"])
        self.assertEqual(second["unwind_parents"][0]["unwind_record_offset"], parent)

    def test_cross_and_reenter(self):
        for catalog in (False, True):
            with self.subTest(catalog=catalog):
                d = self.check(self.command(fixture(), catalog))
                receipt, = d["unwind_references"]
                self.assertEqual(receipt["triage_entry_offset"], ENTRY)
                sig = receipt["crash_reference_signature"]
                self.assertEqual(sig["status"], "verified")
                self.assertEqual(sig["reference_sha256"], digest(DRIVER))
                if catalog:
                    self.assertEqual(sig["catalog_sha256"], CATALOG_PIN)
                u = d["reference_unwind"]
                self.assertEqual(u["reader_agreement_prefix"], 3)
                self.assertEqual(u["unwind_stop"], "different_loaded_module")
                self.assertEqual([r["triage_entry_offset"] for r in u["unwind_directories"]], [0x6000, ENTRY])
                for i, row in enumerate(u["unwind_steps"]):
                    self.assertEqual(row["unwind_caller_entry"], (ENTRY, 0x6000, 0x6090)[i])
                    self.assertEqual(row["triage_entry_offset"], (0x6000, ENTRY, 0x6000)[i])
                    self.assertEqual(row["unwind_slot_offset"], 8*i)
                    self.assertTrue(row["reader_transition_agrees"])
                self.assertEqual(len(d["unwind_code_assessment"]["support"]), 3)
                self.assertEqual(len(u["unwind_code_windows"][1]["window_slices"]), 2)

    def test_missing_and_partial_code(self):
        for mode in ("none", "partial"):
            d = self.check(self.command(fixture(mode)))
            code = d["reference_unwind"]["unwind_code_windows"][1]
            self.assertEqual(code["window_covered_bytes"], 0 if mode == "none" else 7)
            self.assertEqual(code["unwind_code_status"], "not_saved" if mode == "none" else "partial")
            self.assertEqual(d["unwind_code_assessment"]["missing"], ["/reference_unwind/unwind_code_windows/1"])

    def test_code_difference_stops_before_next_slot(self):
        for mode, stop in (("different", "projected_code_difference"), ("conflict", "inconsistent_saved_slices")):
            d = self.check(self.command(fixture(mode)), stop)
            self.assertEqual(len(d["reference_unwind"]["unwind_steps"]), 1)
            self.assertEqual(d["unwind_code_assessment"]["contrary"], ["/reference_unwind/unwind_code_windows/1"])
            if mode == "conflict":
                self.assertEqual(len(d["reference_unwind"]["unwind_code_windows"][1]["window_slices"]), 3)

    def test_build_binding(self):
        for offset in (0x70c4, ENTRY+72, ENTRY+128, ENTRY+136):
            b = fixture()
            b[offset] ^= 1
            self.assertNotIn("reference_unwind", self.check(self.command(b), "different_caller_build"))
        b = fixture()
        b[ENTRY+144:ENTRY+288] = b[ENTRY:ENTRY+144]
        struct.pack_into("<Q", b, ENTRY+144+56, SECOND+0x20000000)
        struct.pack_into("<I", b, 0x2034, 4)
        self.check(self.command(b), "ambiguous_caller_build")
        self.check(self.command(fixture(cross=False)), "unvisited_caller_reference")

    def test_invalid_caller_pins(self):
        for catalog, index, reason in ((False, -1, "unverified_reference"), (False, -2, "caller_0_pin_mismatch"),
                                       (True, -1, "caller_0_catalog_pin_mismatch"), (True, -3, "unverified_reference")):
            args = self.command(fixture(), catalog)
            args[index] = ZERO
            self.assertNotIn("crash_reader_exit", self.check(args, reason))

    def test_input_aliases_and_usage(self):
        args = self.command(fixture())
        args[-3] = CONFIG.image
        self.check(args, "aliased_inputs")
        args = self.command(fixture())
        alias = self.dump.with_suffix(".dup")
        os.link(self.dump, alias)
        args[-3] = alias
        self.check(args, "aliased_inputs")
        args = self.command(fixture())
        for bad in (args+["--unwind"], args+args[-4:]*7, args[:-1]+["bad-pin"],
                    [a for a in args if a != "--unwind-modules"]):
            proc = subprocess.run(bad, capture_output=True, timeout=20)
            self.assertEqual((proc.returncode, proc.stdout), (2, b""))
            self.assertNotIn(b"bad-pin", proc.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "image", "driver", "catalog"):
        parser.add_argument("--"+name, type=Path, required=True)
    for name in ("signer", "driver-signer", "catalog-signer"):
        parser.add_argument("--"+name+"-sha256", required=True)
    CONFIG = parser.parse_args()
    KERNEL, DRIVER = CONFIG.image.read_bytes(), CONFIG.driver.read_bytes()
    START, POS = fixed(KERNEL)
    CALLER, RAW = fixed(DRIVER)
    READER_PIN = digest(CONFIG.exe.read_bytes())
    CATALOG_PIN = digest(CONFIG.catalog.read_bytes())
    unittest.main(argv=[sys.argv[0]], verbosity=2)
