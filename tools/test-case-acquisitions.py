"""Verify retained acquisition attempts against private Windows fixtures and a previous reader."""
import argparse
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile


TOOLS = Path(__file__).resolve().parent
PLAN = runpy.run_path(str(TOOLS / "test-case-restore-plan.py"))
GROUP = runpy.run_path(str(TOOLS / "test-case-archive-combine.py"))
sha, encode, query, native, process, tree = [PLAN[k] for k in ("sha", "encode", "query", "native", "process", "tree")]

STOP = r"""
import os, runpy, sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]).parent))
app = runpy.run_path(sys.argv[1])
reader = app["Reader"]
original = reader.query
def query(self, *args, **kwargs):
    row = original(self, *args, **kwargs)
    if args[0] == "journal-image-source" and row["closed"] and row["indexed"]:
        os._exit(85)
    return row
reader.query = query
sys.exit(app["main"](sys.argv[2:]))
"""


def pin(path):
    return sha(path.read_bytes())


def acquisition(previous, folder, name):
    path = folder / (name + ".json")
    data = path.read_bytes()
    report = json.loads(data)
    args = ["--acquisition", path, sha(data)]
    files = [data]
    case = []
    if name in ("normal", "second"):
        managed, = folder.glob("image-captures/*.kncapture")
        case = [managed if name == "normal" else folder / name]
        claim = managed if name == "normal" else case[0] / "recipe.knverify"
        args.extend((case[0], pin(claim)))
        body = json.loads(claim.read_bytes())["payload"]
        recipe = body["recipe"]["payload"]
        assert report["recipe_sha256"] == sha(encode(recipe))
        assert report["operation_id"] == recipe["read_set"]["operation_id"]
        assert report["result"] == recipe["recorded_result"]
        blob = folder / "image-references" / (report["reference_sha256"] + ".knblob")
        assert report["reference_sha256"] == pin(blob)
        files.extend([claim.read_bytes(), blob.read_bytes()])
    expected = native(previous, "replay-image-source", path, sha(data), *case)
    assert json.loads(expected)["source_initialization"] == report["source_initialization"]
    return args, files, expected


def check_restored(previous, root, rows, originals, start):
    for number, (_, objects, expected) in enumerate(originals, start):
        identifier = str(number)
        row = rows[number - 1]
        raw = objects[0]
        report = json.loads(raw)
        assert row["case_image_collection_id"] == identifier
        assert row["case_acquisition_sha256"] == sha(raw) and row["case_acquisition_bytes"] == len(raw)
        assert row["case_acquisition_replay_sha256"] == sha(expected)
        assert row["case_acquisition_initialization"] == report["source_initialization"]["status"]
        assert row["case_acquisition_open_status"] == report["open_status"]
        assert row["case_acquisition_status"] == report["status"]
        path = root / f"image-captures/source-{number}-{sha(raw)}.knsource"
        assert path.read_bytes() == raw and native(previous, "replay-image-source", path, sha(raw)) == expected
        journal = query(previous, "journal", root / "collections" / identifier, "/index")
        assert journal["closed"] and journal["committed_source_report_path"] == path.relative_to(root).as_posix()
        ledger = json.loads((root / f"image-captures/session-{number}.knsourceledger").read_bytes())
        assert ledger["report_sha256"] == sha(raw) and ledger["archived_attempts"] == "1"
        assert ledger["capture_status"] == report["status"] and ledger["source_status"] == row["case_acquisition_initialization"]
        assert int(ledger["logical_referenced_bytes"]) == sum(map(len, objects))
        claim = row["case_acquisition_claim"]
        if len(objects) == 1:
            assert claim is None and ledger["archived_claims"] == "0" and not journal["committed_direct_capture_paths"]
        else:
            assert ledger["archived_claims"] == "1"
            case = root / f"image-captures/case-{number}-{sha(raw)}.kncapture"
            assert case.read_bytes() == objects[1] and claim["case_image_file_sha256"] == sha(objects[1])
            assert (root / f"image-references/{sha(objects[2])}.knblob").read_bytes() == objects[2]
            assert sha(native(previous, "replay-image", case)) == claim["case_image_replay_sha256"]


class Trial(PLAN["LEGACY"]["Run"]):
    call = PLAN["Trial"].call

    def capture(self, folder):
        source = folder / "owned"
        subprocess.run([sys._base_executable, "-B", TOOLS / "test-image-source-receipts.py", "--exe", self.exe,
                        "--root", source], check=True, timeout=420, env=dict(os.environ, TEMP=str(folder), TMP=str(folder)))
        good, second, denied, late = [acquisition(self.previous, source, n)
                                      for n in ("normal", "second", "denied", "missing-reference")]
        first, other, failed = good[0], second[0], denied[0]
        archive = self.efs / "reports.kncasepack"
        before = tree(source)
        for params, issue in ((first[:-2], "case_acquisition_claim_count"),
                              ((*failed, *other[-2:]), "case_acquisition_claim_count"),
                              ((*first[:3], *other[-2:]), "case_acquisition_binding_changed"),
                              ((*first[:-1], "0" * 64), "case_image_pin_mismatch"),
                              ((*failed[:-1], "0" * 64), "case_image_pin_mismatch"),
                              (failed * 65, "case_image_count")):
            self.call(archive, "pack", *params, issue=issue)
            assert not archive.exists() and not archive.with_suffix(".kncasepart").exists()
        legacy, direct = self.acl / "legacy.kncasepack", self.efs / "direct.kncasepack"
        snap = self.snapshot(folder, "cases", {"first.kncase": self.case, "counts.knledger": self.summary})
        self.call(legacy, "pack", *snap, state="packed")
        self.call(direct, "pack", "--recipe", *other[-2:], state="packed")
        originals = [good, denied, late, second, denied, good]
        params = [arg for selection, _, _ in originals for arg in selection]
        # Cut the physical acquisition report itself, before its companion.
        injection = PLAN["IMAGES"]["STOP"]
        process(sys.executable, "-B", "-c", injection, PLAN["TOOL"], first[2], "--debugger", self.exe,
                "--debugger-sha256", self.pin, "--archive", archive, "pack", *params, code=71)
        prefix = archive.with_suffix(".kncasepart").read_bytes()
        assert prefix.endswith(good[1][0][:len(good[1][0]) // 2]) and not archive.exists()
        self.call(archive, "pack", "--resume", *failed, *params, issue="case_prefix_changed")
        assert archive.with_suffix(".kncasepart").read_bytes() == prefix
        packed = self.call(archive, "pack", "--resume", *params, state="packed")
        assert packed["case_pack_reused_bytes"] == len(prefix) and tree(source) == before
        assert packed["schema"] == "kn.case_inventory_transfer.v4"
        assert packed["case_acquisition_count"] == 6 and packed["case_acquisition_claims"] == 3
        assert packed["case_acquisition_distinct"] == 4
        assert packed["case_acquisition_outcomes"] == dict(recorded=3, failed=3, interrupted=0)
        assert packed["case_acquisition_distinct_outcomes"] == dict(recorded=2, failed=2, interrupted=0)
        assert not any(x in encode(packed) for x in (b"source_id", b"requested_pid", b"operation_id", b"handle_actions"))
        data = archive.read_bytes()
        size, = struct.unpack_from("<I", data, 8)
        objects = [item for _, blobs, _ in originals for item in blobs]
        assert data.startswith(b"KNCASEP4") and data[12 + size:] == b"".join(dict.fromkeys(objects))
        print("[acquisition.pack] physical prefix, 6 selections, 4 distinct reports and unrelated claims checked", flush=True)
        return [legacy, direct, archive], [[self.case, self.summary], second[1][1:], objects], originals

    def recover(self, archives, groups, originals):
        joint = self.efs / "group.kncasepack"
        result = self.call(joint, "combine", *GROUP["inputs"](*archives), state="packed")
        assert result["case_pack_inputs"][2]["case_acquisition_count"] == len(originals)
        assert result["case_acquisition_claims"] == 3 and result["case_acquisition_distinct"] == 4
        GROUP["check_bytes"](joint.read_bytes(), [p.read_bytes() for p in archives], groups, result)
        for path in archives:
            path.unlink()
        target = self.root / "selected"
        plan = self.efs / "selected.kncaseplan"
        common = ["--archive-sha256", pin(joint), "--to", target]
        select = ["--input-number", 3]
        base = [*common, "--plan", plan]
        progress = self.call(joint, "plan-restore", *base, *select, state="restore_planned")
        do = ["restore", *base, "--plan-sha256", pin(plan)]
        assert progress["case_restore_plan_sha256"] == pin(plan)
        paused = self.call(joint, *do, *select, "--copy-bytes", 193, state="restore_paused")
        stage, = self.root.glob(".kncase-recovery-*")
        part, = stage.glob("image-captures/*.kncasepart")
        assert paused["case_restore_written_bytes"] == 193 and part.read_bytes() == originals[0][1][0][:193]
        partial = tree(stage)
        self.call(joint, *do, "--input-number", 2, issue="case_plan_mismatch")
        assert tree(stage) == partial and not target.exists()
        process(sys.executable, "-B", "-c", STOP, PLAN["TOOL"], "--debugger", self.exe,
                "--debugger-sha256", self.pin, "--archive", joint, *do, *select, code=85)
        ledger, = stage.glob("image-captures/*.knsourceledger")
        closed = tree(stage / "collections/1")
        assert not target.exists() and ledger.name == "session-1.knsourceledger"
        assert not list(plan.parent.glob(".kncase-recovery-*"))
        # Damage to a completed ledger must block the retry before the
        # native writer commits any later acquisition.
        saved = ledger.read_bytes()
        ledger.write_bytes(saved[:-1])
        damaged = tree(stage)
        self.call(joint, *do, *select, issue="case_journal_changed")
        assert tree(stage) == damaged and not target.exists()
        ledger.write_bytes(saved)
        restored = self.call(joint, *do, *select, state="restored")
        assert tree(target / "collections/1") == closed
        assert restored["case_restore_written_bytes"] == 0
        assert restored["case_restore_reused_bytes"] == sum(map(len, groups[-1])) - 2 * len(groups[1][1])
        assert self.call(joint, *do, *select, state="verified")["case_pack_images"] == restored["case_pack_images"]
        check_restored(self.previous, target, restored["case_pack_images"], originals, 1)
        verify = ("verify", *common, *select)
        self.call(joint, *verify, state="verified")
        for item in (next(target.glob("image-captures/*.knsource")), next(target.glob("image-captures/*.kncapture")),
                     target / "image-captures/session-2.knsourceledger", next(target.glob("image-references/*.knblob"))):
            raw = item.read_bytes()
            item.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
            changed = tree(target)
            self.call(joint, *verify, issue="case_image_file_changed")
            assert tree(target) == changed
            item.write_bytes(raw)
        self.call(joint, *verify, state="verified")
        print("[acquisition.retry] source-free plan, 193-byte prefix, exit 85, existing ledger reuse and damage checks",
              flush=True)
        whole = self.root / "all"
        request = ("--archive-sha256", pin(joint), "--to", whole)
        self.call(joint, "restore", *request, "--acl-only", issue="encryption_required")
        row = self.call(joint, "restore", *request, state="restored")
        assert row["case_pack_images"] == result["case_pack_images"]
        assert len(list(whole.glob("image-references/*.knblob"))) == 1
        assert next(whole.glob("cases/*.kncase")).read_bytes() == self.case
        check_restored(self.previous, whole, row["case_pack_images"], originals, 2)
        self.call(joint, "verify", *request, state="verified")
        print("[acquisition.group] v1, v2, v4, one reference, two readers and all selected ledgers checked", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("--exe", "--previous-cli", "--producer", "--fixtures"):
        parser.add_argument(arg, required=True, type=Path)
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="case-acquire-", dir=options.fixtures) as base:
        run = Trial(options, Path(base).resolve())
        with tempfile.TemporaryDirectory(dir=base) as raw:
            inputs = run.capture(Path(raw).resolve())
        assert not Path(raw).exists()
        run.recover(*inputs)
