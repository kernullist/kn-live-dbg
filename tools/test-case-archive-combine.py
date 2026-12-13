"""Exercise ordered compaction and selective restore of stopped synthetic case archives."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile


CLI = Path(__file__).resolve().with_name("archive-case-inventory.py")
PLAN = runpy.run_path(str(CLI.with_name("test-case-restore-plan.py")))
LEGACY, IMAGES = PLAN["LEGACY"], PLAN["IMAGES"]
sha, encode, process, query, native, copy_input, tree = [
    IMAGES[k] for k in ("sha", "encode", "process", "query", "native", "copy_input", "tree")]


def inputs(*files):
    return [v for path in files for v in ("--input", path, sha(path.read_bytes()))]


def frame(data):
    return struct.pack("<I", len(data)) + data


def check_bytes(output, sources, groups, report):
    # Independently derive the entire physical body from the original files.
    # Each generated fixture contains every distinct payload exactly once.
    size, = struct.unpack_from("<I", output, 8)
    assert output.startswith(b"KNCASEP3")
    header = json.loads(output[12:12 + size])
    assert header["schema"] == "kn.case_inventory_pack.v3"
    rows = report["case_pack_inputs"]
    assert len(sources) == len(rows) == len(header["case_pack_inputs"]) == len(groups)
    seen, owners, body = set(), Counter(), bytearray()
    for data in groups:
        owners.update(set(data))
    for raw, data, receipt, row in zip(sources, groups, header["case_pack_inputs"], rows):
        assert receipt["case_input_sha256"] == sha(raw) and receipt["case_input_file_bytes"] == len(raw)
        assert all(row[k] == v for k, v in receipt.items())
        for blob in set(data):
            # A BOM-prefixed envelope also contains the plain envelope.
            # Match the raw digest field that precedes each case or ledger.
            field = bytes.fromhex(sha(blob))
            prefix = field if field + blob in raw else b""
            assert raw.count(prefix + blob) == 1
            if blob in seen:
                raw = raw.replace(prefix + blob, prefix)
        body.extend(raw)
        seen.update(data)
        exclusive = {blob for blob in data if owners[blob] == 1}
        assert (len(exclusive), sum(map(len, exclusive))) == (row["case_input_exclusive_objects"],
                                                            row["case_input_exclusive_bytes"])
        assert row["case_input_objects"] == len(set(data)) and row["case_input_object_bytes"] == sum(map(len, set(data)))
        assert row["case_input_members"] == len(data) and row["case_input_named_bytes"] == sum(map(len, data))
    assert output[12 + size:] == body
    assert report["case_pack_input_file_bytes"] == sum(map(len, sources))
    assert report["case_pack_members"] == sum(map(len, groups)) and report["case_pack_objects"] == len(seen)
    assert report["case_pack_shared_bytes"] == sum(len(blob) for blob in seen if owners[blob] > 1)
    named = sum(len(blob) for data in groups for blob in data)
    unique = sum(map(len, seen))
    distinct = sum(sum(map(len, set(data))) for data in groups)
    assert report["case_pack_named_bytes"] == named and report["case_pack_object_bytes"] == unique
    assert report["case_pack_within_input_duplicate_bytes"] == named - distinct
    assert report["case_pack_cross_input_duplicate_bytes"] == distinct - unique
    print("[combine.bytes] input bytes, compact bytes, named, unique, within, across",
          sum(map(len, sources)), len(output), named, unique, named - distinct, distinct - unique, flush=True)
    return header, body


class Trial(PLAN["Trial"]):
    def interrupted(self, archive, params, inject, mode, code):
        raw = process(sys.executable, "-B", "-c", inject, CLI, mode, "--debugger", self.exe,
                      "--debugger-sha256", self.pin, "--archive", archive, "combine", *params, code=code)
        assert not raw

    def divided(self):
        a, b, c, joint = [self.acl / (key + ".kncasepack") for key in ("cases", "summary", "conflict", "combined")]
        other = LEGACY["ledger"]("case-a")
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            for path, files in ((a, {"a.kncase": self.case, "dup.kncase": self.case}),
                                (b, {"b.knledger": self.summary}), (c, {"c.knledger": other})):
                snap = self.snapshot(Path(tmp), path.stem, files)
                self.call(path, "pack", *snap, state="packed", partial=path != c)
        pair, pending = inputs(a, b), joint.with_suffix(".kncasepart")
        self.call(joint, "combine", *inputs(a), issue="case_input_count")
        self.call(joint, "combine", *inputs(a, b, a, b, c), issue="case_input_count")
        self.call(joint, "combine", *inputs(a, a), issue="case_input_repeated")
        self.call(a, "combine", *pair, "--resume", issue="case_input_repeated")
        self.call(joint, "combine", *pair[:-1], "0" * 64, issue="case_archive_pin_mismatch")
        assert not pending.exists() and not joint.exists()
        self.interrupted(joint, pair, IMAGES["STOP"], sha(self.case), 71)
        prefix = pending.read_bytes()
        assert prefix.endswith(self.case[:len(self.case) // 2]) and not joint.exists()
        self.call(joint, "combine", *inputs(b, a), "--resume", issue="case_prefix_changed")
        self.call(joint, "combine", *inputs(a, c), "--resume", issue="case_prefix_changed")
        assert pending.read_bytes() == prefix
        self.interrupted(joint, [*pair, "--resume"], LEGACY["INJECT"], "seal", 82)
        assert not pending.exists() and joint.read_bytes().startswith(prefix)
        sealed = tree(self.acl)
        packed = self.call(joint, "combine", *pair, "--resume", state="packed", partial=True)
        assert tree(self.acl) == sealed and packed["case_pack_reused_bytes"] == joint.stat().st_size
        assert packed["schema"] == "kn.case_inventory_transfer.v3"
        assert [r["case_input_status"] for r in packed["case_pack_inputs"]] == ["partial_inventory"] * 2
        assert all(not r["case_input_closure"]["publication_closure_known"] for r in packed["case_pack_inputs"])
        assert packed["case_merged_closure"]["publication_closure_known"]
        original = joint.read_bytes()
        header, body = check_bytes(original, [a.read_bytes(), b.read_bytes()], [[self.case] * 2, [self.summary]], packed)
        conflict = self.acl / "ambiguous.kncasepack"
        result = self.call(conflict, "combine", *inputs(a, b, c), state="packed", partial=True)
        assert result["case_merged_closure"]["conflicting_collections"] == "1"
        target = self.root / "ambiguous"
        result = self.call(conflict, "restore", "--archive-sha256", sha(conflict.read_bytes()), "--to", target,
                           "--acl-only", state="restored", partial=True)
        self.inspect(target, result, partial=True)

        out = self.root / "whole"
        self.call(a, "restore", "--archive-sha256", sha(a.read_bytes()), "--to", out, "--input-number", 1,
                  issue="case_input_number")
        for index in (0, 3):
            self.call(joint, "restore", "--archive-sha256", sha(original), "--to", out, "--input-number", index,
                      issue="case_input_number")
        nested = self.acl / "nested.kncasepack"
        self.call(nested, "combine", *inputs(a, joint), issue="invalid_case_archive")
        assert not nested.exists()
        # Even an unselected input must match its original physical hash.
        for key, value in (("case_input_sha256", "0" * 64), ("case_input_file_bytes", True),
                           ("case_input_efs", True), ("case_input_file_bytes", b.stat().st_size + 1)):
            changed = json.loads(encode(header))
            changed["case_pack_inputs"][1][key] = value
            corrupt = b"KNCASEP3" + frame(encode(changed)) + body
            joint.write_bytes(corrupt)
            self.call(joint, "restore", "--archive-sha256", sha(corrupt), "--to", out, "--input-number", 1, issue="*")
        for data in (original + b"!", original[:-1], original.replace(self.summary, b"x" * len(self.summary))):
            joint.write_bytes(data)
            self.call(joint, "restore", "--archive-sha256", sha(data), "--to", out, "--input-number", 1, issue="*")
        assert not out.exists() and not list(self.root.glob(".kncase-recovery-*"))
        joint.write_bytes(original)
        for path in (a, b, c):
            path.unlink()
        params = ("--to", out, "--archive-sha256", sha(original))
        full = self.call(joint, "restore", *params, "--acl-only", state="restored", partial=True)
        self.inspect(out, full)
        self.call(joint, "verify", *params, state="verified", partial=True)
        self.call(joint, "verify", *params, "--input-number", 1, issue="*")
        assert Counter(p.read_bytes() for p in (out / "cases").iterdir()) == Counter([self.case] * 2 + [self.summary])
        print("[combine.closure] cut, reorder, changed input, lost reply, split and conflicting ledgers passed", flush=True)

    def mixed_group(self):
        a, b, c, d, archive = [folder / (key + ".kncasepack") for folder, key in (
            (self.acl, "legacy"), (self.efs, "combined-input"), (self.acl, "bare"),
            (self.acl, "copy"), (self.efs, "all"))]
        images = []
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            directory = Path(tmp)
            snap = self.snapshot(directory, "source", {"first.kncase": self.case, "s.knledger": self.summary})
            for path in (a, d):
                self.call(path, "pack", *snap, state="packed")
            assert a.read_bytes() == d.read_bytes() and not a.samefile(d)
            second = self.snapshot(directory, "bom", {"first.kncase": LEGACY["BOM"] + self.case, "s.knledger": self.summary})
            for bare, path in ((False, b), (True, c)):
                folder = directory / path.stem
                data, blob = copy_input(self.images, "observed-modified", folder, bare=bare)
                selection = ("--recipe", folder, sha(data))
                params = selection if bare else (*snap, *second, *selection, *selection)
                self.call(path, "pack", *params, state="packed")
                images.extend([(data, blob, native(self.exe, "replay-image", folder))] * (1 if bare else 2))
        sources = (a, b, c, d)
        params = inputs(*sources)
        acl_output = self.acl / "downgrade.kncasepack"
        self.call(acl_output, "combine", *params, issue="encryption_required")
        assert not acl_output.exists() and not acl_output.with_suffix(".kncasepart").exists()
        before = [tree(path) for path in (self.acl, self.efs)]
        packed = self.call(archive, "combine", *params, state="packed")
        assert tree(self.acl) == before[0] and tree(self.efs) == dict(before[1], **{archive.name: tree(self.efs)[archive.name]})
        group = [self.case, self.summary]
        groups = [group, [*group, LEGACY["BOM"] + self.case, self.summary, *images[0][:2], *images[1][:2]],
                  images[2][:2], group]
        package = archive.read_bytes()
        check_bytes(package, [p.read_bytes() for p in sources], groups, packed)
        assert [r["case_input_source_offset"] for r in packed["case_pack_inputs"]] == [0, 1, 3, 3]
        assert [r["case_input_image_offset"] for r in packed["case_pack_inputs"]] == [0, 0, 2, 3]
        assert [r["case_input_efs"] for r in packed["case_pack_inputs"]] == [False, True, False, False]
        assert len(packed["case_pack_sources"]) == 4 and packed["case_pack_sources"][0] == packed["case_pack_sources"][3]
        assert packed["case_merged_closure"]["duplicate_case_files"] == "3"
        for path in sources:
            path.unlink()

        target, plan = self.root / "selected", self.efs / "selected.kncaseplan"
        common = ("--archive-sha256", sha(package))
        flags = (*common, "--to", target, "--plan", plan)
        select = ("--input-number", 2)
        planned = self.call(archive, "plan-restore", *flags, *select, state="restore_planned")
        assert planned["case_selected_input_number"] == json.loads(plan.read_bytes())["case_selected_input_number"] == 2
        pin = planned["case_restore_plan_sha256"]
        restore = ("restore", *flags, "--plan-sha256", pin)
        cut = self.call(archive, *restore, *select, "--copy-bytes", 513, state="restore_paused")
        assert cut["case_restore_written_bytes"] == 513 and cut["case_selected_input_sha256"] == params[5]
        stage, = self.root.glob(".kncase-recovery-*")
        partial = tree(stage)
        self.call(archive, *restore, issue="case_plan_mismatch")
        self.call(archive, *restore, "--input-number", 1, issue="case_plan_mismatch")
        assert tree(stage) == partial and not target.exists()
        finished = self.call(archive, *restore, *select, state="restored")
        assert finished["case_restore_reused_bytes"] == 513 and finished["case_selected_input_number"] == 2
        assert finished["case_restore_total_bytes"] == sum(map(len, groups[1])) - len(images[0][1])
        assert self.call(archive, *restore, *select, state="verified")["case_selected_input_sha256"] == params[5]
        verified = self.call(archive, "verify", *common, "--to", target, *select, state="verified")
        IMAGES["Archive"].restored(self, target, images[:2], verified)
        second_case, = (target / "cases").glob("s2-*.kncase")
        assert second_case.read_bytes() == LEGACY["BOM"] + self.case
        direct = self.root / "only image"
        selected = self.call(archive, "restore", *common, "--to", direct, "--input-number", 3, state="restored")
        assert selected["case_merged_closure"] is None and not (direct / "cases").exists()
        IMAGES["Archive"].restored(self, direct, images[2:], selected)
        output = self.root / "all images"
        self.call(archive, "restore", *common, "--to", output, "--acl-only", issue="encryption_required")
        whole = self.call(archive, "restore", *common, "--to", output, state="restored")
        assert whole["case_pack_inputs"] == packed["case_pack_inputs"]
        assert whole["case_pack_images"] == packed["case_pack_images"]
        IMAGES["Archive"].restored(self, output, images, whole)
        for reader in (self.exe, self.previous):
            row = query(reader, "evidence", output / "cases", "/inventory", output / "inventory", "/closure")
            assert row["assessment"] == packed["case_merged_closure"]
        last_case, = (output / "cases").glob("s4-*.kncase")
        assert last_case.read_bytes() == self.case
        assert not list(self.root.glob(".kncase-recovery-*")) and archive.read_bytes() == package
        print("[combine.mixed] 4 inputs, repeated snapshots, 3 captures, EFS, plan selection and previous reader passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("--exe", "--previous-cli", "--fixtures", "--producer", "--images"):
        parser.add_argument(arg, required=True, type=Path)
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="case-combine-", dir=args.fixtures) as temp:
        trial = Trial(args, Path(temp).resolve())
        trial.divided()
        trial.mixed_group()
