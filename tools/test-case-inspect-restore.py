"""Stop real case restores and inspect their original files, indexes and journals in place."""
import argparse
from pathlib import Path
import runpy
import tempfile

from etl_reader_process import WindowsFiles


PLAN = runpy.run_path(str(Path(__file__).with_name("test-case-restore-plan.py")))
sha, tree, copy_input = [PLAN[k] for k in ("sha", "tree", "copy_input")]


def snapshot(folder):
    # Retain directory identities too. A private scratch sibling may come
    # and go during a rebuild, but must never replace a retained directory.
    return tree(folder), {p.relative_to(folder): p.stat().st_ino for p in folder.rglob("*")}


class Trial(PLAN["Trial"]):
    def check_plan(self, archive, args, *, phase=None, issue=None, partial=False, journals=(0, 0)):
        before = snapshot(self.root)
        published = phase == "published"
        result = self.call(archive, "inspect-restore", *args, state="verified" if published else "restore_inspected",
                           issue=issue, partial=partial)
        assert snapshot(self.root) == before
        if not issue:
            assert result["case_restore_phase"] == phase
            assert result["case_restore_written_bytes"] == 0
            assert result["case_restore_completed_files"] == result["case_restore_reused_files"]
            assert (result["case_restore_complete_journals"], result["case_restore_total_journals"]) == journals
            assert ("case_pack_verified_policy_sha256" in result) == published
            if phase != "payload":
                assert result["case_restore_completed_files"] == result["case_restore_total_files"]
                assert result["case_restore_reused_bytes"] == result["case_restore_total_bytes"]
        return result

    def indexes(self):
        archive, record = self.acl / "old.kncasepack", self.acl / "old.kncaseplan"
        target = self.root / "legacy"
        originals = {"first.kncase": self.case, **{f"count-{i:04d}.knledger": self.summary for i in range(130)}}
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            group = self.snapshot(Path(tmp), "cases", originals)
            packed = self.call(archive, "pack", *group, state="packed")
        flags = ["--archive-sha256", packed["case_pack_sha256"], "--to", target, "--acl-only", "--plan", record]
        plan = self.call(archive, "plan-restore", *flags, state="restore_planned")
        args = [*flags, "--plan-sha256", plan["case_restore_plan_sha256"]]
        do = ["restore", *args]
        stage, = self.root.glob(".kncase-recovery-*")
        initial = self.check_plan(archive, args, phase="payload")
        assert initial["case_restore_reused_bytes"] == initial["case_restore_completed_files"] == 0
        assert initial["case_restore_total_files"] == len(originals)
        self.check_plan(archive, [*args[:-1], PLAN["BAD"]], issue="checkpoint_digest_mismatch")
        self.check_plan(archive, [*args, "--retention"], issue="case_plan_mismatch")
        with WindowsFiles().hold(record):
            self.check_plan(archive, args, issue="case_io_unavailable")
        self.call(archive, *do, stop="case")
        part, = stage.rglob("*.kncasepart")
        data = part.read_bytes()
        assert data == self.case[:131071]
        obs = self.check_plan(archive, args, phase="payload")
        sealed = list((stage / "cases").glob("*.knledger"))
        assert obs["case_restore_reused_bytes"] == len(data) + sum(p.stat().st_size for p in sealed)
        assert obs["case_restore_completed_files"] == len(sealed)
        part.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        self.check_plan(archive, args, issue="case_prefix_changed")
        part.write_bytes(self.case + b"!")
        self.check_plan(archive, args, issue="case_prefix_too_long")
        part.write_bytes(self.case)
        full_part = self.check_plan(archive, args, phase="payload")
        assert full_part["case_restore_completed_files"] == len(sealed) and part.exists()
        assert full_part["case_restore_reused_bytes"] - obs["case_restore_reused_bytes"] == len(self.case) - len(data)

        self.call(archive, *do, stop="chunk")
        incomplete = self.check_plan(archive, args, phase="inventory")
        assert incomplete["case_restore_reused_bytes"] == sum(map(len, originals.values()))
        self.call(archive, *do, stop="before")
        self.check_plan(archive, args, phase="staged")
        index = stage / "inventory"
        first, last = sorted(index.glob("*.knchunk"))
        original = tree(index)
        first.unlink()

        # The first piece is missing. A conflicting later file must stop
        # even the mutating retry before it fills this hole.
        for item in (last, index / "manifest.knindex"):
            saved = item.read_bytes()
            item.write_bytes(saved[:-1] + bytes([saved[-1] ^ 1]))
            changed = snapshot(self.root)
            self.check_plan(archive, args, issue="case_index_changed")
            self.call(archive, *do, issue="case_index_changed")
            assert changed == snapshot(self.root) and not first.exists()
            item.write_bytes(saved)
        prefix = index / (sha(last.name.encode()) + ".kncasepart")
        saved = last.read_bytes()
        last.rename(prefix)
        prefix.write_bytes(bytes([saved[0] ^ 1]))
        changed = snapshot(self.root)
        self.check_plan(archive, args, issue="case_prefix_changed")
        self.call(archive, *do, issue="case_prefix_changed")
        assert snapshot(self.root) == changed
        prefix.write_bytes(saved[:17])
        self.check_plan(archive, args, phase="inventory")
        self.call(archive, *do, stop="before")
        assert {p: pair[0] for p, pair in tree(index).items()} == {p: pair[0] for p, pair in original.items()}
        self.check_plan(archive, args, phase="staged")
        target.mkdir()
        self.check_plan(archive, args, issue="ambiguous_case_restore")
        target.rmdir()
        self.call(archive, *do, stop="after")
        installed = self.check_plan(archive, args, phase="published")
        assert installed["case_restore_total_files"] == len(originals) and not stage.exists()
        assert sorted(p.read_bytes() for p in (target / "cases").iterdir()) == sorted(originals.values())
        self.inspect(target, installed)
        print("[inspect.index] 131 originals, unsealed full part, later chunk and manifest conflicts, "
              "index prefix and publication on both sides of rename", flush=True)

        return archive

    def journals(self, legacy):
        other, archive, plan = [self.efs / suffix for suffix in ("two.kncasepack", "both.kncasepack", "job.kncaseplan")]
        target = self.root / "selected"
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            base = Path(tmp)
            group = self.snapshot(base, "cases", {"first.kncase": self.case})
            flags = ["pack", *group]
            inputs = []
            for i, name in enumerate(("clean", "observed-budget")):
                recipe, blob = copy_input(self.images, name, base / str(i), bare=not i)
                inputs.append((recipe, blob))
                flags.extend(("--recipe", base / str(i), sha(recipe)))
            self.call(other, *flags, state="packed", partial=True)
        assert not base.exists() and inputs[0][1] == inputs[1][1]
        packed = self.call(archive, "combine", "--input", legacy, sha(legacy.read_bytes()),
                           "--input", other, sha(other.read_bytes()), state="packed", partial=True)
        legacy.unlink()
        other.unlink()
        flags = ["--archive-sha256", packed["case_pack_sha256"], "--to", target, "--plan", plan,
                 "--max-routine-bytes", 0, "--input-number", 2]
        created = self.call(archive, "plan-restore", *flags, state="restore_planned", partial=True)
        args = [*flags, "--plan-sha256", created["case_restore_plan_sha256"]]
        do = ["restore", *args]

        def inspect(phase, count):
            row = self.check_plan(archive, args, phase=phase, partial=True, journals=(count, 2))
            assert row["case_selected_input_number"] == 2
            assert row["case_retention"] == created["case_retention"]
            assert row["case_retention_verified"] is (phase == "published")
            assert row["case_restore_total_files"] == 4
            return row

        stage, = self.root.glob(".kncase-recovery-*")
        self.check_plan(archive, [*args[:-3], 1, *args[-2:]], issue="case_plan_mismatch")
        self.call(archive, *do, stop="blob")
        row = inspect("payload", 0)
        assert row["case_restore_reused_bytes"] == len(self.case) + len(inputs[0][0]) + 257
        assert row["case_restore_completed_files"] == 2
        self.call(archive, *do, stop="journal")
        inspect("journals", 1)
        head, = stage.glob("collections/1/indexes/heads/*.knjindex")
        original = head.read_bytes()
        head.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        self.check_plan(archive, args, issue="case_journal_changed")
        head.write_bytes(original)
        self.call(archive, *do, stop="before")
        inspect("staged", 2)
        closed = tree(stage)
        self.call(archive, *do, stop="after")
        result = inspect("published", 2)
        assert tree(target) == closed and not stage.exists()
        assert result["case_restore_reused_bytes"] == len(self.case) + sum(len(r) for r, _ in inputs) + len(blob)
        retained, = (target / "image-references").glob("*.knblob")
        assert retained.read_bytes() == blob
        retained.write_bytes(blob[:-1] + bytes([blob[-1] ^ 1]))
        self.check_plan(archive, args, issue="case_image_file_changed")
        retained.write_bytes(blob)
        assert inspect("published", 2) == result
        print("[inspect.journals] source-free input 2, partial closure, 257 bytes, two ledgers, "
              "one reference, retained limits and lost reply", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("--exe", "--previous-cli", "--producer", "--fixtures", "--images"):
        parser.add_argument(arg, required=True, type=Path)
    options = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    with tempfile.TemporaryDirectory(prefix="case-inspect-", dir=options.fixtures) as temp:
        test = Trial(options, Path(temp).resolve())
        legacy = test.indexes()
        test.journals(legacy)
