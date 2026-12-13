"""Interrupt a planned Windows case restore on real output and verify from independent source bytes."""
import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

from etl_reader_process import WindowsFiles


TOOL = Path(__file__).resolve().with_name("archive-case-inventory.py")
LEGACY = runpy.run_path(str(TOOL.with_name("test-case-inventory-pack.py")))
IMAGES = runpy.run_path(str(TOOL.with_name("test-case-image-archive.py")))
sha, encode, process, query, native, copy_input, tree = [
    IMAGES[key] for key in ("sha", "encode", "process", "query", "native", "copy_input", "tree")]
BAD = "0" * 64


# Stop only after observing an actual write, native commit or rename.
STOP = r"""
import os, runpy, sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]).parent))
import case_inventory_restore as recovery
cli, mode = sys.argv[1:3]
m = runpy.run_path(cli)
if mode in ("case", "blob"):
    writer = recovery.PrefixWriter
    original = writer.append
    def append(self, data):
        if (mode == "case" and len(data) > 131071) or (mode == "blob" and data.startswith(b"MZ")):
            original(self, data[:131071 if mode == "case" else 257])
            self.stream.flush()
            os.fsync(self.stream.fileno())
            os._exit(83)
        original(self, data)
    writer.append = append
elif mode == "chunk":
    seal = recovery.seal_archive
    def halt(out, path, digest):
        seal(out, path, digest)
        if path.suffix == ".knchunk":
            os._exit(83)
    recovery.seal_archive = halt
elif mode == "journal":
    reader = m["Reader"]
    original = reader.query
    def query(self, *args, **kwargs):
        reply = original(self, *args, **kwargs)
        if args[0] == "journal-image" and reply["closed"]:
            os._exit(83)
        return reply
    reader.query = query
elif mode in ("before", "after"):
    original = recovery.publish
    def halt(*args):
        if mode == "after":
            original(*args)
        os._exit(83)
    recovery.publish = halt
sys.exit(m["main"](sys.argv[3:]))
"""


class Trial(LEGACY["Run"]):
    def __init__(self, args, folder):
        super().__init__(args, folder)
        self.images = args.images

    def call(self, archive, *args, state=None, issue=None, stop=None, partial=False):
        command = [sys.executable, "-B"]
        command.extend(["-c", STOP, TOOL, stop] if stop else [TOOL])
        code = 83 if stop else int(partial or bool(issue))
        raw = process(*command, "--debugger", self.exe, "--debugger-sha256", self.pin, "--archive", archive,
                      *args, code=code)
        if stop:
            assert not raw
            return
        reply = json.loads(raw)
        assert not any(reply[key] for key in ("execution_observed", "collector_authenticated",
                                               "deletion_authorized", "power_loss_durability_established"))
        assert not any(value in raw for value in (b"private ACL", b".kncaseplan", b"kncapture", b"first.kncase",
                                                   b"read_set", b"recorded_result", b"root_identity"))
        assert "private-evidence-bundle" in {item["rule"] for item in IMAGES["AUDIT"]["inspect"]("copy.txt", raw)}
        if issue:
            assert reply["status"] == "unavailable" and (issue == "*" or issue == reply["issue"]), reply
            assert not any(key.startswith("case_") for key in reply)
            return
        assert reply["status"] == ("partial_inventory" if partial else "ok") and reply["case_pack_state"] == state
        assert reply["case_pack_sha256"] == sha(archive.read_bytes())
        if state in ("restore_planned", "restore_paused"):
            assert not any(k.startswith("case_pack_verified_") for k in reply)
        return reply

    def legacy(self):
        archive, record = self.acl / "rows.kncasepack", self.acl / "rows.kncaseplan"
        target = self.root / "installed legacy"
        data = {"first.kncase": self.case, **{f"count-{i:04d}.knledger": self.summary for i in range(130)}}
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            group = self.snapshot(Path(tmp), "a", data)
            packed = self.call(archive, "pack", *group, state="packed")
        assert not Path(tmp).exists()
        pin = packed["case_pack_sha256"]
        flags = ("--archive-sha256", pin, "--acl-only", "--to", target, "--plan", record)
        planned = self.call(archive, "plan-restore", *flags, state="restore_planned")
        saved = planned["case_restore_plan_sha256"]
        assert sha(record.read_bytes()) == saved and planned["schema"] == "kn.case_inventory_transfer.v1"
        total = sum(map(len, data.values()))
        assert total == planned["case_restore_total_bytes"] == packed["case_pack_named_bytes"]
        stage, = self.root.glob(".kncase-recovery-*")
        do = ("restore", *flags, "--plan-sha256", saved)
        self.call(archive, "plan-restore", *flags, issue="case_plan_exists")
        self.call(archive, *do, stop="case")
        part, = stage.rglob("*.kncasepart")
        assert part.read_bytes() == self.case[:131071] and not target.exists()
        before = tree(stage)
        self.call(archive, *do[:-1], BAD, issue="checkpoint_digest_mismatch")
        self.call(archive, *do[:5], self.root / "other", *do[6:], issue="case_plan_mismatch")
        backup = record.read_bytes()
        parsed = json.loads(backup)
        parsed["case_restore_target_sha256"] = BAD
        record.write_bytes(encode(parsed))
        self.call(archive, *do, issue="checkpoint_digest_mismatch")
        self.call(archive, *do[:-1], sha(record.read_bytes()), issue="case_plan_mismatch")
        record.write_bytes(backup)
        alias = self.acl / "copy.kncaseplan"
        alias.write_bytes(backup)
        self.call(archive, *do[:7], alias, *do[8:], issue="*")
        with WindowsFiles().hold(record):
            self.call(archive, *do, issue="case_io_unavailable")
        assert tree(stage) == before and not target.exists()

        prefix = part.read_bytes()
        part.write_bytes(prefix[:-1] + bytes([prefix[-1] ^ 1]))
        unchanged = tree(stage)
        self.call(archive, *do, issue="case_prefix_changed")
        assert tree(stage) == unchanged
        part.write_bytes(prefix)
        extra = stage / "unrelated"
        extra.write_bytes(b"leave me")
        self.call(archive, *do, issue="unexpected_case_entry")
        assert extra.read_bytes() == b"leave me"
        extra.unlink()
        with Path(str(part) + ":note").open("wb") as out:
            out.write(b"check")
        self.call(archive, *do, issue="*")
        os.remove(str(part) + ":note")
        existing = sum(p.stat().st_size for p in part.parent.iterdir())
        paused = self.call(archive, *do, "--copy-bytes", 19, state="restore_paused")
        assert paused["case_restore_reused_bytes"] == existing and paused["case_restore_written_bytes"] == 19
        assert part.read_bytes() == self.case[:len(prefix) + 19]
        self.call(archive, *do, stop="chunk")
        chunk, = (stage / "inventory").glob("*.knchunk")
        assert not (stage / "inventory/manifest.knindex").exists()
        original = chunk.read_bytes()
        chunk.write_bytes(original + b"!")
        self.call(archive, *do, issue="case_index_changed")
        assert chunk.read_bytes() == original + b"!"
        chunk.write_bytes(original)
        identity = chunk.stat().st_ino
        self.call(archive, *do, stop="before")
        assert chunk.stat().st_ino == identity and not target.exists()
        target.mkdir()
        self.call(archive, *do, issue="ambiguous_case_restore")
        target.rmdir()
        kept = tree(stage)
        self.call(archive, *do, stop="after")
        assert target.is_dir() and not stage.exists() and tree(target) == kept
        result = self.call(archive, *do, state="verified")
        assert result["case_restore_reused_bytes"] == total and result["case_restore_written_bytes"] == 0
        assert result["case_restore_completed_files"] == result["case_restore_reused_files"] == len(data)
        assert len(list((target / "inventory").glob("*.knchunk"))) == 2
        assert sorted(p.read_bytes() for p in (target / "cases").iterdir()) == sorted(data.values())
        assert tree(target) == kept and record.read_bytes() == backup
        self.inspect(target, result)
        print("[plan.v1] 131 names, prefix and chunk exits, both sides of rename, prior reader, "
              "mismatched plans, competing name, extra file and alternate stream refused", flush=True)

    def mixed(self):
        archive, record = self.efs / "mixed.kncasepack", self.efs / "mixed.kncaseplan"
        target = self.root / "installed mixed"
        inputs = []
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            folder = Path(tmp)
            # No collection ledger. Even a successful copy must retain this gap.
            group = self.snapshot(folder, "cases", {"first.kncase": self.case})
            args = ["pack", *group]
            for index, (name, bare) in enumerate((("observed-modified", False), ("clean", True),
                                                  ("observed-budget", False))):
                source = folder / str(index)
                recipe, blob = copy_input(self.images, name, source, bare=bare)
                inputs.append((recipe, blob, native(self.previous, "replay-image", source)))
                args.extend(["--recipe", source, sha(recipe)])
            packed = self.call(archive, *args, state="packed", partial=True)
        assert not folder.exists() and len({sha(x[1]) for x in inputs}) == 1
        target_args = ("--archive-sha256", packed["case_pack_sha256"], "--to", target)
        flags = (*target_args, "--plan", record)
        self.call(archive, "plan-restore", *flags, "--acl-only", issue="encryption_required")
        self.call(archive, "plan-restore", *target_args, "--plan", self.acl / record.name,
                  issue="case_plan_requires_encryption")
        plan = self.call(archive, "plan-restore", *flags, state="restore_planned", partial=True)
        saved = plan["case_restore_plan_sha256"]
        total = len(self.case) + sum(len(x[0]) for x in inputs) + len(blob)
        assert plan["schema"] == "kn.case_inventory_transfer.v2" and plan["case_restore_total_bytes"] == total
        assert total + 2 * len(blob) == packed["case_pack_named_bytes"]
        stage, = self.root.glob(".kncase-recovery-*")
        do = ("restore", *flags, "--plan-sha256", saved)
        self.call(archive, *do, stop="blob")
        part, = stage.rglob("*.kncasepart")
        assert part.parent.name == "image-references" and part.read_bytes() == blob[:257]
        first, = (stage / "image-captures").glob("*.kncapture")
        assert first.read_bytes() == inputs[0][0]
        first.write_bytes(first.read_bytes() + b"x")
        changed = tree(stage)
        self.call(archive, *do, issue="case_copy_changed")
        assert tree(stage) == changed
        first.write_bytes(inputs[0][0])
        first_id = first.stat().st_ino
        paused = self.call(archive, *do, "--copy-bytes", 1, state="restore_paused", partial=True)
        assert paused["case_restore_written_bytes"] == 1 and part.read_bytes() == blob[:258]
        assert paused["case_restore_reused_bytes"] == len(self.case) + len(inputs[0][0]) + 257
        self.call(archive, *do, stop="journal")
        assert not target.exists() and not part.exists()
        head, = stage.glob("collections/1/indexes/heads/*.knjindex")
        head_bytes = head.read_bytes()
        head.write_bytes(bytes([head_bytes[0] ^ 1]) + head_bytes[1:])
        self.call(archive, *do, issue="case_journal_changed")
        head.write_bytes(head_bytes)
        retained = tree(stage / "collections/1")
        # If the first native journal is repeated the second one will never appear.
        self.call(archive, *do, stop="journal")
        assert (stage / "collections/2").is_dir() and tree(stage / "collections/1") == retained
        result = self.call(archive, *do, state="restored", partial=True)
        assert result["case_restore_reused_bytes"] == total and result["case_restore_written_bytes"] == 0
        assert result["case_restore_reused_files"] == result["case_restore_completed_files"] == 5
        assert result["case_merged_closure"] == packed["case_merged_closure"]
        assert not stage.exists() and tree(target / "collections/1") == retained
        assert (target / first.relative_to(stage)).stat().st_ino == first_id
        IMAGES["Archive"].restored(self, target, inputs, result)
        completed = self.call(archive, "verify", *target_args, state="verified", partial=True)
        assert completed == {k: v for k, v in dict(result, case_pack_state="verified").items()
                             if not k.startswith("case_restore_")}
        assert self.call(archive, *do, state="verified", partial=True) == dict(result, case_pack_state="verified")
        assert sha(record.read_bytes()) == saved and query(self.exe, "privacy", target, "/audit")["efs_required"]
        print("[plan.v2] EFS, source-free mixed partial archive, three captures and one reference, "
              "257-byte cut, two native commit exits and independent replay", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("--exe", "--previous-cli", "--producer", "--fixtures", "--images"):
        parser.add_argument(arg, required=True, type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    with tempfile.TemporaryDirectory(prefix="case-plan-", dir=args.fixtures) as temp:
        trial = Trial(args, Path(temp).resolve())
        trial.legacy()
        trial.mixed()
