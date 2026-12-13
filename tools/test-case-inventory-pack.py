"""Exercise private case archive recovery with synthetic stopped inventories and a previous reader."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

from case_inventory_pack import fit

TOOL = Path(__file__).resolve().with_name("archive-case-inventory.py")
AUDIT = runpy.run_path(str(TOOL.with_name("validate-public-content.py")))
BAD = "0" * 64
BOM = b"\xef\xbb\xbf"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def ledger(owner, **counts):
    row = dict(schema="kmon.evidence_session.v1", scope="attempted_hunt_bundle_publications", closed=True,
               collection_id=owner, admitted="0", written="0", failed="0", dropped="0", bytes="0")
    row.update(counts)
    return encode(row)


def process(*args, codes=(0,), **kwargs):
    result = subprocess.run(list(map(str, args)), timeout=360, stderr=subprocess.PIPE, **kwargs)
    assert result.returncode in codes, (result.returncode, result.stdout and result.stdout[-300:], result.stderr[-300:])
    return result.stdout


def native(exe, *args, codes=(0,)):
    return json.loads(process(exe, "--offline", "!kmon", *args, "/json", codes=codes, stdout=subprocess.PIPE))


# Stop only our child after an observed write or rename. Do not sleep to infer progress.
INJECT = r"""
import os, sys, runpy
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]).parent))
m = runpy.run_path(sys.argv[1])
g = m["main"].__globals__
mode = sys.argv[2]
if mode == "block":
    original = g["PrefixWriter"].append
    def stop(self, data):
        if len(data) >= 1 << 20:
            original(self, data[:131071])
            self.stream.flush()
            os.fsync(self.stream.fileno())
            os._exit(81)
        original(self, data)
    g["PrefixWriter"].append = stop
elif mode in ("late", "seal", "drift"):
    original = g["seal_archive"]
    def seal(stream, target, *args, **kwargs):
        if mode == "late":
            target.write_bytes(b"keep")
        if mode == "drift":
            test_member = Path(sys.argv[sys.argv.index("--snapshot") + 1]) / "a.knledger"
            test_member.write_bytes(b"changed")
        original(stream, target, *args, **kwargs)
        os._exit(82)
    g["seal_archive"] = seal
else:
    original = g["publish"]
    def install(files, stage, target, identity):
        if mode == "swap":
            stage.rename(stage.with_suffix(".saved"))
            stage.mkdir()
        elif mode == "collision":
            target.mkdir()
            (target / "other").write_bytes(b"keep")
        original(files, stage, target, identity)
        os._exit(83)
    g["publish"] = install
sys.exit(m["main"](sys.argv[3:]))
"""


class Run:
    def __init__(self, args, root):
        self.exe, self.previous = args.exe.resolve(), args.previous_cli.resolve()
        self.pin = digest(self.exe.read_bytes())
        self.root = root
        self.acl = root / "private ACL"
        self.efs = root / "private EFS"
        native(self.exe, "init-store", self.acl, "/acl-only")
        native(self.exe, "init-store", self.efs)
        seed = root / "base.kncase"
        process(args.producer, "--publish", seed, stdout=subprocess.PIPE)
        original = json.loads(seed.read_bytes())
        original["payload"]["collection_id"] = "case-a"
        original["payload_sha256"] = digest(encode(original["payload"]))
        self.case = encode(original)
        self.summary = ledger("case-a", admitted="3", written="1", failed="2", dropped="1", bytes=str(len(self.case)))

    def invoke(self, file, *params, state=None, partial=False, issue=None, inject=None, stop=None, pin=None):
        command = [sys.executable, "-B"]
        command.extend(["-c", INJECT, TOOL, inject] if inject else [TOOL])
        command.extend(["--debugger", self.exe, "--debugger-sha256", pin or self.pin, "--archive", file, *params])
        code = stop or int(issue is not None or partial)
        raw = process(*command, codes=(code,), stdout=subprocess.PIPE)
        if stop:
            assert not raw
            return
        assert "private-evidence-bundle" in {r["rule"] for r in AUDIT["inspect"]("copy.txt", raw)}
        assert all(value not in raw for value in (b"case-a", b"first.kncase", b".knledger", b".kncasepack",
                                                  str(self.root).replace("\\", "\\\\").encode()))
        doc = json.loads(raw)
        assert doc["schema"] == "kn.case_inventory_transfer.v1"
        assert all(doc[key] is False for key in ("deletion_authorized", "collector_authenticated",
                                                "power_loss_durability_established", "execution_observed"))
        if issue:
            assert doc["status"] == "unavailable" and (issue == "*" or issue == doc["issue"]), doc
            assert not any(key.startswith(("case_", "archive_")) for key in doc)
        else:
            assert doc["status"] == ("partial_inventory" if partial else "ok") and doc["case_pack_state"] == state, doc
            assert doc["case_pack_sha256"] == digest(file.read_bytes())
        return doc

    def snapshot(self, folder, name, rows, invalid=False):
        source, index = folder / name, folder / (name + " index")
        source.mkdir()
        for key, data in rows.items():
            (source / key).write_bytes(data)
        built = native(self.exe, "inventory", source, index)
        assert built["entries"] == str(len(rows)) and int(built["invalid_files"]) == int(invalid)
        pin = built["snapshot_digest"]
        assert pin == digest((index / "manifest.knindex").read_bytes())
        return "--snapshot", source, index, pin

    def inspect(self, folder, expected, partial=False):
        for exe in (self.exe, self.previous):
            report = native(exe, "evidence", folder / "cases", "/inventory", folder / "inventory",
                            "/closure", codes=(int(partial),))
            assert report["assessment"] == expected["case_merged_closure"]
            assert report["snapshot_sha256"] == expected["case_pack_verified_snapshot_sha256"]
            assert int(report["read_bytes"]) == expected["case_pack_named_bytes"]
            assert int(report["inspected_files"]) == expected["case_pack_members"]
        audit = native(self.exe, "privacy", folder, "/audit")
        assert audit["audit_complete"] and audit["policy_sha256"] == expected["case_pack_verified_policy_sha256"]

    def roundtrip(self):
        file = self.efs / "complete.kncasepack"
        pending = file.with_suffix(".kncasepart")
        first = {"first.kncase": self.case, "dup.kncase": self.case, "published.knledger": self.summary}
        second = {"first.kncase": BOM + self.case, "\uac80\uc0ac.knledger": self.summary}
        with tempfile.TemporaryDirectory(dir=self.root) as temp:
            a = self.snapshot(Path(temp), "a", first)
            b = self.snapshot(Path(temp), "b", second)
            command = ("pack", *a, *b)
            retry = (*command, "--resume")
            replay = native(self.exe, "replay", a[1] / "first.kncase")
            assert replay["status"] == "replayed_declared_scope" and not replay["gaps"]
            (a[1] / "later.knledger").write_bytes(ledger("later"))
            self.invoke(file, "pack", *a, *a, issue="case_snapshot_repeated")
            self.invoke(file, "pack", *a[:-1], BAD, issue="snapshot_unavailable")
            self.invoke(file, *command, pin=BAD, issue="debugger_pin_mismatch")
            assert not (file.exists() or pending.exists())
            self.invoke(file, *command, inject="block", stop=81)
            prefix = pending.read_bytes()
            assert not file.exists() and len(prefix) > 131071 and prefix.endswith(self.case[:131071])
            self.invoke(file, *command, issue="case_archive_conflict")
            self.invoke(file, "pack", *b, *a, "--resume", issue="case_prefix_changed")
            assert pending.read_bytes() == prefix
            self.invoke(file, *retry, inject="late", issue="*")
            assert file.read_bytes() == b"keep"
            file.unlink()
            full = pending.read_bytes()
            assert full.startswith(prefix)
            for corrupted, issue in ((prefix[:-1] + bytes([prefix[-1] ^ 1]), "case_prefix_changed"),
                                     (full + b"!", "extra_case_archive_bytes")):
                pending.write_bytes(corrupted)
                self.invoke(file, *retry, issue=issue)
                assert pending.read_bytes() == corrupted
            # Cut through the four-byte header length, then lose the publication reply.
            pending.write_bytes(full[:10])
            self.invoke(file, *retry, inject="seal", stop=82)
            assert not pending.exists() and file.read_bytes() == full
            packed = self.invoke(file, *retry, state="packed")
            assert packed["case_pack_reused_bytes"] == len(full)
            assert "private-evidence-bundle" in {r["rule"] for r in AUDIT["inspect"]("renamed.bin", full[:8])}
            assert packed["case_pack_members"] == 5 and packed["case_pack_objects"] == 3
            assert packed["case_pack_object_bytes"] == 2 * len(self.case) + len(self.summary) + len(BOM)
            assert packed["case_pack_object_bytes"] < len(full) < packed["case_pack_named_bytes"]
            assert full.count(self.summary) == 1 and full.count(self.case) == 2
            assert [r["case_source_snapshot_sha256"] for r in packed["case_pack_sources"]] == [a[3], b[3]]
            for group in (a, b):
                for original in group[2].iterdir():
                    assert original.read_bytes() in full
            before = packed["case_merged_closure"]
            assert before["duplicate_case_files"] == "2" and before["duplicate_ledger_files"] == "1"
            totals = before["unambiguous_ledger_totals"]
            assert [totals[k] for k in ("admitted", "written", "failed", "dropped")] == ["3", "1", "2", "1"]
            assert totals["observed_canonical_bytes"] == str(len(self.case))
        assert not Path(temp).exists()
        output = self.root / "recovered EFS"
        params = ("--archive-sha256", digest(full), "--to", output)
        self.invoke(file, "restore", *params, "--acl-only", issue="encryption_required")
        self.invoke(file, "restore", "--archive-sha256", BAD, "--to", output, issue="case_archive_pin_mismatch")
        for data in (full[:-1], full + b"!", full.replace(self.summary, b"x" * len(self.summary))):
            file.write_bytes(data)
            self.invoke(file, "restore", "--archive-sha256", digest(data), "--to", output, issue="*")
        file.write_bytes(full)
        assert not output.exists()
        self.invoke(file, "restore", *params, inject="swap", issue="stage_identity_changed")
        assert not output.exists()
        other = self.root / "occupied"
        self.invoke(file, "restore", "--archive-sha256", digest(full), "--to", other, inject="collision", issue="*")
        assert (other / "other").read_bytes() == b"keep"
        self.invoke(file, "restore", *params, inject="installed", stop=83)
        self.invoke(file, "restore", *params, issue="destination_exists")
        restored = self.invoke(file, "verify", *params, state="verified")
        self.inspect(output, restored)
        assert restored["case_merged_closure"] == before
        assert restored["case_pack_verified_snapshot_sha256"] not in (a[3], b[3])
        files = list((output / "cases").iterdir())
        assert Counter(f.read_bytes() for f in files) == Counter([*first.values(), *second.values()])
        assert all(f.stat().st_nlink == 1 for f in files)
        case = next(f for f in files if f.read_bytes() == self.case)
        assert native(self.previous, "replay", case) == replay
        for exe in (self.exe, self.previous):
            # The ordinary query counts the second ledger for a collection
            # as invalid even when global closure recognizes an exact copy.
            page = native(exe, "evidence", output / "cases", "/inventory", output / "inventory",
                          "/limit", "1", codes=(1,))
            assert page["status"] == "partial_inventory" and page["inventory_complete"]
            assert page["snapshot_digest"] == restored["case_pack_verified_snapshot_sha256"]
            assert (page["snapshot_entries"], page["imported_files"], page["duplicate_files"],
                    page["invalid_files"], page["unavailable_written_bundles"]) == (5, 3, 2, 1, 0)
        chunk = next((output / "inventory").glob("*.knchunk"))
        original = chunk.read_bytes()
        chunk.write_bytes(BOM + original)
        self.invoke(file, "verify", *params, issue="generated_index_changed")
        chunk.write_bytes(original)
        extra = output / "cases" / "extra.txt"
        extra.write_bytes(b"extra")
        self.invoke(file, "verify", *params, issue="*")
        extra.unlink()
        case.write_bytes(b"x" + self.case[1:])
        self.invoke(file, "verify", *params, issue="*")
        assert file.read_bytes() == full and case.read_bytes().startswith(b"x")
        print("[case.roundtrip] EFS members=5 objects=3 same-case-BOM raw bytes, independent closure and replay",
              len(prefix), len(full), flush=True)

    def partial(self):
        output = self.root / "restored ACL"
        with tempfile.TemporaryDirectory(dir=self.root) as temp:
            a = self.snapshot(Path(temp), "a", {"first.kncase": self.case})
            b = self.snapshot(Path(temp), "b", {"session.knledger": self.summary})
            c = self.snapshot(Path(temp), "c", {"session.knledger": ledger("case-a")})
            d = self.snapshot(Path(temp), "d", {"session.knledger": self.summary})
            self.invoke(self.acl / "five.kncasepack", "pack", *a, *b, *c, *d, *a, issue="case_source_count")
            split = self.acl / "split.kncasepack"
            result = self.invoke(split, "pack", *a, *b, state="packed", partial=True)
            assert result["case_merged_closure"]["publication_closure_known"]
            assert not any(r["case_source_closure"]["publication_closure_known"] for r in result["case_pack_sources"])
            file = self.acl / "conflict.kncasepack"
            packed = self.invoke(file, "pack", *a, *b, *c, *d, state="packed", partial=True)
            assert packed["case_merged_closure"]["conflicting_collections"] == "1"
            assert packed["case_pack_members"] == 4 and packed["case_pack_objects"] == 3
        for name, inventory, report, partial in (("split", split, result, False), ("conflict", file, packed, True)):
            root = output.with_name(name)
            params = ("--archive-sha256", report["case_pack_sha256"], "--to", root)
            restored = self.invoke(inventory, "restore", *params, "--acl-only", state="restored", partial=True)
            assert restored["case_pack_sources"] == report["case_pack_sources"]
            self.inspect(root, restored, partial)
            self.invoke(inventory, "verify", *params, state="verified", partial=True)
        print("[case.partial] separate source gaps retained after merge, conflicting ledgers, 4 snapshots", flush=True)

    def refusal(self):
        file = self.acl / "refuse.kncasepack"
        with tempfile.TemporaryDirectory(dir=self.root) as temp:
            bad = self.snapshot(Path(temp), "invalid", {"bad.knledger": b"{"}, invalid=True)
            self.invoke(file, "pack", *bad, issue="incomplete_snapshot")
            a = self.snapshot(Path(temp), "valid", {"a.knledger": ledger("one")})
            source = a[1] / "a.knledger"
            source.write_bytes(ledger("two"))
            self.invoke(file, "pack", *a, issue="incomplete_snapshot")
            source.unlink()
            self.invoke(file, "pack", *a, issue="incomplete_snapshot")
            source.write_bytes(ledger("one"))
            chunk = next(a[2].glob("*.knchunk"))
            data = chunk.read_bytes()
            chunk.write_bytes(data[:-1])
            self.invoke(file, "pack", *a, issue="snapshot_unavailable")
            chunk.write_bytes(data)
            with (Path(temp) / "diagnostic").open("wb") as stream:
                process(sys.executable, "-B", TOOL, "--debugger", self.exe, "--debugger-sha256", self.pin,
                        "--archive", file, "pack", *a, stdout=stream, codes=(2,))
            assert not file.with_suffix(".kncasepart").exists()
            stream = Path(str(source) + ":second")
            stream.write_bytes(b"second")
            self.invoke(file, "pack", *a, issue="*")
            assert stream.read_bytes() == b"second"
            stream.unlink()
            pending = file.with_suffix(".kncasepart")
            if pending.exists():
                pending.unlink()
            self.invoke(file, "pack", *a, inject="drift", issue="incomplete_snapshot")
            assert not file.exists() and pending.exists() and source.read_bytes() == b"changed"
            source.write_bytes(ledger("one"))
            size = pending.stat().st_size
            pending.write_bytes(pending.read_bytes()[:size // 2])
            report = self.invoke(file, "pack", *a, "--resume", state="packed")
            assert report["case_pack_reused_bytes"] == size // 2 and file.stat().st_size == size
            pending.write_bytes(b"competing")
            self.invoke(file, "pack", *a, "--resume", issue="case_archive_conflict")
            assert pending.read_bytes() == b"competing"
            pending.unlink()
            file = self.acl / "policy.kncasepack"
            protected = self.root / "protected"
            native(self.exe, "init-store", protected)
            (protected / "a.knledger").write_bytes(ledger("one"))
            index = self.root / "protected index"
            built = native(self.exe, "inventory", protected, index)
            pair = ("--snapshot", protected, index, built["snapshot_digest"])
            self.invoke(file, "pack", *pair, issue="encryption_required")
            self.invoke(self.efs / file.name, "pack", *pair, state="packed")
            assert not file.exists() and not file.with_suffix(".kncasepart").exists()
        print("[case.refuse] invalid, changed, missing, chunk, output redirection, ADS and EFS", flush=True)

    def scale(self):
        count = 4101
        wide = str(2**64 - 1)
        values = [ledger("wide-" + str(i), admitted=wide, failed=wide, dropped=wide) for i in range(2)]
        rows = {f"entry-{i:05}.knledger": values[int(i == count - 1)] for i in range(count)}
        file = self.acl / "scale.kncasepack"
        with tempfile.TemporaryDirectory(dir=self.root) as temp:
            group = self.snapshot(Path(temp), "scale", rows)
            packed = self.invoke(file, "pack", *group, state="packed")
            assert packed["case_pack_objects"] == 2 and packed["case_pack_members"] == count
            assert file.read_bytes().count(values[0]) == 1
        output = self.root / "scale"
        restored = self.invoke(file, "restore", "--archive-sha256", packed["case_pack_sha256"], "--to", output,
                               "--acl-only", state="restored")
        self.inspect(output, restored)
        assessment = restored["case_merged_closure"]
        assert assessment["duplicate_ledger_files"] == str(count - 2)
        totals = assessment["unambiguous_ledger_totals"]
        assert all(totals[key] == str(2 * int(wide)) for key in ("admitted", "failed", "dropped"))
        maximum = max(n for n in range(65537) if n + 4 + (n + 127) // 128 <= 65536)
        fit(maximum)
        try:
            fit(maximum + 1)
        except ValueError:
            pass
        else:
            raise AssertionError("oversized private audit")
        print("[case.scale] members=4101 objects=2 chunks=33 dropped=" + totals["dropped"], flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("--exe", "--previous-cli", "--producer", "--fixtures"):
        parser.add_argument(flag, type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    with tempfile.TemporaryDirectory(prefix="case-pack-", dir=args.fixtures) as temp:
        test = Run(args, Path(temp).resolve())
        test.roundtrip()
        test.partial()
        test.refusal()
        test.scale()
