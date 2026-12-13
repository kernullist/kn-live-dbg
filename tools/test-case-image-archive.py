"""Round-trip owned direct recipes and mixed case packages through the installed offline reader."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

from image_claim_oracle import check_original_claim, check_report, unpack_recipe


CLI = Path(__file__).resolve().with_name("archive-case-inventory.py")
AUDIT = runpy.run_path(str(CLI.with_name("validate-public-content.py")))
BAD = "0" * 64


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def tree(folder):
    return {file.relative_to(folder).as_posix(): (sha(file.read_bytes()), file.stat().st_mtime_ns)
            for file in folder.rglob("*") if file.is_file()}


def process(*args, code=0):
    result = subprocess.run(list(map(str, args)), timeout=420, capture_output=True)
    assert result.returncode == code, (result.returncode, result.stdout[:240], result.stderr[-220:])
    return result.stdout


def native(exe, *params, code=0):
    return process(exe, "--offline", "!kmon", *params, "/json", code=code)


def query(exe, *params, code=0):
    return json.loads(native(exe, *params, code=code))


def copy_input(images, name, dest, *, bare=False):
    source = images / name
    raw = (source / "recipe.knverify").read_bytes()
    recipe = unpack_recipe(json.loads(raw))
    if bare:
        raw = encode(recipe)
    ref = recipe["payload"]["reference_sha256"] + ".knblob"
    blob = (source / ref).read_bytes()
    assert sha(blob) + ".knblob" == ref
    dest.mkdir(exist_ok=True)
    (dest / "recipe.knverify").write_bytes(raw)
    (dest / ref).write_bytes(blob)
    return raw, blob


# Stop only after observing the selected reference block or an actual
# committed journal. The packer and native writer perform the real I/O.
STOP = r"""
import hashlib, os, runpy, sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]).parent))
m = runpy.run_path(sys.argv[1])
target = sys.argv[2]
if target == "commit":
    query = m["Reader"].query
    def halt(self, *args, **kw):
        response = query(self, *args, **kw)
        if args[0] == "journal-image" and response["closed"]:
            os._exit(72)
        return response
    m["Reader"].query = halt
else:
    append = m["PrefixWriter"].append
    def halt(self, data):
        if hashlib.sha256(data).hexdigest() == target:
            append(self, data[:len(data)//2])
            self.stream.flush()
            os.fsync(self.stream.fileno())
            os._exit(71)
        append(self, data)
    m["PrefixWriter"].append = halt
sys.exit(m["main"](sys.argv[3:]))
"""


class Archive:
    def __init__(self, args, base):
        self.exe, self.previous = args.exe.resolve(), args.previous_cli.resolve()
        self.producer = args.producer.resolve()
        self.images, self.base = args.images.resolve(), base
        self.pin = sha(self.exe.read_bytes())
        self.efs, self.acl = base / "private archive", base / "private ACL"
        query(self.exe, "init-store", self.efs)
        query(self.exe, "init-store", self.acl, "/acl-only")

    def invoke(self, path, *params, state=None, partial=False, issue=None, stop=None):
        args = [sys.executable, "-B"]
        args.extend(["-c", STOP, CLI, stop] if stop else [CLI])
        code = (72 if stop == "commit" else 71) if stop else int(partial or bool(issue))
        data = process(*args, "--debugger", self.exe, "--debugger-sha256", self.pin, "--archive", path,
                       *params, code=code)
        if stop:
            assert not data
            return
        result = json.loads(data)
        assert not any(result[k] for k in ("execution_observed", "collector_authenticated",
                                            "power_loss_durability_established", "deletion_authorized"))
        assert not any(k in data for k in (b".knverify", b".knblob", b".kncapture", b"original_reference",
                                           b"read_set", b"recorded_result", b"private archive"))
        assert "private-evidence-bundle" in {r["rule"] for r in AUDIT["inspect"]("copied.txt", data)}
        if issue:
            assert result["status"] == "unavailable" and (issue == "*" or issue == result["issue"]), result
            assert not any(key.startswith("case_") for key in result)
            return
        assert result["schema"] == "kn.case_inventory_transfer.v2" and result["case_pack_state"] == state
        assert result["status"] == ("partial_inventory" if partial else "ok")
        assert result["case_pack_sha256"] == sha(path.read_bytes())
        return result

    def restored(self, root, inputs, report):
        inventory = query(self.exe, "store", root, "/artifacts")
        n = len(inputs)
        assert inventory["status"] == "verified" and int(inventory["closed_collections"]) == n
        assert inventory["artifacts_sha256"] == report["case_pack_image_artifacts_sha256"]
        assert inventory["catalog_sha256"] == report["case_pack_image_catalog_sha256"]
        assert inventory["missing_image_inputs"] == inventory["unattributed_files"] == "0"
        paths = {item["artifact"]["path"]: item for item in inventory["artifacts"]}
        assert len(paths) == n * 2 + 1 and inventory["member_references"] == str(3 * n)
        ref = next(iter({sha(blob) for _, blob, _ in inputs}))
        assert sorted(paths[f"image-references/{ref}.knblob"]["collections"]) == sorted(map(str, range(1, n + 1)))
        assert (root / "image-references" / (ref + ".knblob")).read_bytes() == inputs[0][1]
        for i, (data, blob, replay) in enumerate(inputs, 1):
            path = f"image-captures/capture-{i}-{sha(data)}.kncapture"
            assert (root / path).read_bytes() == data and paths[path]["collections"] == [str(i)]
            ledger = json.loads((root / f"image-captures/session-{i}.kncaptureledger").read_bytes())
            assert ledger["capture_sha256"] == sha(data) and ledger["reference_sha256"] == sha(blob)
            assert ledger["logical_referenced_bytes"] == str(len(data) + len(blob))
            assert not ledger["original_live_attempts_known"] and not ledger["semantic_replay_established"]
            row = report["case_pack_images"][i - 1]
            assert row["case_image_collection_id"] == str(i) and row["case_image_file_sha256"] == sha(data)
            assert row["case_image_reference_sha256"] == sha(blob) and row["case_image_replay_sha256"] == sha(replay)
            actual = native(self.previous, "replay-image", root / path)
            assert actual == replay
            document = json.loads(data)
            check_original_claim(document, json.loads(actual))
            check_report(unpack_recipe(document), blob, json.loads(actual))
            assert row["case_image_claim_status"] == json.loads(actual)["original_claim_replay"]["status"]
            head = query(self.previous, "journal", root / "collections" / str(i))
            assert head["closed"] and head["committed_direct_capture_paths"] == [path]
            assert head["committed_segments"] == "2" and not head["replay_established"]
            assert len(list((root / "collections" / str(i)).rglob("*.knjindex"))) == 3

    def combined(self):
        file = self.efs / "mixed.kncasepack"
        pending = file.with_suffix(".kncasepart")
        inputs = []
        with tempfile.TemporaryDirectory(dir=self.base) as temp:
            directory = Path(temp)
            cases, index = directory / "cases", directory / "inventory"
            cases.mkdir()
            process(self.producer, "--publish", cases / "orphan.kncase")
            snapshot = query(self.exe, "inventory", cases, index)["snapshot_digest"]
            original = query(self.exe, "evidence", cases, "/inventory", index, "/closure", code=1)
            selections = ["pack", "--snapshot", cases, index, snapshot]
            variants = [("clean", False), ("modified", True), ("observed-modified", False),
                        ("observed-modified", True), ("mapping-modified", False), ("mapping-modified", True),
                        ("sparse", False), ("observed-budget", False), ("clean", False)]
            for i, (name, bare) in enumerate(variants):
                source = directory / f"original {i}"
                data, blob = copy_input(self.images, name, source, bare=bare)
                replay = native(self.exe, "replay-image", source)
                inputs.append((data, blob, replay))
                selections.extend(["--recipe", source, sha(data)])
            assert len({sha(blob) for _, blob, _ in inputs}) == 1
            before = tree(directory)
            self.invoke(file, *selections, stop=sha(inputs[0][1]))
            prefix = pending.read_bytes()
            assert prefix.startswith(b"KNCASEP2") and prefix.endswith(inputs[0][1][:len(inputs[0][1]) // 2])
            assert not file.exists()
            at = selections.index("--recipe")
            swapped = list(selections)
            swapped[at:at + 6] = selections[at + 3:at + 6] + selections[at:at + 3]
            assert swapped[:at] == selections[:at] and swapped[at + 6:] == selections[at + 6:]
            self.invoke(file, *swapped, "--resume", issue="case_prefix_changed")
            assert pending.read_bytes() == prefix
            packed = self.invoke(file, *selections, "--resume", state="packed", partial=True)
            assert tree(directory) == before and not pending.exists()
            assert packed["case_pack_reused_bytes"] == len(prefix)
            assert packed["case_merged_closure"] == original["assessment"]
            objects = [(cases / "orphan.kncase").read_bytes(), *(x for a, b, _ in inputs for x in (a, b))]
            assert packed["case_pack_members"] == len(objects) and packed["case_pack_objects"] == len(set(objects))
            assert packed["case_pack_named_bytes"] == sum(map(len, objects))
            assert packed["case_pack_object_bytes"] == sum(map(len, set(objects)))
            raw = file.read_bytes()
            assert raw.startswith(prefix) and raw.count(inputs[0][1]) == raw.count(inputs[0][0]) == 1
        assert not directory.exists()
        target = self.base / "installed"
        args = ("--to", target, "--archive-sha256", sha(raw))
        self.invoke(file, "restore", *args, "--acl-only", issue="encryption_required")
        previous = {path: tree(path) for path in self.base.glob(".kncase-recovery-*")}
        self.invoke(file, "restore", *args, stop="commit")
        assert not target.exists()
        stage, = set(self.base.glob(".kncase-recovery-*")) - previous.keys()
        assert query(self.exe, "journal", stage / "collections/1")["closed"]
        interrupted = tree(stage)
        restored = self.invoke(file, "restore", *args, state="restored", partial=True)
        assert restored["case_pack_images"] == packed["case_pack_images"] and tree(stage) == interrupted
        self.restored(target, inputs, restored)
        prior = tree(target)
        verified = self.invoke(file, "verify", *args, state="verified", partial=True)
        assert prior == tree(target) and restored == dict(verified, case_pack_state="restored")
        assert {path: tree(path) for path in previous} == previous and tree(stage) == interrupted
        assert file.read_bytes() == raw
        print("[image.combined] 9 collections, 1 reference, 27 derived indexes, 3 bare and 6 recorded claims, "
              "partial source and mid-reference and mid-install exits", flush=True)

    def standalone(self):
        file = self.acl / "standalone.kncasepack"
        with tempfile.TemporaryDirectory(dir=self.base) as temp:
            folder = Path(temp) / "single"
            query(self.exe, "init-store", folder, "/acl-only")
            data, blob = copy_input(self.images, "observed-modified", folder)
            replay = native(self.exe, "replay-image", folder)
            packed = self.invoke(file, "pack", "--recipe", folder, sha(data), state="packed")
            assert packed["case_pack_images"][0]["case_image_policy_sha256"] == sha((folder / "store.knprivacy").read_bytes())
        assert not folder.exists() and packed["case_merged_closure"] is None and packed["case_pack_sources"] == []
        raw = file.read_bytes()
        output = self.base / "image only"
        params = ("--archive-sha256", sha(raw), "--to", output)
        restored = self.invoke(file, "restore", *params, "--acl-only", state="restored")
        assert restored["case_pack_verified_snapshot_sha256"] is None
        assert not (output / "cases").exists() and not (output / "inventory").exists()
        self.restored(output, [(data, blob, replay)], restored)
        for pattern in ("*.kncapture", "*.knblob", "*.kncaptureledger", "*.knsession", "*.knjseg",
                        "chunks/*.knjindex", "heads/*.knjindex"):
            path = next(output.rglob(pattern))
            saved = path.read_bytes()
            path.write_bytes(saved[:-1] + bytes([saved[-1] ^ 1]))
            before = tree(output)
            self.invoke(file, "verify", *params, issue="case_image_file_changed")
            assert tree(output) == before
            path.write_bytes(saved)
        for path in (output / "store.knstorelock", output / "collections/1/writer.knjlock",
                     next(output.rglob("*.knjindex"))):
            saved = path.read_bytes()
            path.unlink()
            before = tree(output)
            self.invoke(file, "verify", *params, issue="unexpected_case_layout")
            assert not path.exists() and tree(output) == before
            path.write_bytes(saved)
        ref = next(output.rglob("*.knblob"))
        ads = Path(str(ref) + ":extra")
        ads.write_bytes(b"keep")
        self.invoke(file, "verify", *params, issue="*")
        assert ads.read_bytes() == b"keep"
        ads.unlink()
        self.invoke(file, "verify", *params, state="verified")
        print("[image.standalone] native ACL store, seven changed file roles, two locks, missing index, ADS, no repair",
              flush=True)
        # Re-pin changed bytes deliberately. The inner bindings and managed
        # readback must still prevent publication, even with a matching outer pin.
        limit, = struct.unpack_from("<I", raw, 8)
        header = json.loads(raw[12:12 + limit])
        assert header["schema"] == "kn.case_inventory_pack.v2"
        row = header["case_pack_images"][0]
        elsewhere = self.base / "refused"
        for changed, issue in ((raw[:-1], "truncated_case_archive"), (raw + b"!", "extra_case_archive_bytes"),
                               (raw[:7] + b"1" + raw[8:], "*"),
                               (raw[:-1] + bytes([raw[-1] ^ 1]), "case_image_object_changed"),
                               (raw.replace(row["case_image_recipe_sha256"].encode(), BAD.encode(), 1),
                                "case_image_binding_changed"),
                               (raw.replace(row["case_image_replay_sha256"].encode(), BAD.encode(), 1),
                                "case_image_report_changed")):
            assert raw != changed
            file.write_bytes(changed)
            self.invoke(file, "restore", "--archive-sha256", sha(changed), "--to", elsewhere, "--acl-only", issue=issue)
            assert not elsewhere.exists() and file.read_bytes() == changed
        file.write_bytes(raw)
        self.invoke(file, "verify", *params, state="verified")
        print("[image.binding] repinned truncation, excess bytes, format, object, logical recipe and replay digest",
              flush=True)

    def rejected(self):
        file = self.acl / "invalid.kncasepack"
        folder = self.base / "failed"
        raw, blob = copy_input(self.images, "observed-modified", folder)
        recipe = folder / "recipe.knverify"
        reference = folder / (sha(blob) + ".knblob")
        request = ("pack", "--recipe", folder, sha(raw))
        self.invoke(file, "pack", "--recipe", folder, BAD, issue="case_image_pin_mismatch")
        self.invoke(file, "pack", *(request[1:] * 65), issue="case_image_count")
        reference.write_bytes(bytes([blob[0] ^ 1]) + blob[1:])
        self.invoke(file, *request, issue="case_image_pin_mismatch")
        reference.unlink()
        self.invoke(file, *request, issue="case_io_unavailable")
        reference.write_bytes(blob)
        pending = recipe.with_name("recipe.knverify.pending-original")
        recipe.rename(pending)
        self.invoke(file, *request, issue="case_io_unavailable")
        pending.rename(recipe)
        # A structurally acceptable publication can still fail original replay.
        document = json.loads(raw)
        document["payload"]["recorded_claim"]["claims"][1]["status"] = "unfulfilled"
        document["publication_sha256"] = sha(encode(document["payload"]))
        altered = encode(document)
        assert altered != raw
        recipe.write_bytes(altered)
        structural = self.base / "structural"
        query(self.exe, "init-store", structural, "/acl-only")
        arch = query(self.exe, "journal-image", folder, structural, "1")
        assert arch["closed"] and not arch["semantic_replay_established"]
        assert query(self.exe, "replay-image", folder, code=1)["status"] == "recorded_claim_assessment_mismatch"
        self.invoke(file, "pack", "--recipe", folder, sha(altered), issue="case_image_replay_failed")
        assert recipe.read_bytes() == altered and reference.read_bytes() == blob
        secure = self.base / "encrypted source"
        query(self.exe, "init-store", secure)
        copy_input(self.images, "observed-modified", secure)
        self.invoke(file, "pack", "--recipe", secure, sha(raw), issue="encryption_required")
        assert not file.exists() and not file.with_suffix(".kncasepart").exists()
        print("[image.refuse] pin, count, missing or changed reference, pending input, false original, EFS", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("--exe", "--previous-cli", "--producer", "--fixtures", "--images"):
        parser.add_argument(name, type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    with tempfile.TemporaryDirectory(prefix="case-image-", dir=args.fixtures) as directory:
        tests = Archive(args, Path(directory).resolve())
        tests.rejected()
        tests.standalone()
        tests.combined()
