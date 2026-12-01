"""Compare private KMON archives with the original Windows files and native reader output."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import queue
import runpy
import struct
import subprocess
import sys
import tempfile
import threading
import uuid

from etl_reader_process import WindowsFiles
from windows_private_archive import private_archive_stream


HERE = Path(__file__).resolve().parent
TOOL = HERE / "archive-kmon-process-query.py"
FIXTURE = runpy.run_path(str(HERE / "test-kmon-process-image-context.py"))
ROLES = ("comparison", "source", "recipe", "reference", "bundle", "mapping", "allocation")
HEADER_BYTES = 44 + len(ROLES) * 36


def digest(data):
    return hashlib.sha256(data).hexdigest()


def invoke(cmd, code=0, **streams):
    p = subprocess.run(list(map(str, cmd)), stdout=streams.get("stdout", subprocess.PIPE),
                       stderr=streams.get("stderr", subprocess.PIPE), timeout=90)
    assert p.returncode == code, (str(cmd[2:4]), p.returncode, (p.stdout or b"")[-250:], (p.stderr or b"")[-250:])
    return p.stdout


def inspect_archive(raw, files, reader, encrypted=False):
    magic, flags, writer = struct.unpack_from("<8sI32s", raw)
    assert (magic, flags, writer.hex()) == (b"KNKQARC1", int(encrypted), reader)
    start = HEADER_BYTES
    ranges = {}
    for index, role in enumerate(ROLES):
        length, pin = struct.unpack_from("<I32s", raw, 44 + 36*index)
        if role not in files:
            assert (length, pin) == (0, bytes(32))
        else:
            original = Path(files[role]).read_bytes()
            assert length == len(original) and pin.hex() == digest(original) and raw[start:start+length] == original, role
        ranges[role] = (start, start+length)
        start += length
    assert start == len(raw)
    return ranges


def paused_publisher(args, *, before_native=False):
    mode = "--pause-before-replay" if before_native else "--pause-before-seal"
    child = subprocess.Popen([sys.executable, "-B", __file__, mode, *map(str, args)],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    ready = queue.Queue()
    threading.Thread(target=lambda: ready.put(child.stdout.readline()), daemon=True).start()
    try:
        assert ready.get(timeout=45).rstrip(b"\r\n") == b"publisher reached observation point" and child.poll() is None
    except BaseException:
        if child.poll() is None:
            child.kill()
        child.communicate(timeout=10)
        raise
    return child


def abandoned_replay(tool, work, store, base_args, archives):
    archived, auth, _, receipt = archives[0]
    stopped = store/"stopped-before-native.knqueryarchive"
    before = set(store.glob(".knquery-replay-*"))
    child = paused_publisher([*base_args[:-1], stopped], before_native=True)
    def discard(args, code=0):
        return json.loads(invoke([*tool, *args], code))
    try:
        scratch, = set(store.glob(".knquery-replay-*")) - before
        select = ["discard-replay", *auth, "--archive", archived, "--archive-sha256", receipt["archive_sha256"],
                  "--private-workspace", store, "--scratch", scratch]
        assert discard(select, 1)["reason"] == "replay workspace is still in use"
    finally:
        child.kill()
        child.communicate(timeout=10)
    assert not stopped.exists()
    members = [p for p in scratch.rglob("*") if p.is_file() and p.name != "owner.knquerywork"]
    assert len(members) == 6
    def census():
        return {p.name:digest(p.read_bytes()) for p in members}
    original = census()
    foreign, other_auth, _, other = archives[1]
    wrong = ["discard-replay", *other_auth, "--archive", foreign, "--archive-sha256", other["archive_sha256"],
             "--private-workspace", store, "--scratch", scratch]
    assert discard(wrong, 1)["reason"] == "scratch ownership record differs" and census() == original
    moved = store/"original-work-directory"
    scratch.rename(moved)
    scratch.mkdir()
    (moved/"owner.knquerywork").rename(scratch/"owner.knquerywork")
    try:
        assert discard(select, 1)["reason"] == "scratch ownership record differs"
    finally:
        (scratch/"owner.knquerywork").rename(moved/"owner.knquerywork")
        scratch.rmdir()
        moved.rename(scratch)
    assert census() == original
    note = scratch/"operator-note.txt"
    note.write_bytes(b"retain this unrelated file")
    assert discard(select, 1)["reason"] == "unexpected file in the replay directory" and note.read_bytes() == b"retain this unrelated file"
    note.unlink()
    extra = Path(str(scratch/"image") + ":unrelated")
    extra.write_bytes(b"directory stream")
    assert discard(select, 1)["reason"] == "replay directory has an alternate data stream" and extra.read_bytes() == b"directory stream"
    extra.unlink()
    ref, = (scratch/"image").glob("*.knblob")
    copy = ref.read_bytes()
    alias = work/"scratch-hardlink"
    os.link(ref, alias)
    try:
        assert discard(select, 1)["reason"] == "pending archive must be a single local file" and census() == original
        with alias.open("ab") as sink:
            invoke([*tool, *select], 2, stdout=sink)
            invoke([*tool, *select, "--unknown"], 2, stderr=sink)
    finally:
        alias.unlink()
    ref.write_bytes(b"X" + copy[1:])
    untrusted = census()
    assert discard(select, 1)["reason"] == "private copy differs from the archived member" and census() == untrusted
    # A publisher interrupted in a file write may leave an exact, short prefix.
    ref.write_bytes(copy[:37])
    expected_size = sum(p.stat().st_size for p in members)
    removed = discard(select)
    assert removed["status"] == "discarded" and removed["removed_copy_files"] == 6
    assert int(removed["removed_copy_bytes"]) == expected_size and not scratch.exists()
    assert digest(archived.read_bytes()) == receipt["archive_sha256"]


def exercise(cli, fixture, work, require_efs, previous):
    reader_pin = digest(cli.read_bytes())
    debugger = ["--debugger", cli, "--debugger-sha256", reader_pin]
    native = [cli, "--offline", "!kmon"]
    tool = [sys.executable, "-B", TOOL]
    store = work / "private"
    protection = json.loads(invoke([*native, "init-store", store, "/acl-only", "/json"]))
    assert protection["root_acl_verified"]
    def call(args, code=0):
        return json.loads(invoke([*tool, *args], code))

    def pending_file(data, directory=store):
        name = directory / (".knqueryarchive.pending-" + uuid.uuid4().hex)
        with private_archive_stream(WindowsFiles(), name, protection, create=True) as output:
            output.write(data)
        return name

    def role_args(files):
        return [value for role, path in files.items() for value in ("--" + role, path)]

    archives = []
    races = []
    aliases = 0
    controls = 0
    with tempfile.TemporaryDirectory(dir=work) as name:
        inputs = Path(name)
        first = FIXTURE["collect"](cli, fixture, inputs / "one", copy_control=True)
        second = FIXTURE["collect"](cli, fixture, inputs / "two")
        for tag, img, owner, label, status, iat in (
                ("committed", first, first, 1, "supported", False), ("free", second, second, 15, "supported", True),
                ("crossed", first, second, 14, "contradicted", False), ("missing-map", first, first, 5, "unfulfilled", False),
                ("missing-allocation", first, first, 13, "unfulfilled", False), ("missing-bundle", first, first, 404, "unfulfilled", False),
                ("image-copy", (first[0].with_name("copy.json"), first[1].with_name("copy-case")), first, 1, "unfulfilled", False)):
            source, case = img[:2]
            folder = owner[0].parent
            bundle = folder / "cases" / (str(label) + ".kncase")
            receipts = folder / "case-mapping-generations"
            opts = ["/iat:MissingExport"] if iat else []
            source_pin = digest(source.read_bytes())
            output = invoke([*native, "replay-image-source", source, source_pin, case, *opts, "/kmon-query", bundle, receipts, "/json"])
            original = json.loads(output)
            context = original["kmon_process_context"]
            assert context["status"] == status and not context["page_backing_established"]
            comparison = inputs / (tag + ".json")
            comparison.write_bytes(output)
            ref_pin = json.loads(source.read_bytes())["reference_sha256"]
            roles = dict(comparison=comparison, source=source, recipe=case/"recipe.knverify", reference=case/(ref_pin+".knblob"))
            if context["bundle_sha256"]:
                roles["bundle"] = bundle
            for role in ("mapping", "allocation"):
                if context[role + "_receipt_sha256"]:
                    roles[role] = receipts / (bundle.name + ".kn" + role)
            pin = digest(output)
            recipe_pin = digest(roles["recipe"].read_bytes())
            auth = [*debugger, "--comparison-sha256", pin, "--recipe-sha256", recipe_pin]
            archive = store / (tag + ".knqueryarchive")
            args = ["pack", *auth, *role_args(roles), "--out", archive]
            sealed = call(args)
            raw = archive.read_bytes()
            assert sealed["comparison_status"] == status and sealed["archive_sha256"] == digest(raw)
            assert sealed["recipe_file_sha256"] == recipe_pin and sealed["member_count"] == len(roles)
            ranges = inspect_archive(raw, roles, reader_pin)
            archives.append((archive, auth, original, sealed))
            if tag in ("committed", "crossed"):
                races.append((args[:-1], raw))
            if tag != "committed":
                continue
            base_raw, base_args, base_roles, base_auth, base_ranges = raw, args, roles, auth, ranges
            original_digests = {p: digest(p.read_bytes()) for p in roles.values()}

        # Windows rejected the image open. Its acquisition report and the independent KMON query still replay.
        absent = inputs/"open-failure.json"
        absent.write_bytes(invoke([cli, "--verify-process-image", 0xffffffff, first[3], fixture, "0x10000", "0x1000",
                                   32, inputs/"unused-case", "--allow-residency"], 1))
        assert json.loads(absent.read_bytes())["source_initialization"]["status"] == "open_failed"
        output = invoke([*native, "replay-image-source", absent, digest(absent.read_bytes()), "/kmon-query",
                         base_roles["bundle"], base_roles["mapping"].parent, "/json"])
        gap_roles = {role:base_roles[role] for role in ("bundle","mapping","allocation")}
        comparison = inputs/"open-failure-comparison.json"
        comparison.write_bytes(output)
        gap_roles.update(comparison=comparison, source=absent)
        auth = [*debugger,"--comparison-sha256",digest(output)]
        archive = store/"open-failure.knqueryarchive"
        gap = call(["pack", *auth, *role_args(gap_roles), "--out", archive])
        assert gap["comparison_status"] == "unfulfilled" and gap["recipe_file_sha256"] is None
        inspect_archive(archive.read_bytes(), gap_roles, reader_pin)
        archives.append((archive, auth, json.loads(output), gap))
        abandoned_replay(tool, work, store, base_args, archives)

        # A closed managed image archive uses the exact same source, case and PE bytes.
        managed = inputs / "managed"
        invoke([*native, "init-store", managed, "/acl-only", "/json"])
        original_source = base_roles["source"]
        archived = json.loads(invoke([*native, "journal-image-source", original_source, digest(original_source.read_bytes()),
                                      managed, "1", first[1], "/json"]))
        assert archived["closed"] and archived["indexed"]
        from_store = dict(base_roles, source=managed/archived["report_path"], recipe=managed/archived["capture_path"])
        from_store["reference"] = managed/"image-references"/(digest(base_roles["reference"].read_bytes())+".knblob")
        alternate = store/"from-managed.knqueryarchive"
        call(["pack", *base_auth, *role_args(from_store), "--out", alternate])
        assert alternate.read_bytes() == base_raw

        # Both writers have passed destination admission and hold their own flushed pending file.
        competing = store/"same-destination.knqueryarchive"
        publishers = []
        try:
            for args, _ in races:
                publishers.append(paused_publisher([*args, competing]))
            assert len(list(store.glob(".knqueryarchive.pending-*"))) == 2 and not competing.exists()
            for proc in publishers:
                proc.stdin.write(b"publish\n")
                proc.stdin.flush()
            results = [json.loads(p.communicate(timeout=20)[0]) for p in publishers]
            assert sorted(p.returncode for p in publishers) == [0, 1]
            winner, = [i for i, result in enumerate(results) if result["status"] == "archived"]
            assert competing.read_bytes() == races[winner][1]
            assert results[1-winner]["status"] == "rejected" and not list(store.glob(".knqueryarchive.pending-*"))
        finally:
            for proc in publishers:
                if proc.poll() is None:
                    proc.kill()
                    proc.communicate(timeout=10)

        denied = store/"rejected.knqueryarchive"
        def denied_pack(files, reason, args=base_auth):
            result = call(["pack", *args, *role_args(files), "--out", denied], 1)
            assert not denied.exists() and result["reason"] == reason, result.get("reason")

        # A different genuine set for the same process silently changes the native query unless pinned.
        saved = dict(base_roles)
        for role in ("bundle", "mapping", "allocation"):
            suffix = ".kncase" if role == "bundle" else ".kncase.kn" + role
            saved[role] = base_roles[role].with_name("15" + suffix)
        denied_pack(saved, "bundle digest mismatch")
        for role in ("source", "bundle", "mapping", "allocation", "reference"):
            wrong = inputs / ("changed-" + role)
            wrong.write_bytes(base_roles[role].read_bytes() + b"\n")
            denied_pack(dict(base_roles, **{role: wrong}), role + " digest mismatch")
            controls += 1
        wrapper = base_roles["recipe"].read_bytes()
        key, seal, payload = wrapper[1:].split(b",", 2)
        assert key.startswith(b'"schema":') and seal.startswith(b'"publication_sha256":')
        changed_case = inputs/"changed-wrapper"
        changed_case.write_bytes(b"{" + seal + b"," + key + b"," + payload)
        denied_pack(dict(base_roles, recipe=changed_case), "recipe digest mismatch")
        wrong_raw = inputs/"changed-comparison"
        wrong_raw.write_bytes(base_roles["comparison"].read_bytes() + b"\n")
        denied_pack(dict(base_roles, comparison=wrong_raw), "comparison digest mismatch")
        new_pin = digest(wrong_raw.read_bytes())
        denied_pack(dict(base_roles, comparison=wrong_raw), "original native comparison did not reproduce",
                    [*debugger, "--comparison-sha256", new_pin])
        false_positive = json.loads(base_roles["comparison"].read_bytes())
        false_positive["kmon_process_context"].update(status="contradicted", reason="process_generations_differ", edge=None)
        wrong_raw.write_bytes(json.dumps(false_positive, ensure_ascii=False, separators=(",", ":")).encode() + b"\n")
        rejected = call(["pack", *debugger, "--comparison-sha256", digest(wrong_raw.read_bytes()),
                         *role_args(dict(base_roles, comparison=wrong_raw)), "--out", denied], 1)
        assert rejected["historical_context_status"] == "contradicted" and rejected["current_context_status"] == "supported"
        assert rejected["current_context_reason"] == "same_local_process_generation" and rejected["native_exit_code"] == 0 and not denied.exists()

        if require_efs:
            secure = work/"encrypted"
            assert json.loads(invoke([*native, "init-store", secure, "/json"]))["efs_required"]
            dest = secure/"sealed.knqueryarchive"
            efs = call(["pack", *base_auth, *role_args(base_roles), "--out", dest])
            assert efs["archive_requires_efs"]
            inspect_archive(dest.read_bytes(), base_roles, reader_pin, encrypted=True)
            args = ["replay", *base_auth, "--archive", dest, "--archive-sha256", efs["archive_sha256"]]
            assert call([*args, "--private-workspace", store], 1)["reason"] == "workspace would drop archive encryption"
            assert call([*args, "--private-workspace", secure])["status"] == "reproduced"
            secret = secure/"original.json"
            secret.write_bytes(base_roles["comparison"].read_bytes())
            denied_pack(dict(base_roles, comparison=secret), "destination would drop original encryption")

        huge = inputs/"oversize"
        with huge.open("wb") as out:
            out.truncate((64<<20)+1)
        denied_pack(dict(base_roles, reference=huge), "reference size mismatch or limit exceeded")
        assert call(base_args, 1)["reason"] == "archive destination already exists"
        for role_file in (*base_roles.values(), store/"store.knprivacy"):
            alias = inputs/"output-alias"
            os.link(role_file, alias)
            try:
                with alias.open("ab") as sink:
                    invoke([*tool, *base_args[:-1], denied], 2, stdout=sink)
                    invoke([*tool, *base_args, "--bad-argument"], 2, stderr=sink)
                aliases += 2
            finally:
                alias.unlink()
        assert original_digests == {p: digest(p.read_bytes()) for p in original_digests}
        assert not denied.exists()

        # Recover a partial header, a partial reference and the last receipt. Retained roles have no standalone input.
        for i, cut in enumerate((13, base_ranges["reference"][0]+19, base_ranges["allocation"][0]+7)):
            remnant = pending_file(base_raw[:cut])
            dest = store/("resumed-"+str(i)+".knqueryarchive")
            required = {role: path for role, path in base_roles.items() if base_ranges[role][1] > cut}
            select = ["recover", *base_auth, "--pending", remnant, "--pending-sha256", digest(remnant.read_bytes()), "--out", dest]
            if i == 1:
                incomplete = {k:v for k,v in required.items() if k!="reference"}
                before = digest(remnant.read_bytes())
                assert call([*select,*role_args(incomplete)], 1)["reason"] == "original reference file required"
                assert before == digest(remnant.read_bytes()) and not dest.exists()
            result = call([*select, *role_args(required)])
            assert result["status"] == "recovered" and dest.read_bytes() == base_raw and not remnant.exists()
            assert int(result["retained_prefix_bytes"]) == cut and int(result["appended_bytes"]) == len(base_raw) - cut

        damaged = bytearray(base_raw[:base_ranges["reference"][0]+30])
        damaged[-1] ^= 1
        remnant = pending_file(damaged)
        needed = {role:file for role,file in base_roles.items() if base_ranges[role][1] > len(damaged)}
        query = ["recover", *base_auth, "--pending", remnant, "--pending-sha256", digest(damaged), "--out", denied]
        assert call([*query, *role_args(needed)], 1)["reason"] == "reference retained prefix or size differs"
        assert remnant.read_bytes() == damaged and not denied.exists()
        remnant.unlink()

        # Kill a real publisher only after its complete output is flushed but before the exclusive-handle rename.
        terminal = store/"from-interruption.knqueryarchive"
        child = paused_publisher([*base_args[:-1], terminal])
        child.kill()
        child.communicate(timeout=10)
        interrupted, = store.glob(".knqueryarchive.pending-*")
        assert interrupted.read_bytes() == base_raw and not terminal.exists()
    assert not inputs.exists()
    recovered = call(["recover", *base_auth, "--pending", interrupted, "--pending-sha256", digest(base_raw), "--out", terminal])
    assert recovered["archive_sha256"] == digest(base_raw) and terminal.read_bytes() == base_raw and not interrupted.exists()
    assert int(recovered["retained_prefix_bytes"]) == len(base_raw) and recovered["appended_bytes"] == "0"
    for archive, auth, original, sealed in archives:
        restore = ["replay", *auth, "--archive", archive, "--archive-sha256", sealed["archive_sha256"], "--private-workspace", store]
        result = call(restore)
        assert result["status"] == "reproduced" and result["observation"] == original
        assert result["member_count"] == sealed["member_count"] and result["recipe_file_sha256"] == sealed["recipe_file_sha256"]
    archive, auth, _, sealed = archives[0]
    one = ["replay", *auth, "--private-workspace", store, "--archive", archive]
    assert call([*one,"--archive-sha256","0"*64],1)["reason"] == "archive size or pin mismatch"
    assert call([*one,"--archive-sha256",sealed["archive_sha256"],"--comparison-sha256","0"*64],1)["reason"] == "comparison pin disagrees with the original report"
    corrupt = store/"transplanted.knqueryarchive"
    data = bytearray(base_raw)
    start,end = base_ranges["bundle"]
    data[end-1] ^= 1
    offset = 44 + ROLES.index("bundle")*36 + 4
    data[offset:offset+32] = hashlib.sha256(data[start:end]).digest()
    corrupt.write_bytes(data)
    out = call(["replay", *auth, "--private-workspace", store, "--archive", corrupt, "--archive-sha256", digest(data)],1)
    assert out["reason"] == "bundle pin disagrees with the original report"
    if previous:
        original_pin = digest(base_raw[base_ranges["comparison"][0]:base_ranges["comparison"][1]])
        old = call(["replay", "--debugger", previous, "--debugger-sha256", digest(previous.read_bytes()),
                    "--comparison-sha256", original_pin, "--archive", archive, "--archive-sha256", sealed["archive_sha256"],
                    "--private-workspace", store], 1)
        assert old["comparison_sha256"] == original_pin and old["historical_context_status"] == "supported"
        assert old["current_context_status"] is None and old["native_exit_code"] == 2
    assert not list(store.glob(".knquery-replay-*")) and not list(store.glob(".knqueryarchive.pending-*"))
    print(f"{len(archives)} original comparisons reproduced after input removal, {aliases} redirected-input controls, "
          f"{controls} substituted members, 4 interrupted publications recovered, two competing publications, "
          f"6 stopped private copies reclaimed with 2 redirected-output controls, EFS={require_efs}, earlier reader={bool(previous)}")


if __name__ == "__main__":
    if sys.argv[1:2] in (["--pause-before-seal"], ["--pause-before-replay"]):
        import windows_private_archive
        real_seal = windows_private_archive.seal_archive
        real_native = windows_private_archive.native_result
        def signal():
            print("publisher reached observation point", flush=True)
            assert sys.stdin.buffer.readline() == b"publish\n"
        def pause(stream, *args, **kwargs):
            stream.flush()
            os.fsync(stream.fileno())
            signal()
            return real_seal(stream, *args, **kwargs)
        def pause_native(program, command, *args, **kwargs):
            if command == "replay-image-source":
                signal()
            return real_native(program, command, *args, **kwargs)
        if sys.argv[1] == "--pause-before-seal":
            windows_private_archive.seal_archive = pause
        else:
            windows_private_archive.native_result = pause_native
        sys.argv = [str(TOOL), *sys.argv[2:]]
        runpy.run_path(str(TOOL), run_name="__main__")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--require-efs", action="store_true")
    parser.add_argument("--previous", type=Path, help="an earlier reader without the native KMON comparison")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        exercise(args.exe.resolve(strict=True), args.fixture.resolve(strict=True), Path(temp), args.require_efs,
                 args.previous.resolve(strict=True) if args.previous else None)
