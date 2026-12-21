"""Build historical and current private MCP journals and check actual cross-process upgrade recovery."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
BEFORE_ACCESS = "eda1d4618eabefb2b169496cb8fea0bfebf64e42"
WITH_HTTPS = "43b5f39c93c35599df4b246938da06b3fca9a81e"
FIXTURE = HERE / "mcp-journal-upgrade.cpp"
SOURCES = ("user", "shared", "third_party/zydis", "kmon_test_target/KmonTestTargetContract.h")


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, timeout=90)


def build(msbuild, folder, revision, *, prepare_publication_test=None):
    # Use a private export. The ordinary upgrade test changes only the entry
    # point and the adapter for the historical bool Open argument.
    folder.mkdir()
    raw = git("archive", "--format=zip", revision, "--", *SOURCES)
    with zipfile.ZipFile(io.BytesIO(raw)) as files:
        check(files.comment == revision.encode("ascii"), "different source revision")
        files.extractall(folder)
    project = folder / "user" / "KnLiveDbg.vcxproj"
    original = project.read_bytes()
    main = b'<ClCompile Include="main.cpp">'
    check(original.count(main) == 1, "unknown project entry point")
    legacy = "KN_PRIOR_ACCESS;" if revision == BEFORE_ACCESS else ""
    if prepare_publication_test is not None:
        check(not legacy, "publication test requires the current journal API")
        prepare_publication_test(project.parent)
        legacy = "KN_MCP_PUBLICATION_TEST;"
    entry = (f'<ClCompile Include="{FIXTURE.name}">'
             f'<PreprocessorDefinitions>{legacy}%(PreprocessorDefinitions)</PreprocessorDefinitions>'
             '</ClCompile>\n    <ClCompile Include="main.cpp">'
             '<PreprocessorDefinitions>wmain=ProductMain;%(PreprocessorDefinitions)</PreprocessorDefinitions>')
    project.write_bytes(original.replace(main, entry.encode("ascii")))
    source = project.parent / FIXTURE.name
    check(not source.exists(), "fixture path already occupied")
    shutil.copyfile(FIXTURE, source)
    print("Building", revision, flush=True)
    subprocess.run([msbuild, project, "/nologo", "/v:minimal", "/nr:false", "/p:Configuration=Release",
                    "/p:Platform=x64", "/p:MultiProcessorCompilation=true", "/p:CL_MPCount=2",
                    "/p:SolutionDir=" + folder.as_posix() + "/"], cwd=folder, check=True)
    exe = folder / "x64" / "Release" / "KnLiveDbg.exe"
    check(digest(source) == digest(FIXTURE), "test adapter changed during build")
    return exe, digest(exe)


def unique(pairs):
    obj = dict(pairs)
    check(len(obj) == len(pairs), "duplicate receipt key")
    return obj


def expected(line, n, domain, access, recovered):
    """Anchor only opaque IDs and wall-clock samples to the writer's live observation."""
    row = json.loads(line, object_pairs_hook=unique)
    j = row["journal"]
    dispatched = n not in (3, 6)
    returned = n in (1, 2, 4, 7)
    finished = returned or n == 3
    settled = finished or (n == 6 and recovered)
    states = ("succeeded", "failed", "cancelled_before_execution", "unknown_outcome",
              "unknown_outcome" if recovered else "running",
              "cancelled_before_execution" if recovered else "queued", "succeeded")
    phase = ("engine_returned" if returned else "cancelled" if finished else
             "dispatch_authorized" if dispatched else "admitted")
    transport, scope = domain

    def opaque(name, size=32):
        value = j[name]
        check(re.fullmatch("[a-f0-9]{%d}" % size, value), "invalid receipt identity")
        return value

    def stamp(name, present):
        if not present:
            return None
        value = j[name]
        check(re.fullmatch("[1-9][0-9]{0,19}", value) and int(value) < 2**64, "invalid FILETIME")
        return value

    journal = dict(schema="kn.mcp_observe_journal.v1",
                   approved_scope="loopback_observe" if scope == "shared" else f"{transport}_observe_{scope}",
                   principal_id=opaque("principal_id"), target_generation=opaque("target_generation"),
                   request_hmac_sha256=opaque("request_hmac_sha256", 64), utc_clock="windows_filetime_100ns",
                   admitted_utc=stamp("admitted_utc", True), dispatched_utc=stamp("dispatched_utc", dispatched),
                   engine_returned_utc=stamp("engine_returned_utc", returned), effect_verified_utc=None,
                   last_recorded_phase=phase, recovered=recovered)
    if scope == "target":
        journal["controller_generation"] = opaque("controller_generation")
    if scope != "shared" and access:
        journal["approved_access"] = access
    tick = n * 10
    charge = dict(admitted_calls=1, requested_events=2, examined_events=(2 if returned else 0) if settled else None,
                  payload_utf8_bytes=(17 if returned else 0) if settled else None)
    return dict(schema="kn.mcp_operation.v1", operation_id=f"{n:032d}", name="timeline.query", state=states[n - 1],
                engine_dispatched=dispatched, operation_finished=settled, engine_finished=returned,
                queued_tick_ms=str(tick), started_tick_ms=str(tick + 1) if dispatched else None,
                finished_tick_ms=str(tick + 2 if returned else tick + 1) if finished else None,
                clock="collector_boot_tick_ms", retention="bounded_private_journal", capacity=256,
                journal=journal, observe_charge=charge, result_payload_retained=False,
                effects_verified=False, rollback_performed=False, automatic_retry=False)


def compare(lines, wanted):
    check(len(lines) == len(wanted), "missing or extra receipts")
    for line, record in zip(lines, wanted):
        actual = json.loads(line, object_pairs_hook=unique)
        # JSON serialization keeps booleans distinct from numbers.
        check(json.dumps(actual, sort_keys=True) == json.dumps(record, sort_keys=True),
              "unexpected receipt " + record["operation_id"][-1])


def identity(rows):
    fields = ("principal_id", "request_hmac_sha256", "target_generation", "controller_generation")
    ids = {tuple(row["journal"].get(field) for field in fields) for row in rows}
    check(len(ids) == 1, "same writer changed operation identity")
    return ids.pop()


def seed(writer, args, unlock, current, image):
    # Leave stdin open until the owner is killed. EOF gives a distinct failure exit.
    with ThreadPoolExecutor(max_workers=1) as pool, subprocess.Popen(
            [writer, *args, "seed"], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            proc.stdin.write(unlock)
            proc.stdin.flush()
            batch = pool.submit(lambda: [proc.stdout.readline(8193).rstrip(b"\r\n") for _ in range(7)])
            *live, barrier = batch.result(timeout=60)
            check(barrier == b"held" and proc.poll() is None, "writer did not reach durable barrier")
            before = digest(image)
            check(current("reject") == [b"rejected"] and digest(image) == before, "writer lease")
            check(proc.poll() is None, "writer exited before interruption")
            proc.kill()
            check(proc.wait(timeout=30) == 1 and not proc.stdout.read(), "writer termination")
            check(digest(image) == before, "old image changed during interruption")
            return live, before
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)


def exercise(writer, reader, root, domain, access):
    image = root / "operations.knmcpjournal"
    unlock = secrets.token_hex(32).encode("ascii") + b"\n"
    transport, scope = domain

    def current(action, mode=domain):
        result = subprocess.run([reader, root, *mode, action], input=unlock, timeout=60,
                                check=True, stdout=subprocess.PIPE)
        return result.stdout.splitlines()

    live, before = seed(writer, [root, *domain], unlock, current, image)
    compare(live, [expected(line, n, domain, access, False) for n, line in enumerate(live, 1)])
    historic = [expected(line, n, domain, access, True) for n, line in enumerate(live, 1)]
    old = identity(historic)
    for other in [("loopback", "shared"), ("loopback", "source"), ("https", "source")]:
        if (other[0], other[1] == "shared") != (transport, scope == "shared"):
            check(current("reject", other) == [b"rejected"] and digest(image) == before,
                  "incompatible journal mode")
    compare(current("recover"), historic)
    check(digest(image) == before, "recovery rewrote old image")
    # The Windows CRT shares reads but denies replacement until this handle closes.
    with image.open("rb"):
        check(current("deny") == [b"not_admitted"], "failed publication reported admission")
    check(digest(image) == before, "publication failure damaged old image")
    compare(current("recover"), historic)
    check(digest(image) == before, "post-failure read changed old image")

    appended = current("append")
    check(len(appended) == 1, "append response count")
    compare(appended, [expected(appended[0], 7, domain, "evidence", False)])
    newest = expected(appended[0], 7, domain, "evidence", True)
    new = identity([newest])
    generation = 3 if scope == "target" else 2
    check(old[:generation] == new[:generation] and old[generation] != new[generation],
          "mismatched owner, request, target lifetime or controller generation")
    after = digest(image)
    check(after != before, "no publication")
    for _ in range(2):
        compare(current("reopen"), [*historic, newest])
        check(digest(image) == after, "reopen rewrote new image")

    # An existing store must never be initialized over a damaged or absent image.
    image.write_bytes(b"")
    check(current("reject") == [b"rejected"] and image.read_bytes() == b"", "empty image replaced")
    image.unlink()
    check(current("reject") == [b"rejected"] and not image.exists(), "missing image replaced")


def run_matrix(old, https, current, folder):
    for writer, transport, scope, access in [
        (old, "loopback", "shared", None),
        (old, "loopback", "source", None),
        (old, "loopback", "target", None),
        (https, "loopback", "source", "both"),
        (https, "https", "source", "both"),
        (https, "https", "target", "both"),
    ]:
        case = f"{'access' if access else 'legacy'}-{transport}-{scope}"
        print("Checking", case, flush=True)
        exercise(writer, current, folder / case, (transport, scope), access)
        print("Passed", case, flush=True)


def head():
    git("diff", "--quiet", "HEAD", "--", *SOURCES)
    return git("rev-parse", "--verify", "HEAD^{commit}").decode("ascii").strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--msbuild", default=shutil.which("MSBuild.exe"), help="path to MSBuild.exe (VS 2022)")
    args = parser.parse_args()
    if sys.platform != "win32" or not args.msbuild:
        parser.error("use Windows with VS 2022 MSBuild on PATH or specify --msbuild")
    msbuild = Path(args.msbuild).resolve(strict=True)
    revision, adapter = head(), digest(FIXTURE)
    with tempfile.TemporaryDirectory(prefix="kn-upgrade-") as directory:
        folder = Path(directory).resolve()
        builds = []
        for label, commit in (("old", BEFORE_ACCESS), ("tls", WITH_HTTPS), ("current", revision)):
            # Keep only the small fixture between builds. A full set of x64
            # intermediates can be hundreds of megabytes per revision.
            with tempfile.TemporaryDirectory(dir=folder) as output:
                exe, sha = build(msbuild, Path(output) / label, commit)
                saved = folder / (label + ".exe")
                shutil.copyfile(exe, saved)
                check(digest(saved) == sha, "fixture copy mismatch")
            builds.append((saved, sha))
            print(label, sha, flush=True)
        check(len({sha for _, sha in builds}) == 3, "expected three distinct builds")
        run_matrix(*(exe for exe, _ in builds), folder)
        check(all(digest(exe) == sha for exe, sha in builds), "fixture executable changed")
        check(head() == revision and digest(FIXTURE) == adapter, "inputs changed")
    print("MCP private journal upgrade passed (6 cases)")


if __name__ == "__main__":
    main()
