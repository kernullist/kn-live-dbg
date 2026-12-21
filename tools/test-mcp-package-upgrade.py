"""Rehearse a Windows MCP package replacement with two trusted, independently pinned builds."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import ctypes
from ctypes import wintypes as w
import hashlib
import hmac
import io
import json
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
import tempfile
import zipfile


HERE = Path(__file__).resolve().parent
R = runpy.run_path(str(HERE / "test-mcp-query-reservation.py"))
EXE = "KnLiveDbg.exe"
TOOLS = ("tools/mcp-bridge.ps1", "tools/mcp-observe-tls.py", "tools/mcp-oauth-client.py",
         "tools/mcp-oauth-principal.py")
MANIFEST = "kn-live-dbg-version.json"
FIXTURE = "KnLiveDbg-MCP-TEST-ONLY"
MIB = 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate manifest field")
    return obj


def safe_member(info):
    parts = info.filename.split("/")
    require(info.orig_filename == info.filename and len(info.filename) <= 220, "noncanonical path")
    for part in parts:
        require(re.fullmatch(r"[\w.+-]+", part, re.ASCII) and not part.endswith(".")
                and not re.fullmatch(r"(?i)con|prn|aux|nul|com[0-9]|lpt[0-9]", part.split(".")[0]),
                "unsafe package path")
    require(stat.S_IFMT(info.external_attr >> 16) in (0, stat.S_IFREG)
            and not info.external_attr & (stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_DIRECTORY)
            and not info.flag_bits & 1, "nonregular ZIP member")
    require(info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED), "unsupported compression")


def unpack(archive, pin, dest, fixture=False):
    # Verify the bytes used by the reader. Never reopen a pathname between
    # checking the independently supplied digest and extracting executable code.
    with archive.open("rb") as stream:
        raw = stream.read(256 * MIB + 1)
    require(len(raw) <= 256 * MIB and sha(raw) == pin.lower(), "archive size or SHA-256 mismatch")
    with zipfile.ZipFile(io.BytesIO(raw)) as package:
        entries = package.infolist()
        require(1 <= len(entries) <= 4096 and sum(i.file_size for i in entries) <= 512 * MIB,
                "package exceeds rehearsal limits")
        names = set()
        directories = set()
        for info in entries:
            safe_member(info)
            name = info.filename.lower()
            require(info.file_size <= 128 * MIB and name not in names, "large or duplicate member")
            parents = {name[:i] for i, char in enumerate(name) if char == "/"}
            require(name not in directories and not parents.intersection(names), "file and directory collision")
            directories.update(parents)
            names.add(name)
        members = set(package.namelist())
        require(MANIFEST in members and package.getinfo(MANIFEST).file_size <= MIB,
                "missing or oversized manifest")
        encoded = package.read(MANIFEST)
        manifest = json.loads(encoded.decode("utf-8-sig"), object_pairs_hook=unique)
        require(isinstance(manifest, dict) and manifest.get("name") == (FIXTURE if fixture else "KnLiveDbg")
                and manifest.get("configuration") == "Release" and manifest.get("platform") == "x64"
                and isinstance(manifest.get("version"), str) and re.fullmatch(r"[0-9]+(?:\.[0-9]+){2,3}", manifest["version"])
                and isinstance(manifest.get("files"), list), "wrong package type")
        hashes = {MANIFEST: sha(encoded)}
        for item in manifest["files"]:
            require(isinstance(item, dict) and set(item) == {"name", "size", "sha256"}, "invalid file record")
            name = item["name"]
            require(isinstance(name, str) and name in members and name not in hashes
                    and type(item["size"]) is int and item["size"] == package.getinfo(name).file_size
                    and isinstance(item["sha256"], str) and re.fullmatch("[a-fA-F0-9]{64}", item["sha256"]),
                    "inconsistent file record")
            hashes[name] = item["sha256"].lower()
        require(set(hashes) == members, "unlisted package member")
        required = {EXE, MANIFEST, *TOOLS}
        require(required <= hashes.keys(), "package predates required MCP components")
        if fixture:
            require(required == hashes.keys(), "unexpected fixture files")
        else:
            require("dbgeng.dll" in hashes and f"docs/RELEASE_NOTES_{manifest['version']}.md" in hashes,
                    "incomplete release package")
        dest.mkdir()
        for info in entries:
            path = dest / info.filename
            require(path.resolve() == path and path.is_relative_to(dest), "ambiguous package destination")
            path.parent.mkdir(parents=True, exist_ok=True)
            data = package.read(info)
            require(len(data) == info.file_size and sha(data) == hashes[info.filename], "member digest mismatch")
            with path.open("xb") as stream:
                stream.write(data)
    return hashes


def verify_tree(folder, hashes):
    observed = {p.relative_to(folder).as_posix(): file_hash(p) for p in folder.rglob("*") if p.is_file()}
    require(observed == hashes, "installed contents differ from the selected package")


def fixture(folder, controller, pin, sources):
    require(file_hash(controller) == pin.lower(), "controller digest mismatch")
    result = subprocess.run(["pwsh.exe", "-NoProfile", "-NonInteractive", "-File",
                             HERE / "new-mcp-upgrade-fixture.ps1", "-Controller", controller,
                             "-SourceRoot", sources, "-Destination", folder, "-PythonExecutable", sys.executable],
                            timeout=240)
    result.check_returncode()
    archive = folder / "mcp-test-only.zip"
    return archive, file_hash(archive)


def stage(path, pin, sources, dest):
    if sources:
        controller_pin = pin.lower()
        path, pin = fixture(dest.with_suffix(".input"), path, pin, sources)
    hashes = unpack(path, pin, dest, bool(sources))
    if sources:
        require(hashes[EXE] == controller_pin, "staged controller changed")
        for name in TOOLS:
            require(hashes[name] == file_hash(sources / name), "packaged tool mismatch")
    verify_tree(dest, hashes)
    print(dest.name, "members", len(hashes), "archive", pin.lower(), "controller", hashes[EXE], flush=True)
    return hashes


@contextmanager
def hold_directory(directory):
    # List a directory, sharing reads and writes but excluding deletion or rename.
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.argtypes = (w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE)
    kernel.CreateFileW.restype = w.HANDLE
    kernel.CloseHandle.argtypes = (w.HANDLE,)
    kernel.CloseHandle.restype = w.BOOL
    handle = kernel.CreateFileW(str(directory), 1, 3, None, 3, 0x02000000, None)
    if handle == w.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        yield
    finally:
        if not kernel.CloseHandle(handle):
            raise ctypes.WinError(ctypes.get_last_error())


def replace(live, incoming, prior):
    # Test a stopped controller in a disposable tree. The private store is
    # a sibling and never participates in the two directory renames.
    live.rename(prior)
    try:
        incoming.rename(live)
    except OSError:
        prior.rename(live)
        raise


def probe(folder, expected):
    verify_tree(folder, expected)
    run = subprocess.run([sys.executable, "-I", "-B", folder / "tools" / "mcp-oauth-client.py", "--help"],
                         cwd=folder, capture_output=True, timeout=20)
    assert not run.returncode and not run.stderr and b"--issuer" in run.stdout and b"--endpoint" in run.stdout
    return folder / EXE


class Trial:
    def __init__(self, store, phase):
        self.store, self.phase = store, phase
        self.unlock, self.owner, self.other = (R["secret"]() for _ in range(3))
        self.target = phase == "dispatch_authorized"
        self.client = R["Target"] if self.target else R["Client"]
        scope = ("ti", "b" * 32, "73", "100") if self.target else ("alpha",)
        self.grants = [(sha(token.encode()), *scope) for token in (self.owner, self.other)]
        self.image = self.store / "operations.knmcpjournal"

    def start(self, exe, **options):
        return R["listener"](exe, self.store, self.unlock, grants=self.grants, **options)

    def args(self, client, identity):
        result = dict(operation_id=identity, limit="2")
        if self.target:
            result.update(target_session=client.handle, pid="73")
        return result

    def interrupt(self, exe):
        with self.start(exe) as server:
            owner, other = self.client(server, self.owner), self.client(server, self.other)
            self.previous_session = owner.session
            self.unused = R["reserve"](other)
            self.identity = R["reserve"](owner)
            assert self.identity != self.unused
            self.original = self.args(owner, self.identity)
            with ExitStack() as sockets:
                R["send_query"](owner, self.original, sockets)
                assert server.cmd("queued") == "queued " + self.identity
            if self.phase != "admitted":
                assert server.cmd("dispatch") == "dispatched " + self.identity
            if self.phase == "engine_returned":
                assert server.cmd("return") == "returned"
            # No HTTP result has been read. Use the controller's checkpoint,
            # not a timer, to place the process exit at the selected phase.
            server.kill()
        self.before = file_hash(self.image)
        _, key, (self.record,) = R["read_journal"](self.store, self.unlock, scoped=True)
        row = self.record
        meta = row["journal"]
        state, examined = {"admitted": ("cancelled_before_execution", 0),
                           "dispatch_authorized": ("unknown_outcome", None),
                           "engine_returned": ("succeeded", 2)}[self.phase]
        assert row["operation_id"] == self.identity and row["state"] == state
        assert row["engine_dispatched"] == (self.phase != "admitted")
        assert row["operation_finished"] == (self.phase != "dispatch_authorized")
        assert row["engine_finished"] == (self.phase == "engine_returned")
        assert not row["effects_verified"] and not row["automatic_retry"] and not row["result_payload_retained"]
        assert row["observe_charge"]["requested_events"] == 2 and row["observe_charge"]["examined_events"] == examined
        assert meta["recovered"] and meta["last_recorded_phase"] == self.phase and meta["approved_access"] == "both"
        body = json.dumps(self.original, separators=(",", ":"))
        frame = meta["principal_id"] + "\ntool\ntimeline.query\n" + body
        assert meta["request_hmac_sha256"] == hmac.new(key, frame.encode(), hashlib.sha256).hexdigest()
        print(self.phase, "disconnected, checkpointed and stopped", flush=True)

    def inspect(self, exe, appended=None):
        before = file_hash(self.image)
        assert before == (self.before if appended is None else self.after)
        with self.start(exe) as server:
            owner, other = self.client(server, self.owner), self.client(server, self.other)
            assert owner.session != self.previous_session
            assert owner.lookup(self.identity) == self.record
            assert other.lookup(self.identity)["state"] == "not_retained"
            assert other.lookup(self.unused)["state"] == "not_retained"
            if appended is not None:
                fresh = appended["operation_id"]
                assert owner.lookup(fresh) == appended and other.lookup(fresh)["state"] == "not_retained"
                R["denied"](owner, self.args(owner, fresh))
            if self.target:
                assert owner.handle != self.original["target_session"]
                R["denied"](owner, self.original, "target_session_unavailable")
            R["denied"](owner, self.args(owner, self.identity))
            R["denied"](other, self.args(other, self.unused))
            for client in (owner, other):
                assert client.caps()["observe_budget"]["admitted_calls"]["used"] == 0
        assert file_hash(self.image) == before

    def upgrade(self, exe, pool):
        with R["listener"](exe, self.store, R["secret"](), expected=False, grants=self.grants):
            pass
        altered = (*self.grants[0][:-1], "200" if self.target else "beta")
        with R["listener"](exe, self.store, self.unlock, grants=[altered]) as server:
            assert self.client(server, self.owner).lookup(self.identity)["state"] == "not_retained"
        self.inspect(exe)
        # Block publication on Windows. The failed admission must leave the
        # old package's only receipt intact and the new reservation unusable.
        with self.start(exe) as server:
            client = self.client(server, self.owner)
            blocked = R["reserve"](client)
            with self.image.open("rb"):
                R["denied"](client, self.args(client, blocked), "journal_unavailable")
            assert "error" in R["resource"](client)
        assert file_hash(self.image) == self.before
        with self.start(exe) as server:
            client = self.client(server, self.owner)
            assert client.lookup(self.identity) == self.record and client.lookup(blocked)["state"] == "not_retained"
            R["denied"](client, self.args(client, blocked))
            fresh = R["reserve"](client)
            assert fresh not in (self.identity, self.unused, blocked)
            _, receipt = client.query(pool, self.args(client, fresh))
            assert receipt["operation_id"] == fresh and receipt["state"] == "succeeded"
            assert client.caps()["observe_budget"]["admitted_calls"]["used"] == 1
            if self.target:
                assert receipt["journal"]["target_generation"] == self.record["journal"]["target_generation"]
                assert receipt["journal"]["controller_generation"] != self.record["journal"]["controller_generation"]
        plaintext, _, (previous, appended) = R["read_journal"](self.store, self.unlock, scoped=True)
        assert previous == self.record and not receipt["journal"]["recovered"]
        receipt["journal"]["recovered"] = True
        assert appended == receipt
        self.after = file_hash(self.image)
        with self.start(exe, access=[(self.grants[0][0], "operations")]) as server:
            owner = self.client(server, self.owner)
            assert owner.lookup(self.identity) == previous and owner.lookup(fresh) == appended
            assert "error" in R["resource"](owner)
            args = {"limit": "1"}
            if self.target:
                R["denied"](owner, args, "target_session_unavailable")
                args["target_session"] = owner.handle
            R["denied"](owner, args, "blocked_by_policy")
        with self.start(exe, access=[(self.grants[0][0], "evidence")]) as server:
            owner = self.client(server, self.owner)
            args = {"operation_id": self.identity}
            if self.target:
                args["target_session"] = owner.handle
            R["denied"](owner, args, "blocked_by_policy", "operations.get")
        assert file_hash(self.image) == self.after
        audit = (self.store / "fixture-audit.jsonl").read_bytes()
        for value in (self.owner, self.other, self.unlock, self.previous_session, self.unused):
            assert value.encode() not in audit + plaintext
        print(self.phase, "recovered", previous["state"], "with owner isolation, one append and no replay", flush=True)
        return appended


def rehearse(root, previous, candidate):
    installed, incoming, saved = (root / part for part in ("installed", "incoming", "prior"))
    old = stage(*previous, installed)
    new = stage(*candidate, incoming)
    require(old[EXE] != new[EXE], "test requires distinct controllers")
    exe = probe(installed, old)
    trials = [Trial(root / phase, phase) for phase in ("admitted", "dispatch_authorized", "engine_returned")]
    for trial in trials:
        trial.interrupt(exe)

    with hold_directory(incoming):
        try:
            replace(installed, incoming, saved)
        except PermissionError as error:
            assert error.winerror == 32 and error.filename == str(incoming) and error.filename2 == str(installed)
        else:
            raise AssertionError("expected sharing violation")
    assert not saved.exists() and incoming.is_dir()
    exe = probe(installed, old)
    for trial in trials:
        trial.inspect(exe)
    print("Restored previous directory after sharing violation 32, all three original images unchanged", flush=True)

    verify_tree(incoming, new)
    replace(installed, incoming, saved)
    exe = probe(installed, new)
    with ThreadPoolExecutor(max_workers=1) as pool:
        receipts = [trial.upgrade(exe, pool) for trial in trials]

    # Roll the binaries back, keeping all three updated journals in place.
    # Repeat the forward switch against the same images. Neither reader may
    # rewrite state, replay work or expose the two records to the peer.
    for source, backup, expected in ((saved, incoming, old), (incoming, saved, new)):
        verify_tree(source, expected)
        replace(installed, source, backup)
        exe = probe(installed, expected)
        for trial, receipt in zip(trials, receipts, strict=True):
            trial.inspect(exe, receipt)
    print("Both controllers read all six receipts after rollback and reinstallation, unchanged bytes", flush=True)
    verify_tree(installed, new)
    verify_tree(saved, old)
    assert not incoming.exists()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--previous", type=Path, required=True, help="trusted previous ZIP, or controller in fixture mode")
    parser.add_argument("--candidate", type=Path, required=True, help="trusted candidate ZIP, or controller in fixture mode")
    parser.add_argument("--previous-sha256", required=True)
    parser.add_argument("--candidate-sha256", required=True)
    parser.add_argument("--fixture-sources", nargs=2, type=Path, metavar=("OLD_ROOT", "NEW_ROOT"),
                        help="assemble test inputs from the two controllers and corresponding trusted source trees")
    args = parser.parse_args()
    if not __debug__ or sys.platform != "win32" or sys.version_info < (3, 11):
        parser.error("requires Windows and Python 3.11+ with assertions enabled")
    sources = args.fixture_sources or (None, None)
    inputs = []
    for path, pin, source in zip((args.previous, args.candidate),
                                 (args.previous_sha256, args.candidate_sha256), sources):
        if not re.fullmatch(r"[0-9a-fA-F]{64}", pin):
            parser.error("supply both trusted SHA-256 digests")
        inputs.append((path.resolve(strict=True), pin, source.resolve(strict=True) if source else None))
    print("MCP component fixtures" if args.fixture_sources else "Release archives", flush=True)
    with tempfile.TemporaryDirectory(prefix="kn-mcp-package-") as tmp:
        root = Path(tmp).resolve(strict=True)
        rehearse(root, *inputs)
    assert not root.exists()
    for path, pin, _ in inputs:
        assert file_hash(path) == pin.lower()
    print("Disposable installation and private journals removed, both input SHA-256 digests unchanged")


if __name__ == "__main__":
    main()
