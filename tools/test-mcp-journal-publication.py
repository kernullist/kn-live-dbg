"""Interrupt the Windows MCP journal publisher and check the next controller's receipts."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import re
import runpy
import secrets
import shutil
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
UPGRADE = HERE / "test-mcp-journal-upgrade.py"
BASE = runpy.run_path(str(UPGRADE))
BARRIERS = HERE / "mcp-journal-publication.inl"
check, digest, compare = (BASE[k] for k in ("check", "digest", "compare"))


def prepare(folder):
    """Instrument only the private export's sensitive-file writer."""
    target = folder / "McpServer.cpp"
    data = target.read_bytes()
    begin = data.index(b"bool WriteMcpSensitiveFile(")
    end = data.index(b"std::vector<McpToolCatalogEntry> BuildMcpToolCatalogSnapshot()", begin)
    body = data[begin:end]
    check(data.count(b"bool WriteMcpSensitiveFile(") == 1, "ambiguous publisher")
    gates = (
        (b"const DWORD remaining = static_cast<DWORD>(bytes.size() - offset);",
         b"DWORD remaining = static_cast<DWORD>(bytes.size() - offset);\n"
         b"            if (privateDirectory) { remaining = McpTestChunk(remaining); }"),
        (b"offset += written;", b'offset += written;\n'
         b'            if (privateDirectory) { McpTestPublication(L"partial", bytes, offset); }'),
        (b"DWORD moveError = ERROR_SUCCESS;",
         b'if (privateDirectory) { McpTestPublication(L"flushed", bytes, offset); }\n'
         b"        DWORD moveError = ERROR_SUCCESS;"),
        (b"temporaryPath.clear();\n        ok = true;",
         b'if (privateDirectory) { McpTestPublication(L"installed", bytes, offset); }\n'
         b"        temporaryPath.clear();\n        ok = true;"),
    )
    # Do not continue calling a checkpoint "flushed" or "installed" if a
    # future publisher removes or reorders the operation behind that name.
    order = (gates[0][0], b"if (!WriteFile(file,", gates[1][0], b"if (offset != bytes.size())",
             b"if (!FlushFileBuffers(file))", b"CloseHandle(file);", gates[2][0], b"if (MoveFileExW(",
             b"MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH", b"if (moveError != ERROR_SUCCESS)",
             b"temporaryPath.clear();\n        ok = true;")
    normalized = body.replace(b"\r\n", b"\n")
    position = 0
    for anchor in order:
        found = normalized.find(anchor, position)
        check(found >= 0, "unexpected publication sequence")
        position = found + len(anchor)
    newline = b"\r\n" if b"\r\n" in body else b"\n"
    for before, after in gates:
        before, after = (v.replace(b"\n", newline) for v in (before, after))
        check(body.count(before) == 1, "unexpected publisher source")
        body = body.replace(before, after)
    declarations = (b"DWORD McpTestChunk(DWORD);\n"
                    b"void McpTestPublication(const wchar_t*, const std::string&, size_t);\n")
    check(not (folder / BARRIERS.name).exists(), "test header already exists")
    shutil.copyfile(BARRIERS, folder / BARRIERS.name)
    target.write_bytes(data[:begin] + declarations.replace(b"\n", newline) + body + data[end:])


# The upgrade fixture's first six operations provide independent examples
# of each possible transition. The interrupted writer uses ID 7 and ticks 70..72.
STATES = {"admit": 6, "dispatch": 5, "cancel": 3, "success": 1, "failure": 2, "unknown": 4}
POINTS = ("partial", "flushed", "installed")
MODES = (("loopback", "shared"), ("loopback", "source"), ("https", "target"))


def path_to(phase):
    if phase == "admit":
        return ["admit"]
    if phase in ("cancel", "dispatch"):
        return ["admit", phase]
    return ["admit", "dispatch", phase]


def receipt(line, number, phase, mode, recovered):
    template = STATES[phase]
    row = BASE["expected"](line, template, mode, "evidence" if number == 7 else "both", recovered)
    row["operation_id"] = f"{number:032d}"
    for key in ("queued_tick_ms", "started_tick_ms", "finished_tick_ms"):
        if row[key] is not None:
            row[key] = str(int(row[key]) + (number - template) * 10)
    return row


def separate_generations(rows, mode):
    fixed = 3 if mode[1] == "target" else 2
    tokens = [BASE["identity"](group) for group in rows]
    check(len({t[:fixed] for t in tokens}) == 1, "different owner, request or target lifetime")
    check(len({t[fixed] for t in tokens}) == len(tokens), "reused controller generation")


def proposed(lines, path, mode):
    rows = [receipt(line, 7, stage, mode, False) for line, stage in zip(lines, path)]
    check(len(rows) == len(path), "missing phase")
    compare(lines, rows)
    BASE["identity"](rows)
    check(len({r["journal"]["admitted_utc"] for r in rows}) == 1, "changed admission time")
    if len(rows) == 3:
        check(rows[1]["journal"]["dispatched_utc"] == rows[2]["journal"]["dispatched_utc"],
              "changed dispatch time")
    return [receipt(line, 7, stage, mode, True) for line, stage in zip(lines, path)]


def leftovers(image):
    return sorted(image.parent.glob(image.name + ".tmp.*"))


def compare_files(image, before, marker, pid, point, resumed):
    match = re.fullmatch(rb"([a-z]+) ([0-9]+) ([0-9]+) ([0-9a-f]{64})", marker)
    check(match and match[1].decode() == point, "publisher stopped at the wrong point")
    size, total, planned = int(match[2]), int(match[3]), match[4].decode()
    check(64 < total <= 1024 * 1024 and size == (64 if point == "partial" else total), "wrong write length")
    extras = leftovers(image)
    if point == "installed" or resumed:
        check(not extras and digest(image) != before, "replacement not installed")
        selected = image
    else:
        check(digest(image) == before and len(extras) == 1, "unpublished write changed committed state")
        selected, = extras
        check(re.fullmatch(re.escape(image.name) + rf"\.tmp\.{pid}\.[0-9]+\.[0-9]+", selected.name),
              "temporary file from another writer")
    data = selected.read_bytes()
    check(len(data) == (total if resumed else size) and data[:8] == b"KNMCPJ1\0" and
          int.from_bytes(data[8:12], "little") == total - 12, "unexpected protected file envelope")
    check(hashlib.sha256(data[:size]).hexdigest() == planned, "unexpected bytes at publication boundary")
    return {p: digest(p) for p in extras}


def publish(exe, image, mode, unlock, phase, point, command, resume):
    stages = path_to(phase)
    with ThreadPoolExecutor(max_workers=1) as pool, subprocess.Popen(
            [exe, image.parent, *mode, "publish"], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        def send(data):
            proc.stdin.write(data)
            proc.stdin.flush()

        def receive(n):
            return pool.submit(lambda: [proc.stdout.readline(8193).rstrip(b"\r\n")
                                        for _ in range(n)]).result(timeout=60)

        try:
            send(unlock + f"{phase}\n{point}\n".encode("ascii"))
            *lines, barrier = receive(len(stages) + 1)
            check(barrier == b"before" and proc.poll() is None and not leftovers(image), "missing write barrier")
            rows = proposed(lines, stages, mode)
            before = digest(image)
            send(b"write\n")
            marker, = receive(1)
            check(marker and proc.poll() is None, "writer did not stop")
            check(command("reject") == [b"rejected"], "second opener acquired the writer lease")
            check(proc.poll() is None, "writer exited before controller action")
            during = digest(image)
            check((during != before) == (point == "installed"), "unexpected publication before return")
            if resume:
                send(b"continue\n")
                check(receive(1) == [b"saved"], "resumed write failed")
            else:
                proc.kill()
            check(proc.wait(timeout=30) == (0 if resume else 1) and not proc.stdout.read(), "unexpected writer exit")
            if not resume:
                check(digest(image) == during, "process exit changed the journal")
            extras = compare_files(image, before, marker, proc.pid, point, resume)
            committed = rows if resume or point == "installed" else rows[:-1]
            return committed[-1:], extras
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=30)


def exercise(exe, root, mode, phase, point, resume=False):
    unlock = secrets.token_hex(32).encode("ascii") + b"\n"
    image = root / "operations.knmcpjournal"

    def command(action, domain=mode):
        return subprocess.run([exe, root, *domain, action], check=True, stdout=subprocess.PIPE,
                              input=unlock, timeout=60).stdout.splitlines()

    seed, original = BASE["seed"](exe, [root, *mode], unlock, command, image)
    compare(seed, [BASE["expected"](line, n, mode, "both", False) for n, line in enumerate(seed, 1)])
    initial = [BASE["expected"](line, n, mode, "both", True) for n, line in enumerate(seed, 1)]
    seventh, extras = publish(exe, image, mode, unlock, phase, point, command, resume)
    committed = digest(image)
    check((original == committed) == (not seventh), "operation admission mismatch")
    for other in MODES:
        if other != mode:
            check(command("reject", other) == [b"rejected"] and digest(image) == committed,
                  "unexpected recovery in another domain")
    compare(command("reopen" if seventh else "absent"), initial + seventh)
    check(digest(image) == committed, "recovery changed the committed file")

    # A distinct operation must publish normally without using any orphan.
    next_line, = command("extend")
    compare([next_line], [receipt(next_line, 8, "success", mode, False)])
    eighth = [receipt(next_line, 8, "success", mode, True)]
    separate_generations([initial, seventh, eighth] if seventh else [initial, eighth], mode)
    changed = digest(image)
    check(changed != committed, "new admission was not saved")
    compare(command("extended" if seventh else "extended-gap"), initial + seventh + eighth)
    check(digest(image) == changed, "repeat recovery changed the committed file")
    if extras:
        check({p: digest(p) for p in leftovers(image)} == extras, "normal publication changed an orphan")
        # Even a complete flushed temporary file cannot recreate a missing journal.
        image.unlink()
        check(command("reject") == [b"rejected"] and not image.exists(), "orphan promoted after journal loss")
    check({p: digest(p) for p in leftovers(image)} == extras, "uncommitted files changed")
    return seventh[0]["journal"]["last_recorded_phase"] if seventh else "absent"


def run_matrix(exe, folder):
    for mode in MODES:
        counts = Counter()
        for phase in STATES:
            for point in POINTS:
                root = folder / "-".join((*mode, phase, point))
                counts[exercise(exe, root, mode, phase, point)] += 1
        check(counts == dict(absent=2, admitted=5, dispatch_authorized=7, cancelled=1, engine_returned=3),
              "wrong distribution of interrupted phases")
        print(*mode, "18 interruptions", dict(counts), flush=True)
        for point in POINTS:
            root = folder / "-".join((*mode, "resume", point))
            check(exercise(exe, root, mode, "success", point, resume=True) == "engine_returned",
                  "normal publication did not recover")
        print(*mode, "3 resumed writes", flush=True)


def inputs():
    return BASE["head"](), [digest(path) for path in (UPGRADE, BASE["FIXTURE"], BARRIERS, Path(__file__))]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--msbuild", default=shutil.which("MSBuild.exe"), help="path to MSBuild.exe (VS 2022)")
    args = parser.parse_args()
    if sys.platform != "win32" or not args.msbuild:
        parser.error("use Windows with VS 2022 MSBuild on PATH or specify --msbuild")
    msbuild = Path(args.msbuild).resolve(strict=True)
    frozen = inputs()
    with tempfile.TemporaryDirectory(prefix="kn-publish-") as directory:
        folder = Path(directory).resolve()
        exe, sha = BASE["build"](msbuild, folder / "fixture", frozen[0], prepare_publication_test=prepare)
        print("Publication fixture", sha, flush=True)
        check(inputs() == frozen, "build inputs changed")
        run_matrix(exe, folder)
        check(digest(exe) == sha and inputs() == frozen, "test inputs changed")
    print("MCP journal publication passed (54 interruptions, 9 resumed writes)")


if __name__ == "__main__":
    main()
