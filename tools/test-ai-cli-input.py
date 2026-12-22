"""Check operator input custody and pipe lifetimes using a disposable external CLI."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import ctypes as ct
from ctypes import wintypes as w
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time


def creation_filetime(handle):
    kernel = ct.WinDLL("kernel32", use_last_error=True)
    times = [w.FILETIME() for _ in range(4)]
    kernel.GetProcessTimes.argtypes = [w.HANDLE] + [ct.POINTER(w.FILETIME)] * 4
    assert kernel.GetProcessTimes(handle, *map(ct.byref, times))
    return times[0].dwHighDateTime * 2**32 + times[0].dwLowDateTime


def environment_digest(paths):
    encoded = json.dumps(sorted((k.upper(), v) for k, v in paths.items()))
    return sha256(encoded.encode("ascii")).hexdigest()


def child_process_check():
    # Query the effective Windows policies from the running fixture, independently
    # of the provider's checks on the suspended process and its explicit job.
    kernel = ct.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = w.HANDLE
    kernel.GetProcessMitigationPolicy.argtypes = [w.HANDLE, w.DWORD, w.LPVOID, ct.c_size_t]
    flags = w.DWORD()
    process_child_policy = 13  # ProcessChildProcessPolicy
    assert kernel.GetProcessMitigationPolicy(kernel.GetCurrentProcess(), process_child_policy,
                                             ct.byref(flags), ct.sizeof(flags))

    class JobLimits(ct.Structure):
        _fields_ = [("process_time", ct.c_int64), ("job_time", ct.c_int64), ("flags", w.DWORD),
                    ("minimum", ct.c_size_t), ("maximum", ct.c_size_t), ("active", w.DWORD),
                    ("affinity", ct.c_size_t), ("priority", w.DWORD), ("scheduling", w.DWORD)]

    kernel.QueryInformationJobObject.argtypes = [w.HANDLE, w.DWORD, w.LPVOID, w.DWORD, w.LPDWORD]
    limits = JobLimits()
    job_basic_limits = 2  # JobObjectBasicLimitInformation
    queried = kernel.QueryInformationJobObject(None, job_basic_limits, ct.byref(limits), ct.sizeof(limits), None)
    report = dict(policy=flags.value, job=bool(queried), limits=limits.flags, active=limits.active)
    try:
        helper = subprocess.run([sys.executable, "-I", "-B", "-c", "print('owned helper')"],
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=True)
        assert helper.stdout.strip() == b"owned helper" and not helper.stderr
        report["error"] = 0
    except OSError as exc:
        report["error"] = exc.winerror
    return report


def child_main():
    root = Path.cwd()
    mode = (root / "mode").read_text(encoding="ascii")
    kernel = ct.WinDLL("kernel32")
    kernel.GetCommandLineW.restype = ct.c_wchar_p
    kernel.GetCurrentProcess.restype = w.HANDLE
    row = dict(pid=os.getpid(), birth=creation_filetime(kernel.GetCurrentProcess()), argv=sys.argv[1:],
               environment=environment_digest(os.environ),
               text_in_command="synthetic-operator-only" in kernel.GetCommandLineW(),
               temp_files=sorted(p.name for p in Path(os.environ["TEMP"]).iterdir()))
    (root / "opened.new").write_text(json.dumps(row), encoding="utf-8")
    os.replace(root / "opened.new", root / "opened.json")
    if mode in ("unread", "parent-exit"):
        time.sleep(60)
    elif mode == "closed":
        sys.stdin.close()
    else:
        # Fill the stdout pipe before reading any stdin.
        sys.stdout.buffer.write(b"z" * 131072)
        sys.stdout.buffer.flush()
        data = sys.stdin.buffer.read()
        marker = b"## Operator request\n\n"
        payload = data[data.index(marker) + len(marker):]
        receipt = dict(length=len(data), payload=sha256(payload).hexdigest())
        if mode == "child-limit":
            receipt["child"] = child_process_check()
        (root / "received.json").write_text(json.dumps(receipt), encoding="utf-8")


def read_child_start(opened, runtime):
    # A visible rename does not guarantee we can already open the published file.
    deadline = time.monotonic() + 8
    while True:
        try:
            return json.loads(opened.read_bytes())
        except (FileNotFoundError, PermissionError):
            if runtime.poll() is not None or time.monotonic() >= deadline:
                raise
            time.sleep(.015)


def check_image(exe, root, env):
    path = "KNLIVEDBG_CODEX_CLI_PATH"
    pin = "KNLIVEDBG_CODEX_CLI_SHA256"
    expected = env[pin]
    other = ("0" if expected[0] != "0" else "1") + expected[1:]
    config = root / "image.env"
    opened, received = root / "opened.json", root / "received.json"
    (root / "mode").write_text("read", encoding="ascii")

    def dispatch(settings, allowed, reason, *commands):
        opened.unlink(missing_ok=True)
        received.unlink(missing_ok=True)
        proc = subprocess.run([exe, "--policy", config, *commands, "send"], cwd=root, env=settings,
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=25, check=True)
        rows = [json.loads(line) for line in proc.stdout.splitlines()]
        result = rows[-1]
        assert not proc.stderr and all(r["ok"] for r in rows[:-1])
        assert (opened.exists(), received.exists()) == (allowed, allowed), "unexpected CLI launch or input"
        assert result["ok"] == allowed and reason in result["error"], reason
        if reason in (path, pin):
            assert result["health"].startswith("AI: blocked\n") and reason in result["health"]
        elif allowed:
            assert result["health"].startswith("AI: configured\n")
        for value in (expected, other, "invalid-digest"):
            assert value.casefold() not in proc.stdout.decode("utf-8").casefold()

    for policy in ("local-only", "allow-remote"):
        settings = dict(env, KNLIVEDBG_AI_REMOTE_POLICY=policy)
        dispatch({**settings, pin: other}, False, "approved SHA-256")
        dispatch({k: v for k, v in settings.items() if k != pin}, False, pin)
        dispatch({k: v for k, v in settings.items() if k != path}, False, path)
        for malformed in (expected[:-1], expected + "0", "invalid-digest".ljust(64, "a")):
            dispatch({**settings, pin: malformed}, False, pin)
        for name in ("codex", "codex.exe", r".\codex.exe", "X:codex.exe", r"\\server\share\cli.exe",
                     r"\\?\C:\cli.exe", str(root / "run.cmd"), env[path] + ":other.exe"):
            dispatch({**settings, path: name}, False, path)
        dispatch({**settings, path: str(root / "absent.exe")}, False, "approved SHA-256")
        dispatch({**settings, pin: expected.upper()}, True, "")

    # Test saved pins and explicit environment overrides, including empty ones.
    config.write_text(f"{path}={env[path]}\n{pin}={expected}\n", encoding="utf-8")
    saved = {k: v for k, v in env.items() if k not in (path, pin)}
    dispatch(saved, True, "", "save", "load")
    dispatch({**saved, pin: other}, False, "approved SHA-256")
    dispatch({**saved, pin: ""}, False, pin)
    dispatch({**saved, path: ""}, False, path)
    dispatch(dict(saved, KNLIVEDBG_AI_REMOTE_POLICY="offline"), False, "offline")
    print("External CLI image verified for both permitted policies, saved settings and overrides")


@contextmanager
def replacement_session(exe, root, settings, config, *before_retry):
    args = [exe, "--policy", config, "send", "wait-image", *before_retry, "send", "wait-image", "send"]
    with ThreadPoolExecutor(max_workers=1) as reader, subprocess.Popen(
            args, cwd=root, env=settings, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as runtime:
        def result():
            return json.loads(reader.submit(runtime.stdout.readline).result(timeout=25))

        def resume():
            runtime.stdin.write(b"continue\n")
            runtime.stdin.flush()

        try:
            yield result, resume
            assert runtime.wait(timeout=15) == 0 and not runtime.stdout.read() and not runtime.stderr.read()
        finally:
            if runtime.poll() is None:
                runtime.kill()


def check_image_replacement(exe, root, env):
    # One runtime and one approved name throughout. Replace only the disposable
    # copy between completed requests, without changing the configured digest.
    image = Path(env["Codex_Home"]) / "검증 도구.exe"
    shutil.copyfile(exe, image)
    approved = sha256(image.read_bytes()).hexdigest()
    settings = dict(env, KNLIVEDBG_CODEX_CLI_PATH=str(image), KNLIVEDBG_CODEX_CLI_SHA256=approved,
                    KNLIVEDBG_AI_REMOTE_POLICY="local-only")
    with replacement_session(exe, root, settings, root / "settings.env") as (result, resume):
        assert result()["ok"]
        original = image.with_suffix(".approved")
        image.rename(original)
        image.write_bytes(b"unapproved replacement")
        resume()
        refused = result()
        assert not refused["ok"] and "approved SHA-256" in refused["error"]
        original.replace(image)
        resume()
        assert result()["ok"]
    image.unlink()
    print("External CLI rechecked the image after replacement and accepted the approved bytes again")


def check_working_directory(exe, root, env):
    key = "KNLIVEDBG_CODEX_CLI_WORKDIR"
    caller = root / "debugger"
    folder = root / "작업 공간 = %TEMP%"
    config = root / "folder.env"
    # Put the same benign receiver in both directories. The actual starting
    # directory determines where the receipt appears.
    script = ("import sys\nfrom pathlib import Path\n"
              "data = sys.stdin.buffer.read()\n"
              "assert b'synthetic-operator-only' in data\n"
              "Path('receipt').touch()\nprint('owned reply')\n")
    for location in (caller, folder):
        location.mkdir()
        (location / "exec").write_text(script, encoding="utf-8")
    received = folder / "receipt"
    inherited = caller / "receipt"

    def check(settings, allowed, reason=""):
        received.unlink(missing_ok=True)
        proc = subprocess.run([exe, "--policy", config, "send"], cwd=caller, env=settings,
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=25, check=True)
        row = json.loads(proc.stdout)
        assert not inherited.exists(), "CLI inherited debugger working directory"
        assert received.exists() == allowed and not proc.stderr
        assert row["ok"] == allowed and reason in row["error"], row["error"]
        if reason == key:
            assert row["health"].startswith("AI: blocked\n") and key in row["health"]

    for policy in ("local-only", "allow-remote"):
        settings = dict(env, KNLIVEDBG_AI_REMOTE_POLICY=policy)
        check({**settings, key: str(folder)}, True)
        check({k: v for k, v in settings.items() if k != key}, False, key)
        for invalid in ("", ".", "work", folder.anchor, r"X:relative", r"\\server\share\cli",
                        r"\\?\C:\cli", str(root / "absent" / ".." / folder.name), str(folder) + ":data"):
            check({**settings, key: invalid}, False, key)
        for path in (root / "missing", caller / "exec"):
            check({**settings, key: str(path)}, False, "working directory")
        assert not (root / "missing").exists()

    # Exercise reparse points at both levels without symlink privileges.
    from _winapi import CreateJunction
    link = root / "linked"
    nested = folder / "nested"
    nested.mkdir()
    (nested / "exec").write_text(script, encoding="utf-8")
    assert folder.resolve().parent == link.parent.resolve() == root.resolve()
    CreateJunction(str(folder), str(link))
    try:
        assert link.samefile(folder)
        check({**settings, key: str(link)}, False, "working directory")
        check({**settings, key: str(link / "nested")}, False, "working directory")
        assert not (nested / "receipt").exists()
    finally:
        link.rmdir()

    # A saved folder works, but an explicit empty override cannot fall back.
    config.write_text(f"{key}={folder}\n", encoding="utf-8")
    saved = {k: v for k, v in settings.items() if k != key}
    check(saved, True)
    check({**saved, key: ""}, False, key)
    with replacement_session(exe, caller, saved, config, "load") as (result, resume):
        assert result()["ok"] and received.exists()
        received.unlink()
        original = root / "original"
        assert folder.resolve().parent == root.resolve()
        folder.rename(original)
        folder.mkdir()
        (folder / "exec").write_text(script, encoding="utf-8")
        resume()
        assert result()["ok"]  # Reloading the same setting must preserve the binding.
        denied = result()
        assert not denied["ok"] and "working directory" in denied["error"]
        assert not received.exists() and not inherited.exists()
        assert folder.resolve().parent == original.resolve().parent == root.resolve()
        folder.rename(root / "replacement")
        original.rename(folder)
        resume()
        assert result()["ok"] and received.exists() and not inherited.exists()
    print("External CLI working directory verified for both policies, junctions, reload, replacement and restoration")


def check_child_limit(exe, root, env, paths):
    (root / "mode").write_text("child-limit", encoding="ascii")
    receipt = root / "received.json"
    receipt.unlink(missing_ok=True)
    # The very same program and helper must work outside the capture job.
    control = subprocess.run([env["KNLIVEDBG_CODEX_CLI_PATH"], "exec", "-"], cwd=root, env=paths,
                             input=b"## Operator request\n\ncontrol\n", capture_output=True,
                             timeout=25, check=True)
    assert not control.stderr and json.loads(receipt.read_bytes())["child"]["error"] == 0
    for policy in ("local-only", "allow-remote"):
        receipt.unlink()
        sent = subprocess.run([exe, "--policy", root / "settings.env", "send"], cwd=root,
                              env=dict(env, KNLIVEDBG_AI_REMOTE_POLICY=policy),
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=25, check=True)
        result = json.loads(sent.stdout)
        assert not sent.stderr and result["ok"], (policy, result["error"][:120])
        data = json.loads(receipt.read_bytes())
        assert data["payload"] == sha256(b"synthetic-operator-only\n").hexdigest()
        child = data["child"]
        assert child["error"] == 367, (policy, "expected ERROR_CHILD_PROCESS_BLOCKED", child)
        deny_creation, allow_secure = 1, 4
        assert child["policy"] & deny_creation and not child["policy"] & allow_secure, child
        active_limit, kill_on_close = 0x8, 0x2000
        breakaway, silent_breakaway = 0x800, 0x1000
        assert child["job"] and child["active"] == 1, child
        assert child["limits"] & active_limit and child["limits"] & kill_on_close, child
        assert not child["limits"] & (breakaway | silent_breakaway), child
    print("External CLI blocked helper creation under both policies after a successful direct control")


def exercise(exe, root):
    k = ct.WinDLL("kernel32", use_last_error=True)

    def api(name, result, *args):
        fn = getattr(k, name)
        fn.restype, fn.argtypes = result, list(args)
        return fn

    watch = api("FindFirstChangeNotificationW", w.HANDLE, w.LPCWSTR, w.BOOL, w.DWORD)
    close_watch = api("FindCloseChangeNotification", w.BOOL, w.HANDLE)
    wait = api("WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
    open_process = api("OpenProcess", w.HANDLE, w.DWORD, w.BOOL, w.DWORD)
    close = api("CloseHandle", w.BOOL, w.HANDLE)
    directory = root / "windows-temp"
    directory.mkdir()
    sentinel = directory / "existing"
    sentinel.write_bytes(b"owned sentinel")

    def notification():
        handle = watch(str(directory), False, 1)
        assert handle != w.HANDLE(-1).value
        return handle

    signal = notification()
    try:
        probe = directory / "creation-control"
        probe.write_bytes(b"")
        probe.unlink()
        assert wait(signal, 2000) == 0
    finally:
        assert close_watch(signal)

    launcher = f"import runpy\nrunpy.run_path({str(Path(__file__).resolve())!r}, run_name='cli_fixture')\n"
    (root / "exec").write_text(launcher, encoding="utf-8")
    # Supply a known parent environment. The child reports a digest, never values.
    windows = Path(os.environ["SystemRoot"])
    profile = root / "프로필 = %TEMP%"
    profile.mkdir()
    paths = {
        "SystemRoot": str(windows), "windir": str(windows), "SystemDrive": windows.drive,
        "ComSpec": str(windows / "System32" / "cmd.exe"), "PaTh": str(windows / "System32"),
        "PATHEXT": ".EXE;.CMD", "TEMP": str(directory), "TMP": str(directory),
        "HOME": str(root), "HOMEDRIVE": root.drive, "HOMEPATH": str(root)[len(root.drive):],
        "USERPROFILE": str(root), "APPDATA": str(root / "roaming"), "LOCALAPPDATA": str(root / "local"),
        # Match the native ProgramFiles directory for the fixture interpreter.
        "ProgramData": str(root / "data"), "ProgramFiles": str(root / ("x64" if sys.maxsize > 2**32 else "x86")),
        "ProgramFiles(x86)": str(root / "x86"), "ProgramW6432": str(root / "x64"), "Codex_Home": str(profile),
    }
    # A Windows virtual environment may use a launcher that starts another
    # process. Approve the interpreter itself for the single-process fixture.
    image = Path(getattr(sys, "_base_executable", None) or sys.executable).resolve(strict=True)
    env = dict(paths, KNLIVEDBG_AI_PROVIDER="openai-codex-cli", KNLIVEDBG_CODEX_CLI_PATH=str(image),
               KNLIVEDBG_CODEX_CLI_SHA256=sha256(image.read_bytes()).hexdigest(), KNLIVEDBG_CODEX_CLI_WORKDIR=str(root),
               KNLIVEDBG_AI_MODEL="default", PYTHONDONTWRITEBYTECODE="1", PYTHONNOUSERSITE="1")
    for name in ("KNLIVEDBG_CODEX_ACCESS_TOKEN", "KERNFORGE_TEST", "OpenAi_Api_Key", "CODEX_HOME_EXTRA",
                 "CODEX_API_KEY", "NODE_OPTIONS", "GIT_CONFIG_GLOBAL", "PATH_EXTRA", "UNRELATED_PRIVATE"):
        env[name] = "fixture-only"
    opened, received = root / "opened.json", root / "received.json"
    check_working_directory(exe, root, env)
    check_child_limit(exe, root, env, paths)
    check_image(exe, root, env)
    check_image_replacement(exe, root, env)
    for mode, action in (("offline", "send-long"), ("invalid", "send-invalid"), ("read", "send"),
                         ("remote", "send"), ("model", "send"), ("read", "send-long"),
                         ("closed", "send-long"), ("unread", "send-long"), ("parent-exit", "send-long")):
        opened.unlink(missing_ok=True)
        received.unlink(missing_ok=True)
        (root / "mode").write_text(mode, encoding="ascii")
        policy = {"offline": "offline", "remote": "allow-remote"}.get(mode, "local-only")
        settings = dict(env, KNLIVEDBG_AI_REMOTE_POLICY=policy, KNLIVEDBG_AI_TIMEOUT_SECONDS="2" if mode == "unread" else "15")
        if mode == "model":
            settings["KNLIVEDBG_AI_MODEL"] = "fixture-model"
        signal = notification()
        child_handle = None
        try:
            with subprocess.Popen([exe, "--policy", root / "settings.env", action], cwd=root, env=settings,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as runtime:
                try:
                    if mode in ("unread", "parent-exit"):
                        started = read_child_start(opened, runtime)
                        child_handle = open_process(0x101000, False, started["pid"])
                        assert child_handle and wait(child_handle, 0) == 258
                        assert creation_filetime(child_handle) == started["birth"]
                        if mode == "parent-exit":
                            # Kill only the owned provider, after observing its child alive.
                            assert runtime.poll() is None
                            runtime.kill()
                            assert runtime.wait(timeout=10) != 0 and wait(child_handle, 5000) == 0
                            assert not received.exists() and wait(signal, 100) == 258
                            assert started["environment"] == environment_digest(paths)
                            assert sentinel.read_bytes() == b"owned sentinel"
                            continue
                    output, errors = runtime.communicate(timeout=25)
                finally:
                    if runtime.poll() is None:
                        runtime.kill()
                assert runtime.returncode == 0 and not errors, (mode, runtime.returncode, errors[:160])
            result = json.loads(output)
            expect_input = mode in ("read", "model", "remote")
            assert result["ok"] == expect_input and wait(signal, 100) == 258, mode
            if mode in ("offline", "invalid"):
                reason = "offline" if mode == "offline" else "UTF-8"
                assert not opened.exists() and reason in result["error"]
                continue
            start = json.loads(opened.read_bytes())
            assert start["environment"] == environment_digest(paths), f"unexpected CLI environment in {mode}"
            arguments = ["-c", "model=fixture-model", "-"] if mode == "model" else ["-"]
            assert start["argv"] == arguments and not start["text_in_command"] and start["temp_files"] == ["existing"]
            if expect_input:
                text = "synthetic-operator-only" if action == "send" else 'owned input "start"\r\n' + "가" * (256 * 1024) + "\nend"
                data = json.loads(received.read_bytes())
                assert data["payload"] == sha256((text + "\n").encode("utf-8")).hexdigest()
                assert data["length"] > len(text.encode("utf-8"))
            else:
                assert not received.exists()
                if mode == "unread":
                    assert "timed out" in result["error"] and wait(child_handle, 3000) == 0
        finally:
            if child_handle:
                assert close(child_handle)
            assert close_watch(signal)
        assert sentinel.read_bytes() == b"owned sentinel"
    print("External CLI verified 19 environment entries, UTF-8 stdin, stdout backpressure, early close, timeout and parent exit cleanup, zero temp name changes")


if __name__ == "cli_fixture":
    child_main()
elif __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    exe = parser.parse_args().exe.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="kn-ai-stdin-") as owned:
        exercise(exe, Path(owned))
