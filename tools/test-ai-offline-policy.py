"""Exercise AI policy loading and dispatch against an owned CLI and loopback HTTP receiver."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as ct
from ctypes import wintypes as w
from hashlib import sha256
import http.server
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading


def check_config_files(root, config, key, run, observed):
    cli = "openai-codex-cli"
    before = observed()
    text = f"{key}=allow-remote\r\n{key.lower()}=offline\r\nKEEP=original\r\n"
    for bom, encoding in ((b"", "utf-8"), (b"\xef\xbb\xbf", "utf-8"),
                          (b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be")):
        config.write_bytes(bom + text.encode(encoding))
        denied, saved = run(cli, "send", "save")
        assert denied["policy"] == "offline" and not denied["ok"] and saved["ok"]
        persisted = config.read_text(encoding="utf-8-sig")
        assert persisted.count(f"{key}=offline") == 2 and "KEEP=original" in persisted
    for raw in (b"\xff\xfeA", b"\xff\xfe\x00\xd8", b"\xef\xbb\xbf\xff", b"K\x00N", b"a" * (1024 * 1024 + 1)):
        config.write_bytes(raw)
        loaded, denied, saved = run(cli, "load", "send", "save")
        assert not any(r["ok"] for r in (loaded, denied, saved)) and "unreadable" in denied["source"]
        assert config.read_bytes() == raw and denied["policy"] == "offline"
    original = f"{key}=offline\nKEEP=original\n".encode()
    config.write_bytes(original)
    kernel = ct.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
    kernel.CreateFileW.restype = w.HANDLE
    kernel.CloseHandle.argtypes = [w.HANDLE]
    handle = kernel.CreateFileW(str(config), 0x80000000, 0, None, 3, 0x80, None)
    if handle == w.HANDLE(-1).value:
        raise ct.WinError(ct.get_last_error())
    try:
        denied, saved = run(cli, "send", "save")
        assert not denied["ok"] and denied["policy"] == "offline" and "unreadable" in denied["source"]
        assert not saved["ok"] and "existing AI settings" in saved["error"]
        override = run(cli, "catalog", policy="allow-remote")[0]
        assert override["policy"] == "allow-remote" and override["source"] == key
    finally:
        assert kernel.CloseHandle(handle)
    assert config.read_bytes() == original and not (root / "settings.env.tmp").exists() and observed() == before


def check_saved_protection(exe, root, config, key, run):
    spec = importlib.util.spec_from_file_location("privacy_oracle", Path(__file__).with_name("test-evidence-privacy.py"))
    privacy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(privacy)
    account = subprocess.check_output(["whoami", "/user", "/fo", "csv", "/nh"], timeout=10)
    sid = re.search(rb"S-1-(?:[0-9]+-)*[0-9]+", account).group().decode("ascii")
    encrypted = 0x4000
    encrypt = privacy.api(privacy.a, "EncryptFileW", w.BOOL, w.LPCWSTR)
    to_sddl = privacy.api(privacy.a, "ConvertSecurityDescriptorToStringSecurityDescriptorW", w.BOOL,
                          privacy.P, w.DWORD, w.DWORD, privacy.P, privacy.P)

    def dacl(path):
        descriptor, sddl = privacy.P(), ct.c_wchar_p()
        assert privacy.get_sd(str(path), 1, 4, None, None, None, None, ct.byref(descriptor)) == 0
        try:
            assert to_sddl(descriptor, 1, 4, ct.byref(sddl), None)
            controls, aces = sddl.value.split("(", 1)
            assert "P" in controls
            # Windows can set SE_DACL_AUTO_INHERITED while preserving the
            # protected state and every ordered ACE, including its flags.
            return controls.replace("AI", ""), aces
        finally:
            privacy.free(ct.cast(sddl, privacy.P))
            privacy.free(descriptor)

    def no_staging():
        assert not list(root.glob(config.name + ".kn-ai-*"))

    cli = "openai-codex-cli"
    for mode in ("acl", "efs"):
        empty = root / ("private-before-write-" + mode)
        subprocess.run([exe, "--create-private-settings", empty, mode], check=True, timeout=10)
        assert empty.stat().st_size == 0
        privacy.acl(empty, sid, root=True)
        if mode == "efs":
            assert privacy.attributes(str(empty)) & encrypted
        empty.unlink()

    config.unlink()
    recovery = Path(str(config) + ".kn-ai-" + "8" * 32 + ".previous")
    recovery.write_bytes(f"{key}=offline\n".encode())
    denied, saved = run(cli, "send", "save")
    assert denied["policy"] == "offline" and not denied["ok"] and not saved["ok"]
    assert not config.exists() and recovery.read_bytes() == f"{key}=offline\n".encode()
    recovery.unlink()
    sentinel = Path(str(config) + ".tmp")
    sentinel.write_bytes(b"unrelated existing file")
    assert run(cli, "policy", "offline", "save")[-1]["ok"]
    privacy.acl(config, sid, root=True)
    assert run(cli, "load")[0]["policy"] == "offline"
    no_staging()

    original = f"{key}=offline\nKEEP=original\n".encode()
    config.write_bytes(original)
    privacy.replace_acl(config, f"D:P(A;;FA;;;{sid})")
    assert encrypt(str(config)) and privacy.attributes(str(config)) & encrypted
    stream = Path(str(config) + ":kn-policy-test")
    stream.write_bytes(b"owned stream")
    old_dacl = dacl(config)
    lock_path = Path(str(config) + ".kn-ai-save.lock")
    lock_path.write_bytes(b"separate save in progress")
    assert not run(cli, "save")[0]["ok"] and lock_path.read_bytes() == b"separate save in progress"
    lock_path.unlink()
    held = privacy.open_file(str(config), 0x80000000, 1, None, 3, 0, None)
    assert held != privacy.INVALID
    try:
        row = run(cli, "save")[0]
        assert not row["ok"] and "could not publish" in row["error"]
    finally:
        assert privacy.close(held)
    no_staging()
    assert config.read_bytes() == original and dacl(config) == old_dacl
    assert run(cli, "save")[0]["ok"] and run(cli, "load")[0]["policy"] == "offline"
    assert privacy.attributes(str(config)) & encrypted and dacl(config) == old_dacl
    assert stream.read_bytes() == b"owned stream" and b"KEEP=original" in config.read_bytes()
    no_staging()

    choices = ("offline", "allow-remote", "local-only", "offline")
    with ThreadPoolExecutor(len(choices)) as pool:
        saved = list(pool.map(lambda choice: run(cli, "policy", choice, "save")[-1], choices))
    accepted = {choice for choice, response in zip(choices, saved) if response["ok"]}
    reopened = run(cli, "load")[0]
    assert reopened["ok"] and reopened["policy"] in (accepted or {"offline"})
    assert config.read_bytes().count(key.encode() + b"=") == 1 and b"KEEP=original" in config.read_bytes()
    assert dacl(config) == old_dacl and privacy.attributes(str(config)) & encrypted and stream.read_bytes() == b"owned stream"
    assert sentinel.read_bytes() == b"unrelated existing file"
    no_staging()
    assert run(cli, "policy", "local-only", "save")[-1]["ok"] and run(cli, "load")[0]["policy"] == "local-only"
    limit = b"#" * (1024 * 1024)
    config.write_bytes(limit)
    check = run(cli, "load", "save")
    assert check[0]["ok"] and not check[1]["ok"] and config.read_bytes() == limit
    no_staging()
    config.write_bytes(original)
    print("AI settings verified private empty staging, encrypted ACL/stream preservation, blocked publication and retry")


def check_http_destinations(port, receiver, run, observed):
    before = observed()
    for host in ("localhost", "127.0.0.2", "127.1"):
        overrides = {"KNLIVEDBG_AI_BASE_URL": f"http://{host}:{port}"}
        for provider in ("openrouter", "deepseek", "openai-codex-subscription"):
            commands = ("send", "refresh") if provider == "openrouter" else ("send",)
            for row in run(provider, *commands, overrides=overrides):
                assert not row["ok"] and "requires HTTPS" in row["error"] and "AI: invalid endpoint" in row["health"], (provider, host, row)
    for scheme in ("http", "https"):
        overrides = {"KNLIVEDBG_AI_BASE_URL": f"{scheme}://fixture:owned-secret@127.0.0.1:{port}"}
        for row in run("openrouter", "send", "refresh", overrides=overrides):
            assert not row["ok"] and "embedded credentials" in row["error"] and "owned-secret" not in row["error"]
        info, = run("openrouter", "inspect-url", overrides=overrides)
        assert all("(invalid provider URL)" in text and "owned-secret" not in text for text in info.values())
    info, = run("openrouter", "inspect-url", overrides={"KNLIVEDBG_AI_BASE_URL": "https://example.invalid/v1?detail=private-fixture#fragment"})
    assert all("https://example.invalid/v1 (query or fragment omitted)" in text and "private-fixture" not in text for text in info.values())
    # A rejected destination must also stay out of both configuration views.
    overrides = {"KNLIVEDBG_AI_BASE_URL": f"http://127.0.0.1:{port}/hidden\u2066route"}
    info, = run("openrouter", "inspect-url", overrides=overrides)
    assert all("(invalid provider URL)" in text and "hidden" not in text for text in info.values())
    for row in run("openrouter", "send", "refresh", overrides=overrides):
        assert not row["ok"] and "Invalid AI provider URL" in row["error"] and "AI: invalid endpoint" in row["health"]
    # Invalid model text is still visible for local diagnosis without adding a line.
    info, = run("openai-codex-cli", "inspect-url", overrides={
        "KNLIVEDBG_AI_MODEL": "local-한글\nfake-status\u202e",
        "KNLIVEDBG_AI_REASONING_EFFORT": "test\x9bvalue",
        "KNLIVEDBG_CODEX_CLI_PATH": "example\u061cname.exe",
        "KNLIVEDBG_CODEX_CLI_WORKDIR": "X:\\folder\u200bname",
    })
    assert all(r"model: local-한글\u000afake-status\u202e" in text for text in info.values())
    for value in (r"test\u009bvalue", r"example\u061cname.exe", r"X:\folder\u200bname"):
        assert value in info["status"]
    # Destination admission precedes the OAuth credential lookup or refresh.
    row, = run("openai-codex-subscription", "send", overrides={
        "KNLIVEDBG_AI_BASE_URL": f"http://localhost:{port}", "KNLIVEDBG_CODEX_ACCESS_TOKEN": ""})
    assert not row["ok"] and "requires HTTPS" in row["error"]
    assert observed() == before

    class IPv6Loopback(http.server.HTTPServer):
        address_family = socket.AF_INET6

    try:
        server = IPv6Loopback(("::1", 0), receiver)
    except OSError as error:
        if error.winerror not in (10047, 10049):
            raise
        print("IPv6 loopback unavailable on this host")
        return
    with server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            sent, catalog = run("openrouter", "send", "refresh", overrides={
                "KNLIVEDBG_AI_BASE_URL": f"http://[::1]:{server.server_port}"})
            assert sent["ok"] and catalog["ok"]
            assert observed() == (before[0], [*before[1], ("POST", "/v1/chat/completions"), ("GET", "/models")])
        finally:
            server.shutdown()
            thread.join()
    print("Verified direct IPv6 loopback POST/GET and rejection of plaintext names and embedded credentials")


def exercise(exe, root):
    config = root / "settings.env"
    calls = root / "cli.calls"
    # The Codex transport passes "exec" as argv[1]. Python therefore opens this
    # test program in the owned working directory, even when a prompt is supplied.
    (root / "exec").write_text(
        "with open('cli.calls', 'ab') as out:\n    out.write(b'exec\\n')\nprint('owned reply')\n", encoding="utf-8")
    http_calls = []
    received_prompts = []

    class Receiver(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, data):
            body = json.dumps(data).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            http_calls.append(("GET", self.path))
            self.reply({"data": [{"id": "example/text", "name": "Text"}]})

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            http_calls.append(("POST", self.path))
            received_prompts.append(body["messages"][-1]["content"] if "messages" in body
                                    else body["input"][0]["content"][0]["text"])
            self.reply({"choices": [{"message": {"content": "owned reply"}}], "output_text": "owned reply"})

    env = {k: os.environ[k] for k in ("SystemRoot", "SystemDrive", "windir", "TEMP", "TMP") if k in os.environ}
    env["PATH"] = str(Path(env["SystemRoot"]) / "System32")
    # A Windows virtual environment may use a launcher that starts another
    # process. Approve the interpreter itself for the single-process fixture.
    image = Path(getattr(sys, "_base_executable", None) or sys.executable).resolve(strict=True)
    env.update({
        "KNLIVEDBG_CODEX_CLI_PATH": str(image), "KNLIVEDBG_CODEX_CLI_SHA256": sha256(image.read_bytes()).hexdigest(),
        "KNLIVEDBG_CODEX_CLI_WORKDIR": str(root), "KNLIVEDBG_AI_TIMEOUT_SECONDS": "5",
        "KNLIVEDBG_OPENROUTER_API_KEY": "sk-replace-me", "KNLIVEDBG_DEEPSEEK_API_KEY": "sk-replace-me",
        "KNLIVEDBG_CODEX_ACCESS_TOKEN": "sk-replace-me", "USERPROFILE": str(root),
        "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1",
    })
    settings_key = "KNLIVEDBG_AI_REMOTE_POLICY"

    def run(provider, *commands, policy=None, overrides=None):
        settings = dict(env, KNLIVEDBG_AI_PROVIDER=provider)
        if policy is not None:
            settings[settings_key] = policy
        if overrides:
            settings.update(overrides)
        proc = subprocess.run([exe, "--policy", config, *commands], cwd=root, env=settings,
                              capture_output=True, timeout=35, check=True)
        return [json.loads(line) for line in proc.stdout.splitlines()]

    def observed():
        return (calls.read_bytes().splitlines() if calls.exists() else []), list(http_calls)

    with http.server.HTTPServer(("127.0.0.1", 0), Receiver) as server:
        env["KNLIVEDBG_AI_BASE_URL"] = f"http://127.0.0.1:{server.server_port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            cli = "openai-codex-cli"
            # The older local-only spelling deliberately permits the external CLI.
            config.write_text(f"{settings_key}=local-only\nKEEP=original\n", encoding="utf-8")
            result = run(cli, "send", "policy", "OFFLINE", "send", "save")
            assert [r["ok"] for r in result] == [True, True, False, True]
            assert result[-1]["policy"] == "offline" and "blocked by offline" in result[2]["error"]
            assert observed() == ([b"exec"], [])
            saved = config.read_text(encoding="utf-8")
            assert f"{settings_key}=offline" in saved and "KEEP=original" in saved
            results = run(cli, "send", "catalog", "provider", cli, "use", "private", "use", "off")
            assert [r["ok"] for r in results] == [False, True, False, False, True]
            assert results[-1]["provider"] == "disabled" and "AI: blocked" in results[0]["health"]
            assert observed() == ([b"exec"], [])

            for provider in ("openrouter", "deepseek", "openai-codex-subscription"):
                before = observed()
                blocked = run(provider, "send")[0]
                assert not blocked["ok"] and not blocked["has_key"] and "unused under offline" in blocked["health"]
                assert observed() == before
                allowed, sent, restricted, refused = run(
                    provider, "policy", "allow-remote", "send", "policy", "offline", "send")
                assert allowed["ok"] and sent["ok"] and restricted["ok"] and not refused["ok"]
                assert not restricted["has_key"] and "blocked by offline" in refused["error"]
                after = observed()
                assert after[0] == before[0] and after[1][:-1] == before[1] and after[1][-1][0] == "POST"
            assert received_prompts == ["synthetic-operator-only"] * 3

            before = observed()
            results = run("openrouter", "refresh", "policy", "local-only", "refresh", "send",
                          "policy", "allow-remote", "refresh")
            assert [r["ok"] for r in results] == [False, True, False, False, True, True]
            assert observed() == (before[0], [*before[1], ("GET", "/models")])

            for invalid in ("", "   ", "unknown-policy"):
                before = observed()
                for from_env in (True, False):
                    config.write_text(f"{settings_key}={'allow-remote' if from_env else invalid}\n", encoding="utf-8")
                    row = run(cli, "send", policy=invalid if from_env else None)[0]
                    assert row["policy"] == "offline" and not row["ok"] and "invalid value" in row["source"]
                    assert (str(config) in row["source"]) == (not from_env)
                assert observed() == before

            config.write_text(f"{settings_key}=offline\n", encoding="utf-8")
            check_config_files(root, config, settings_key, run, observed)
            before = observed()
            check_saved_protection(exe, root, config, settings_key, run)
            assert observed() == before
            result = run(cli, "send", policy="local-only")
            assert result[0]["policy"] == "local-only" and result[0]["ok"]
            before = observed()
            result = run(cli, "policy", "unknown-policy", "send")
            assert not result[0]["ok"] and result[0]["policy"] == "offline" and not result[1]["ok"]
            assert observed() == before
            config.write_text("KEEP=original\n", encoding="utf-8")
            missing = run(cli, "send")[0]
            assert missing["ok"] and missing["policy"] == "allow-remote" and not missing["source"]
            assert observed() == ([b"exec"] * 3, before[1])
            # An inherited routing override must neither be forwarded nor silently discarded.
            before = observed()
            for name in ("http_proxy", "HtTpS_PrOxY", "ALL_PROXY", "NO_PROXY", "OPENAI_BASE_URL", "OPENAI_API_BASE"):
                for policy in ("local-only", "allow-remote"):
                    row, = run(cli, "send", policy=policy, overrides={name: "fixture-route-only"})
                    assert not row["ok"] and "proxy or endpoint" in row["error"], (name, policy)
                    assert row["health"].startswith("AI: blocked\n")
                    assert row["error"] in row["health"] and "fixture-route-only" not in json.dumps(row)
                    assert observed() == before
            # Switching providers resets the endpoint. Check key availability without sending.
            sent, switched = run(cli, "send", "provider", "openrouter", policy="allow-remote",
                                 overrides={"http_proxy": ""})
            assert sent["ok"] and switched["ok"] and switched["has_key"]
            assert observed() == ([*before[0], b"exec"], before[1])
            print(f"AI policy verified with {len(observed()[0])} owned CLI starts and {len(http_calls)} loopback requests")
            check_http_destinations(server.server_port, Receiver, run, observed)
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path, help="built evidence-disclosure-selftest.exe")
    with tempfile.TemporaryDirectory(prefix="kn-ai-policy-") as scratch:
        exercise(parser.parse_args().exe.resolve(strict=True), Path(scratch))
