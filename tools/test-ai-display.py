"""Exercise KnLiveDbg AI console rendering with an owned loopback provider."""

import argparse
import http.server
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading


MARKER = "kn-live-dbg-ai-ok"
CONTROLS = "\x1b[0m\x07\x7f\x9b\u061c\u200b\u200f\u2028\u202e\u2066\u2069\ufeff"
TITLE = "title\nfake-status"
PLAN = {
    "schema": "kn-live-dbg.ai-plan.v2", "title": TITLE, "summary": "notes\r\nfake-status",
    "commands": [{"command": "lm", "purpose": "purpose\nfake-status", "risk": "read-only",
                  "backend": "native", "expected_output": "expected\u202e",
                  "requires_confirmation": True, "write_like": False}],
}
REPLIES = [
    "answer\r\nfake-status\n\nlast\rinline" + CONTROLS + " 한글😀",
    "error\nfake-status\x1b[0m\u202e",
    " \t" + MARKER + "\r\n",
    "other\nfake-status " + MARKER + "\x1b[0m",
    MARKER,
    json.dumps(PLAN, ensure_ascii=False),
    "bad-plan\nfake-status\x1b[0m",
    json.dumps({"schema": "unsupported\nfake-status\u202e", "commands": []}, ensure_ascii=False),
    json.dumps(dict(PLAN, commands=[{"command": "lm\u202e"}]), ensure_ascii=False),
]
MODELS = [
    {"metadata": {"id": "fixture/badnested"}, "id": "fixture/valid:free", "name": "local 한글😀"},
    {"id": "fixture/fallback", "name": "bad-name\nfake-status\u202e"},
    *({"id": "fixture/bad" + char + "id"} for char in
      ("\n", "\x00", "\x1b", "\x9b", "\u202e", "\u2066", " ", ";", '"', "\\", "\u00a0", "\u3000")),
    {"id": "fixture/last", "name": "last label"},
]


def check(ok, problem):
    if not ok:
        raise AssertionError(problem)


def exercise(exe, root, escape_catalog):
    calls = []

    class Provider(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, status, value, ascii_only=False):
            payload = json.dumps(value, ensure_ascii=ascii_only).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_POST(self):
            index = len(calls)
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            if (self.path != "/v1/chat/completions" or index >= len(REPLIES) or
                    self.headers.get("Authorization") != "Bearer sk-replace-me" or
                    json.loads(raw)["model"] != "synthetic-model" or b"fake-status" in raw):
                calls.append("unexpected")
                self.reply(400, {})
                return
            calls.append("post")
            if index == 1:
                self.reply(400, {"error": {"message": REPLIES[index]}})
                return
            self.reply(200, {"choices": [{"message": {"role": "assistant", "content": REPLIES[index]},
                                          "finish_reason": "length" if index == 4 else "stop"}]},
                       ascii_only=not escape_catalog)

        def do_GET(self):
            calls.append("models" if self.path == "/models" else "unexpected")
            self.reply(200, {"data": MODELS}, ascii_only=escape_catalog)

    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(
        ("KNLIVEDBG_", "KERNFORGE_", "OPENAI_", "OPENROUTER_", "DEEPSEEK_", "CODEX_"))}
    env.update({
        "KNLIVEDBG_AI_PROVIDER": "openrouter", "KNLIVEDBG_AI_REMOTE_POLICY": "allow-remote",
        "KNLIVEDBG_AI_MODEL": "synthetic-model", "KNLIVEDBG_OPENROUTER_API_KEY": "sk-replace-me",
        "KNLIVEDBG_CODEX_AUTH_FILE": str(root / "missing-auth.json"),
        "KNLIVEDBG_CODEX_CLI_PATH": str(root / "must-not-launch.exe"),
        "KNLIVEDBG_AI_TIMEOUT_SECONDS": "3", "USERPROFILE": str(root), "CODEX_HOME": str(root),
        "TMP": str(root), "TEMP": str(root),
    })
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Provider) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            result = subprocess.run([str(exe), "--self-test", "ai-display", str(server.server_port)],
                                    cwd=root, env=env, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=60)
        finally:
            server.shutdown()
            thread.join()
    check(calls == ["post"] * len(REPLIES) + ["models"], f"unexpected loopback flow {calls}")
    check(result.returncode == 0, f"handler exit {result.returncode}")
    return (result.stdout + b"\n" + result.stderr).decode("utf-8", "surrogateescape").replace("\r\n", "\n")


def verify(text):
    # Report categories only. Never echo a failed fixture's terminal controls.
    findings = []
    if any(0xdc80 <= ord(c) <= 0xdcff for c in text):
        findings.append("invalid UTF-8")
    if any((ord(c) < 32 and c != "\n") or 127 <= ord(c) <= 159 or
           c in "\u061c\u200b\u200f\u2028\u202e\u2066\u2069\ufeff" for c in text):
        findings.append("active controls")
    if any(line.startswith("fake-status") for line in text.splitlines()):
        findings.append("unprefixed status")
    if "fixture/bad" in text or "bad-name" in text:
        findings.append("unsafe model metadata")
    if text.count("response marker: ok") != 1 or text.count("response marker: missing") != 2:
        findings.append("smoke marker")
    check(not findings, "display failures: " + ", ".join(findings))
    for fragment in (
        "| answer\n| fake-status\n| \n| last\\u000dinline", r"\u001b[0m\u0007\u007f\u009b",
        r"\u061c\u200b\u200f\u2028\u202e\u2066\u2069\ufeff" + " 한글😀",
        r"error\u000afake-status\u001b[0m\u202e", r"response preview: other\u000afake-status",
        r"summary: notes\u000d\u000afake-status", r"purpose: purpose\u000afake-status",
        r"expected: expected\u202e", "raw response: bad-plan\\u000afake-status\\u001b[0m",
        r"unsupported AI plan schema: unsupported\u000afake-status\u202e",
        "control characters are not allowed", "[fixture] models 3", "local 한글😀", "last label",
        r"review\u000afake-status\u202e", r'{"note":"info\u2066"}', r"test\u000dquery",
        r"sample\u000afake-status", "| first\n| fake-status\n| last\\u001b[0m\n",
        "[fixture] display complete",
    ):
        check(fragment in text, f"missing display check {ascii(fragment)}")
    # Health once, config health and details, a request preview, then the model list.
    model = r"local-한글\u000afake-status\u202e"
    check(text.count(model) == 5, "localized model field on every configuration view")
    check(text.count("model: " + model) == 2, "config details and request preview")
    check(r"reasoning effort: effort\u001b[0m\u2066" in text, "effort field")
    check(r"matches for 'search\u000dquery\u2029end':" in text, "model search field")
    check(text.count("AI command plan: title\\u000afake-status") == 2, "loading or replaying plan")
    check(text.count("ai plan parse failed:") == 3, "invalid plan admission")
    check(text.count("previous AI command plan unchanged") == 3, "prior plan review")
    records = [json.loads(line) for line in text.splitlines() if line.startswith('"advisory')]
    check(records == ['advisory\n"quoted"\x1b\x9b\u202e\u2066\u200b'], "JSON round trip")
    tokens = {line.split()[-1] for line in text.splitlines() if line.startswith("[fixture] token ")}
    check(tokens == {"fixture/valid:free", "fixture/fallback", "fixture/last"}, "completion tokens")
    check("sk-replace-me" not in text, "credential echoed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    args = parser.parse_args()
    for escape_catalog in (True, False):
        with tempfile.TemporaryDirectory(prefix="kn-ai-display-") as tmp:
            verify(exercise(args.exe.resolve(strict=True), Path(tmp), escape_catalog))
    print("PASS AI display: replies, errors, marker, plans, models, completions, evidence and configuration fields")


if __name__ == "__main__":
    main()
