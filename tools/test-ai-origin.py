"""Check AI request origin at the controller, independently of the remote listener."""

import argparse
import http.server
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading


def exercise(exe, root):
    calls = []

    class Provider(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def respond(self, value):
            data = json.dumps(value).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            body = json.loads(raw)
            expected = (self.path == "/v1/chat/completions" and
                        self.headers.get("Authorization") == "Bearer sk-replace-me" and
                        body["model"] == "synthetic-model" and
                        body["messages"][-1]["content"] == "direct-control" and
                        b"private-evidence" not in raw)
            calls.append("local" if expected else "unexpected-post")
            self.respond({"choices": [{"message": {"role": "assistant", "content": "owned-answer"}}]})

        def do_GET(self):
            calls.append("unexpected-get")
            self.respond({"data": [{"id": "synthetic-model"}]})

    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(
        ("KNLIVEDBG_", "KERNFORGE_", "OPENAI_", "OPENROUTER_", "DEEPSEEK_", "CODEX_"))}
    env.update({
        "KNLIVEDBG_AI_PROVIDER": "openrouter", "KNLIVEDBG_AI_REMOTE_POLICY": "allow-remote",
        "KNLIVEDBG_AI_MODEL": "synthetic-model", "KNLIVEDBG_OPENROUTER_API_KEY": "sk-replace-me",
        "KNLIVEDBG_CODEX_AUTH_FILE": str(root / "missing-auth.json"),
        "KNLIVEDBG_CODEX_CLI_PATH": str(root / "missing.exe"),
        "KNLIVEDBG_AI_TIMEOUT_SECONDS": "3", "USERPROFILE": str(root), "CODEX_HOME": str(root),
        "TMP": str(root), "TEMP": str(root),
    })
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Provider) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            result = subprocess.run([str(exe), "--self-test", "ai-origin", str(server.server_port)],
                                    cwd=root, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
        finally:
            server.shutdown()
            thread.join()
    if calls != ["local"]:
        raise AssertionError(f"unexpected provider traffic {calls}")
    if (result.returncode != 0 or result.stderr or b"[ai.origin] denied=14 views=1 unchanged=1" not in result.stdout or
            any(marker in result.stdout for marker in (b"private-evidence", b"private-question",
                                                        b"synthetic-approval", b"sk-replace-me", b"missing.exe"))):
        raise AssertionError(f"AI origin checks failed, exit {result.returncode}")
    if any(root.iterdir()):
        raise AssertionError("temporary transcript or settings left behind")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kn-ai-origin-") as tmp:
        exercise(args.exe.resolve(strict=True), Path(tmp))
    print("PASS AI origin: one local request, 14 denials, 4 remote views and unchanged private session")
