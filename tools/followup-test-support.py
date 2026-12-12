"""Local command, direct console and loopback controls for historical evidence checks."""
import contextlib
import http.client
import http.server
import os
from pathlib import Path
import subprocess
import tempfile
import threading


class Runner:
    def __init__(self, cli, family, folder, env, port):
        self.cli = cli.resolve(strict=True)
        self.family = family
        self.folder = folder
        self.env = env
        self.port = port
        self.calls = 0
        self.console_calls = 0
        self.scratch = folder / "console temp"
        self.scratch.mkdir()

    def run(self, *argv, status=0, stdout=subprocess.PIPE, console=False, proposal=None, assessment=False, diagnostic=False):
        self.calls += 1
        # No mode may wait for another console command or proposal on stdin.
        r, w = os.pipe()
        with os.fdopen(r, "rb") as inp, os.fdopen(w, "wb"):
            process_env = dict(self.env, TMP=str(self.scratch), TEMP=str(self.scratch)) if console else self.env
            result = subprocess.run(argv, env=process_env, cwd=self.folder, stdin=inp if proposal is None else None,
                                    stdout=stdout, input=proposal, stderr=subprocess.PIPE, timeout=90)
        if assessment:
            assert result.returncode in (0, 1) and result.stdout and not result.stderr, (
                argv[:5], result.returncode, result.stderr[-600:])
        else:
            assert result.returncode == status, (argv[:5], result.returncode, result.stderr[-600:])
        assert b"Sanitizer" not in result.stderr
        if console:
            assert not list(self.scratch.iterdir())
            return result
        if assessment:
            return result
        if status and proposal is None:
            assert not result.stdout
        else:
            assert not result.stderr, result.stderr[-400:]
        return result if diagnostic else result.stdout

    def interactive(self, action, *tail, expected=None, error=None):
        assert (expected is None) != (error is None)
        self.console_calls += 1
        test = "ai-propose" if self.family == "propose" else f"ai-{self.family}-followup"
        p = self.run(self.cli, "--self-test", test, str(self.port), action, *tail, console=True)
        # The self-test exit code covers routing. The command's result must
        # independently match the expected bytes, including an empty failure.
        output = p.stdout.splitlines()
        assert output[0] == b"ai remote policy: allow-remote"
        assert output[-1] == b"[ai.followup.handlers] history and transcript unchanged"
        denied = b"ai claim checks require the local operator console"
        diagnostics = p.stderr.splitlines()
        assert diagnostics[:3] == [denied] * 3
        records = output[1:-1]
        if error is None:
            assert records == [expected.rstrip(b"\n")] and len(diagnostics) == 3, (
                action, self.console_calls, [len(record) for record in records], len(expected), diagnostics[3:])
        else:
            assert not records and len(diagnostics) == 4 and error in diagnostics[-1]
        assert b"\x1b" not in p.stderr


def exercise_local(args, family, callback):
    requests = []

    class Receiver(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.command)
            self.send_error(404)

        do_POST = do_GET

        def log_message(self, *args):
            pass

    with tempfile.TemporaryDirectory(prefix=f"owned {family} 검증 ") as directory, \
            http.server.HTTPServer(("127.0.0.1", 0), Receiver) as server, contextlib.ExitStack() as stack:
        listener = threading.Thread(target=server.serve_forever)
        listener.start()
        stack.callback(listener.join)
        stack.callback(server.shutdown)
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith(
            ("KNLIVEDBG_", "KERNFORGE_", "OPENAI_", "OPENROUTER_", "DEEPSEEK_", "CODEX_"))}
        env.update(KNLIVEDBG_AI_REMOTE_POLICY="allow-remote", KNLIVEDBG_AI_PROVIDER="openrouter",
                   KNLIVEDBG_AI_BASE_URL=f"http://127.0.0.1:{server.server_port}", KNLIVEDBG_OPENROUTER_API_KEY="sk-replace-me")
        callback(args, Path(directory), Runner(args.cli, family, Path(directory), env, server.server_port))
        assert not requests
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)) as control:
            control.request("GET", "/control")
            assert control.getresponse().status == 404 and requests == ["GET"]
        print("No provider requests, listener control passed")
