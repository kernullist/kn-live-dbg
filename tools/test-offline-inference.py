"""Exercise a built offline console and CPU worker with the documented SmolLM2 GGUF."""

import argparse
import contextlib
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading


MODEL = "2e8040ceae7815abe0dcb3540b9995eaa1fa0d2ca9e797d0a635ae4433c68c2d"
QUESTION = b"What is the capital of France? Answer with just the city's name."


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def different(pin):
    return ("0" if pin[0] != "0" else "1") + pin[1:]


def exercise(root, args):
    source = args.model.resolve(strict=True)
    worker_pin = args.worker_sha256.lower()
    assert digest(source) == MODEL and digest(args.worker) == worker_pin
    exe = root / "KnLiveDbg.exe"
    worker = root / "KnOfflineModel.exe"
    shutil.copyfile(args.exe, exe)
    shutil.copyfile(args.worker, worker)
    # A pinned standalone worker must not admit adjacent instrumentation DLLs.
    (root / "clang_rt.asan_dynamic-x86_64.dll").write_bytes(b"owned non-executable companion")
    received = []

    class Receiver(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(self.command)
            self.send_error(404)

        do_GET = do_POST

        def log_message(self, *args):
            pass

    with http.server.HTTPServer(("127.0.0.1", 0), Receiver) as receiver, contextlib.ExitStack() as stack:
        thread = threading.Thread(target=receiver.serve_forever)
        thread.start()
        stack.callback(thread.join)
        stack.callback(receiver.shutdown)
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith(
            ("KNLIVEDBG_", "KERNFORGE_", "OPENAI_", "OPENROUTER_", "DEEPSEEK_", "CODEX_"))}
        env.update({"KNLIVEDBG_AI_REMOTE_POLICY": "allow-remote", "KNLIVEDBG_AI_PROVIDER": "openrouter",
                    "KNLIVEDBG_AI_BASE_URL": f"http://127.0.0.1:{receiver.server_port}",
                    "KNLIVEDBG_OPENROUTER_API_KEY": "sk-replace-me"})

        help_text = subprocess.run([exe, "--help"], cwd=root, env=env, check=True, capture_output=True, timeout=10)
        assert b"--offline ai infer <model.gguf> <model-sha256> <worker-sha256>" in help_text.stdout
        inventory = subprocess.run([exe, "--mode", "offline", "--capabilities"], cwd=root, env=env,
                                   check=True, capture_output=True, timeout=10)
        rows = [r for r in json.loads(inventory.stdout)["capabilities"]
                if r["domain"] == "ai" and r["operation"] == "offline_inference"]
        assert len(rows) == 1 and rows[0]["backend"] == "local_cpu" and rows[0]["availability"] == "not_probed"

        def run(data=QUESTION, model=source, model_hash=MODEL, worker_hash=worker_pin, *, stdin=None, stdout=subprocess.PIPE):
            return subprocess.run([exe, "--offline", "ai", "infer", model, model_hash, worker_hash],
                                  cwd=root, env=env, input=data if stdin is None else None, stdin=stdin,
                                  stdout=stdout, stderr=subprocess.PIPE, timeout=85)

        def denied(result, code, reason):
            assert result.returncode == code and not result.stdout and reason in result.stderr, (result.returncode, result.stderr)
            assert QUESTION not in result.stderr

        def response(result):
            assert result.returncode == 0 and result.stderr == b"", (result.returncode, result.stderr)
            notice = json.loads(result.stdout)
            assert set(notice) == {"schema", "worker_sha256", "model_sha256", "prompt_tokens", "generated_tokens", "stop", "text"}
            assert notice["schema"] == "kn.offline_inference.v1" and notice["model_sha256"] == MODEL and notice["worker_sha256"] == worker_pin
            assert 0 < notice["prompt_tokens"] <= 1440 and 0 < notice["generated_tokens"] <= 96
            assert notice["stop"] == ("token_limit" if notice["generated_tokens"] == 96 else "end_of_generation")
            return notice

        first = response(run(model_hash=MODEL.upper(), worker_hash=worker_pin.upper()))
        assert "paris" in first["text"].lower()
        second = response(run("What is the capital city of Japan? Answer with just the city name.".encode()))
        assert second["text"] != first["text"] and "tokyo" in second["text"].lower()
        print("Two independent operator questions produced Paris and Tokyo with the approved model and worker")

        prompt = root / "operator input.txt"
        prompt.write_bytes(QUESTION)
        output = root / "selected output.json"
        with prompt.open("rb") as stdin, output.open("xb") as stdout:
            result = run(stdin=stdin, stdout=stdout)
        assert result.returncode == 0 and not result.stderr and json.loads(output.read_bytes()) == first
        alias = root / "input hard link.txt"
        os.link(prompt, alias)
        with prompt.open("rb") as stdin, alias.open("ab") as stdout:
            denied(run(stdin=stdin, stdout=stdout), 1, b"distinct from inputs")
        assert prompt.read_bytes() == QUESTION
        for arguments, code in ((["--mode", "offline", "ai", "infer", prompt, MODEL, worker_pin], 5),
                                (["--offline", "ai", "infer", prompt, MODEL, worker_pin, "--mode", "observe"], 2)):
            policy = subprocess.run([exe, *arguments], cwd=root, env=env, capture_output=True, timeout=5)
            assert policy.returncode == code and json.loads(policy.stdout)["schema"] == "kn.launch_authority.v1"
            with alias.open("ab") as stdout:
                policy = subprocess.run([exe, *arguments], cwd=root, env=env, stdout=stdout, stderr=subprocess.PIPE, timeout=5)
            assert policy.returncode == code and prompt.read_bytes() == QUESTION

        denied(run(worker_hash=different(worker_pin)), 1, b"worker unavailable")
        denied(run(model_hash=different(MODEL)), 1, b"model unavailable")
        denied(run(worker_hash="a" * 63), 2, b"SHA-256 digests")
        denied(run(model=root / "missing.gguf"), 1, b"model unavailable")
        denied(run(model=str(source) + ":alternate"), 1, b"model unavailable")
        for data in (b"", b"a\x00b", b"\xff", b"x" * 8193):
            denied(run(data), 2, b"UTF-8 input")
        denied(run(b" hi" * 1470), 1, b"worker_failed")
        replacement = root / "ordinary text.gguf"
        replacement.write_bytes(b"ordinary text file, not a model")
        denied(run(model=replacement, model_hash=MODEL), 1, b"model unavailable")
        replacement_pin = digest(replacement)
        with replacement.open("r+b"):
            denied(run(model=replacement, model_hash=replacement_pin), 1, b"model unavailable")
        denied(run(model=replacement, model_hash=replacement_pin), 1, b"worker_failed")
        import _winapi
        junction = root / "model junction"
        _winapi.CreateJunction(str(source.parent), str(junction))
        try:
            denied(run(model=junction / source.name), 1, b"model unavailable")
        finally:
            junction.rmdir()
        direct = subprocess.run([worker, "--infer-v1", "0"], cwd=root, input=b"public test",
                                capture_output=True, timeout=5, env=env)
        assert direct.returncode == 2 and not direct.stdout
        if args.probe:
            shutil.copyfile(args.probe, worker)
            probe_pin = digest(args.probe)
            denied(run(), 1, b"worker unavailable")
            full = b"private-stream-witness:".ljust(8192, b"x")
            probed = run(full, worker_hash=probe_pin)
            assert probed.returncode == 0 and not probed.stderr, (probed.returncode, probed.stderr)
            assert json.loads(probed.stdout)["text"] == "test text\x1b[2J\u009b\u202e"
            assert not any(raw in probed.stdout for raw in (b"\x1b", "\u009b".encode(), "\u202e".encode(), full))
            for data, stop, count in ((b"empty-eog", "end_of_generation", 0), (b"token-limit", "token_limit", 96)):
                result = run(data, worker_hash=probe_pin)
                assert result.returncode == 0 and not result.stderr
                reply = json.loads(result.stdout)
                assert (reply["stop"], reply["generated_tokens"], bool(reply["text"])) == (stop, count, bool(count))
            for data, why in ((b"bad-magic", b"invalid worker reply"), (b"bad-count", b"invalid worker reply"),
                              (b"length-mismatch", b"invalid worker reply"), (b"short-frame", b"incomplete worker reply"),
                              (b"bad-utf8", b"invalid UTF-8"), (b"partial-failure", b"worker_failed"),
                              (b"wrong-stop", b"invalid worker reply"), (b"oversize-output", b"output_limit")):
                denied(run(data, worker_hash=probe_pin), 1, why)
            shutil.copyfile(args.worker, worker)
            print("Verified private pipe input, cache contents, terminal escaping, both stop reasons and eight rejected replies")
        assert not received and digest(source) == MODEL and digest(worker) == worker_pin
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", receiver.server_port, timeout=5)) as control:
            control.request("GET", "/listener-control")
            assert control.getresponse().status == 404 and received == ["GET"]
        print("Verified pinned files, UTF-8 bounds, local file output, alias refusal, invalid model and zero provider requests")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "worker", "model"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--worker-sha256", required=True)
    parser.add_argument("--probe", type=Path, help="optional separately built KnOfflineModelProbe.exe")
    parsed = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kn-offline-model-") as directory:
        exercise(Path(directory), parsed)
