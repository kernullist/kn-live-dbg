"""Exercise a built offline console and CPU worker with the documented SmolLM2 GGUF."""

import argparse
import contextlib
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import threading
import time


MODEL = "2e8040ceae7815abe0dcb3540b9995eaa1fa0d2ca9e797d0a635ae4433c68c2d"
QUESTION = b"What is the capital of France? Answer with just the city's name."


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def different(pin):
    return ("0" if pin[0] != "0" else "1") + pin[1:]


def wait_for_owned_worker(broker):
    import ctypes as c
    from ctypes import wintypes as w

    class ProcessEntry(c.Structure):
        _fields_ = [("size", w.DWORD), ("usage", w.DWORD), ("pid", w.DWORD), ("heap", c.c_size_t),
                    ("module", w.DWORD), ("threads", w.DWORD), ("parent", w.DWORD), ("priority", w.LONG),
                    ("flags", w.DWORD), ("name", w.WCHAR * 260)]

    api = c.WinDLL("kernel32", use_last_error=True)
    api.CreateToolhelp32Snapshot.argtypes, api.CreateToolhelp32Snapshot.restype = [w.DWORD, w.DWORD], w.HANDLE
    api.Process32FirstW.argtypes = api.Process32NextW.argtypes = [w.HANDLE, c.POINTER(ProcessEntry)]
    api.CloseHandle.argtypes = [w.HANDLE]
    deadline = time.monotonic() + 30
    while broker.poll() is None and time.monotonic() < deadline:
        snapshot = api.CreateToolhelp32Snapshot(2, 0)
        if snapshot == c.c_void_p(-1).value:
            raise c.WinError(c.get_last_error())
        try:
            entry = ProcessEntry()
            entry.size = c.sizeof(entry)
            more = api.Process32FirstW(snapshot, c.byref(entry))
            while more:
                if entry.parent == broker.pid and entry.name.casefold() == "worker.exe":
                    return
                more = api.Process32NextW(snapshot, c.byref(entry))
        finally:
            api.CloseHandle(snapshot)
        time.sleep(0.01)
    raise AssertionError("did not observe the model worker under the test's broker")


def exercise_evidence(root, args, exe, worker, env, infer):
    import ctypes

    model = args.model.resolve(strict=True)
    worker_pin = args.worker_sha256.lower()
    witness = b"operator stdin outside the reviewed evidence request"
    inspect_public = runpy.run_path(str(Path(__file__).with_name("validate-public-content.py")))["inspect"]

    def canonical(value):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()

    def call(arguments, *, data=witness, stdout=subprocess.PIPE):
        return subprocess.run([exe, "--offline", *arguments], cwd=root, env=env, input=data,
                              stdout=stdout, stderr=subprocess.PIPE, timeout=95)

    def ok(result):
        assert result.returncode == 0 and not result.stderr, (result.returncode, result.stderr)
        return json.loads(result.stdout)

    def denied(result, reason):
        assert result.returncode == 1 and not result.stdout and reason in result.stderr, (result.returncode, result.stderr)

    def evidence(action, package, *approval, pin=worker_pin, stdout=subprocess.PIPE):
        return call(["ai", action, model, MODEL, pin, package, *approval], stdout=stdout)

    packages = {}
    retained_irp = root / "owned-private-original.knirp"
    shutil.copyfile(args.irp, retained_irp)
    for family, original in (("image", args.image.resolve(strict=True)), ("irp", retained_irp)):
        package = root / (family + " review")
        notice = ok(call(["!kmon", "redact-" + family, original, package, "/acl-only", "/json"]))
        assert notice["status"] == "ready"
        if family == "irp":
            retained_irp.unlink()
        facts_path = package / "facts.knshare"
        manifest_path = package / "redaction.knredact"
        manifest = json.loads(manifest_path.read_bytes())
        before = {path.name: digest(path) for path in package.iterdir()}
        review = ok(evidence("preview", package))
        assert review["schema"] == "kn.offline_evidence_review.v1"
        request = review["request"]
        assert set(request) == {"schema", "worker_sha256", "model_sha256", "manifest_sha256", "facts_sha256", "prompt"}
        assert request["schema"] == "kn.offline_evidence_request.v1"
        assert (request["worker_sha256"], request["model_sha256"]) == (worker_pin, MODEL)
        assert (request["facts_sha256"], request["manifest_sha256"]) == (digest(facts_path), digest(manifest_path))
        approval = review["review_sha256"]
        assert hashlib.sha256(canonical(request)).hexdigest() == approval
        instruction, facts = request["prompt"].split("\n\n")
        assert ("image-comparison facts" if family == "image" else "IRP observation counts") in instruction
        assert facts.encode() == facts_path.read_bytes() and json.loads(facts) == notice["facts"]
        assert not any(s in request["prompt"] for s in (manifest["source_file_sha256"], manifest["source_path"], witness.decode()))

        result = ok(evidence("explain", package, approval.upper()))
        assert result["schema"] == "kn.offline_evidence_explanation.v1" and result["model_claims_verified"] is False
        assert result["facts"] == notice["facts"] and result["review_sha256"] == approval
        assert (result["facts_sha256"], result["manifest_sha256"]) == (digest(facts_path), digest(manifest_path))
        assert result["inference"] == ok(infer(request["prompt"].encode())) and result["inference"]["text"]
        investigation = ok(call(["ai", "investigate", package]))
        assert all(investigation[key] == result[key] for key in ("facts_sha256", "manifest_sha256", "facts"))
        assert investigation["all_verified"] is None and investigation["hypotheses"]
        prose = call(["ai", "check-claims", package], data=canonical(result))
        assert prose.returncode == 2 and not prose.stdout
        assert {path.name: digest(path) for path in package.iterdir()} == before
        for private in (review, request, result, result["inference"]):
            assert "private-evidence-bundle" in {row["rule"] for row in inspect_public("renamed.txt", canonical(private))}
        packages[family] = (package, approval, request["prompt"])
        print(f"{family} approved evidence matched direct greedy inference, {result['inference']['generated_tokens']} generated tokens")

    image_root, image_approval, _ = packages["image"]
    irp_root, irp_approval, _ = packages["irp"]
    denied(evidence("explain", image_root, irp_approval), b"review SHA-256 does not match")
    denied(evidence("explain", irp_root, different(irp_approval)), b"review SHA-256 does not match")
    other_model = root / "second approved file.gguf"
    other_model.write_bytes(b"owned alternate artifact for review only")
    alternate = [other_model, digest(other_model), worker_pin, irp_root]
    assert ok(call(["ai", "preview", *alternate]))["review_sha256"] != irp_approval
    denied(call(["ai", "explain", *alternate, irp_approval]), b"review SHA-256 does not match")
    missing = evidence("explain", irp_root)
    assert missing.returncode == 2 and not missing.stdout
    result_path = root / "selected evidence output.json"
    with result_path.open("xb") as destination:
        result = evidence("preview", irp_root, stdout=destination)
    assert result.returncode == 0 and json.loads(result_path.read_bytes())["review_sha256"] == irp_approval
    saved = root / "selected explanation.json"
    with saved.open("xb") as destination:
        result = evidence("explain", irp_root, irp_approval, stdout=destination)
    assert result.returncode == 0 and json.loads(saved.read_bytes())["review_sha256"] == irp_approval
    shared = root / "concurrent output.txt"
    marker = b"text supplied by another writer"
    with shared.open("xb") as destination:
        with subprocess.Popen([exe, "--offline", "ai", "explain", model, MODEL, worker_pin, irp_root, irp_approval],
                              cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=destination, stderr=subprocess.PIPE) as broker:
            wait_for_owned_worker(broker)
            with shared.open("ab") as writer:
                writer.write(marker)
            _, error = broker.communicate(timeout=95)
            assert broker.returncode == 1 and b"empty output file outside" in error, (broker.returncode, error)
    assert shared.read_bytes() == marker
    print("Verified that a second writer's bytes survive when the output changes during inference")
    initial = result_path.read_bytes()
    with result_path.open("ab") as destination:
        denied(evidence("explain", image_root, image_approval, stdout=destination), b"empty output file outside")
        for action in ("preview", "explain"):
            result = call(["ai", action, model, MODEL, worker_pin, image_root, "--mode", "offline"], stdout=destination)
            assert result.returncode == 2
    assert result_path.read_bytes() == initial
    inside = irp_root / "operator output.txt"
    with inside.open("xb") as destination:
        denied(evidence("preview", irp_root, stdout=destination), b"empty output file outside")
    assert inside.read_bytes() == b""
    link_target = root / "existing empty file.txt"
    link_target.touch()
    outside_alias = root / "output alias.txt"
    os.link(link_target, outside_alias)
    with outside_alias.open("ab") as destination:
        denied(evidence("preview", irp_root, stdout=destination), b"empty output file outside")
    assert link_target.read_bytes() == b""

    api = ctypes.windll.kernel32
    offline_output = root / "deferred output.txt"
    offline_output.touch()
    flags = api.GetFileAttributesW(str(offline_output))
    with offline_output.open("ab") as destination:
        assert flags != -1 and api.SetFileAttributesW(str(offline_output), flags | 0x1000)
        try:
            denied(evidence("preview", irp_root, stdout=destination), b"empty output file outside")
        finally:
            assert api.SetFileAttributesW(str(offline_output), flags)
    assert not offline_output.read_bytes()

    facts_path = irp_root / "facts.knshare"
    manifest_path = irp_root / "redaction.knredact"
    original_manifest, original_facts = manifest_path.read_bytes(), facts_path.read_bytes()
    try:
        manifest = json.loads(original_manifest)
        manifest["created_filetime"] = str(int(manifest["created_filetime"]) + 1)
        manifest_path.write_bytes(canonical(manifest))
        assert ok(evidence("preview", irp_root))["review_sha256"] != irp_approval
        denied(evidence("explain", irp_root, irp_approval), b"review SHA-256 does not match")
        injected = dict(json.loads(original_facts), source_text="unreviewed fixture text")
        facts_path.write_bytes(canonical(injected))
        manifest["facts_sha256"] = digest(facts_path)
        manifest_path.write_bytes(canonical(manifest))
        denied(evidence("preview", irp_root), b"manifest-bound disclosure package")
    finally:
        facts_path.write_bytes(original_facts)
        manifest_path.write_bytes(original_manifest)
    for path in (facts_path, manifest_path, irp_root / "store.knprivacy", inside):
        flags = api.GetFileAttributesW(str(path))
        assert flags != -1 and not flags & 0x1000
        assert api.SetFileAttributesW(str(path), flags | 0x1000)
        try:
            assert api.GetFileAttributesW(str(path)) & 0x1000
            denied(evidence("preview", irp_root), b"manifest-bound disclosure package")
        finally:
            assert api.SetFileAttributesW(str(path), flags)
    assert ok(evidence("preview", irp_root))["review_sha256"] == irp_approval
    if args.efs:
        encrypted = root / "encrypted image review"
        notice = ok(call(["!kmon", "redact-image", args.image.resolve(strict=True), encrypted, "/json"]))
        for entry in (encrypted, *encrypted.iterdir()):
            flags = api.GetFileAttributesW(str(entry))
            assert flags != -1 and flags & 0x4000, entry
        approved = ok(evidence("preview", encrypted))
        response = ok(evidence("explain", encrypted, approved["review_sha256"]))
        assert response["facts"] == notice["facts"]
        assert response["inference"] == ok(infer(approved["request"]["prompt"].encode()))
        print("Verified default EFS on the package and each file and reproduced its local explanation")

    worker.write_bytes(b"owned non-executable preview fixture" + os.urandom(32))
    try:
        fixture_pin = digest(worker)
        key = hashlib.sha256(f"worker.exe:{fixture_pin}\n".encode("utf-16-le")).hexdigest()
        cache = Path(os.environ["LOCALAPPDATA"]) / "KnLiveDbgParserRuntime-v1" / key
        assert not cache.exists()
        assert ok(evidence("preview", irp_root, pin=fixture_pin))["request"]["worker_sha256"] == fixture_pin
        assert not cache.exists()
    finally:
        shutil.copyfile(args.worker, worker)
    shutil.copyfile(args.probe, worker)
    try:
        pin = digest(worker)
        for package, old_approval, expected_prompt in packages.values():
            denied(evidence("explain", package, old_approval, pin=pin), b"review SHA-256 does not match")
            peer = ok(evidence("preview", package, pin=pin))
            assert peer["request"]["prompt"] == expected_prompt and peer["review_sha256"] != old_approval
            reply = ok(evidence("explain", package, peer["review_sha256"], pin=pin))
            assert reply["inference"]["text"] == hashlib.sha256(expected_prompt.encode()).hexdigest()
    finally:
        shutil.copyfile(args.worker, worker)
    print("Verified actual worker input for both families, stale approvals, private package integrity, resident files and output custody")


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
        capabilities = json.loads(inventory.stdout)["capabilities"]
        operations = ["offline_inference"]
        if args.image:
            syntax = b" <model.gguf> <model-sha256> <worker-sha256> <private-package>"
            assert b"--offline ai preview" + syntax in help_text.stdout
            assert b"--offline ai explain" + syntax + b" <review-sha256>" in help_text.stdout
            operations.append("offline_evidence_explanation")
        for operation in operations:
            rows = [r for r in capabilities if r["domain"] == "ai" and r["operation"] == operation]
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
        previous = output.read_bytes()
        with output.open("ab") as stdout:
            denied(run(stdout=stdout), 1, b"empty local output")
        other = Path(str(output) + ":alternate")
        with other.open("wb") as stdout:
            denied(run(stdout=stdout), 1, b"distinct from inputs")
        assert output.read_bytes() == previous and not other.read_bytes()
        unused = root / "fresh.json"
        unused.touch()
        linked = root / "another name"
        os.link(unused, linked)
        with linked.open("ab") as stdout:
            denied(run(stdout=stdout), 1, b"empty local output")
        linked.unlink()
        with unused.open("r+b") as stdout:
            stdout.seek(19)
            denied(run(stdout=stdout), 1, b"empty local output")
            assert stdout.tell() == 19
        import ctypes
        flags = unused.stat().st_file_attributes
        mark = ctypes.windll.kernel32.SetFileAttributesW
        mark.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
        mark.restype = ctypes.c_int
        with unused.open("ab") as stdout:
            assert mark(str(unused), flags | 0x1000)
            try:
                assert unused.stat().st_file_attributes & 0x1000
                denied(run(stdout=stdout), 1, b"distinct from inputs")
            finally:
                assert mark(str(unused), flags)
        assert not unused.read_bytes()
        marker = b"owned concurrent output"
        with prompt.open("rb") as stdin, unused.open("r+b") as destination:
            with subprocess.Popen([exe, "--offline", "ai", "infer", source, MODEL, worker_pin],
                                  cwd=root, env=env, stdin=stdin, stdout=destination, stderr=subprocess.PIPE) as broker:
                wait_for_owned_worker(broker)
                with unused.open("ab") as writer:
                    writer.write(marker)
                _, error = broker.communicate(timeout=95)
                assert broker.returncode == 1 and b"empty local output" in error, (broker.returncode, error)
        assert unused.read_bytes() == marker and prompt.read_bytes() == QUESTION
        # Reuse the previously refused name after the operator selects a fresh file.
        unused.unlink()
        with unused.open("xb") as destination:
            result = run(stdout=destination)
        assert result.returncode == 0 and not result.stderr and json.loads(unused.read_bytes()) == first
        print("Verified inference output protection, observed second writer and successful retry")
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
        if args.image:
            exercise_evidence(root, args, exe, worker, env, run)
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
    parser.add_argument("--image", type=Path, help="replayable native image recipe, slice or sweep for evidence checks")
    parser.add_argument("--irp", type=Path, help="native raw v2 IRP capture for evidence checks")
    parser.add_argument("--efs", action="store_true", help="also exercise the default encrypted package on an EFS-capable volume")
    parsed = parser.parse_args()
    if (bool(parsed.image) != bool(parsed.irp)) or (parsed.image and not parsed.probe):
        parser.error("supply --image, --irp and --probe together for evidence checks")
    if parsed.efs and not parsed.image:
        parser.error("--efs requires the image and IRP evidence fixtures")
    with tempfile.TemporaryDirectory(prefix="kn-offline-model-") as directory:
        exercise(Path(directory), parsed)
