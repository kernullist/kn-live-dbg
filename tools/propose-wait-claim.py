"""Review one offline model choice for an event or semaphore from a pinned journal."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import threading


sys.path.insert(0, str(Path(__file__).resolve().parent))
from etl_reader_process import WindowsFiles, file_hash, own_reader_lifetime
from owned_module_benchmark import check, encoded, sha, uint
from saved_etl_comparison import digest, local_path, write_result
from wait_claim_review import QUESTIONS, assess, review
from wait_lab_journal import READER
from wait_lab_store import Operation, Store, owner_sid


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("invalid command")


def arguments():
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("preview", "run"))
    for option, help_text in (
        ("exe", "trusted local KnLiveDbg.exe with KnOfflineModel.exe beside it"),
        ("exe-sha256", "approved broker digest"), ("worker-sha256", "approved worker digest"),
        ("model", "approved GGUF"), ("model-sha256", "approved GGUF digest"),
        ("slot", "zero-based slot, 0..15"), ("claim", "one historical hypothesis"),
        ("max-lines", "committed line budget, 0..32 (default 32)"),
        ("journal", "saved native wait journal, requires --sha256"), ("sha256", "exact native journal digest"),
        ("store", "private lab directory, requires --operation and --head"),
        ("operation", "recorded operation ID"), ("head", "expected latest checkpoint digest"),
        ("approve", "review_sha256 from a separate preview, required only for run"),
    ):
        parser.add_argument("--" + option, action="append", help=help_text,
                            choices=tuple(QUESTIONS) if option == "claim" else None)
    args = parser.parse_args()
    names = set()
    for key, values in vars(args).items():
        if key != "action" and values is not None:
            check(len(values) == 1, "duplicate option")
            setattr(args, key, values[0])
            names.add(key)
    required = {"exe", "exe_sha256", "worker_sha256", "model", "model_sha256", "claim", "slot"}
    required.update(("store", "operation", "head") if args.store else ("journal", "sha256"))
    if args.action == "run":
        required.add("approve")
        digest(args.approve)
    names.discard("max_lines")
    check(names == required, "unexpected or missing argument")
    for key, hi in (("slot", 15), ("max_lines", READER["MAX_LINES"])):
        value = getattr(args, key)
        if value is None:
            value = str(hi)
        check(value.isascii() and value.isdecimal() and len(value) <= 2, "invalid decimal argument")
        setattr(args, key, uint(int(value), hi))
    return args


class Inputs:
    def __init__(self, stack):
        self.stack = stack
        self.files = WindowsFiles()
        self.held = set()

    def open(self, path, limit):
        self.files.parents(self.stack, path.parent, self.held, share_directory_writes=False)
        stream = self.stack.enter_context(self.files.hold(path))
        identity = self.files.file_identity(stream)
        check(0 < identity["file_bytes"] <= limit, "file size outside budget")
        return stream, identity

    def artifacts(self, args):
        exe, model = local_path(args.exe), local_path(args.model)
        check(exe.suffix.lower() == ".exe" and model.suffix.lower() == ".gguf", "unsupported artifact")
        self.exe, self.model = exe, model
        result = {}
        for key, path, mib in (("exe", exe, 512), ("worker", exe.with_name("KnOfflineModel.exe"), 64),
                               ("model", model, 512)):
            approved = digest(getattr(args, key + "_sha256"))
            stream, identity = self.open(path, mib << 20)
            check(file_hash(stream) == approved, "artifact digest mismatch")
            if key == "exe":
                self.broker = stream
            result[key] = dict(sha256=approved, **identity)
        return result

    def ask(self, request):
        artifacts = request["artifacts"]
        command = [str(self.exe), "--offline", "ai", "propose", "choice", str(self.model), artifacts["model"]["sha256"],
                   artifacts["worker"]["sha256"], request["prompt_sha256"]]
        prompt = request["prompt"].encode("ascii")
        own_reader_lifetime()
        with subprocess.Popen(command, executable=self.exe, cwd=self.exe.parent, close_fds=True,
                              creationflags=subprocess.CREATE_NO_WINDOW, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as broker:
            watchdog = threading.Timer(90, broker.kill)
            watchdog.start()
            try:
                identity = self.files.image_binding(broker.pid, self.broker, process_handle=int(broker._handle))
                check(identity["status"] == "matched", "broker image mismatch")
                check(os.write(broker.stdin.fileno(), prompt) == len(prompt), "incomplete prompt delivery")
                broker.stdin.close()
                raw = broker.stdout.read(4097)
                check(0 < len(raw) <= 4096 and broker.wait(timeout=5) == 0, "choice unavailable")
            finally:
                watchdog.cancel()
                watchdog.join()
                if broker.poll() is None:
                    broker.kill()
                    broker.wait()
        return json.loads(raw.decode("utf-8"), object_pairs_hook=READER["unique"])


def execute(args, stack):
    inputs = Inputs(stack)
    if args.store:
        store = Store(stack, args.store)
        report, raw = Operation(store, args.operation).load()
        check(raw and report["head_sha256"] == digest(args.head), "missing or stale operation")
        source = dict(kind="lab_operation", scope=report["scope"], head_sha256=args.head,
                      operation_state=report["state"], journal_sha256=report["journal_sha256"])
    else:
        stream, identity = inputs.open(local_path(args.journal), READER["LIMIT"])
        raw = stream.read(READER["LIMIT"] + 1)
        source = dict(kind="journal", principal_sha256=sha(owner_sid().encode("ascii")),
                      file=identity, journal_sha256=digest(args.sha256))
    reviewed, reason = review(raw, source, inputs.artifacts(args), args.claim, args.slot, args.max_lines)
    if reviewed is None:
        return dict(schema="kn.wait_claim_deferred.v1", reason=reason, model_calls=0), 1
    if args.action == "preview":
        return reviewed, 0
    check(reviewed["review_sha256"] == args.approve, "review mismatch")
    response = inputs.ask(reviewed["request"])
    if args.store:
        current, _ = Operation(store, args.operation).load()
        check(current["head_sha256"] == args.head, "operation changed during inference")
    result = assess(reviewed, raw, response)
    return result, 0 if result["model_claims_verified"] else 1


def main():
    # Include argparse help and failures in the same output boundary.
    for stream in (sys.stdout, sys.stderr):
        if stream is None or not (stream.isatty() or stat.S_ISFIFO(os.fstat(stream.fileno()).st_mode)):
            return 3
    try:
        with ExitStack() as stack:
            result, code = execute(arguments(), stack)
    except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError, subprocess.SubprocessError):
        result, code = dict(schema="kn.wait_claim_error.v1", outcome="unavailable"), 2
    return 3 if write_result(encoded(result)) else code


if __name__ == "__main__":
    raise SystemExit(main())
