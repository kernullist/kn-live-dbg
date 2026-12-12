"""Review one bounded proposal, obtain a local choice and check it against the original bytes."""
import argparse
from contextlib import ExitStack
import io
import json
import os
import stat
import subprocess
import sys
import threading
import time

from etl_reader_process import WindowsFiles, file_hash, own_reader_lifetime
from owned_module_benchmark import check, encoded, fields, sha, uint
from saved_etl_comparison import digest, local_path, write_result


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("invalid command")


def arguments(description, questions, options, *, port=False):
    parser = Parser(description=description, allow_abbrev=False)
    parser.add_argument("action", choices=("preview", "run"))
    for option, help_text in (
        ("exe", "trusted local KnLiveDbg.exe with KnOfflineModel.exe beside it"),
        ("exe-sha256", "approved broker digest"), ("worker-sha256", "approved worker digest"),
        ("model", "approved GGUF"), ("model-sha256", "approved GGUF digest"),
        *options,
        ("approve", "review_sha256 from a separate preview, required only for run"),
    ):
        parser.add_argument("--" + option, action="append", help=help_text,
                            choices=tuple(questions) if option == "claim" else None)
    if port:
        parser.add_argument("--completion-port", action="append_const", const=True,
                            help="use the directory completion-port reader")
    args = parser.parse_args()
    names = set()
    for key, values in vars(args).items():
        if key != "action" and values is not None:
            check(len(values) == 1, "duplicate option")
            setattr(args, key, values[0])
            names.add(key)
    required = {"exe", "exe_sha256", "worker_sha256", "model", "model_sha256", "claim"}
    if args.action == "run":
        required.add("approve")
        digest(args.approve)
    check(required <= names, "missing argument")
    return args, names - required


def number(value, hi, digits):
    check(value.isascii() and value.isdecimal() and len(value) <= digits, "invalid decimal argument")
    return uint(int(value), hi)


def prompt(question, rules, values):
    lines = ["Assess one historical claim.", question, *rules, "Null means unknown."]
    lines += [name + " = " + json.dumps(value, separators=(",", ":")) for name, value in values.items()]
    lines += ["Answer with one letter.", "A. Yes, supported by these facts.", "B. No, refuted by these facts.",
              "C. Insufficient evidence."]
    return "\n".join(lines)


def propose(report, source, artifacts, claim, observation, family, proposal_schema, target, *, views=False):
    check(claim in report["plan"]["hypotheses"], "claim unavailable for this operation")
    if report["status"] != "evaluated":
        return None, report["stop_reason"]
    question, available = observation(report, claim)
    if not available:
        return None, "no_relevant_observations"
    check(question.isascii() and 0 < len(question) <= 8192, "invalid prompt")
    # Preselect a single witness per required group. An undecidable
    # hypothesis can still be posed with the available observations.
    hypothesis = next(h for h in report["hypotheses"] if h["claim"] == claim)
    ids = [group[0] for group in hypothesis["required_evidence_groups"]] or available
    check(set(ids).issubset(available), "missing evidence in the projection")
    if views:
        # WCT identifies the requested generation in target. The journal
        # policies also bind a distinct issuer for the collection.
        binding = target
        budget = dict(max_views=report["plan"]["max_views"])
        check(len(ids) <= report["plan"]["max_evidence_ids_per_claim"], "too many citations")
    else:
        binding = dict(issuer=report["issuer"], **target)
        budget = dict(max_lines=report["plan"]["max_committed_lines"])
    choices = {}
    for letter, verdict in (("A", "supported"), ("B", "refuted")):
        row = dict(claim=claim, verdict=verdict, evidence_ids=ids)
        choices[letter] = dict(schema=proposal_schema, policy=report["policy"], receipt_sha256=report["receipt_sha256"],
                               **binding, claims=[row])
    choices["C"] = None
    request = dict(schema=family + "_request.v1", source=source, artifacts=artifacts, **target, claim=claim,
                   **budget, max_model_calls=1, live_reads=False,
                   transfer_authorized=False, prompt=question, prompt_sha256=sha(question.encode("ascii")), choices=choices)
    return dict(schema=family + "_review.v1", request=request, review_sha256=sha(encoded(request))), None


def assess(reviewed, raw, response, investigate, family, *targets):
    request = reviewed["request"]
    fields(response, "schema worker_sha256 model_sha256 prompt_sha256 prompt_tokens choice model_claims_verified",
           "offline response")
    choice = response["choice"]
    check(response["schema"] == "kn.offline_choice.v1" and response["model_claims_verified"] is False and
          response["prompt_sha256"] == request["prompt_sha256"] and
          all(response[key + "_sha256"] == request["artifacts"][key]["sha256"] for key in ("worker", "model")) and
          uint(response["prompt_tokens"], 1440) and choice in ("A", "B", "C"), "invalid offline choice")
    proposal = request["choices"][choice]
    investigation = None
    outcome = "abstained"
    if proposal:
        investigation = investigate(raw, request, io.BytesIO(encoded(proposal)))
        checks = investigation["proposal_checks"]
        check(len(checks) == 1 and checks[0]["claim"] == request["claim"], "missing single-claim decision")
        outcome = "not_verified"
        if investigation["status"] == "evaluated" and checks[0]["result"] == "verified":
            if "max_views" in request:
                # The WCT checker judges claims about observations. Check
                # consumption of every recorded view, including failed calls.
                plan = investigation["plan"]
                complete = 0 < plan["evaluated_views"] == plan["required_views"] <= request["max_views"]
            else:
                complete = investigation["replay_status"] == "complete"
            outcome = "verified" if complete else "incomplete"
    return dict(schema=family + "_assessment.v1", review_sha256=reviewed["review_sha256"],
                source=request["source"], claim=request["claim"], **{key: request[key] for key in targets},
                response=response, outcome=outcome, model_claims_verified=outcome == "verified",
                proposal=proposal, investigation=investigation)


def unique(pairs):
    record = dict(pairs)
    check(len(record) == len(pairs), "duplicate response field")
    return record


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

    def snapshot(self, path, pin, limit, kind, **context):
        from wait_lab_store import owner_sid

        stream, identity = self.open(local_path(path), limit)
        source = dict(kind=kind, principal_sha256=sha(owner_sid().encode("ascii")),
                      file=identity, **{kind + "_sha256": digest(pin)}, **context)
        return stream.read(limit + 1), source

    def journal(self, args, limit, **context):
        return self.snapshot(args.journal, args.sha256, limit, "journal", **context)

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

    def ask(self, request, *, receipt=None, admission_sha256=None, costs=None):
        artifacts = request["artifacts"]
        mode = "choice" if admission_sha256 is None else "choice-receipt"
        command = [str(self.exe), "--offline", "ai", "propose", mode, str(self.model),
                   artifacts["model"]["sha256"], artifacts["worker"]["sha256"], request["prompt_sha256"]]
        if admission_sha256 is not None:
            command.append(digest(admission_sha256))
        prompt = request["prompt"].encode("ascii")
        job = own_reader_lifetime()
        if costs is not None:
            from claim_cost_capture import measure
            with measure(*job, costs):
                return self._dispatch(command, prompt, receipt)
        return self._dispatch(command, prompt, receipt)

    def _dispatch(self, command, prompt, receipt):
        start = time.perf_counter_ns()
        try:
            child = subprocess.Popen(command, executable=self.exe, cwd=self.exe.parent, close_fds=True,
                                     creationflags=subprocess.CREATE_NO_WINDOW, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        except OSError as exc:
            if receipt is not None:
                receipt.update(state="launch_error", elapsed_ns=str(time.perf_counter_ns() - start),
                               os_error=getattr(exc, "winerror", None) or exc.errno)
            raise
        with child as broker:
            identity, raw, delivered, finished = None, b"", False, False
            expired = threading.Event()

            def stop():
                expired.set()
                broker.kill()

            deadline = time.perf_counter_ns() + 90_000_000_000
            watchdog = threading.Timer(90, stop)
            watchdog.start()
            try:
                identity = self.files.image_binding(broker.pid, self.broker, process_handle=int(broker._handle))
                check(identity["status"] == "matched", "broker image mismatch")
                # A matching handle can still be available after the watchdog
                # requested termination. Do not begin a late pipe write.
                check(not expired.is_set() and time.perf_counter_ns() < deadline, "choice expired")
                check(os.write(broker.stdin.fileno(), prompt) == len(prompt), "incomplete prompt delivery")
                broker.stdin.close()
                delivered = True
                raw = broker.stdout.read(4097)
                check(0 < len(raw) <= 4096, "choice unavailable")
                broker.wait(timeout=5)
                finished = True
                check(broker.returncode == 0, "choice unavailable")
            finally:
                watchdog.cancel()
                watchdog.join()
                timed_out = expired.is_set() or time.perf_counter_ns() >= deadline
                if broker.poll() is None:
                    broker.kill()
                    broker.wait()
                if receipt is not None:
                    # During termination the exit code can already be visible
                    # while GetProcessTimes still reports a zero exit time.
                    from ctypes import wintypes as w
                    from wait_lab_store import K, api

                    wait = api(K, "WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
                    check(wait(int(broker._handle), 5000) == 0, "broker termination not confirmed")
                    receipt.update(state="timeout" if timed_out else "exited" if finished else "failed",
                                   elapsed_ns=str(time.perf_counter_ns() - start), exit_code=broker.returncode,
                                   image_binding=identity, process_times=self.files.final_process_times(broker),
                                   prompt_delivered=delivered, stdout_hex=raw.hex())
        check(not timed_out, "choice expired")
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)

    def decide(self, args, raw, assessment, family, reviewed, reason, recheck=None):
        if reviewed is None:
            return dict(schema=family + "_deferred.v1", reason=reason, model_calls=0), 1
        if args.action == "preview":
            return reviewed, 0
        check(reviewed["review_sha256"] == args.approve, "review mismatch")
        response = self.ask(reviewed["request"])
        if recheck is not None:
            recheck()
        result = assessment(reviewed, raw, response)
        return result, 0 if result["model_claims_verified"] else 1


def main(family, execute):
    # Include argparse help and failures in the same output boundary.
    for stream in (sys.stdout, sys.stderr):
        if stream is None or not (stream.isatty() or stat.S_ISFIFO(os.fstat(stream.fileno()).st_mode)):
            return 3
    try:
        with ExitStack() as stack:
            result, code = execute(stack)
    except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError, subprocess.SubprocessError):
        result, code = dict(schema=family + "_error.v1", outcome="unavailable"), 2
    return 3 if write_result(encoded(result)) else code
