"""Record cooperative Windows lock and worker queue waits or replay their time-bounded graph."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from etl_reader_process import WindowsFiles
import lock_wait_graph as evidence
import queue_wait_graph
from owned_module_benchmark import check, encoded, publish_new, sha
from saved_etl_comparison import digest, local_path, outputs_safe, write_result


class Once(argparse.Action):
    def __call__(self, parser, args, value, option_string=None):
        check(getattr(args, self.dest, None) is None, "repeated lock measurement option")
        setattr(args, self.dest, value)


def record(stack, args):
    check(os.name == "nt", "capture requires Windows x64")
    path = local_path(args.output)
    files = WindowsFiles()
    files.parents(stack, path.parent, set())
    check(not os.path.lexists(path), "a new private journal is required")
    run = secrets.token_hex(16)
    # A wedged native acquire cannot keep the invoking process blocked.
    # Use the actual interpreter so the process handle identifies the recorder.
    queue = args.scenario in queue_wait_graph.SCENARIOS
    worker = "queue_wait_capture.py" if queue else "lock_wait_capture.py"
    command = [sys._base_executable, "-I", "-B", Path(__file__).with_name(worker), args.scenario, run]
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            proc = files.process_identity(child.pid, process_handle=child._handle)
            check(proc is not None, "cannot identify lock recorder")
            raw, errors = child.communicate(timeout=35)
            check(child.returncode == 0 and not errors, "lock recorder failed to finish")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
    reader = queue_wait_graph if queue else evidence
    graph = reader.graph(raw, expected_process=proc, expected_run=run)
    check(graph["scenario"] == args.scenario and graph["cleanup_confirmed"], "unverified lock recorder teardown")
    check(outputs_safe(sys.argv[1:]), "output collision")
    pin = publish_new(path, lambda stream: stream.write(raw))
    check(pin == graph["journal_sha256"], "published lock journal differs from recorder")
    schema = "kn.queue_wait_receipt.v1" if queue else "kn.lock_wait_receipt.v1"
    return (dict(schema=schema, journal_sha256=pin, status=graph["status"],
                 graph_sha256=sha(encoded(graph)), control_verified=graph["control_verified"],
                 cleanup_confirmed=True, potential_cycles=len(graph["cycles"])), int(graph["status"] != "evaluated"))


def replay(stack, args):
    path = local_path(args.journal)
    check(stat.S_ISREG(path.stat().st_mode), "a regular lock journal is required")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    stream = stack.enter_context(os.fdopen(os.open(path, flags), "rb"))
    check(stat.S_ISREG(os.fstat(stream.fileno()).st_mode) and outputs_safe(sys.argv[1:], stream), "unsafe input or output")
    raw = stream.read(evidence.LIMIT+1)
    check(len(raw) <= evidence.LIMIT and sha(raw) == digest(args.sha256.lower()), "journal size or hash mismatch")
    first = json.loads(raw[:8193].split(b"\n", 1)[0].decode("utf-8"), object_pairs_hook=evidence.unique)
    if isinstance(first, dict) and first.get("schema") == queue_wait_graph.SCHEMA:
        return queue_wait_graph.render(raw, args.at_qpc, args.check_graph)
    return evidence.render(raw, args.at_qpc, args.check_graph)


def main():
    if not outputs_safe(sys.argv[1:]):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_subparsers(required=True, dest="action")
    capture = modes.add_parser("capture", allow_abbrev=False, help="run a bounded workload on private locks or a FIFO")
    capture.add_argument("--scenario", choices=evidence.SCENARIOS + queue_wait_graph.SCENARIOS, required=True, action=Once,
                         help="fan-in has two readers waiting on the writer's mutex, queue-all occupies both workers")
    capture.add_argument("--output", action=Once, required=True, help="new private journal path")
    reader = modes.add_parser("replay", allow_abbrev=False, help="derive a wait graph from one original recording")
    reader.add_argument("--journal", required=True, action=Once)
    reader.add_argument("--sha256", required=True, action=Once, help="original journal SHA-256")
    reader.add_argument("--at-qpc", action=Once, help="show active edges and cycles at a positive QPC tick")
    reader.add_argument("--check-graph", action=Once, help="check the exact graph bytes against a lowercase SHA-256")
    args = parser.parse_args()
    with ExitStack() as stack:
        result, status = (record if args.action == "capture" else replay)(stack, args)
        if not outputs_safe(sys.argv[1:]):
            return 2
        return write_result(encoded(result)) or status


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.TimeoutExpired) as exc:
        if outputs_safe(sys.argv[1:]):
            print(f"lock measurement failed: {exc}", file=sys.stderr)
        raise SystemExit(2)
