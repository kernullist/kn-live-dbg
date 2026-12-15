"""Check one saved arithmetic ETL for sampled code ranges on both sides of an unload."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent))
from etl_clr_windows import Events, analyze
from etl_reader_process import WindowsFiles, file_hash, run_reader
from owned_module_benchmark import check, encoded, sha
from saved_etl_comparison import MAX_ETL, MIB, digest, local_path, original, outputs_safe, write_result


SCHEMA = "kn.etl_clr_windows.v1"
CODE_SCHEMA = "kn.etl_clr_windows.v2"


class Once(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        check(getattr(namespace, self.dest, None) is None, "repeated option")
        setattr(namespace, self.dest, value)


def unique(items):
    obj = dict(items)
    check(len(obj) == len(items), "duplicate JSON key")
    return obj


class Readers:
    def __init__(self, args, files, stack, directory):
        self.files, self.directory = files, directory
        parents = set()

        def hold(name, limit, pin=None):
            path = local_path(name)
            files.parents(stack, path.parent, parents)
            stream = stack.enter_context(files.hold(path))
            check(outputs_safe(sys.argv[1:], stream) and 0 < os.fstat(stream.fileno()).st_size <= limit,
                  "input size or output alias")
            if pin:
                check(file_hash(stream) == pin, "input hash mismatch")
            return path, stream

        self.source = digest(args.sha256.lower())
        self.binary = digest(args.exe_sha256.lower())
        self.etl, self.trace = hold(args.etl, MAX_ETL, self.source)
        self.exe, self.program = hold(args.exe, 256*MIB, self.binary)
        self.tracerpt, self.decoder = hold(files.tracerpt, 128*MIB)
        self.size = os.fstat(self.trace.fileno()).st_size
        self.prefix = ["--etl-profile", str(self.etl), "--sha256", self.source]

    def native(self, args):
        run = run_reader(self.exe, args, self.directory, 120000, 2*MIB, self.files, self.program, measure_process=True)
        raw, complete = original(run["stdout"], 2*MIB)
        check(complete and run["state"] == "exited" and run["exit_code"] in (0, 1) and not run["stderr"]["byte_count"]
              and run["image_binding"] == dict(status="matched", win32_status=0), "native reader failed")
        doc = json.loads(raw, object_pairs_hook=unique)
        check(run["exit_code"] == int(doc["status"] == "partial"), "unexpected native exit")
        return doc, raw

    def profile(self, args, version):
        doc, raw = self.native([*self.prefix, *args])
        check(doc["schema"] == f"kn.etl_profile.v{version}" and doc["status"] in ("read", "partial")
              and doc["source_sha256"] == self.source and doc["source_bytes"] == self.size,
              "profile source mismatch")
        return doc, raw

    def decode(self, events, width):
        xml = self.directory / "windows.xml"
        run = run_reader(self.tracerpt, [str(self.etl), "-o", str(xml), "-of", "XML", "-rts"],
                         self.directory, 240000, MIB, self.files, self.decoder, measure_process=True)
        check(run["state"] == "exited" and run["exit_code"] == 0 and
              run["image_binding"] == dict(status="matched", win32_status=0), "Windows trace export failed")
        with self.files.hold(xml) as stream:
            check(0 < os.fstat(stream.fileno()).st_size <= 4096*MIB, "Windows export size out of range")
            events.decode(stream, width)

    def pair(self, first, second):
        selection = ["--clr-pair", str(first), str(second)]
        page, raw = self.profile(selection, 12)
        pin = sha(raw)
        check(page["status"] == "read" and [s["sample_ordinal"] for s in page["samples"]] == [first, second],
              "pair unavailable")
        receipt, _ = self.native([*self.prefix, *selection, "--check-page", pin])
        check(receipt["schema"] == "kn.etl_page_replay.v1" and receipt["status"] == "matched" and
              receipt["source_status"] == "read" and receipt["source_sha256"] == self.source and
              receipt["page_bytes_match"] is True and receipt["expected_page_sha256"] == receipt["replayed_page_sha256"] == pin
              and (receipt["first_sample_ordinal"], receipt["second_sample_ordinal"]) == (first, second),
              "pair replay mismatch")
        path = self.directory / f"pair-{first}-{second}.json"
        with path.open("xb") as stream:
            stream.write(raw)
        out, _ = self.native(["--offline", "!kmon", "trace", str(path), "/limit", "2", "/json"])
        check(out["schema"] == "kn.execution_trace_query.v2" and out["status"] == "ok" and
              out["file_sha256"] == pin and out["source"]["reported_etl_sha256"] == self.source and
              out["reported_clr_sample_pair"] == page["clr_sample_pair"] and
              [int(s["sequence"]) for s in out["samples"]] == [first, second] and
              all(s["verified_level"] == "unqualified" and s["code_version"] is None for s in out["samples"]),
              "offline query differs from source page")
        return page, pin


def read_windows(args):
    events = Events(args.run_id.lower())
    files = WindowsFiles()
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="kn-clr-windows-")))
        files.parents(stack, directory, set())
        reader = Readers(args, files, stack, directory)
        source, raw = reader.profile(["--clr-history", "--limit", "1"], 11)
        reader.decode(events, source["log_header"]["pointer_bytes"])
        result = analyze(events, source, reader.pair, require_code=args.require_code is not None)
        check(file_hash(reader.trace) == reader.source and file_hash(reader.program) == reader.binary,
              "input changed during comparison")
        schema = CODE_SCHEMA if "window_code_observations" in result else SCHEMA
        return events, dict(schema=schema, status="partial" if result["gaps"] else "matched", etl_sha256=reader.source,
                    run_id=events.run.hex, reader_sha256=reader.binary, tracerpt_sha256=file_hash(reader.decoder),
                    profile_page_sha256=sha(raw), source_status=source["status"], records_seen=events.records,
                    source_clock=source["clock"], events_lost=source["log_header"]["events_lost"],
                    buffers_lost=source["log_header"]["buffers_lost"], loss_marker_records=source["loss_marker_records"],
                    producer_authenticated=False, **result)


def inspect(args):
    return read_windows(args)[1]


def main():
    if not outputs_safe(sys.argv[1:]):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("exe", "exe-sha256", "etl", "sha256", "run-id"):
        parser.add_argument("--"+key, required=True, action=Once)
    parser.add_argument("--require-code", action=Once, nargs=0,
                        help="require code observations on both sides of each calculation")
    result = inspect(parser.parse_args())
    return write_result(encoded(result)) or int(result["status"] != "matched")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError, struct.error, ET.ParseError):
        if outputs_safe(sys.argv[1:]):
            print("Cannot verify the saved CLR run. Check inputs, ETW records and reader results.", file=sys.stderr)
        raise SystemExit(2)
