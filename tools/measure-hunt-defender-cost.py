"""Measure an image-path hunt of the client requesting a Microsoft Defender Antivirus custom scan."""
import argparse
from contextlib import ExitStack
import ctypes as c
from ctypes import wintypes as w
from itertools import islice
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from xml.etree import ElementTree as ET
import zipfile

HERE = Path(__file__).resolve().parent
if getattr(sys.flags, "safe_path", sys.flags.isolated):
    sys.path.insert(0, str(HERE))
from etl_reader_process import WindowsFiles, check_running_image, clock_reader, file_hash, own_reader_lifetime
from hunt_defender_cost import (CHANNEL, COUNTERS, EVENTS, LIMITS, benign_archive, csv_document, event, loose_documents,
                                matches_resource, review, schedule, service_key, service_read_progress, slot, summarize, verify_archive)
from hunt_workload_process import BURDEN, ProcessSamples, finish, launch, read_original, run_reader, store
from owned_module_benchmark import check, encoded, sha
from retained_windows_events import NS, event_system
from saved_etl_comparison import local_path, outputs_safe, write_result


SERVICE = r"""
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$ErrorActionPreference = 'Stop'
$s = Get-CimInstance Win32_Service -Filter "Name='WinDefend'"
if ($null -eq $s -or $s.State -ne 'Running') {
  [pscustomobject]@{running=$false;reason='service_not_running'} | ConvertTo-Json -Compress
  exit
}
$m = Get-MpComputerStatus
if (-not $m.AntivirusEnabled) {
  [pscustomobject]@{running=$false;reason='antivirus_not_enabled'} | ConvertTo-Json -Compress
  exit
}
[pscustomobject]@{running=$true;pid=[int]$s.ProcessId;image=[Environment]::ExpandEnvironmentVariables($s.PathName.Trim('"'));product=$m.AMProductVersion;
  engine=$m.AMEngineVersion;definitions=$m.AntivirusSignatureVersion} | ConvertTo-Json -Compress
"""


def service(files):
    shell = files.system_directory / "WindowsPowerShell/v1.0/powershell.exe"
    try:
        proc = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", SERVICE], stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=25, creationflags=subprocess.CREATE_NO_WINDOW)
        if proc.returncode == 0:
            return BURDEN["decode"](proc.stdout)
    except (OSError, subprocess.TimeoutExpired):
        pass
    return dict(running=False, reason="service_status_unavailable")


class EngineCounters:
    class Raw(c.Structure):
        _fields_ = [("status", w.DWORD), ("time", w.FILETIME), ("first", c.c_int64), ("second", c.c_int64), ("count", w.DWORD)]

    def __init__(self, stack, system_directory):
        from capture_event_burden import bind
        dll = c.WinDLL(str(system_directory / "pdh.dll"))
        open_query = bind(dll, "PdhOpenQueryW", w.DWORD, w.LPCWSTR, c.c_size_t, c.POINTER(w.HANDLE))
        close = bind(dll, "PdhCloseQuery", w.DWORD, w.HANDLE)
        add = bind(dll, "PdhAddEnglishCounterW", w.DWORD, w.HANDLE, w.LPCWSTR, c.c_size_t, c.POINTER(w.HANDLE))
        self.collect = bind(dll, "PdhCollectQueryData", w.DWORD, w.HANDLE)
        self.raw = bind(dll, "PdhGetRawCounterValue", w.DWORD, w.HANDLE, c.POINTER(w.DWORD), c.POINTER(self.Raw))
        self.query, self.handles = w.HANDLE(), {}
        if open_query(None, 0, c.byref(self.query)) == 0:
            stack.callback(close, self.query)
            for name, (counter, _) in COUNTERS.items():
                h = w.HANDLE()
                if add(self.query, "\\Process(MsMpEng)\\" + counter, 0, c.byref(h)) == 0:
                    self.handles[name] = h

    def sample(self, qpc):
        begin = qpc()
        if not self.handles or self.collect(self.query):
            return None
        values = dict.fromkeys(COUNTERS)
        for name, h in self.handles.items():
            value, kind = self.Raw(), w.DWORD()
            if self.raw(h, c.byref(kind), c.byref(value)) == 0 and value.status in (0, 1) and value.first >= 0:
                values[name] = dict(type=kind.value, value=str(value.first))
        return dict(qpc=[str(begin), str(qpc())], values=values)


class ScanLog:
    def __init__(self, api, root):
        self.api, self.root = api, root
        _, raw = api.watermark(CHANNEL)
        self.watermark = self.cursor = int(event_system(ET.fromstring(raw))[1])
        self.opening = self.closing = self.scan_id = None

    def pull(self):
        from capture_event_burden import handle
        ids = " or ".join(f"EventID={n}" for n in EVENTS)
        # Select only our resource until its GUID is known. Other scan types can have different event data.
        where = (f'Data[@Name="Scan Resources"]="folder:_{self.root}"' if self.scan_id is None else
                 f'Data[@Name="Scan ID"]="{self.scan_id}"')
        query = f"*[System[({ids}) and EventRecordID>{self.cursor}] and EventData[{where}]]"
        with handle(self.api.query(None, CHANNEL, query, 0x101), self.api.close) as result:
            for _ in range(256):
                raw = self.api.read(result, 0)
                if raw is None:
                    return
                record = event(raw)
                check(record["record"] > self.cursor, "nonmonotonic Defender channel")
                self.cursor = record["record"]
                if matches_resource(record, self.root) and self.opening is None:
                    self.opening = raw
                    self.scan_id = ET.fromstring(raw).find(f"{NS}EventData/{NS}Data[@Name='Scan ID']").text
                elif self.scan_id and record["scan"] == self.scan_id.lower():
                    check(self.closing is None and record["kind"] in EVENTS[1:], "ambiguous scan terminal")
                    self.closing = raw
        raise ValueError("Defender event population outside capture limit")

    def retain(self, path):
        from capture_event_source import export_channel
        if self.opening is not None:
            store(path / "start.xml", self.opening)
            if self.closing is not None:
                store(path / "finish.xml", self.closing)
            ids = " or ".join(f"EventID={n}" for n in EVENTS)
            last = event(self.closing)["record"] if self.closing else self.cursor
            bounds = f"({ids}) and EventRecordID>{self.watermark} and EventRecordID<={last}"
            # Also retain any competing start for the same resource before this terminal record.
            query = (f'*[System[{bounds}] and EventData[Data[@Name="Scan ID"]="{self.scan_id}" or '
                     f'Data[@Name="Scan Resources"]="folder:_{self.root}"]]')
            with tempfile.TemporaryDirectory(dir=path) as temp:
                evtx = Path(temp) / "scan.evtx"
                error = export_channel(CHANNEL, query, evtx, library=self.api.library)
                if error is None:
                    with evtx.open("rb") as source:
                        data = source.read(LIMITS["scan.evtx"] + 1)
                    check(0 < len(data) <= LIMITS["scan.evtx"], "unexpected scan export size")
                    store(path / "scan.evtx", data)
                return error


def originals(path, plan, files, *, check_documents=False):
    expected = set(plan["corpus"])
    expected.update(name for name, _, _ in loose_documents(plan))
    check({p.name for p in path.iterdir()} == expected, "scan resource membership changed")
    for name, pin in plan["corpus"].items():
        raw = read_original(files, path / name, 1 << 20, pin)
        if check_documents:
            verify_archive(raw, int(name[13:16]))
    for name, i, j in loose_documents(plan):
        check(read_original(files, path / name, 8192) == csv_document(i, j), "loose CSV differs from registered contents")


def measure(path, arm, before, exe, pinned, files, samples, counters, api, plan):
    root = path / "corpus"
    cli = local_path(before["image"]).with_name("MpCmdRun.exe")
    utc = clock_reader(c.WinDLL("kernel32"), "GetSystemTimePreciseAsFileTime", False)

    def mark():
        return [str(samples.qpc()), str(utc()), str(samples.qpc())]

    with ExitStack() as scope:
        files.parents(scope, cli.parent, set())
        program = scope.enter_context(files.hold(cli))
        cli_pin = file_hash(program)
        # Defender can emit a completed custom scan for an excluded folder. Check only this arm's owned input.
        try:
            policy = subprocess.run([cli, "-CheckExclusion", "-Path", root], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=10, creationflags=subprocess.CREATE_NO_WINDOW).returncode
        except (OSError, subprocess.TimeoutExpired):
            policy = None
        current = ScanLog(api, root)
        out = scope.enter_context((path / "client.stdout.log").open("xb"))
        err = scope.enter_context((path / "client.stderr.log").open("xb"))
        pre = counters.sample(samples.qpc)
        start = samples.qpc()
        deadline = time.monotonic() + plan["timeout_ms"]/1000
        args = [cli, "-Scan", "-ScanType", "3", "-File", root]
        with launch(args, path, out, err) as child:
            check_running_image(files, child, program)
            identity = files.process_identity(child.pid, process_handle=int(child._handle))
            check(identity and identity["process_created"] != "0", "missing custom-scan client generation")
            reader = marks = gate = None
            first_sample = counters.sample(samples.qpc) if "start_trigger" in plan else None
            while child.poll() is None and time.monotonic() < deadline:
                current.pull()
                if current.opening is not None:
                    gate = dict(kind="event")
                    break
                if first_sample is not None:
                    last_sample = counters.sample(samples.qpc)
                    if service_read_progress(first_sample, last_sample, before["pid"]):
                        gate = dict(kind="service_read", samples=[first_sample, last_sample])
                        break
                time.sleep(.04)
            if arm == "observe" and gate and current.closing is None and child.poll() is None and time.monotonic() < deadline:
                first = mark()
                reader = run_reader(exe, pinned, files, samples, child, identity["process_created"], path, plan, deadline)
                marks = [first, mark()]
            # A measurement deadline does not cancel a service-wide scan. Drain this client separately.
            state = finish(child, deadline + 90)
            end = samples.qpc()
            post = counters.sample(samples.qpc)
            accounting = samples.terminal(files, child)
            check(accounting["created_100ns"] == identity["process_created"], "client handle generation changed")
            code = child.returncode
    grace = time.monotonic() + 6
    while current.closing is None and time.monotonic() < grace:
        current.pull()
        if current.closing is None:
            time.sleep(.08)
    export_error = current.retain(path)
    originals(root, plan, files)
    row = dict(state="exited" if state == "exited" else "client_timed_out", before=before, after=service(files),
                watermark=current.watermark, export_error=export_error, folder_check_exit=policy, client_sha256=cli_pin,
                client=accounting, client_exit_code=code,
                client_qpc=[str(start), str(end)], engine_samples=[pre, post], reader=reader, reader_marks=marks)
    if "start_trigger" in plan:
        row["start_signal"] = gate
    return row, bool(current.closing)


def capture(args, directory, files, stack):
    from capture_event_burden import Channel
    exe = local_path(args.exe)
    files.parents(stack, exe.parent, set())
    pinned = stack.enter_context(files.hold(exe))
    samples = ProcessSamples()
    check(1 <= args.archives <= 64, "choose 1..64 CSV archives")
    packages = {f"observations-{i:03}.zip": benign_archive(i) for i in range(args.archives)}
    plan = dict(schema="kn.defender_scan_plan.v1", run=uuid.uuid4().hex, root=str(directory), pairs=args.pairs,
                rounds=args.rounds, pause_ms=args.pause_ms, timeout_ms=args.timeout_ms, qpc_hz=str(samples.hz),
                os_build=sys.getwindowsversion().build, reader_sha256=file_hash(pinned), corpus={k: sha(v) for k, v in packages.items()})
    if args.loose_csv:
        plan.update(schema="kn.defender_scan_plan.v2", layout="archives_and_csv")
    if args.service_read_start:
        plan.update(schema="kn.defender_scan_plan.v3", layout=plan.get("layout", "archives"), start_trigger="event_or_service_read")
    order = schedule(plan)
    own_reader_lifetime()
    directory.mkdir()
    stack.enter_context(files.hold(directory, directory=True))
    plan_pin = store(directory / "plan.json", encoded(plan))
    for n, arm in order:
        root = directory / slot(n, arm) / "corpus"
        root.mkdir(parents=True)
        for name, data in packages.items():
            store(root / name, data)
        for name, i, j in loose_documents(plan):
            with (root / name).open("xb") as document:
                document.write(csv_document(i, j))
    api = Channel(files.system_directory / "wevtapi.dll")
    counters = EngineCounters(stack, files.system_directory)
    stopped, pins = None, []
    for n, arm in order:
        path = directory / slot(n, arm)
        if stopped:
            row = dict(state="not_run", reason=stopped)
        else:
            try:
                before = service(files)
                if service_key(before) is None:
                    row = dict(state="unavailable", reason=before["reason"])
                    stopped = "service_unavailable_at_admission"
                else:
                    with ExitStack() as inputs:
                        files.parents(inputs, path / "corpus", set())
                        for name in plan["corpus"]:
                            inputs.enter_context(files.hold(path / "corpus" / name))
                        for name, _, _ in loose_documents(plan):
                            inputs.enter_context(files.hold(path / "corpus" / name))
                        originals(path / "corpus", plan, files)
                        row, terminal = measure(path, arm, before, exe, pinned, files, samples, counters, api, plan)
                        if not terminal:
                            stopped = "previous_scan_unconfirmed"
            except (OSError, ValueError, ET.ParseError, KeyError) as error:
                row = dict(state="acquisition_error", reason=str(error))
                stopped = "previous_acquisition_failed"
        logs = {k: sha(read_original(files, path/k, limit)) for k, limit in LIMITS.items() if (path/k).exists()}
        pins.append(store(path / "arm.json", encoded(dict(schema="kn.defender_scan_arm.v1", plan_sha256=plan_pin,
                                                          pair=n, arm=arm, logs=logs, **row))))
    pin = store(directory / "study.json", encoded(dict(schema="kn.defender_scan_study.v1", plan_sha256=plan_pin, arms=pins)))
    return dict(study_sha256=pin, plan_sha256=plan_pin, registered_pairs=plan["pairs"])


def replay(args, directory, files):
    def get(path, limit, pin):
        return BURDEN["decode"](read_original(files, path, limit, pin))
    study = get(directory / "study.json", 8192, args.sha256)
    check(study["schema"] == "kn.defender_scan_study.v1", "unknown Defender study")
    plan = get(directory / "plan.json", 16384, study["plan_sha256"])
    order = schedule(plan)
    check(type(study["arms"]) is list and len(study["arms"]) == len(order), "missing registered scan arms")
    scans, processes, rows = set(), set(), []
    previous, stopped = 0, False
    for index, ((n, arm), pin) in enumerate(zip(order, study["arms"])):
        path = directory / slot(n, arm)
        with files.hold(path, directory=True), files.hold(path / "corpus", directory=True):
            row = get(path / "arm.json", 16384, pin)
            check(row["schema"] == "kn.defender_scan_arm.v1" and type(row["pair"]) is int and
                  (row["plan_sha256"], row["pair"], row["arm"]) == (study["plan_sha256"], n, arm), "arm differs from scan registration")
            originals(path / "corpus", plan, files, check_documents=index == 0)
            present = {name for name in LIMITS if (path/name).exists()}
            check(type(row["logs"]) is dict and row["logs"].keys() == present, "scan artifact membership mismatch")
            raw = {k: read_original(files, path/k, LIMITS[k], v) for k, v in row["logs"].items()}
        check((row["state"] == "not_run") == stopped, "scan schedule contradicts the preceding admission")
        if row["state"] in ("exited", "client_timed_out"):
            begin, end = map(int, row["client_qpc"])
            check(previous <= begin, "overlapping registered scan arms")
            previous = end
        stopped |= row["state"] in ("acquisition_error", "unavailable") or "finish.xml" not in raw
        rows.append(review(plan, row, raw, scans, processes))
    result = dict(study_sha256=args.sha256, archives_per_scan=len(plan["corpus"]), **summarize(plan, rows))
    if plan.get("layout") == "archives_and_csv":
        result["loose_csv_per_scan"] = len(plan["corpus"])*96
    return result


def safe_output(argv):
    if not any(stat.S_ISREG(os.fstat(s.fileno()).st_mode) for s in (sys.stdout, sys.stderr) if s is not None):
        return True
    paths = list(argv)
    for i, arg in enumerate(argv):
        key, eq, val = arg.partition("=")
        if key != "--directory" or not eq and i+1 == len(argv):
            continue
        try:
            base = local_path(val if eq else argv[i+1])
        except (ValueError, OSError):
            return False
        paths.extend(base/name for name in ("study.json", "plan.json"))
        for n in range(1, 17):
            for arm in ("idle", "observe"):
                path = base / slot(n, arm)
                paths.extend(path/name for name in ("arm.json", *LIMITS))
                corpus = path / "corpus"
                try:
                    if corpus.exists():
                        with ExitStack() as scope:
                            if os.name == "nt":
                                WindowsFiles().parents(scope, corpus, set())
                            entries = list(islice(corpus.iterdir(), 64*97 + 1))
                            if len(entries) > 64*97:
                                return False
                            paths.extend(entries)
                except (ValueError, OSError):
                    return False
    return outputs_safe(list(map(str, paths)))


def main():
    if not safe_output(sys.argv[1:]):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("capture", "replay"):
        p = commands.add_parser(name, allow_abbrev=False)
        p.add_argument("--directory", required=True, help="private study directory, new for capture")
        if name == "capture":
            p.add_argument("--exe", required=True, help="local x64 KnLiveDbg executable")
            p.add_argument("--pairs", type=int, default=2)
            p.add_argument("--archives", type=int, default=32, help="96 ordinary CSV documents per archive")
            p.add_argument("--loose-csv", action="store_true", help="also scan the same registered CSV documents as loose files")
            p.add_argument("--service-read-start", action="store_true", help="also admit on verified read progress by the live service")
            p.add_argument("--rounds", type=int, default=3)
            p.add_argument("--pause-ms", type=int, default=50)
            p.add_argument("--timeout-ms", type=int, default=30000, help="measurement deadline per arm")
        else:
            p.add_argument("--sha256", required=True, help="original study digest")
    args = parser.parse_args()
    try:
        check(os.name == "nt", "Windows is required for these private files")
        directory, files = local_path(args.directory), WindowsFiles()
        with ExitStack() as stack:
            files.parents(stack, directory.parent if args.command == "capture" else directory, set())
            if args.command == "capture":
                directory = directory.parent.resolve(strict=True) / directory.name
                return write_result(encoded(capture(args, directory, files, stack)))
            result = replay(args, directory, files)
            return write_result(encoded(result)) or int(not result["complete"])
    except (OSError, ValueError, TypeError, KeyError, AttributeError, ImportError, OverflowError, RecursionError,
            zipfile.BadZipFile, ET.ParseError) as error:
        if safe_output(sys.argv[1:]):
            print("Defender scan study failed: " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
