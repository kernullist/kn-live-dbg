"""Common Windows process accounting and original native receipts for paired image-path workloads."""
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
from pathlib import Path
import runpy
import subprocess
import time

from etl_reader_process import check_running_image, clock_reader
from hunt_observation_latency import observations
from owned_module_benchmark import IO_FIELDS, check, decimal, fields, publish_new, sha, uint
from saved_etl_comparison import digest


BURDEN = runpy.run_path(str(Path(__file__).with_name("replay-hunt-process-burden.py")))


def store(path, data):
    return publish_new(path, lambda f: f.write(data))


# Capture computes the digest after reading. An explicit JSON null on replay is invalid.
_NO_PIN = object()


def read_original(files, path, limit, pin=_NO_PIN):
    with files.hold(path) as opened:
        data = opened.read(limit + 1)
    check(len(data) <= limit and (pin is _NO_PIN or sha(data) == digest(pin)), "size or digest mismatch for " + path.name)
    return data


class ProcessSamples:
    class Memory(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD), ("peak", ctypes.c_size_t),
                    ("working_set", ctypes.c_size_t), ("other", ctypes.c_size_t * 6)]

    def __init__(self):
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.qpc = clock_reader(kernel, "QueryPerformanceCounter", True)
        self.hz = clock_reader(kernel, "QueryPerformanceFrequency", True)()
        self.io = kernel.GetProcessIoCounters
        self.io.argtypes, self.io.restype = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_ulonglong * 6)], wintypes.BOOL
        self.memory = kernel.K32GetProcessMemoryInfo
        self.memory.argtypes = [wintypes.HANDLE, ctypes.POINTER(self.Memory), wintypes.DWORD]
        self.memory.restype = wintypes.BOOL

    def memory_bytes(self, process, field):
        value = self.Memory()
        value.cb = ctypes.sizeof(value)
        if self.memory(int(process._handle), ctypes.byref(value), value.cb) and getattr(value, field):
            return str(getattr(value, field))
        return None

    def accounting(self, files, process):
        row = files.final_process_times(process)
        check(row.pop("win32") == 0, "process accounting unavailable")
        values = (ctypes.c_ulonglong * 6)()
        ok = self.io(int(process._handle), ctypes.byref(values))
        row["io"] = dict(zip(IO_FIELDS, map(str, values))) if ok else None
        row["peak_working_set_bytes"] = self.memory_bytes(process, "peak")
        return row

    def terminal(self, files, process):
        return self.accounting(files, process)


@contextmanager
def launch(command, cwd, stdout, stderr, env=None):
    child = subprocess.Popen(command, cwd=cwd, env=env, stdout=stdout, stderr=stderr, stdin=subprocess.DEVNULL,
                             creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        yield child
    finally:
        if child.poll() is None:
            child.kill()
        child.wait()


def finish(child, deadline):
    try:
        child.wait(max(0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()
        return "timed_out"
    return "exited"


def run_reader(exe, pinned, files, samples, child, generation, path, plan, deadline, cancel=None):
    command = [exe, "--hunt-process-burden", str(plan["rounds"]), str(plan["pause_ms"]), str(child.pid), generation,
               "--latency", "--qpc-windows", "--output", path / "hunt.json"]
    with (path / "receipt.json").open("xb") as out, (path / "reader.stderr.log").open("xb") as err:
        begin = samples.qpc()
        with launch(command, path, out, err) as proc:
            check_running_image(files, proc, pinned)
            if cancel is not None:
                while not cancel.is_set() and time.monotonic() < deadline:
                    try:
                        proc.wait(min(.25, max(0, deadline-time.monotonic())))
                        break
                    except subprocess.TimeoutExpired:
                        continue
                if cancel.is_set():
                    deadline = time.monotonic()
            state = finish(proc, deadline)
            end = samples.qpc()
            return dict(state=state, exit_code=proc.returncode, process=samples.terminal(files, proc), qpc=[str(begin), str(end)])


def process_cost(record, seen):
    fields(record, "pid created_100ns exited_100ns user_100ns kernel_100ns io peak_working_set_bytes", "terminal process")
    identity = (uint(record["pid"], 0xffffffff), decimal(record["created_100ns"]))
    check(identity[0] > 4 and identity[1] and identity not in seen, "missing or reused process generation")
    seen.add(identity)
    # UTC can be adjusted. QPC measures elapsed time, FILETIME binds the handle to the launch.
    check(decimal(record["exited_100ns"]) > 0, "missing terminal process time")
    return accounting_values(record)


def accounting_values(record):
    counters = {k: decimal(record[k]) for k in ("user_100ns", "kernel_100ns")}
    if record["io"] is None:
        counters.update(dict.fromkeys(IO_FIELDS))
    else:
        fields(record["io"], " ".join(IO_FIELDS), "I/O counters")
        counters.update({k: decimal(record["io"][k]) for k in IO_FIELDS})
    peak = record["peak_working_set_bytes"]
    counters["peak_working_set_bytes"] = None if peak is None else decimal(peak)
    return counters


def hunt_result(plan, reader, target_process, raw, launch_tick, done_tick, target_name):
    if reader is None or reader["state"] != "exited" or reader["exit_code"] not in (0, 1):
        return None
    if not raw.get("hunt.json") or not raw.get("receipt.json") or raw.get("reader.stderr.log") != b"":
        return None
    source = BURDEN["decode"](raw["hunt.json"])
    receipt = BURDEN["decode"](raw["receipt.json"])
    pin = sha(raw["hunt.json"])
    verified = BURDEN["replay"](source)
    latency = observations(source, verified, pin, receipt)
    target, = source["targets"]
    check(receipt["schema"] == "kn.hunt_process_burden_capture.v1" and reader["exit_code"] == int(not verified["complete"]) and
          (source["scope"], source["planned_rounds"], source["pause_ms"], target["pid"], target["creation_filetime"]) ==
          ("hunt_image_path", plan["rounds"], plan["pause_ms"], target_process["pid"], target_process["created_100ns"]),
          f"hunt does not identify the registered {target_name} and schedule")
    clock = latency.get("qpc_clock")
    if clock and clock["available"]:
        check(clock["frequency"] == plan["qpc_hz"] and
              launch_tick <= decimal(clock["begin"][0]) <= decimal(clock["rounds"][-1]["end"][1]) <= done_tick,
              "native scan outside the witnessed reader interval")
    return dict(complete=bool(latency["complete"] and clock and clock["available"]), capture_failure=source["capture_failure"],
                boot_id=source["boot_id"], rounds=target["observed_rounds"], exposure_100ns=int(target["verified_minimum_100ns"]),
                investigations=verified["linked_investigations"], finding_rows=verified["linked_finding_rows"])
