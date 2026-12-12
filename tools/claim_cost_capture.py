"""Optional accounting for the controller's own Windows dispatch job."""
from contextlib import contextmanager
import ctypes as c
from ctypes import wintypes as w
import os
import sys
import time

from mutex_wait_capture import Windows
from owned_module_benchmark import IO_FIELDS, check, encoded, sha
from wait_lab_store import K, api, checked


class Accounting(c.Structure):
    _fields_ = [("times", c.c_int64 * 4), ("faults", w.DWORD), ("total", w.DWORD),
                ("active", w.DWORD), ("terminated", w.DWORD)]


class Usage(c.Structure):
    _fields_ = [("basic", Accounting), ("io", c.c_uint64 * 6)]


def environment(challenge):
    boot = Windows().boot()
    check(boot is not None, "boot identity unavailable")
    return dict(boot_sha256=sha(encoded([challenge, boot])), windows_build=sys.getwindowsversion().build,
                python_version=list(sys.version_info[:3]), pointer_bits=c.sizeof(c.c_void_p) * 8)


def read_job(job, kind, output):
    query = api(K, "QueryInformationJobObject", w.BOOL, w.HANDLE, c.c_int, w.LPVOID, w.DWORD, w.LPVOID)
    if not query(job, kind, c.byref(output), c.sizeof(output), None):
        return c.get_last_error() or 31  # ERROR_GEN_FAILURE
    return 0


def counters(job):
    usage = Usage()
    error = read_job(job, 8, usage)
    if error:
        return dict(win32=error)
    basic = usage.basic
    return dict(win32=0, total=basic.total, active=basic.active,
                user_100ns=str(basic.times[0]), kernel_100ns=str(basic.times[1]),
                **dict(zip(IO_FIELDS, map(str, usage.io), strict=True)))


def final_counters(job):
    # Console hosts may still be exiting after the two process handles signal.
    # Only an observed return to one active member closes the measurement.
    deadline = time.monotonic() + 5
    while True:
        sample = counters(job)
        if sample["win32"] or sample["active"] <= 1 or time.monotonic() >= deadline:
            return sample
        time.sleep(0.005)


@contextmanager
def measure(job, limits, record):
    current = api(K, "GetCurrentProcess", w.HANDLE)
    times = api(K, "GetProcessTimes", w.BOOL, w.HANDLE, *([c.POINTER(w.FILETIME)] * 4))
    stamps = [w.FILETIME() for _ in range(4)]
    checked(times(current(), *(c.byref(stamp) for stamp in stamps)))
    created = (stamps[0].dwHighDateTime << 32) | stamps[0].dwLowDateTime
    record.update(controller=[os.getpid(), str(created)], begin_ns=str(time.perf_counter_ns()),
                  before=counters(job))
    try:
        yield
    finally:
        record["after"] = final_counters(job)
        error = read_job(job, 9, limits)
        record.update(peak_win32=error, peak_job_bytes=None if error else str(limits.memory[3]),
                      end_ns=str(time.perf_counter_ns()))
