"""Private fixed-roster FIFO for measure-lock-waits.py. No other process can submit jobs."""
from collections import deque
from contextlib import ExitStack
import ctypes as ct
from ctypes import wintypes as w
import os
from pathlib import Path
import platform
import secrets
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from etl_reader_process import WindowsFiles
from io_wait_sampler import ThreadSampler
from mutex_wait_capture import Windows
from owned_module_benchmark import check, encoded
from queue_wait_graph import SCENARIOS, SCHEMA


class Recording:
    def __init__(self, run, scenario, stack):
        self.api, self.sampler = Windows(), ThreadSampler()
        dll = ct.WinDLL("kernel32", use_last_error=True)
        dll.CreateEventW.argtypes = [w.LPVOID, w.BOOL, w.BOOL, w.LPCWSTR]
        dll.CreateEventW.restype = w.HANDLE
        self.signal = dll.SetEvent
        self.signal.argtypes = [w.HANDLE]
        self.signal.restype = w.BOOL
        self.event = dll.CreateEventW(None, True, False, None)
        if not self.event:
            raise ct.WinError(ct.get_last_error())
        self.cv = threading.Condition()
        self.rows, self.threads, self.handles, self.actors = [], [], [], []
        self.busy, self.calls = {}, {}
        self.pending = deque()
        self.go, self.advance = threading.Event(), threading.Event()
        self.stop = False
        self.samples = self.finished = 0
        self.run, self.scenario = run, scenario
        self.request = secrets.token_hex(16)
        self.timeout = 1800 if scenario in ("queue-one", "queue-all") else 9000
        self.jobs = ["client"] * (2 if scenario == "queue-all" else 1)
        if scenario == "queue-busy":
            self.jobs.append("independent")
        self.clients = self.jobs.count("client")
        width = 1 if scenario in ("queue-one", "queue-cancel") else 2
        process = WindowsFiles().process_identity(os.getpid())
        check(process is not None, "participant unavailable")
        with self.cv:
            for slot in range(width):
                thread = threading.Thread(target=self.worker, args=(slot,), daemon=True)
                self.threads.append(thread)
                thread.start()
                self.until(lambda: len(self.actors) == slot+1)
                actor = self.actors[slot]
                handle, actor["binding"] = self.sampler.bind(stack, dict(process, **actor))
                check(handle and actor["binding"]["status"] == "bound", "worker identity unavailable")
                self.handles.append(handle)
            self.add("plan", schema=SCHEMA, process=process, actors=self.actors, scenario=scenario,
                     controller=dict(tid=self.api.tid(), thread_created=self.api.thread_birth()),
                     initial_jobs=self.jobs, timeout_ms=self.timeout,
                     boot_id=self.api.boot(), qpc_hz=self.api.tick(hz=True), worker_limit=width,
                     fifo_instance=str(id(self.pending)), completion_event=str(self.event),
                     initial_probe=self.api.wait(self.event, 0), manual_reset=True)

    def add(self, kind, **values):
        # All state transitions and ledger appends are serialized by the FIFO condition.
        row = dict(kind=kind, seq=len(self.rows), run=self.run, request_id=self.request,
                   qpc=self.api.tick(), **values)
        self.rows.append(row)
        self.cv.notify_all()
        return row

    def until(self, condition):
        check(self.cv.wait_for(condition, timeout=12), "worker transition overdue")

    def worker(self, slot):
        ident = dict(tid=self.api.tid(), thread_created=self.api.thread_birth())
        with self.cv:
            self.actors.append(ident.copy())
            self.cv.notify_all()
        while True:
            with self.cv:
                self.until(lambda: self.stop or self.pending)
                if self.stop:
                    return
                before = self.api.tick()
                job = self.pending.popleft()
                self.busy[slot] = job
                self.add("start", worker=slot, tid=ident["tid"], job=job, dequeue_qpc=before, depth=len(self.pending))
            if job == "client":
                check(self.go.wait(8), "request unavailable")
                with self.cv:
                    row = self.add("wait", worker=slot, tid=ident["tid"], timeout_ms=self.timeout,
                                   completion_event=str(self.event))
                    self.calls[slot] = row
                row["begin_qpc"] = self.api.tick()
                result = self.api.wait(self.event, self.timeout)
                row["end_qpc"] = self.api.tick()
                row["result"] = result
            else:
                check(self.advance.wait(10), "missing observer acknowledgement")
                if job == "completion":
                    with self.cv:
                        self.wake(slot, ident["tid"])
            with self.cv:
                self.add("finish", worker=slot, tid=ident["tid"], job=job)
                del self.busy[slot]
                self.finished += job == "client"
                self.cv.notify_all()

    def wake(self, slot, tid):
        before = self.api.tick()
        self.add("signal", worker=slot, tid=tid, completion_event=str(self.event),
                 signal_qpc=before, result=self.signal(self.event))

    def observe(self):
        consecutive = 0
        for _ in range(20):
            waiting = True
            for slot, call in sorted(self.calls.items()):
                with self.cv:
                    check("end_qpc" not in call, "worker returned before observation")
                    begin = self.api.tick()
                    sample = self.sampler.snapshot(self.handles[slot], os.getpid(), call["tid"], self.samples)
                    self.add("sample", worker=slot, call=call["seq"], begin_qpc=begin,
                             depth=len(self.pending), occupied=sorted(self.busy), observation=sample)
                    self.samples += 1
                    waiting &= bool(call.get("begin_qpc") and int(call["begin_qpc"])+1 < int(begin) and
                                    sample["thread_row"] and sample["thread_row"]["thread_state"] == 5)
            consecutive = consecutive+1 if waiting else 0
            if consecutive == 2:
                return
            time.sleep(0.008)
        raise ValueError("repeated Waiting observations unavailable")

    def complete(self):
        with self.cv:
            self.pending.extend(self.jobs)
            self.cv.notify_all()
            self.until(lambda: not self.pending)
            self.pending.append("completion")
            self.add("submit", depth=len(self.pending), occupied=sorted(self.busy))
            if self.scenario == "queue-spare":
                self.until(lambda: not self.pending)
            self.go.set()
            self.until(lambda: len(self.calls) == self.clients)
        self.observe()
        with self.cv:
            if self.scenario == "queue-cancel":
                begin = self.api.tick()
                check(self.pending.popleft() == "completion", "cancel lost the request")
                self.add("cancel", cancel_qpc=begin, depth=len(self.pending))
                self.wake(None, self.api.tid())
            if self.scenario in ("queue-one", "queue-all"):
                self.until(lambda: self.finished == self.clients)
            if self.scenario != "queue-cancel":
                self.add("advance", tid=self.api.tid(), depth=len(self.pending), occupied=sorted(self.busy))
                self.advance.set()
            self.until(lambda: not self.busy and not self.pending)
            self.stop = True
            self.cv.notify_all()
        for thread in self.threads:
            thread.join(3)
            check(not thread.is_alive(), "worker still running")
        retired = [self.sampler.live(handle, 2000) for handle in self.handles]
        with self.cv:
            self.add("end", retired=retired, depth=len(self.pending), occupied=sorted(self.busy),
                     final_probe=self.api.wait(self.event, 0), event_close=self.api.close(self.event))
        return b"".join(map(encoded, self.rows))


if __name__ == "__main__":
    check(os.name == "nt" and platform.machine().lower() in ("amd64", "x86_64") and ct.sizeof(ct.c_void_p) == 8,
          "Windows x64 is required")
    check(len(sys.argv) == 3 and sys.argv[1] in SCENARIOS and len(sys.argv[2]) == 32, "private child arguments")
    with ExitStack() as stack:
        raw = Recording(sys.argv[2], sys.argv[1], stack).complete()
    sys.stdout.buffer.write(raw)
