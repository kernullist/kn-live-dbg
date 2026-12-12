"""Private child of measure-lock-waits.py. All locks and participant threads belong to this process."""
from contextlib import ExitStack
import ctypes as ct
import os
from pathlib import Path
import platform
import queue
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from etl_reader_process import WindowsFiles
from io_wait_sampler import ThreadSampler
from lock_wait_graph import SCENARIOS, SCHEMA
from mutex_wait_capture import Windows
from owned_module_benchmark import check, encoded


class Locks:
    def __init__(self, api):
        self.api = api
        self.srw = ct.c_void_p()
        ptr = ct.POINTER(ct.c_void_p)
        dll = ct.WinDLL("kernel32")
        self.srw_calls = {}
        for mode in ("shared", "exclusive"):
            for action, operation in (("try", "TryAcquire"), ("wait", "Acquire"), ("release", "Release")):
                f = getattr(dll, operation+"SRWLock"+mode.title())
                f.argtypes = [ptr]
                f.restype = ct.c_ubyte if action == "try" else None
                self.srw_calls[mode, action] = f
        dll.InitializeSRWLock.argtypes = [ptr]
        dll.InitializeSRWLock.restype = None
        dll.InitializeSRWLock(ct.byref(self.srw))
        self.mutex = api.create(None, False, None)
        if not self.mutex:
            raise ct.WinError(ct.get_last_error())
        self.keys = dict(srw=str(ct.addressof(self.srw)), mutex=str(self.mutex))

    def call(self, mode, action, timeout):
        if mode != "mutex":
            return self.srw_calls[mode, action](ct.byref(self.srw))
        if action == "release":
            return self.api.release(self.mutex)
        return self.api.wait(self.mutex, timeout)

    def cleanup(self):
        # A fresh owner must acquire both resources without blocking.
        # WAIT_ABANDONED would also transfer ownership, but fails this control.
        srw = self.call("exclusive", "try", 0)
        if srw:
            self.call("exclusive", "release", None)
        result = self.call("mutex", "try", 0)
        released = self.api.release(self.mutex) if result in (0, 128) else None
        closed = self.api.close(self.mutex)
        return dict(exclusive_try=srw, mutex_try=result, mutex_release=released, mutex_close=closed)


class Actor(threading.Thread):
    def __init__(self, index, locks):
        super().__init__(daemon=True)
        self.index, self.locks = index, locks
        self.todo = queue.Queue()
        self.results = queue.Queue()
        self.current = None

    def run(self):
        api = self.locks.api
        self.results.put(dict(tid=api.tid(), thread_created=api.thread_birth()))
        while (command := self.todo.get()) is not None:
            row, entering = command
            mode, action, timeout = row["mode"], row["action"], row["timeout_ms"]
            row["tid"] = api.tid()
            entering.set()
            row["begin_qpc"] = api.tick()
            result = self.locks.call(mode, action, timeout)
            row.update(end_qpc=api.tick(), result=result)
            self.results.put(result)

    def dispatch(self, row):
        check(self.current is None, "overlapping commands on one actor")
        self.current = row
        entering = threading.Event()
        self.todo.put((row, entering))
        check(entering.wait(3), "actor not ready")

    def finish(self, expected):
        result = self.results.get(timeout=12)
        check(result == expected, "unexpected Windows lock result")
        self.current = None


class Recording:
    def __init__(self, run, scenario, stack):
        self.api, self.sampler = Windows(), ThreadSampler()
        self.locks = Locks(self.api)
        self.actors = []
        self.run, self.scenario = run, scenario
        self.rows = []
        self.samples = 0
        process = WindowsFiles().process_identity(os.getpid())
        check(process is not None, "missing participant process identity")
        roster = []
        for slot in range(2 if scenario == "recursive" else 3):
            actor = Actor(slot, self.locks)
            self.actors.append(actor)
            actor.start()
            identity = actor.results.get(timeout=5)
            actor.handle, binding = self.sampler.bind(stack, dict(process, **identity))
            check(actor.handle and binding["status"] == "bound", "cannot retain the actor thread")
            roster.append(dict(**identity, binding=binding))
        self.add("plan", schema=SCHEMA, scenario=scenario, process=process, actors=roster, locks=self.locks.keys,
                 boot_id=self.api.boot(), qpc_hz=self.api.tick(hz=True), ready_qpc=self.api.tick())

    def add(self, kind, **values):
        row = dict(kind=kind, run=self.run, seq=len(self.rows), **values)
        self.rows.append(row)
        return row

    def start(self, actor, mode, action, timeout=None):
        row = self.add("call", actor=actor.index, action=action, mode=mode, timeout_ms=timeout,
                       instance=self.locks.keys["mutex" if mode == "mutex" else "srw"])
        actor.dispatch(row)

    def take(self, actor, mode):
        self.start(actor, mode, "try", 0)
        actor.finish(0 if mode == "mutex" else 1)

    def release(self, actor, mode):
        self.start(actor, mode, "release")
        actor.finish(1 if mode == "mutex" else None)

    def contend(self, actor, mode, timeout=None):
        self.start(actor, mode, "try", 0)
        actor.finish(258 if mode == "mutex" else 0)
        self.start(actor, mode, "wait", timeout)

    def observe(self, *actors):
        # Observe the actual actor generations. Pacing by itself cannot authorize a release.
        consecutive = 0
        for _ in range(20):
            waiting = True
            for actor in actors:
                call = actor.current
                check(call is not None and "end_qpc" not in call, "wait ended before observation")
                start = self.api.tick()
                sample = self.sampler.snapshot(actor.handle, os.getpid(), actor.native_id, self.samples)
                stop = self.api.tick()
                self.add("sample", call=call["seq"], begin_qpc=start, end_qpc=stop, observation=sample)
                self.samples += 1
                waiting &= bool(call.get("begin_qpc") and int(call["begin_qpc"])+1 < int(start) and
                                sample["thread_row"] and sample["thread_row"]["thread_state"] == 5)
            consecutive = consecutive+1 if waiting else 0
            if consecutive >= 2:
                return
            time.sleep(0.008)
        raise ValueError("no repeated Windows Waiting samples")

    def recursive(self):
        a, b = self.actors
        self.take(a, "mutex")
        self.take(a, "mutex")
        self.contend(b, "mutex", 9000)
        self.observe(b)
        self.release(a, "mutex")
        self.observe(b)
        self.release(a, "mutex")
        b.finish(0)
        self.release(b, "mutex")

    def shared(self):
        a, b, c = self.actors
        self.take(a, "shared")
        self.take(c, "shared")
        if self.scenario != "shared":
            self.take(b, "mutex")
        if self.scenario == "serial":
            self.contend(a, "mutex", 2000)
            self.observe(a)
            a.finish(258)
        self.contend(b, "exclusive")
        self.observe(b)
        if self.scenario in ("cycle", "fan-in"):
            readers = [a, c] if self.scenario == "fan-in" else [a]
            for reader in readers:
                self.contend(reader, "mutex", 2000)
            self.observe(b, *readers)
            for reader in readers:
                reader.finish(258)
        self.release(a, "shared")
        self.observe(b)
        self.release(c, "shared")
        b.finish(None)
        if self.scenario == "shared":
            self.contend(a, "shared")
            self.observe(a)
        self.release(b, "exclusive")
        if self.scenario == "shared":
            a.finish(None)
            self.release(a, "shared")
        else:
            self.release(b, "mutex")

    def complete(self):
        if self.scenario == "recursive":
            self.recursive()
        else:
            self.shared()
        for actor in self.actors:
            actor.todo.put(None)
        for actor in self.actors:
            actor.join(3)
            check(not actor.is_alive(), "unfinished lock actor")
        retired = [self.sampler.live(actor.handle, 2000) for actor in self.actors]
        begin = self.api.tick()
        controls = self.locks.cleanup()
        self.add("end", retired=retired, begin_qpc=begin, end_qpc=self.api.tick(), **controls)
        return b"".join(map(encoded, self.rows))


if __name__ == "__main__":
    check(os.name == "nt" and platform.machine().lower() in ("amd64", "x86_64") and ct.sizeof(ct.c_void_p) == 8,
          "Windows x64 is required")
    check(len(sys.argv) == 3 and sys.argv[1] in SCENARIOS and len(sys.argv[2]) == 32, "private child arguments")
    with ExitStack() as stack:
        raw = Recording(sys.argv[2], sys.argv[1], stack).complete()
    sys.stdout.buffer.write(raw)
