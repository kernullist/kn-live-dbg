"""One bounded parent call against an original fixture handle, never an input handle."""
from contextlib import ExitStack
import ctypes as c
from ctypes import wintypes as w
import os
import platform

import io_wait_sampler
from mutex_wait_capture import Windows
from owned_module_benchmark import check
import wait_lab_signal as proof
from wait_lab_store import K, api


class ParentSignal:
    def __init__(self, files):
        self.files = files
        self.clock = Windows()
        self.parent = self.identity()
        self.sampler, self.error = io_wait_sampler.prepare(platform.machine().lower())
        self.set_event = api(K, "SetEvent", w.BOOL, w.HANDLE)
        self.release_one = api(K, "ReleaseSemaphore", w.BOOL, w.HANDLE, w.LONG, c.POINTER(w.LONG))

    def identity(self):
        parent = self.files.process_identity(os.getpid())
        check(parent is not None, "cannot bind the parent")
        return dict(**parent, tid=self.clock.tid(), thread_created=self.clock.thread_birth(),
                    boot_id=self.clock.boot(), qpc_hz=self.clock.tick(hz=True))

    def observe(self, source, view, request, fixtures):
        anchor = proof.intent(source, view, self.parent)
        if not anchor:
            return None
        data = dict(**anchor, binding=None, samples=[], same_object=None, last_live=None, gate_qpc=None,
                    call=None, thread_close_win32=None)
        sampler, clock = self.sampler, self.clock
        if sampler is None:
            data["binding"] = dict(status="api_unavailable" if self.error else "unsupported_layout",
                                  win32_error=self.error or 0)
            return data

        close = sampler.close

        def release_thread(handle):
            data["thread_close_win32"] = 0 if close(handle) else c.get_last_error() or 31

        sampler.close = release_thread
        issuer = view["issuer"]
        with ExitStack() as stack:
            thread, data["binding"] = sampler.bind(stack, issuer)
            if not proof.bound(data["binding"], issuer):
                return data
            signal = request["signal"]
            index = signal["slot"]
            handle, duplicate = fixtures.handles[index], fixtures.passed[index]
            data["same_object"] = bool(clock.compare(handle, duplicate))
            if not data["same_object"]:
                return data
            previous, status = 0, None
            for number in range(1, signal["max_thread_samples"]+1):
                start = clock.tick()
                row = sampler.snapshot(thread, issuer["pid"], issuer["tid"], number)
                item = dict(begin_qpc=start, end_qpc=clock.tick(), sample=row, interval_wait=None)
                data["samples"].append(item)
                previous, status = proof.sample_state(row, number, data["binding"], previous, status)
                if not proof.needs_sample(status, number):
                    break
                # Yield to the child. This timeout never counts as a Waiting observation.
                item["interval_wait"] = sampler.live(thread, signal["interval_wait_ms"])
                if item["interval_wait"]["result"] != proof.TIMEOUT:
                    return data
            if status != "waiting":
                return data
            caller = self.identity()
            check(caller == self.parent, "signaling thread or clock changed")
            data["last_live"] = sampler.live(thread)
            if data["last_live"]["result"] != proof.TIMEOUT:
                return data
            previous_count = w.LONG()
            begin = data["gate_qpc"] = clock.tick()
            if not proof.timely(begin, anchor["intent_qpc"], self.parent["qpc_hz"], request["timeout_ms"]):
                return data
            if signal["action"] == "set_event":
                ok = self.set_event(handle)
            else:
                ok = self.release_one(handle, 1, c.byref(previous_count))
            error = 0 if ok else c.get_last_error() or 31
            end = clock.tick()
            data["call"] = dict(caller=caller, slot=index, action=signal["action"], begin_qpc=begin, end_qpc=end,
                                success=bool(ok), win32=error, same_object_after=bool(clock.compare(handle, duplicate)),
                                previous_count=previous_count.value if ok and signal["action"] == "release_one" else None)
        return data
