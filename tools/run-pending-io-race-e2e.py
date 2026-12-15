"""Adversarial, elevated pending-I/O tests for the owned minifilter fixture.

Kernel gates keep the same I/O alive while cancellation, owner/requestor death
and FilterUnload overlap. The runner rejects a round that misses that window.
No external filter, callback address, security setting or existing service changes.
"""
import argparse
import ctypes as c
from ctypes import wintypes as w
import hashlib
import importlib.util
import json
import os
import pathlib
import queue
import random
import subprocess
import sys
import threading
import time
import traceback
import winreg

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('pending', ROOT / 'tools/run-pending-io-e2e.py')
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
kernel, flt = p.kernel, p.flt


for clock_api in (kernel.QueryPerformanceCounter, kernel.QueryPerformanceFrequency):
    clock_api.argtypes = [c.POINTER(c.c_longlong)]
    clock_api.restype = w.BOOL
kernel.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]
kernel.WaitForSingleObject.restype = w.DWORD


def tick(api=kernel.QueryPerformanceCounter):
    # A missing sample must not interrupt a pending operation.
    value = c.c_longlong()
    return value.value if api(c.byref(value)) else None


def created_at(api, handle):
    api.argtypes = [w.HANDLE, *([c.POINTER(w.FILETIME)] * 4)]
    api.restype = w.BOOL
    times = [w.FILETIME() for _ in range(4)]
    if not api(handle, *(c.byref(value) for value in times)):
        raise c.WinError(c.get_last_error())
    return str(times[0].dwHighDateTime << 32 | times[0].dwLowDateTime)


def worker_identity():
    # Run on the issuing thread while idle. The observer independently reads
    # the creation times on the child process and its retained thread handle.
    kernel.GetCurrentProcess.restype = kernel.GetCurrentThread.restype = w.HANDLE
    return dict(pid=os.getpid(), tid=kernel.GetCurrentThreadId(),
                process_created=created_at(kernel.GetProcessTimes, kernel.GetCurrentProcess()),
                thread_created=created_at(kernel.GetThreadTimes, kernel.GetCurrentThread()))


class ReadEvents:
    """Retain query-only aliases of the two events created here. Never export a handle."""

    def __init__(self, slots):
        if len(slots) != 2:
            raise ValueError('two READ slots required')
        local = c.WinDLL('kernel32', use_last_error=True)
        copy = local.DuplicateHandle
        copy.argtypes = [w.HANDLE, w.HANDLE, w.HANDLE, c.POINTER(w.HANDLE), w.DWORD, w.BOOL, w.DWORD]
        copy.restype = w.BOOL
        self.release = local.CloseHandle
        self.release.argtypes = [w.HANDLE]
        self.release.restype = w.BOOL
        self.same = c.WinDLL('kernelbase', use_last_error=True).CompareObjectHandles
        self.same.argtypes = [w.HANDLE, w.HANDLE]
        self.same.restype = w.BOOL
        self.query = c.WinDLL('ntdll').NtQueryEvent
        self.query.argtypes = [w.HANDLE, w.ULONG, c.c_void_p, w.ULONG, c.POINTER(w.ULONG)]
        self.query.restype = c.c_uint32
        self.aliases = []
        self.keys = [os.urandom(16).hex() for _ in slots]
        self.rounds = [0, 0]
        try:
            for slot in slots:
                alias = w.HANDLE()
                if not copy(-1, slot['event'], -1, c.byref(alias), 1, False, 0):  # EVENT_QUERY_STATE
                    raise c.WinError(c.get_last_error())
                self.aliases.append(alias.value)
        except BaseException:
            self.close()
            raise

    def sample(self, slot, index):
        begin = tick()
        comparisons = []
        for alias in self.aliases:
            c.set_last_error(0)
            same = bool(self.same(slot['overlap'].Event, alias))
            comparisons.append([same, 0 if same else c.get_last_error()])
        # This query never consumes a signal or joins the wait.
        data, length = c.create_string_buffer(8), w.ULONG()
        status = self.query(self.aliases[index], 0, data, len(data), c.byref(length))
        return dict(trace_event_key=self.keys[index], trace_event_round=self.rounds[index],
                    trace_event_qpc=[begin, tick()], trace_event_matches=comparisons,
                    trace_event_status=status, trace_event_bytes=length.value,
                    trace_event_basic=data.raw.hex() if status == 0 and length.value == len(data) else None)

    def close(self):
        error = None
        while self.aliases:
            if not self.release(self.aliases.pop()):
                error = c.WinError(c.get_last_error())
        if error:
            raise error


def read_result(handle, slot, measure, events=None, index=None, announce=None):
    transferred = w.DWORD()
    overlap = c.byref(slot['overlap'])
    reset = kernel.ResetEvent(slot['event'])
    if measure:
        reset_error = 0 if reset else c.get_last_error()
        if events is not None:
            events.rounds[index] += 1
            initial = events.sample(slot, index)
        frequency = tick(kernel.QueryPerformanceFrequency)
        tid = kernel.GetCurrentThreadId()
        begin = tick()
    ok = kernel.ReadFile(handle, slot['buffer'], 4096, c.byref(transferred), overlap)
    error = 0 if ok else c.get_last_error()
    if measure:
        returned = tick()
        submission_error = error
        probe = wait = None
    if error == 997:
        if measure:
            before_probe = tick()
            state = kernel.WaitForSingleObject(slot['event'], 0)
            probe_error = c.get_last_error() if state == 0xffffffff else 0
            after_probe = tick()
            before_wait = tick()
            if announce is not None:
                # The command thread handles stdout. The issuer must not block
                # on a pipe write inside the measured result-call bracket.
                announce(dict(kind='pending', slot=index, tid=tid, trace_pipe_ack_qpc=before_wait))
        ok = kernel.GetOverlappedResult(handle, overlap, c.byref(transferred), True)
        error = 0 if ok else c.get_last_error()
        if measure:
            wait = [before_wait, tick()]
            probe = dict(trace_probe_qpc=[before_probe, after_probe], trace_probe_state=state,
                         trace_probe_error=probe_error)
    result = dict(ok=bool(ok), error=error, bytes=transferred.value)
    if measure:
        if events is not None:
            result.update(trace_event_reset=initial, trace_event_return=events.sample(slot, index))
        result['trace_read_api'] = dict(trace_worker_hz=frequency, trace_worker_tid=tid,
                                        trace_reset_error=reset_error, trace_submit_qpc=[begin, returned],
                                        trace_submit_error=submission_error, trace_event_probe=probe,
                                        trace_result_qpc=wait)
    return result


def io_child(path, slot_count=2, launch=None):
    """Independent IRPs on one FileObject; cancellation runs in this process."""
    assert 2 <= slot_count <= 16
    class Overlapped(c.Structure):
        _fields_ = [('Internal', c.c_size_t), ('InternalHigh', c.c_size_t),
            ('Offset', w.DWORD), ('OffsetHigh', w.DWORD), ('Event', w.HANDLE)]
    kernel.ReadFile.argtypes = [w.HANDLE, c.c_void_p, w.DWORD, c.POINTER(w.DWORD), c.POINTER(Overlapped)]
    kernel.GetOverlappedResult.argtypes = [w.HANDLE, c.POINTER(Overlapped), c.POINTER(w.DWORD), w.BOOL]
    kernel.CancelIoEx.argtypes = [w.HANDLE, c.POINTER(Overlapped)]
    kernel.CancelIoEx.restype = w.BOOL
    kernel.CreateEventW.argtypes = [c.c_void_p, w.BOOL, w.BOOL, w.LPCWSTR]
    kernel.CreateEventW.restype = w.HANDLE
    kernel.ResetEvent.argtypes = [w.HANDLE]
    handle = kernel.CreateFileW(path, 0x80000000, 7, None, 3, 0x60000000, None)
    assert handle != w.HANDLE(-1).value, c.get_last_error()
    output_lock = threading.Lock()
    pending = queue.Queue()
    slots = [dict(work=queue.Queue(), ready=threading.Event(), read=False,
        overlap=Overlapped(), event=kernel.CreateEventW(None, True, False, None),
        buffer=kernel.VirtualAlloc(None, 4096, 0x3000, 4)) for _ in range(slot_count)]
    assert all(s['buffer'] and s['event'] for s in slots)

    def emit(value):
        with output_lock:
            print(json.dumps(value), flush=True)

    events = observer = None

    def worker(index):
        slot = slots[index]
        slot['tid'] = kernel.GetCurrentThreadId()
        slot['thread'] = kernel.OpenThread(1, False, slot['tid'])
        assert slot['thread']
        slot['ready'].set()
        while True:
            command = slot['work'].get()
            if command is None:
                return
            if command.get('trace_identity'):
                emit(worker_identity())
                continue
            slot['read'] = bool(command.get('read'))
            started = time.perf_counter_ns()
            if slot['read']:
                c.memset(c.byref(slot['overlap']), 0, c.sizeof(Overlapped))
                slot['overlap'].Event = slot['event']
                offset = int(command.get('offset', 0))
                slot['overlap'].Offset = offset & 0xffffffff
                slot['overlap'].OffsetHigh = offset >> 32
                result = read_result(handle, slot, command.get('trace_read', False), events, index,
                                     pending.put if command.get('trace_pipe_ack') else None)
                if result['ok']:
                    expected = bytes([command.get('value', 80)]) * 4096
                    result['data_matches'] = c.string_at(slot['buffer'], result['bytes']) == expected
            else:
                opened = kernel.CreateFileW(path, 0x80000000, 7, None, 3, 0x80, None)
                ok = opened != w.HANDLE(-1).value
                result = dict(ok=ok, error=0 if ok else c.get_last_error())
                if ok:
                    kernel.CloseHandle(opened)
            emit(dict(kind='io', slot=index, started=started, finished=time.perf_counter_ns(), **result))

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(slot_count)]
    for thread in threads:
        thread.start()
    for slot in slots:
        assert slot['ready'].wait(5)
    ready = dict(pid=os.getpid(), tids=[s['tid'] for s in slots])
    if launch is not None:
        kernel.GetCommandLineW.argtypes = []
        kernel.GetCommandLineW.restype = w.LPCWSTR
        command = kernel.GetCommandLineW().encode('utf-16-le')
        ready.update(trace_launch_id=launch, command_utf16le_sha256=hashlib.sha256(command).hexdigest())
    emit(ready)
    try:
        for line in sys.stdin:
            command = json.loads(line)
            if command.get('exit'):
                break
            index = command.get('slot', 0)
            if command.get('trace_identity') and command.get('trace_events') and events is None:
                events = ReadEvents(slots)
            if 'trace_pipe_watch' in command:
                stage = command['trace_pipe_watch']
                if (not launch or not str(path).startswith('\\\\.\\pipe\\kn-read-') or events is None or
                        stage not in ('any', 'all', 'done') or (stage == 'any') != (observer is None)):
                    raise ValueError('unexpected pipe observer request')
                if stage == 'any':
                    from pipe_event_waits import Observer
                    observer = Observer(slots, events, tick, worker_identity)
                    observer.thread.start()
                reply = observer.receive(stage)
                if stage == 'done':
                    observer.thread.join()
                    observer = None
                emit(reply)
                continue
            if command.get('trace_event_sample'):
                emit(dict(trace_event_samples=[events.sample(slot, i) for i, slot in enumerate(slots)]))
                continue
            if observer is not None and not command.get('cancel'):
                raise ValueError('cannot reuse a slot while observing its completion event')
            if command.get('cancel'):
                slot = slots[index]
                started = time.perf_counter_ns()
                if observer is not None:
                    begin = tick()
                ok = (kernel.CancelIoEx(handle, c.byref(slot['overlap'])) if slot['read'] else
                    kernel.CancelSynchronousIo(slot['thread']))
                error = 0 if ok else c.get_last_error()
                action = dict(trace_pipe_action_qpc=[begin, tick()]) if observer is not None else {}
                emit(dict(kind='cancel', slot=index, ok=bool(ok), error=error,
                    started=started, finished=time.perf_counter_ns(), **action))
            else:
                slots[index]['work'].put(command)
                if command.get('trace_pipe_ack'):
                    emit(pending.get(timeout=5))
    finally:
        kernel.CancelIoEx(handle, None)
        for slot in slots:
            kernel.CancelSynchronousIo(slot['thread'])
            slot['work'].put(None)
        for thread in threads:
            thread.join(10)
            assert not thread.is_alive()
        if observer is not None and observer.thread.ident is not None:
            observer.thread.join()
        for slot in slots:
            kernel.CloseHandle(slot['thread'])
            kernel.CloseHandle(slot['event'])
            kernel.VirtualFree(slot['buffer'], 0, 0x8000)
        kernel.CloseHandle(handle)
        if events is not None:
            events.close()


class Suite:
    def __init__(self, output):
        self.output = output.resolve()
        self.output.mkdir(parents=True, exist_ok=False)
        self.checks, self.audits, self.children = [], [], []
        self.cleanup_errors = []
        self.cleanup_in_progress = False
        self.owned, self.loaded = False, False
        self.path = self.output / 'target.tmp'
        self.path.write_bytes(b'P' * 4096)
        self.fixture = ROOT / 'x64/Release' / (p.NAME + '.sys')
        self.hash = hashlib.sha256(self.fixture.read_bytes()).hexdigest()

    def record(self, kind, **detail):
        with open(self.output / 'journal.jsonl', 'a', encoding='utf-8') as log:
            log.write(json.dumps(dict(kind=kind, time=time.time(), **detail)) + '\n')
            log.flush()
            os.fsync(log.fileno())

    def check(self, name, condition, **detail):
        value = dict(name=name, passed=bool(condition), **detail)
        self.checks.append(value)
        self.record('check', **value)
        (self.output / 'checks.json').write_text(json.dumps(self.checks, indent=2), encoding='utf-8')
        print(name, 'PASS' if condition else 'FAIL', flush=True)
        assert condition, value

    def run(self, *args, expected=0):
        result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=30, creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            with open(self.output / 'lifecycle.log', 'ab') as log:
                log.write((' '.join(args) + '\n').encode() + result.stdout)
        except BaseException:
            if not self.cleanup_in_progress:
                raise
            self.cleanup_errors.append('cleanup-command-log:\n' + traceback.format_exc())
        if expected is not None:
            assert result.returncode == expected, (args, result.returncode, result.stdout)
        return result

    def setup(self):
        self.check('service-absent', self.run('sc.exe', 'query', p.NAME, expected=None).returncode == 1060)
        self.run('sc.exe', 'create', p.NAME, 'type=', 'filesys', 'start=', 'demand',
            'binPath=', str(self.fixture), 'depend=', 'FltMgr')
        self.owned = True
        for branch in ('Instances', 'Parameters\\Instances'):
            with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, p.SERVICE + '\\' + branch) as key:
                winreg.SetValueEx(key, 'DefaultInstance', 0, winreg.REG_SZ, p.INSTANCE)
            for name, altitude in ((p.INSTANCE, '370030.12345'), (p.LOWER, '370029.12345')):
                with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, p.SERVICE + '\\' + branch + '\\' + name) as key:
                    winreg.SetValueEx(key, 'Altitude', 0, winreg.REG_SZ, altitude)
                    winreg.SetValueEx(key, 'Flags', 0, winreg.REG_DWORD, 1)

    def load(self):
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, p.SERVICE + '\\Parameters', 0, winreg.KEY_SET_VALUE) as key:
            try:
                winreg.DeleteValue(key, 'PendingIoFinalAudit')
            except FileNotFoundError:
                pass
        self.run('fltmc.exe', 'load', p.NAME)
        self.loaded = True
        for name, altitude in ((p.INSTANCE, '370030.12345'), (p.LOWER, '370029.12345')):
            self.run('fltmc.exe', 'attach', p.NAME, 'C:', '-i', name, '-a', altitude)
        with p.Port() as port:
            state = p.wait_state(port, lambda s: s.WorkerAlive == 1)
            assert p.balanced(state) and state.Created == state.OwnerPid == state.ArmedMode == 0

    def audit(self, name):
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, p.SERVICE + '\\Parameters') as key:
            raw, kind = winreg.QueryValueEx(key, 'PendingIoFinalAudit')
        assert kind == winreg.REG_BINARY and len(raw) == c.sizeof(p.Status)
        self.last_audit = (name, raw)
        state = p.Status.from_buffer_copy(raw)
        self.audits.append(dict(name=name, **p.fields(state)))
        (self.output / 'unload-audits.json').write_text(json.dumps(self.audits, indent=2), encoding='utf-8')
        self.check(name + '-ledger', p.status_abi.unregistered(state), state=p.fields(state))
        return state

    def child(self, io=False):
        value = (p.Child('--io-child', self.path, script=__file__) if io else p.Child('--owner-child'))
        self.children.append(value)
        return value

    def unload(self, name):
        with p.managed.driver_load_privilege():
            hr = flt.FilterUnload(p.NAME)
        assert hr >= 0, f'unload: 0x{hr & 0xffffffff:08x}'
        self.loaded = False
        return self.audit(name)

    def regressions(self, iterations, cases):
        for iteration in range(iterations):
            for case in cases:
                self.load()
                target, owner = self.child(io=True), self.child()
                with p.Port() as observer:
                    before = observer.send()
                    owner.send(action=4, mode=4, pid=target.proc.pid, delay=500, Reserved=4)
                    owner.receive()
                    target.send(read=True, slot=0)
                    held = p.wait_state(observer, lambda s: s.BeforeLowerEntered == before.BeforeLowerEntered + 1 and
                        s.BeforeLowerCompleted == before.BeforeLowerCompleted)
                    self.record('early-gate', case=case, iteration=iteration, state=p.fields(held))
                    if case == 'stale':
                        owner.close(force=True)
                        released = observer.send()
                        assert released.OwnerPid == 0 and released.BeforeLowerCompleted == before.BeforeLowerCompleted
                        result = target.receive()
                        state = p.wait_state(observer, p.balanced)
                        self.check(f'stale-owner-before-lower-{iteration}', result['ok'] and result['data_matches'] and
                            state.Created == before.Created + 1 and state.PreQueued == before.PreQueued and
                            state.StaleLowerRejected == before.StaleLowerRejected + 1,
                            released=p.fields(released), after=p.fields(state), result=result)
                    else:
                        # Same handle/process/offset/length, but a different buffer
                        # and callback-data identity. It must not claim slot 0's pair.
                        target.send(read=True, slot=1)
                        try:
                            result = target.receive(timeout=.4)
                        except queue.Empty:
                            self.check(f'unrelated-read-not-claimed-{iteration}', False,
                                during=p.fields(observer.send()), reason='unrelated READ was delayed')
                        during = observer.send()
                        self.check(f'unrelated-read-not-claimed-{iteration}', result['slot'] == 1 and result['ok'] and
                            result['data_matches'] and during.BeforeLowerCompleted == before.BeforeLowerCompleted and
                            during.PreQueued == before.PreQueued and during.OtherReadSkipped > before.OtherReadSkipped,
                            during=p.fields(during), result=result)
                        p.wait_state(observer, lambda s: s.PreQueued == before.PreQueued + 1)
                        owner.send(action=2)
                        owner.receive()
                        result = target.receive()
                        after = p.wait_state(observer, p.balanced)
                        self.check(f'paired-read-still-completes-{iteration}', result['slot'] == 0 and result['ok'] and
                            result['data_matches'] and after.Created == before.Created + 2, after=p.fields(after))
                    owner.close()
                    target.close()
                self.unload(f'{case}-{iteration}')

    def races(self, iterations, seed, gated=True):
        rng = random.Random(seed)
        for iteration in range(iterations):
            for mode, phase in ((1, 'pre'), (2, 'post'), (3, 'pre'), (3, 'post'), (4, 'pre')):
                label = f'race-{iteration}-{mode}-{phase}'
                self.load()
                target, owner = self.child(io=True), self.child()
                duplicate = w.HANDLE()
                if iteration % 2:
                    assert kernel.DuplicateHandle(w.HANDLE(int(owner.proc._handle)), w.HANDLE(owner.ready['handle']),
                        w.HANDLE(-1), c.byref(duplicate), 0, False, 2)
                observer = p.Port()
                outcomes, errors = {}, []
                barrier = threading.Barrier(4)
                # The requestor survives alternate rounds, giving a user-mode
                # result in addition to the final kernel ledger. Owner always dies.
                kill_requestor = iteration % 2 == 0
                order = rng.sample(['cancel', 'kill', 'unload'], 3)
                delays = {action: order.index(action) * .002 for action in order}

                def actor(action):
                    try:
                        barrier.wait(5)
                        time.sleep(delays[action])
                        begin = time.perf_counter_ns()
                        detail = {}
                        if action == 'cancel':
                            try:
                                target.send(cancel=True, slot=0)
                                detail['sent'] = True
                            except (BrokenPipeError, OSError):
                                detail['sent'] = False
                        elif action == 'kill':
                            owner.proc.terminate()
                            if kill_requestor:
                                target.proc.terminate()
                            owner.proc.wait(10)
                            detail['owner_exit'] = owner.proc.returncode
                        else:
                            with p.managed.driver_load_privilege():
                                hr = flt.FilterUnload(p.NAME)
                            assert hr >= 0, f'FilterUnload: 0x{hr & 0xffffffff:08x}'
                            self.loaded = False
                        outcomes[action] = dict(begin=begin, end=time.perf_counter_ns(), **detail)
                    except BaseException:
                        errors.append(traceback.format_exc())

                actors = [threading.Thread(target=actor, args=(name,), daemon=True) for name in order]
                for thread in actors:
                    thread.start()
                try:
                    before = observer.send()
                    owner.send(action=4 if gated else 1, mode=mode, pid=target.proc.pid,
                        delay=500 if gated else 2000, Reserved=(2 if phase == 'post' else 1) if gated else 0)
                    owner.receive()
                    target.send(read=mode == 4, slot=0)
                    if mode == 3 and phase == 'post':
                        p.wait_state(observer, lambda s: s.PreQueued == before.PreQueued + 1)
                        owner.send(action=2)
                        owner.receive()
                    held = p.wait_state(observer, lambda s: (s.RaceEntered == before.RaceEntered + 1 and
                        s.RaceCompleted == before.RaceCompleted) if gated else
                        (getattr(s, phase.title() + 'Queued') == getattr(before, phase.title() + 'Queued') + 1 and
                         getattr(s, phase.title() + 'Completed') == getattr(before, phase.title() + 'Completed')))
                    self.record('race-release', label=label, gated=gated, kill_requestor=kill_requestor,
                        order=order, held=p.fields(held))
                    barrier.wait(5)
                    for thread in actors:
                        thread.join(15)
                    assert not errors and all(not t.is_alive() for t in actors), errors
                    messages = []
                    if kill_requestor:
                        target.proc.wait(10)
                        while not target.lines.empty():
                            line = target.lines.get_nowait()
                            if line:
                                messages.append(json.loads(line))
                    else:
                        # A surviving requestor must report exactly one I/O and
                        # one cancellation outcome. ERROR_NOT_FOUND is legal if
                        # completion/unload won; it is not claimed as a cancel win.
                        messages = [target.receive(), target.receive()]
                        ios = [m for m in messages if m['kind'] == 'io']
                        cancels = [m for m in messages if m['kind'] == 'cancel']
                        assert len(ios) == len(cancels) == 1, messages
                        assert cancels[0]['ok'] or cancels[0]['error'] == 1168, messages
                        assert ios[0]['ok'] or ios[0]['error'] == 995, messages
                        if ios[0]['ok'] and mode == 4:
                            assert ios[0]['data_matches'], messages
                    state = self.audit(label)
                    # The owner must actually exit before unload returns, and
                    # the cancel actor must enter that same held-I/O window.
                    # For a surviving requestor, verify native cancel entry, not
                    # just command dispatch. Its return can be scheduled after
                    # unload's return; RaceCancelSeen proves the pre IRP cancel.
                    overlap = (outcomes['kill']['end'] < outcomes['unload']['end'] and
                        outcomes['cancel']['begin'] < outcomes['unload']['end'] and
                        (kill_requestor or cancels[0]['started'] < outcomes['unload']['end']))
                    self.check(label + '-overlap', not gated or (state.RaceEntered == state.RaceCompleted == 1 and
                        state.RaceStopSeen == 1 and (phase == 'post' or state.RaceCancelSeen == 1) and overlap),
                        order=order, kill_requestor=kill_requestor, calls=outcomes, messages=messages,
                        state=p.fields(state))
                    try:
                        observer.send()
                        raise AssertionError('unloaded control port still responds')
                    except OSError:
                        pass
                finally:
                    barrier.abort()
                    for thread in actors:
                        thread.join(15)
                    observer.close()
                    if duplicate.value:
                        kernel.CloseHandle(duplicate)
                    owner.close(force=True)
                    target.close(force=True)

    def cleanup_steps(self, *steps):
        # A reporting/join failure must neither mask the original exception nor
        # skip independent releases. Keep every cleanup failure in the result.
        for name, step in steps:
            try:
                step()
            except BaseException:
                self.cleanup_errors.append(name + ':\n' + traceback.format_exc())

    def cleanup(self):
        self.cleanup_in_progress = True
        for child in reversed(self.children):
            self.cleanup_steps(('child-close', lambda child=child: child.close(force=True)))
        if self.owned:
            if self.loaded:
                self.cleanup_steps(('filter-unload', lambda: self.unload('cleanup')))
            # Audit/reporting may fail *after* successful native unload. Check
            # actual filter absence independently, then remove our own service.
            # Never delete its service while the filter remains registered.
            try:
                absent = p.NAME.encode() not in self.run('fltmc.exe', 'filters').stdout
                self.cleanup_steps(('filter-absence-report', lambda: self.check('no-filter-residue', absent)))
                assert absent, 'refusing service deletion while filter remains registered'
                self.run('sc.exe', 'delete', p.NAME)
                absent = self.run('sc.exe', 'query', p.NAME, expected=None).returncode == 1060
                assert absent, 'service remains after deletion'
                self.owned = False
                self.cleanup_steps(('service-absence-report', lambda: self.check('no-service-residue', absent)))
            except BaseException:
                self.cleanup_errors.append('service-cleanup:\n' + traceback.format_exc())
        self.cleanup_in_progress = False
        return list(self.cleanup_errors)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=pathlib.Path, required=True)
    parser.add_argument('--iterations', type=int, default=12)
    parser.add_argument('--case', choices=('stale', 'identity', 'regressions', 'races', 'all'), default='all')
    parser.add_argument('--seed', type=int, default=20261025)
    parser.add_argument('--ungated', action='store_true', help='also exercise ordinary completion scheduling')
    args = parser.parse_args()
    assert c.windll.shell32.IsUserAnAdmin(), 'run elevated'
    assert 1 <= args.iterations <= 100
    suite, completed, started = Suite(args.output), False, time.monotonic()
    try:
        suite.setup()
        if args.case != 'races':
            suite.regressions(args.iterations, ['stale', 'identity'] if args.case in ('all', 'regressions') else [args.case])
        if args.case in ('all', 'races'):
            suite.races(args.iterations, args.seed, gated=not args.ungated)
        completed = True
    finally:
        errors = suite.cleanup()
        result = dict(passed=completed and not errors and all(x['passed'] for x in suite.checks),
            checks=len(suite.checks), iterations=args.iterations, case=args.case, seed=args.seed,
            gated=not args.ungated, seconds=time.monotonic() - started, fixture_sha256=suite.hash,
            cleanup_errors=errors)
        (suite.output / 'result.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
        if errors:
            raise RuntimeError(errors)


if __name__ == '__main__':
    try:
        if sys.argv[1:2] == ['--io-child']:
            if len(sys.argv) == 6 and sys.argv[4] == '--scheduler-witness':
                io_child(sys.argv[2], int(sys.argv[3]), sys.argv[5])
            else:
                io_child(sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 2)
        else:
            main()
    except BaseException:
        traceback.print_exc()
        sys.exit(1)
