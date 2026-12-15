"""Capture overlapping READs, cancellation and upper-instance detach in the owned pending-I/O fixture."""
import argparse
from contextlib import ExitStack, nullcontext
import ctypes as c
from ctypes import wintypes as w
import hashlib
import json
import os
import platform
from pathlib import Path
import runpy
import stat
import struct
import subprocess
import sys
import tempfile
import time
import winreg

TOOLS = Path(__file__).parent
race = runpy.run_path(str(TOOLS / 'run-pending-io-race-e2e.py'))
trace = runpy.run_path(str(TOOLS / 'replay-pending-io-trace.py'))
p = race['p']
CONNECT = trace['CONNECT'].pack(trace['MAGIC'], trace['VERSION'], trace['CONNECT'].size, 0)


def message(handle, request):
    reply = c.create_string_buffer(trace['PAGE_BYTES'])
    returned = w.DWORD()
    hr = p.flt.FilterSendMessage(handle, c.create_string_buffer(request), len(request),
                                 reply, len(reply), c.byref(returned))
    if hr < 0:
        raise OSError(hr & 0xffffffff, 'trace page request failed')
    if returned.value != len(reply):
        raise ValueError('incomplete trace reply')
    return reply.raw


def capture(port):
    version = getattr(port, 'trace_version', trace['VERSION'])
    return trace['capture_pages'](lambda request: message(port.handle, request), version)


def publish(suite, raw, filename, kind):
    pin = hashlib.sha256(raw).hexdigest()
    final = suite.output / filename
    fd, path = tempfile.mkstemp(prefix=final.name + '.pending-', dir=suite.output)
    temporary = Path(path)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.rename(temporary, final)  # On Windows an existing destination is refused.
    finally:
        temporary.unlink(missing_ok=True)
    suite.record(kind, file=final.name, sha256=pin)
    return final, pin


def retain(suite, raw, name):
    final, pin = publish(suite, raw, name + '.kniotrace', 'capture')
    if getattr(suite, 'page_audit', False):
        from pending_page_audit import headers
        suite.page_headers.append(headers(raw))
    return trace['replay'](final.read_bytes(), pin)


def expect_error(suite, name, handle, request, expected):
    try:
        message(handle, request)
    except OSError as error:
        suite.check(name, error.errno == expected, hresult=error.errno)
    else:
        suite.check(name, False)


def start_timing(enabled):
    if not enabled:
        return None
    return dict(trace_control_hz=race['tick'](p.kernel.QueryPerformanceFrequency),
                trace_send_qpc=[], trace_page_qpc=[])


def snapshot(owner, timing):
    if timing is None:
        return capture(owner)
    begin = race['tick']()
    raw = capture(owner)
    timing['trace_page_qpc'].append([begin, race['tick']()])
    return raw


def resume(owner, timing):
    if timing is None:
        owner.send(2)
        return
    begin = race['tick']()
    owner.send(2)
    timing['trace_resume_qpc'] = [begin, race['tick']()]


class ReadWorkers:
    """Observe just the two owned issuers, with all handles bound before arming I/O."""

    def __init__(self, stack, target, read_events=False):
        self.read_events = read_events
        sampler = runpy.run_path(str(TOOLS / 'io_wait_sampler.py'))
        machine = platform.machine().lower()
        self.created = race['created_at'](p.kernel.GetProcessTimes, w.HANDLE(int(target.proc._handle)))
        self.workers = []
        for slot in range(2):
            observer, error = sampler['prepare'](machine, pending_io=True)
            if observer is None:
                raise RuntimeError(f'Windows x64 thread observation unavailable ({error})')
            target.send(trace_identity=True, slot=slot, trace_events=read_events)
            plan = target.receive()
            if (plan['pid'] != target.proc.pid or plan['process_created'] != self.created or
                    plan['tid'] != target.ready['tids'][slot]):
                raise ValueError('issuing worker identity changed')
            handle, binding = observer.bind(stack, plan)
            if handle is None:
                raise RuntimeError(f'issuing worker binding failed ({binding["status"]}, {binding["win32_error"]})')
            self.workers.append((observer, handle, plan, binding))

    def sample_events(self, target):
        begin = race['tick']()
        target.send(trace_event_sample=True)
        reply = target.receive()
        if set(reply) != {'trace_event_samples'}:
            raise ValueError('expected a READ event sample before either reply')
        return dict(reply, trace_event_cut_qpc=[begin, race['tick']()])

    def start(self):
        return dict(trace_process_created=self.created,
                    trace_worker_bindings=[dict(trace_worker_plan=plan, trace_worker_handle=binding)
                                           for _, _, plan, binding in self.workers],
                    trace_worker_samples=[])

    def sample(self, capture, phase):
        for slot, (observer, handle, plan, _) in enumerate(self.workers):
            begin = race['tick']()
            sample = observer.snapshot(handle, plan['pid'], plan['tid'], slot)
            capture['trace_worker_samples'].append(dict(trace_sample_phase=phase, trace_sample_qpc=[begin, race['tick']()],
                                                        trace_native_sample=sample))


def hold_reads(owner, observer, target, timing=None, workers=None):
    if workers is not None:
        timing['trace_wait_capture'] = workers.start()
    before = owner.send(5, 4, target.proc.pid, 500, Reserved=2)
    clock, pages = [], []
    for slot in range(2):
        # Keep the first worker at the existing gate while the second READ
        # joins it. No disk writes or sleeps establish submission order.
        clock.append(time.perf_counter_ns())
        if timing is None:
            target.send(read=True, slot=slot)
        else:
            timing['trace_send_qpc'].append(race['tick']())
            target.send(read=True, slot=slot, trace_read=True)
        held = p.wait_state(observer, lambda s: s.PreQueued == before.PreQueued + slot + 1 and
                            s.PreCompleted == before.PreCompleted and s.LiveContexts == 2 * (slot + 1) and
                            s.ActiveWorkers == 1 and s.RaceEntered == before.RaceEntered + 1 and
                            s.RaceCompleted == before.RaceCompleted)
        pages.append(snapshot(owner, timing))
        clock.append(time.perf_counter_ns())
        if workers is not None:
            workers.sample(timing['trace_wait_capture'], ('first', 'both')[slot])
    if workers is not None and workers.read_events:
        timing['trace_event_cut'] = workers.sample_events(target)
    return before, held, pages, clock


def retain_callers(suite, target, name, pages, clock, replies, cancel, final, timing=None, workers=None):
    if target.ready['pid'] != target.proc.pid:
        raise ValueError('unexpected child identity')
    sources = [(raw, hashlib.sha256(raw).hexdigest()) for raw in [*pages, final]]
    record = dict(schema='kn.pending_io_callers.v1', trace_caller_pages=[pin for _, pin in sources],
                  trace_caller_child=target.ready, trace_caller_clock=clock,
                  trace_caller_cancel=cancel, trace_caller_replies=replies)
    if timing is not None:
        control = dict(timing)
        if workers is None:
            record.update(schema='kn.pending_io_callers.v2', trace_control_clock=control)
        else:
            samples = control.pop('trace_wait_capture')
            workers.sample(samples, 'final')
            if workers.read_events:
                record.update(schema='kn.pending_io_callers.v4', trace_event_cut=control.pop('trace_event_cut'))
            else:
                record.update(schema='kn.pending_io_callers.v3')
            record.update(trace_control_clock=control, trace_wait_capture=samples)
    raw = (json.dumps(record, sort_keys=True) + '\n').encode('utf-8')
    path, pin = publish(suite, raw, name + '.kniocaller', 'caller-record')
    report = trace['replay_callers'](sources, path.read_bytes(), pin)
    upper = 'unknown' if name == 'drained' else 'agrees'
    bindings = report['trace_caller_bindings']
    suite.check(name + '-caller-bindings', len(bindings) == 2 and
                all(b['trace_caller_upper']['comparison'] == upper and
                    b['trace_caller_lower']['comparison'] == 'agrees' for b in bindings),
                trace_caller_bindings=bindings)
    if timing is not None:
        detail = report['trace_read_timing']
        suite.check(name + '-read-timing', detail['trace_pending_pair'] is not None, trace_read_timing=detail)
    if workers is not None:
        evidence = report['trace_wait_evidence']
        suite.check(name + '-worker-samples', evidence['trace_qualified_holds'] == 3 and
                    evidence['trace_qualified_controls'] == 3 and evidence['trace_shared_hold_samples'] == 2,
                    trace_wait_evidence=evidence)
        if workers.read_events:
            pair = report['trace_event_evidence']
            suite.check(name + '-completion-events', pair['status'] == 'evaluated', trace_event_evidence=pair)
    return report


def launch_tick():
    value = race['tick']()
    if not value:
        raise RuntimeError('missing issuer clock')
    return str(value)


def start_issuer(suite):
    # The nonce is part of the actual process-start command recorded by ETW.
    nonce = os.urandom(16).hex()
    before = launch_tick()
    target = p.Child('--io-child', suite.path, 2, '--scheduler-witness', nonce,
                     script=TOOLS / 'run-pending-io-race-e2e.py')
    suite.children.append(target)
    admitted = launch_tick()
    command = subprocess.list2cmdline(target.proc.args).encode('utf-16-le')
    digest = hashlib.sha256(command).hexdigest()
    if target.ready.pop('trace_launch_id') != nonce or target.ready.pop('command_utf16le_sha256') != digest:
        raise ValueError('issuer command line mismatch')
    created = race['created_at'](p.kernel.GetProcessTimes, w.HANDLE(int(target.proc._handle)))
    return target, dict(schema='kn.pending_io_launch.v1', command_utf16le_sha256=digest, trace_launch_created=created,
                        trace_launch_child=target.ready, before_qpc=before, trace_launch_ready_qpc=admitted)


def retire_issuer(target, launch):
    launch['trace_launch_close_qpc'] = launch_tick()
    if target.proc.poll() is not None:
        raise ValueError('issuer exited before the close witness')
    target.close()
    after = launch_tick()
    if (target.proc.returncode != 0 or not int(launch['before_qpc']) <= int(launch['trace_launch_ready_qpc'])
            < int(launch['trace_launch_close_qpc']) <= int(after)):
        raise ValueError('issuer retirement or clock mismatch')
    launch['retired_by_qpc'] = after


def finish_issuer(suite, target, launch, batches):
    retire_issuer(target, launch)
    launch['trace_launch_callers'] = [b['trace_caller_record_sha256'] for b in batches]
    raw = (json.dumps(launch, sort_keys=True) + '\n').encode('utf-8')
    return publish(suite, raw, 'launch.knioschedule', 'scheduler-launch')


def run_reads(suite, read_timing, read_waits, scheduler_witness, lower_waits, queue_timing, signal_timing, read_events):
    if scheduler_witness:
        target, launch = start_issuer(suite)
        read_waits = True
    else:
        target = suite.child(io=True)
    read_waits = read_waits or read_events
    queue_timing = queue_timing or signal_timing
    lower_waits = lower_waits or queue_timing
    version = trace['WAIT_VERSION'] if lower_waits else trace['VERSION']
    if queue_timing:
        version = trace['SIGNAL_VERSION'] if signal_timing else trace['QUEUE_VERSION']
    connect = trace['CONNECT'].pack(trace['MAGIC'], version, trace['CONNECT'].size, 0)
    discover = trace['QUERY'].pack(trace['MAGIC'], version, trace['QUERY'].size, 0, bytes(16), 0)
    foreign = p.Child('--trace-owner', script=__file__)
    suite.children.append(foreign)
    with p.Port(connect) as owner, p.Port(connect) as other, p.Port() as legacy, ExitStack() as stack:
        owner.trace_version = version
        workers = ReadWorkers(stack, target, read_events) if read_waits else None
        read_timing = read_timing or read_waits or lower_waits
        duplicate = w.HANDLE()
        if not p.kernel.DuplicateHandle(w.HANDLE(int(foreign.proc._handle)), w.HANDLE(foreign.ready['handle']),
                                        w.HANDLE(-1), c.byref(duplicate), 0, False, 2):
            raise c.WinError(c.get_last_error())
        try:
            expect_error(suite, 'foreign-duplicated-port-denied', duplicate, discover, 0x80070005)
        finally:
            p.kernel.CloseHandle(duplicate)
        foreign.close()
        expect_error(suite, 'legacy-port-trace-denied', legacy.handle, discover, 0x80070005)
        owner_page = trace['decode_page'](message(owner.handle, discover))
        peer_page = trace['decode_page'](message(other.handle, discover))
        suite.check('distinct-empty-captures', owner_page['epoch'] != peer_page['epoch'] and
                    owner_page['last'] == peer_page['last'] == 0)
        if getattr(suite, 'page_audit', False):
            suite.page_peer_epoch = peer_page['epoch']
        if lower_waits:
            suite.check('wait-version-echo', owner_page['version'] == peer_page['version'] == version)
            old = trace['QUERY'].pack(trace['MAGIC'], trace['VERSION'], trace['QUERY'].size, 0, bytes(16), 0)
            expect_error(suite, 'wait-downgrade-rejected', owner.handle, old, 0x80070057)
        if queue_timing:
            old = trace['QUERY'].pack(trace['MAGIC'], trace['WAIT_VERSION'], trace['QUERY'].size, 0, bytes(16), 0)
            expect_error(suite, 'queue-downgrade-rejected', owner.handle, old, 0x80070057)
        if signal_timing:
            old = trace['QUERY'].pack(trace['MAGIC'], trace['QUEUE_VERSION'], trace['QUERY'].size, 0, bytes(16), 0)
            expect_error(suite, 'signal-downgrade-rejected', owner.handle, old, 0x80070057)
        wrong = trace['QUERY'].pack(trace['MAGIC'], version, trace['QUERY'].size, 0, owner_page['epoch'], 0)
        expect_error(suite, 'foreign-epoch-rejected', other.handle, wrong, 0x80070057)
        timing = start_timing(read_timing)
        _, held, pages, clock = hold_reads(owner, legacy, target, timing, workers)
        target.send(cancel=True, slot=0)
        suite.record('both-lower-reads-pending', state=p.fields(held))
        retain(suite, pages[0], 'first')
        during = retain(suite, pages[1], 'pending')
        suite.check('two-live-request-generations', len(during['requests']) == 2 and
                    all(r['observation'] == 'unknown_outcome' and
                        r['layers']['lower']['last_stage'] == 'pre_pending' for r in during['requests']))
        # A fast cancellation can finish the READ before its cancel acknowledgement arrives.
        outcomes = []
        for _ in range(3):
            response = target.receive()
            outcomes.append(response)
            if response['kind'] == 'cancel':
                break
        ack = next(r for r in outcomes if r['kind'] == 'cancel')
        suite.check('cancel-acknowledged', ack['slot'] == 0 and ack['ok'], result=ack)
        resume(owner, timing)
        while sum(r['kind'] == 'io' for r in outcomes) < 2:
            outcomes.append(target.receive())
        results = {r['slot']: r for r in outcomes if r['kind'] == 'io'}
        suite.check('independent-read-results', not results[0]['ok'] and results[0]['error'] == 995 and
                    results[0]['bytes'] == 0 and results[1]['ok'] and
                    results[1]['bytes'] == 4096 and results[1]['data_matches'], results=results)
        p.wait_state(legacy, p.balanced)
        owner.send(3)
        clock.append(time.perf_counter_ns())
        final_data = snapshot(owner, timing)
        final = retain(suite, final_data, 'retired')
        retired_callers = retain_callers(suite, target, 'retired', pages, clock,
                                         [r for r in outcomes if r['kind'] == 'io'], ack, final_data, timing, workers)
        rows = final['requests']
        suite.check('upper-results-and-layer-retirements', len(rows) == 2 and
                    final['capture_epoch'] == during['capture_epoch'] and
                    {r['request'] for r in rows} == {r['request'] for r in during['requests']} and
                    all(r['observation'] == 'upper_fixture_outcome_observed' and len(r['layers']) == 2 and
                        all(l['retired'] for l in r['layers'].values()) for r in rows) and
                    {r['upper_status'] for r in rows} == {0, 0xc0000120} and
                    not final['loss_flags'] and not final['missing_sequences'])
        good = next(r for r in rows if r['upper_status'] == 0)
        suite.check('observed-read-length', any(e['kind'] == 'post_observed' and e['layer'] == 'upper' and
                    e['transferred'] == 4096 for e in good['events']))
        timing = start_timing(read_timing)
        before, _, pages, clock = hold_reads(owner, legacy, target, timing, workers)
        with p.managed.driver_load_privilege():
            hr = p.flt.FilterDetach(p.NAME, 'C:', p.INSTANCE)
        if hr < 0:
            raise OSError(hr & 0xffffffff, 'owned upper instance detach failed')
        drained = legacy.send()
        resume(owner, timing)
        suite.check('upper-drained-while-lower-pending', drained.PostDrained == before.PostDrained + 2 and
                    drained.LiveContexts == 2 and drained.PreCompleted == before.PreCompleted, state=p.fields(drained))
        retain(suite, pages[0], 'drain-first')
        retain(suite, pages[1], 'drain-pending')
        replies = []
        for _ in range(2):
            result = target.receive()
            replies.append(result)
            suite.check('underlying-read-after-draining', result['kind'] == 'io' and result['ok'] and
                        result['bytes'] == 4096 and result['data_matches'], result=result)
        p.wait_state(legacy, p.balanced)
        owner.send(3)
        clock.append(time.perf_counter_ns())
        final_data = snapshot(owner, timing)
        report = retain(suite, final_data, 'drained')
        drained_callers = retain_callers(suite, target, 'drained', pages, clock, replies, None, final_data, timing, workers)
        seen = {r['request'] for r in rows}
        later = [r for r in report['requests'] if r['request'] not in seen]
        suite.check('draining-preserves-unknown-upper-outcome', len(later) == 2 and
                    all(r['observation'] == 'unknown_outcome' and r['upper_status'] is None and
                        [e['kind'] for e in r['events'] if e['layer'] == 'upper'] ==
                        ['dispatch_observed', 'pre_forward_selected', 'draining', 'retired'] and
                        r['layers']['lower']['outcome_sequence'] is not None for r in later))
        if lower_waits:
            suite.check('queued-read-wait-samples', all('trace_lower_wait' in r for r in rows + later))
        if queue_timing:
            for name, evidence in (('retired', retired_callers), ('drained', drained_callers)):
                first, second = evidence['requests'][-2:]
                states = [[view['trace_queue']['trace_queue_state'] for view in r['trace_observations']]
                          for r in (first, second)]
                suite.check(name + '-queue-handoff', states == [
                    ['dequeued', 'dequeued', 'disposition_selected'], ['queued', 'disposition_selected']])
                if signal_timing:
                    # Cancellation may win the race with resume. The other
                    # request and both drain requests must observe the set.
                    required = (second,) if name == 'retired' else (first, second)
                    suite.check(name + '-first-signal', all(r['trace_first_signal'] and
                                r['trace_first_signal']['trace_signal_source'] == 'resume_command' for r in required))
        idle = trace['decode_page'](message(other.handle, discover))
        suite.check('idle-capture-isolated', idle['last'] == 0 and idle['epoch'] == peer_page['epoch'])
    if scheduler_witness:
        return finish_issuer(suite, target, launch, (retired_callers, drained_callers))
    target.close()


def check_empty_ledgers(suite):
    # Only query the freshly created fixture key. Never accept a prior
    # balanced ledger if this run cannot publish its own registry values.
    if not suite.owned:
        raise RuntimeError('unowned fixture service')
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, p.SERVICE + '\\Parameters') as key:
        names = ['PendingIoFinalAudit', 'PendingIoTraceFinalAudit']
        if getattr(suite, 'page_audit', False):
            names.append('PendingIoPageFinalAudit')
        for name in names:
            try:
                winreg.QueryValueEx(key, name)
            except FileNotFoundError:
                continue
            raise ValueError('previous fixture ledger still present')
    suite.check('empty-final-ledgers', True)


def exercise(suite, read_timing=False, read_waits=False, scheduler_witness=False, lower_waits=False,
             queue_timing=False, signal_timing=False, read_events=False, scheduler_trace=False, cost=None):
    suite.setup()
    if scheduler_trace or cost:
        check_empty_ledgers(suite)
    suite.load()

    def workload():
        return run_reads(suite, read_timing, read_waits, scheduler_witness or scheduler_trace,
                         lower_waits, queue_timing, signal_timing, read_events)

    if scheduler_trace or cost:
        recorder = runpy.run_path(str(TOOLS / 'capture-pipe-read-scheduler.py'))
    with cost.window() if cost else nullcontext():
        if scheduler_trace:
            receipt, code = recorder['acquire'](suite.output / 'scheduler', pending=workload)
        elif cost:
            _, cost.launch = workload()
        else:
            workload()
    if scheduler_trace:
        suite.check('scheduler-capture', code == 0, receipt=receipt)
    suite.unload('pending-trace')
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, p.SERVICE + '\\Parameters') as key:
        raw, kind = winreg.QueryValueEx(key, 'PendingIoTraceFinalAudit')
    if (scheduler_trace or cost) and kind == winreg.REG_BINARY and len(raw) == 48:
        suite.trace_final_pages = raw.hex()
    layout = struct.Struct('<4I4Q')
    magic, ver, size, slots, alloc, freed, started, finished = layout.unpack(raw)
    if getattr(suite, 'page_audit', False):
        import pending_page_audit
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, p.SERVICE + '\\Parameters') as key:
            data, value_type = winreg.QueryValueEx(key, 'PendingIoPageFinalAudit')
        if value_type != winreg.REG_BINARY or len(data) != pending_page_audit.SIZE:
            raise ValueError('missing or malformed page audit')
        suite.page_ledger = data
        audit = pending_page_audit.assess(data, suite.page_peer_epoch, suite.page_headers,
                                         dict(started=started, completed=finished))
        suite.check('post-unregister-page-receipts', audit['status'] == 'evaluated',
                    replies=audit['trace_page_replies_matched'], rejected=audit['trace_page_rejections_matched'],
                    gaps=audit['gaps'])
    suite.check('post-unregister-trace-ledger', kind == winreg.REG_BINARY and
                (magic, ver, size, slots) == (trace['MAGIC'], trace['VERSION'], layout.size, 16) and
                alloc == freed == 3 and started == finished and finished >= 8,
                allocated=alloc, freed=freed, started=started, completed=finished, available_slots=slots)


def publish_result(suite, completed, errors, scheduler_trace, cost=None):
    result = dict(passed=completed and not errors, fixture_sha256=suite.hash, cleanup_errors=errors)
    if not scheduler_trace and not cost:
        (suite.output / 'result.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
        return
    # The logger stops before the filter does. Commit the final evidence
    # only after cleanup, including failures after a successful capture.
    checks = {c['name']: c for c in suite.checks if c['passed']}
    session = checks.get('scheduler-capture', {}).get('receipt', {})
    if cost and scheduler_trace and not session:
        # Keep the failed session pin for loss accounting. This does not qualify the recording.
        session = next((c['receipt'] for c in suite.checks if c['name'] == 'scheduler-capture'), {})
    name, status = getattr(suite, 'last_audit', (None, None))
    result.update(schema='kn.pending_read_run.v1' if scheduler_trace else 'kn.pending_read_control.v1',
                  trace_launch_sha256=session.get('trace_launch_sha256') if scheduler_trace else cost.launch,
                  trace_read_clock_sha256=session.get('session_sha256'), etl_sha256=session.get('etl_sha256'),
                  trace_run_empty_ledgers='empty-final-ledgers' in checks,
                  trace_run_status_hex=status.hex() if name == 'pending-trace' else None,
                  trace_run_pages_hex=getattr(suite, 'trace_final_pages', None),
                  trace_run_filter_absent='no-filter-residue' in checks and not suite.loaded,
                  trace_run_service_absent='no-service-residue' in checks and not suite.owned,
                  trace_run_children_exited=bool(suite.children) and
                  all(child.proc.poll() is not None for child in suite.children))
    if getattr(suite, 'page_audit', False):
        result.update(schema='kn.pending_read_run.v2' if scheduler_trace else 'kn.pending_read_control.v2',
                      trace_page_audit_hex=suite.page_ledger.hex() if suite.page_ledger else None,
                      trace_page_peer_epoch=suite.page_peer_epoch.hex() if suite.page_peer_epoch else None)
    raw = (json.dumps(result, sort_keys=True) + '\n').encode('utf-8')
    _, pin = publish(suite, raw, 'result.json', 'scheduler-run')
    print('result.json SHA-256', pin, flush=True)
    if cost:
        print('cost.knioschedule SHA-256', cost.finish(pin), flush=True)


def run_fixture(args, cost=None):
    suite = race['Suite'](args.output)
    suite.page_audit = cost.page_audit if cost else bool(args.page_audit)
    if suite.page_audit:
        sys.path.insert(0, str(TOOLS.resolve()))
        suite.page_headers = []
        suite.page_ledger = suite.page_peer_epoch = None
    completed = False
    try:
        if cost and suite.hash != cost.fixture:
            raise ValueError('fixture changed after planning')
        exercise(suite, args.read_timing, args.read_waits, args.scheduler_witness, args.lower_waits,
                 args.queue_timing, args.signal_timing, args.read_events, args.scheduler_trace, cost)
        completed = True
    finally:
        errors = suite.cleanup()
        publish_result(suite, completed, errors, args.scheduler_trace, cost)
        if errors:
            raise RuntimeError(errors)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument('--output', type=Path, help='new directory on the C: fixture volume')
    selection.add_argument('--cost-slot', nargs=3, action='append', metavar=('DIRECTORY', 'INDEX', 'PREVIOUS_SHA256'),
                           help='record one preplanned READ cost slot with signal timing and completion events')
    parser.add_argument('--read-timing', action='store_true',
                        help='record QPC intervals for ReadFile, event probes, result waits and page reads')
    parser.add_argument('--lower-waits', action='store_true',
                        help='include --read-timing and request the fixture worker wait results on wire v2')
    parser.add_argument('--queue-timing', action='store_true',
                        help='include --lower-waits and record lower READ dequeue times on wire v3')
    parser.add_argument('--signal-timing', action='store_true',
                        help='include --queue-timing and bracket the first lower READ notification on wire v4')
    parser.add_argument('--read-waits', action='store_true',
                        help='include --read-timing and sample both owned workers at three cuts on Windows x64')
    parser.add_argument('--read-events', action='store_true',
                        help='include --read-waits and query the two owned completion events at reset, hold and return')
    parser.add_argument('--scheduler-witness', action='store_true',
                        help='include --read-waits and bind the issuer launch for separate saved ETL analysis')
    parser.add_argument('--scheduler-trace', action='store_true',
                        help='include --scheduler-witness and collect a separate private ETL with clock markers')
    parser.add_argument('--page-audit', action='count', default=0,
                        help='check every page response and denied query after unload with --scheduler-trace')
    args = parser.parse_args()
    if args.page_audit and (args.page_audit != 1 or not args.scheduler_trace):
        parser.error('use --page-audit once with --scheduler-trace or select it in the cost plan')
    if not __debug__:
        parser.error('this fixture uses checked assertions and requires a normal Python invocation')
    if not c.windll.shell32.IsUserAnAdmin():
        parser.exit(2, 'the live FltMgr fixture requires an elevated Windows test host\n')
    if args.cost_slot:
        if ('--cost-slot' not in sys.argv[1:] or len(args.cost_slot) != 1
                or any(v for k, v in vars(args).items() if k != 'cost_slot')):
            parser.error('a cost slot selects all recording options')
        sys.path.insert(0, str(TOOLS.resolve()))
        from pending_read_cost import Slot
        with ExitStack() as stack:
            cost = Slot(stack, *args.cost_slot[0])
            args.output = cost.folder
            args.signal_timing = args.read_events = args.scheduler_witness = True
            args.scheduler_trace = cost.traced
            return run_fixture(args, cost)
    if args.output.resolve().drive.upper() != 'C:':
        parser.error('output must be on the attached C: fixture volume')
    return run_fixture(args)


if __name__ == '__main__':
    # A series includes implicit inputs. Keep help and errors off their file handles too.
    if any(a.startswith('--c') and '--cost-slot'.startswith(a.partition('=')[0]) for a in sys.argv[1:]) and any(
            stat.S_ISREG(os.fstat(s.fileno()).st_mode) for s in (sys.stdout, sys.stderr) if s):
        raise SystemExit(2)
    if sys.argv[1:] == ['--trace-owner']:
        p.child_owner(CONNECT)
    else:
        main()
