"""Independent wire and lifecycle expectations for the fixture ring and retained page decoder."""
import argparse
from contextlib import chdir, ExitStack
import ctypes
from ctypes import wintypes as w
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
from types import SimpleNamespace
from unittest.mock import patch

REPLAY = Path(__file__).with_name('replay-pending-io-trace.py')
T = runpy.run_path(str(REPLAY))
GRAPH = runpy.run_path(str(REPLAY.with_name('pending_read_graph.py')))
EPOCH = bytes(range(16))
ROW = struct.Struct('<6Q6I')
HEAD = struct.Struct('<4I16s5Q')


def row(seq, kind=1, *, request=1, topology=4, instance=5, qpc=None, length=4096,
        layer=1, major=3, status=0, flags=None, amount=0):
    if flags is None:
        flags = int(kind in (4, 5))
    return ROW.pack(seq, request, topology, instance, seq * 7 if qpc is None else qpc, amount,
                    kind, major, layer, flags, status, length)


def page(after, last, rows, epoch=EPOCH, hz=10000000, loss=0):
    first = max(1, last - 127) if last else 0
    header = HEAD.pack(0x54494e4b, 1, 648, len(rows), epoch, hz, after, first, last, loss)
    return header + b''.join(rows) + bytes(72 * (8 - len(rows)))


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    return T['replay'](raw, digest(raw))


def history(*streams):
    return T['replay_history']([(raw, digest(raw)) for raw in streams])


def stages(kinds, **kwargs):
    return page(0, len(kinds), [row(i, kind, **kwargs) for i, kind in enumerate(kinds, 1)])


def caller_samples():
    data = subprocess.check_output([EXE, '--callers'], timeout=30)
    if len(data) != 17 * 648:
        raise ValueError('expected six snapshots')
    cuts = (0, 1, 2, 5, 8, 12, 17)
    return [data[a * 648:b * 648] for a, b in zip(cuts, cuts[1:])]


def wait_samples():
    data = subprocess.check_output([EXE, '--waits'], timeout=30)
    cuts = (0, 1, 2, 5, 9, 13, 19)
    if len(data) != 19 * 648:
        raise ValueError('expected six wait snapshots')
    return [data[a * 648:b * 648] for a, b in zip(cuts, cuts[1:])]


def queue_samples():
    data = subprocess.check_output([EXE, '--queue'], timeout=30)
    cuts = (0, 1, 3, 6, 10, 15, 21)
    if len(data) != 21 * 648:
        raise ValueError('expected six queue snapshots')
    return [data[a * 648:b * 648] for a, b in zip(cuts, cuts[1:])]


def signal_samples():
    data = subprocess.check_output([EXE, '--signals'], timeout=30)
    cuts = (0, 1, 3, 7, 12, 17, 24)
    if len(data) != 24 * 648:
        raise ValueError('expected six signal snapshots')
    return [data[a * 648:b * 648] for a, b in zip(cuts, cuts[1:])]


def signal_rows(raw):
    return [list(ROW.unpack_from(raw, pos + 72 * (slot + 1)))
            for pos in range(0, len(raw), 648) for slot in range(HEAD.unpack_from(raw, pos)[3])]


def signal_pages(source, events):
    header = HEAD.unpack_from(source)
    rows = [ROW.pack(i, *event[1:]) for i, event in enumerate(events, 1)]
    return b''.join(versioned(page(start, len(rows), rows[start:start + 8], header[4], header[5]), 4)
                    for start in range(0, len(rows), 8))


def snapshot_prefix(stream, cut):
    parts = []
    for after in range(0, cut, 8):
        pos = after // 8 * 648
        header = list(HEAD.unpack_from(stream, pos))
        count = min(8, cut - after)
        header[3], header[8] = count, cut
        parts.append(HEAD.pack(*header) + stream[pos + 72:pos + 72 * (count + 1)] + bytes(72 * (8 - count)))
    return b''.join(parts)


def versioned(raw, version):
    return raw[:4] + struct.pack('<I', version) + raw[8:]


def caller_record(pages, drained=False):
    cancelled = dict(kind='io', slot=0, started=12, finished=52, ok=False, error=995, bytes=0)
    read = dict(kind='io', slot=1, started=36, finished=64, ok=True, error=0, bytes=4096, data_matches=True)
    ack = dict(kind='cancel', slot=0, started=45, finished=56, ok=True, error=0)
    return dict(schema='kn.pending_io_callers.v1', trace_caller_pages=list(map(digest, pages)),
                trace_caller_child=dict(pid=70, tids=[71, 72]), trace_caller_clock=[10, 20, 30, 40, 70],
                trace_caller_cancel=None if drained else ack,
                trace_caller_replies=[read, dict(read, slot=0, started=12, finished=52) if drained else cancelled])


def compare_callers(pages, record, *, diagnose=False):
    raw = record if isinstance(record, bytes) else json.dumps(record).encode()
    return T['replay_callers']([(p, digest(p)) for p in pages], raw, digest(raw), diagnose_reads=diagnose)


def diagnosis_for(pages, record):
    return compare_callers(pages, record, diagnose=True)['trace_read_diagnosis']


def assessments(row):
    return [h['trace_assessment'] for h in row['trace_alternatives']]


def change_event(stream, sequence, **changes):
    raw = bytearray(stream)
    for pos in range(0, len(raw), 648):
        for slot in range(HEAD.unpack_from(raw, pos)[3]):
            offset = pos + 72 * (1 + slot)
            values = list(ROW.unpack_from(raw, offset))
            if values[0] == sequence:
                for field, value in changes.items():
                    keys = 'seq request topology instance qpc amount kind major layer flags status length'.split()
                    values[keys.index(field)] = value
                ROW.pack_into(raw, offset, *values)
                return bytes(raw)
    raise ValueError('event missing')


def timed_callers(pages, drained=False):
    record = caller_record(pages, drained)
    offset = 180 if drained else 0
    record.update(schema='kn.pending_io_callers.v2', trace_control_clock=dict(
        trace_control_hz=10000000, trace_send_qpc=[offset + 1, offset + 46],
        trace_page_qpc=[[offset + n, offset + n + d] for n, d in ((41, 3), (81, 3), (181, 4))],
        trace_resume_qpc=[301, 304] if drained else [94, 97]))
    record['trace_caller_clock'] = [(offset + n) * 100 for n in (1, 44, 46, 84, 181)]
    for reply in record['trace_caller_replies']:
        slot = reply['slot']
        begin = offset + (5, 47)[slot]
        returned = offset + (43, 85)[slot]
        end = ((326, 357) if drained else (117, 170))[slot]
        reply.update(started=(begin - 1) * 100, finished=(end + 1) * 100, trace_read_api=dict(
            trace_worker_hz=10000000, trace_worker_tid=71 + slot, trace_reset_error=0,
            trace_submit_qpc=[begin, returned], trace_submit_error=997, trace_result_qpc=[returned + 3, end],
            trace_event_probe=dict(trace_probe_qpc=[returned + 1, returned + 2], trace_probe_state=258,
                                   trace_probe_error=0)))
    if not drained:
        record['trace_caller_cancel'].update(started=8500, finished=9300)
    return record


def sampled_callers(pages, drained=False):
    record = timed_callers(pages, drained)
    if not drained:
        record['trace_caller_cancel']['started'] = 9000
    plans, samples = [], []
    for slot in range(2):
        plan = dict(pid=70, tid=71 + slot, process_created='9001', thread_created=str(9003 + slot))
        binding = dict(owner_pid=70, thread_id=71 + slot, thread_created=plan['thread_created'],
                       status='bound', win32_error=0)
        plans.append(dict(trace_worker_plan=plan, trace_worker_handle=binding))
    spans = [(44, 44), (45, 45), (85, 87), (89, 89), (186, 187), (188, 190)]
    for i, span in enumerate(spans):
        slot, tick = i % 2, str(100 + i)
        live = dict(result=258, win32_error=0)
        flag = dict(start_tick_ms=tick, end_tick_ms=tick, status='read', win32_error=0,
                    pending_flag_le='01000000' if i in (0, 2, 3) else '00000000')
        fields = dict(process_offset=64, thread_index=slot, process_header_le=struct.pack('<II', 0, 2).hex(),
                      owner_le=struct.pack('<Q', 70).hex(), client_id_le=struct.pack('<QQ', 70, 71 + slot).hex(),
                      state_reason_le=struct.pack('<II', 5, 6).hex())
        thread = dict(process_id=70, client_process_id=70, client_thread_id=71 + slot,
                      thread_state=5, raw_wait_reason=6, native_fields=fields)
        call = dict(buffer_bytes=1 << 20, returned_bytes=480, ntstatus=0)
        native = dict(slot=slot, start_tick_ms=tick, end_tick_ms=tick, before=live, after=dict(live),
                      native_calls=[call], lookup='found', thread_row=thread,
                      pending_before=flag, pending_after=dict(flag))
        samples.append(dict(trace_sample_phase=('first', 'both', 'final')[i // 2],
                            trace_sample_qpc=[t + (180 if drained else 0) for t in span], trace_native_sample=native))
    record.update(schema='kn.pending_io_callers.v3',
                  trace_wait_capture=dict(trace_process_created='9001', trace_worker_bindings=plans,
                                          trace_worker_samples=samples))
    return record


def with_events(record, at=None):
    generation = 1 if record['trace_caller_cancel'] else 2
    if at is None:
        at = record['trace_wait_capture']['trace_worker_samples'][3]['trace_sample_qpc'][1]

    def sample(slot, when, signaled=False):
        return dict(trace_event_key=str(slot + 1) * 32, trace_event_round=generation, trace_event_qpc=[when, when],
                    trace_event_matches=[[True, 0] if i == slot else [False, 1656] for i in range(2)],
                    trace_event_status=0, trace_event_bytes=8, trace_event_basic=struct.pack('<II', 0, signaled).hex())

    for reply in record['trace_caller_replies']:
        api = reply['trace_read_api']
        slot = reply['slot']
        reply.update(trace_event_reset=sample(slot, api['trace_submit_qpc'][0] - 1),
                     trace_event_return=sample(slot, api['trace_result_qpc'][1] + 1, True))
    record.update(schema='kn.pending_io_callers.v4',
                  trace_event_cut=dict(trace_event_samples=[sample(slot, at) for slot in range(2)],
                                       trace_event_cut_qpc=[at, at]))
    return record


def observe_read_worker(name):
    """Tell the parent when each real pending operation reaches the blocking call."""
    runner = runpy.run_path(str(REPLAY.with_name('run-pending-io-race-e2e.py')))
    kernel = runner['kernel']
    native_result = kernel.GetOverlappedResult

    def wait(*args):
        native_result.argtypes = wait.argtypes
        print(json.dumps(dict(kind='entered', tid=threading.get_native_id())), flush=True)
        return native_result(*args)

    class Calls:
        def __getattr__(self, key):
            return getattr(kernel, key)

    calls = Calls()
    calls.GetOverlappedResult = wait
    with patch.dict(runner['io_child'].__globals__, kernel=calls):
        runner['io_child'](name)


class Trace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        result = subprocess.run([EXE], capture_output=True, timeout=30)
        if result.returncode:
            raise RuntimeError(result.stderr.decode(errors='replace'))
        cls.native = result.stdout

    def test_read_event_generations_and_graph(self):
        for make in (caller_samples, wait_samples, queue_samples, signal_samples):
            streams = make()
            for drained, pages in ((False, streams[:3]), (True, streams[3:])):
                record = with_events(sampled_callers(pages, drained))
                if drained:
                    record['trace_caller_replies'].reverse()
                replay = compare_callers(pages, record, diagnose=True)
                self.assertEqual(replay['schema'], 'kn.pending_io_trace.v10')
                events = replay['trace_event_evidence']
                self.assertEqual(events['status'], 'evaluated')
                self.assertFalse(events['wait_cause_established'])
                graph = GRAPH['build'](replay, '269' if drained else '89')
                self.assertEqual(graph['schema'], 'kn.pending_io_graph.v4')
                nodes = {n['node_id']: n for n in graph['nodes']}
                edges = {e['edge_id']: e for e in graph['edges']}
                for slot, read in enumerate(graph['reads']):
                    event = events['reads'][slot]
                    self.assertEqual(event['request'], 2 * drained + slot + 1)
                    self.assertEqual(read['trace_completion_event'], event)
                    self.assertEqual(event['trace_event_states'], [False, False, True])
                    stop = ((327, 358) if drained else (118, 171))[slot]
                    self.assertEqual(event['trace_event_change_qpc'], [269 if drained else 89, stop])
                    node, edge = nodes[read['trace_event_node']], edges[read['trace_event_edge']]
                    self.assertEqual(node['kind'], 'completion_event')
                    self.assertEqual(edge['relation'], 'uses_completion_event')
                    self.assertEqual((edge['source_node'], edge['target_node']), (read['node_id'], node['node_id']))
                    self.assertEqual(edge['valid_qpc'], read['trace_pending_span'])
                    self.assertIn(edge['edge_id'], graph['point']['active_edge_ids'])
                    for path in edge['caller_pointers']:
                        row = record
                        for key in path[1:].split('/'):
                            row = row[int(key)] if isinstance(row, list) else row[key]
                        self.assertEqual(row['trace_event_key'], event['trace_event_key'])
                        self.assertEqual(row['trace_event_round'], 1 + drained)

    def test_read_event_bad_identities_and_payloads(self):
        pages = signal_samples()[:3]
        for changes in (dict(trace_event_round=True), dict(trace_event_round=2), dict(trace_event_key='2' * 32),
                        dict(trace_event_qpc=[1]), dict(trace_event_matches=[[True, 0], [True, 0]]),
                        dict(trace_event_matches=[[1, 0], [False, 1656]]), dict(trace_event_bytes=True),
                        dict(trace_event_matches=[[True, 6], [False, 0]]), dict(trace_event_status=1),
                        dict(trace_event_basic='0000000002000000'), dict(trace_event_basic='')):
            for cut in range(3):
                record = with_events(sampled_callers(pages))
                reply = record['trace_caller_replies'][1]
                row = (reply['trace_event_reset'], record['trace_event_cut']['trace_event_samples'][0],
                       reply['trace_event_return'])[cut]
                row.update(changes)
                with self.subTest(cut=cut, changes=changes), self.assertRaises(ValueError):
                    compare_callers(pages, record)
        record = with_events(sampled_callers(pages))
        record['trace_event_cut']['trace_event_samples'].reverse()
        with self.assertRaises(ValueError):
            compare_callers(pages, record)
        record = with_events(sampled_callers(pages))
        record['schema'] = 'kn.pending_io_callers.v3'
        with self.assertRaises(ValueError):
            compare_callers(pages, record)

    def test_read_event_gaps_preserve_other_slot(self):
        pages = signal_samples()[:3]
        for changes in (dict(trace_event_status=0xc0000022, trace_event_bytes=0, trace_event_basic=None),
                        dict(trace_event_matches=[[False, 6], [False, 1656]]),
                        dict(trace_event_basic='0000000001000000'), dict(trace_event_basic='0100000000000000')):
            record = with_events(sampled_callers(pages))
            record['trace_event_cut']['trace_event_samples'][0].update(changes)
            replay = compare_callers(pages, record)
            self.assertEqual(replay['trace_event_evidence']['status'], 'partial')
            graph = GRAPH['build'](replay)
            self.assertEqual(graph['status'], 'partial')
            left, right = graph['reads']
            self.assertIsNone(left['trace_event_edge'])
            self.assertIsNone(left['trace_event_node'])
            self.assertIsNone(left['trace_completion_event']['trace_event_change_qpc'])
            self.assertTrue(right['trace_event_edge'])
            self.assertFalse(graph['wait_cause_established'])

    def test_read_event_clock_and_cancel_controls(self):
        pages = signal_samples()[:3]
        for times in ([None, 89], [89, 88], [88, 89], [89, 91], [89, 95]):
            record = with_events(sampled_callers(pages))
            record['trace_event_cut']['trace_event_cut_qpc'] = times
            graph = GRAPH['build'](compare_callers(pages, record))
            self.assertEqual(graph['status'], 'partial')
            self.assertTrue(all(r['trace_event_edge'] is None for r in graph['reads']))
        record = with_events(sampled_callers(pages))
        record['trace_caller_replies'][1]['trace_event_return']['trace_event_qpc'] = [115, 116]
        events = compare_callers(pages, record)['trace_event_evidence']
        self.assertEqual(events['reads'][0]['gap'], 'event_sample_clock_unconfirmed')
        self.assertIsNone(events['reads'][1]['gap'])

    def test_event_cut_precedes_drain_on_all_wire_versions(self):
        for make in (caller_samples, wait_samples, queue_samples, signal_samples):
            pages = make()[3:]
            record = with_events(sampled_callers(pages, True), at=281)
            report = compare_callers(pages, record)
            self.assertEqual(report['trace_event_evidence']['gaps'], ['event_cut_after_drain_start'])
            graph = GRAPH['build'](report)
            self.assertTrue(all(r['trace_event_edge'] is None for r in graph['reads']))
            # Within one tick the action can follow the preceding observation.
            tied = with_events(sampled_callers(pages, True), at=270)
            self.assertEqual(compare_callers(pages, tied)['trace_event_evidence']['status'], 'evaluated')

    def test_event_copy_failure_closes_already_retained_alias(self):
        events = runpy.run_path(str(REPLAY.with_name('run-pending-io-race-e2e.py')))['ReadEvents']
        from unittest.mock import Mock
        local = Mock()
        calls = []

        def duplicate(process, handle, destination, output, access, inherit, options):
            self.assertEqual((process, destination, access, inherit, options), (-1, -1, 1, False, 0))
            calls.append(handle)
            if len(calls) == 2:
                ctypes.set_last_error(5)
                return False
            output._obj.value = 77
            return True

        local.DuplicateHandle.side_effect = duplicate
        with patch.object(ctypes, 'WinDLL', return_value=local), self.assertRaises(OSError):
            events([dict(event=100), dict(event=200)])
        self.assertEqual(calls, [100, 200])
        local.CloseHandle.assert_called_once_with(77)

    def test_wait_graph_chain_and_original_records(self):
        all_pages = wait_samples()
        for drained in (False, True):
            pages = all_pages[3:] if drained else all_pages[:3]
            record = sampled_callers(pages, drained)
            if drained:
                record['trace_caller_replies'].reverse()
            graph = GRAPH['build'](compare_callers(pages, record))
            self.assertEqual((graph['schema'], graph['status']), ('kn.pending_io_graph.v1', 'evaluated'))
            self.assertEqual(graph['trace_caller_pages'], list(map(digest, pages)))
            self.assertEqual(graph['trace_caller_record_sha256'], digest(json.dumps(record).encode()))
            self.assertFalse(any(graph[k] for k in ('provider_authenticated', 'deadlock_established',
                                                     'deadlock_excluded', 'wait_cause_established',
                                                     'continuous_scheduler_blocking_established')))
            path = graph['trace_queue_path']
            self.assertEqual(path['trace_queue_ticks'], [50, 71] if drained else [20, 51])
            self.assertEqual(path['trace_queue_majority'], 'consistent' if drained else 'unresolved')
            self.assertEqual(path['trace_fifo_wait_qpc'], [260, 305] if drained else [80, 89])
            self.assertEqual(path['trace_chain_qpc'], [268, 305] if drained else [88, 89])
            ids = {e['node_id']: e for e in graph['nodes']}
            edges = {e['edge_id']: e for e in graph['edges']}
            self.assertEqual((len(ids), len(edges)), (9, 13))
            chain = [edges[key] for key in path['trace_chain_edges']]
            self.assertEqual([e['relation'] for e in chain],
                             ['requires_completion', 'queued_on', 'servicing', 'checks_condition'])
            self.assertEqual([e['target_node'] for e in chain[:-1]], [e['source_node'] for e in chain[1:]])
            self.assertEqual([max(e['valid_qpc'][0] for e in chain), min(e['valid_qpc'][1] for e in chain)],
                             path['trace_chain_qpc'])
            tid = ids[chain[0]['source_node']]['generation']
            self.assertEqual(tid, dict(pid=70, tid=72, process_created='9001', thread_created='9004'))
            self.assertEqual(ids[chain[1]['target_node']]['worker_limit'], 1)
            self.assertEqual(ids[chain[2]['target_node']]['request'], 3 if drained else 1)
            self.assertEqual(ids[chain[0]['target_node']]['request'], 4 if drained else 2)
            self.assertEqual(graph['reads'][1]['trace_issuer']['trace_caller_reply_index'], int(drained))
            roles = [e for e in edges.values() if e['relation'] == 'observed_at']
            self.assertTrue(all(e['owner_semantics'].endswith('draining' if drained else 'post_observed')
                                for e in roles))
            self.assertEqual([r['upper_status'] for r in graph['reads']], [None, None] if drained else [0xc0000120, 0])
            rows = {e['sequence']: e for e in graph['events']}
            for e in graph['nodes'] + graph['edges']:
                self.assertTrue(e['sequences'])
                for seq in e['sequences']:
                    for source in rows[seq]['trace_origins']:
                        raw = pages[source['trace_file_index']]
                        fields = ROW.unpack_from(raw, source['source_offset'])
                        self.assertEqual((fields[0], fields[1], fields[4]), (seq, rows[seq]['request'], rows[seq]['qpc']))
                for ref in e['caller_pointers']:
                    target = record
                    for part in ref.split('/')[1:]:
                        target = target[int(part)] if isinstance(target, list) else target[part]
                    self.assertTrue(target)
            for e in edges.values():
                self.assertIn(e['source_node'], ids)
                self.assertIn(e['target_node'], ids)
                self.assertLess(*e['valid_qpc'])

    def test_wait_graph_bounds_and_ties(self):
        pages = wait_samples()[:3]
        replay = compare_callers(pages, sampled_callers(pages))
        graph = GRAPH['build'](replay)
        for tick in (0, 10, 40, 49, 50, 79, 80, 88, 89, 99, 100, 131, 135, 140, 160, 2**64 - 1):
            point = GRAPH['build'](replay, str(tick))
            active = [e['edge_id'] for e in graph['edges'] if e['valid_qpc'][0] <= tick < e['valid_qpc'][1]]
            self.assertEqual(point['point']['active_edge_ids'], active)
            self.assertEqual(point['status'], 'evaluated' if active else 'partial')
        for tick in ('', ' 0', '01', '-1', '1.5', str(2**64)):
            with self.assertRaises(ValueError):
                GRAPH['build'](replay, tick)
        # No universal majority when the minimum is exactly half.
        for bounds, answer in (([49, 50], 'contradicted'), ([50, 50], 'contradicted'),
                               ([50, 51], 'unresolved'), ([51, 100], 'consistent')):
            self.assertEqual(GRAPH['majority'](bounds, 100), answer)
        # Two marks on the same tick do not support a positive wait edge.
        short = [*pages[:2], change_event(pages[-1], 11, amount=88)]
        result = GRAPH['build'](compare_callers(short, sampled_callers(short)))
        self.assertEqual(result['trace_queue_path']['trace_chain_qpc'], [88, 88])
        self.assertFalse(result['trace_queue_path']['trace_chain_edges'])

    def test_wait_graph_incomplete_observations(self):
        for version, pages in enumerate((caller_samples()[:3], wait_samples()[:3]), 1):
            for caller in (caller_record, timed_callers):
                result = GRAPH['build'](compare_callers(pages, caller(pages)))
                self.assertEqual(result['status'], 'partial')
                self.assertFalse(any(n['kind'] == 'thread' for n in result['nodes']))
                self.assertEqual(result['trace_queue_path']['trace_queue_ticks'], [20, 60 if version == 1 else 51])
                self.assertIsNone(result['trace_queue_path']['trace_chain_qpc'])
        pages = wait_samples()[:3]
        record = sampled_callers(pages)
        base = GRAPH['build'](compare_callers(pages, record))
        record['trace_control_clock']['trace_control_hz'] = 1
        missing = GRAPH['build'](compare_callers(pages, record))
        self.assertEqual(missing['status'], 'partial')
        self.assertNotEqual(base['graph_scope'], missing['graph_scope'])
        self.assertIsNone(missing['reads'][1]['trace_issuer'])
        self.assertEqual(missing['trace_queue_path']['trace_fifo_qpc'], [80, 100])
        record = sampled_callers(pages)
        record['trace_wait_capture']['trace_worker_bindings'][0]['trace_worker_handle']['thread_created'] = '9008'
        with self.assertRaisesRegex(ValueError, 'generation mismatch'):
            compare_callers(pages, record)
        # A direct result does not imply a separate blocking result call.
        record = sampled_callers(pages)
        api = record['trace_caller_replies'][0]['trace_read_api']
        api.update(trace_submit_error=0, trace_submit_qpc=[47, 170], trace_event_probe=None, trace_result_qpc=None)
        result = GRAPH['build'](compare_callers(pages, record))
        self.assertIsNone(result['trace_queue_path']['trace_chain_qpc'])
        self.assertEqual(len([e for e in result['edges'] if e['relation'] == 'requires_completion']), 1)

    def test_wait_graph_cli_and_receipt(self):
        pages = wait_samples()[:3]
        data = json.dumps(sampled_callers(pages)).encode()
        with tempfile.TemporaryDirectory() as tmp:
            paths = [Path(tmp) / name for name in ('one', 'both', 'final', 'callers')]
            for path, raw in zip(paths, [*pages, data]):
                path.write_bytes(raw)
            a, b, c, caller = paths
            base = [sys.executable, '-I', '-B', REPLAY, c, '--sha256', digest(pages[2]),
                    '--earlier', a, digest(pages[0]), '--earlier', b, digest(pages[1])]
            command = [*base, '--callers', caller, digest(data), '--wait-graph']
            for tick, status in (('88', 0), ('180', 1)):
                args = [*command, '--at-qpc', tick]
                read = subprocess.run(args, capture_output=True, timeout=30)
                self.assertEqual((read.returncode, read.stderr), (status, b''))
                graph = json.loads(read.stdout)
                self.assertEqual(graph, GRAPH['build'](compare_callers(pages, data), tick))
                for expected in (digest(read.stdout), '0' * 64):
                    check = subprocess.run([*args, '--check-graph', expected], capture_output=True, timeout=30)
                    matched = digest(read.stdout) == expected
                    self.assertEqual(check.returncode, status if matched else 1)
                    # The documented loop sends both receipts to the same output stream.
                    lines = (check.stdout + check.stdout).splitlines()
                    self.assertEqual(len(lines), 2)
                    receipt = json.loads(lines[0])
                    self.assertEqual(receipt['graph_sha256'], digest(read.stdout))
                    self.assertEqual(receipt['matched'], matched)
                    self.assertNotIn('nodes', receipt)
            for args in ([*base, '--wait-graph'], [*command, '--diagnose'], [*command, '--wait-graph'],
                         [*command, '--at-qpc', '80', '--at-qpc', '82'], [*command, '--check-graph', 'z'],
                         [*command[:-1], '--at-qpc', '80']):
                failed = subprocess.run(args, capture_output=True, timeout=30)
                self.assertNotEqual(failed.returncode, 0)
                self.assertFalse(failed.stdout)
                self.assertNotIn(b'Traceback', failed.stderr)
            for path in paths:
                with path.open('ab') as sink:
                    failed = subprocess.run(command, stdout=sink, stderr=subprocess.PIPE, timeout=30)
                    self.assertEqual((failed.returncode, failed.stderr), (2, b''))
            self.assertEqual([p.read_bytes() for p in paths], [*pages, data])

    def test_signal_samples_and_wait_order(self):
        pages = signal_samples()
        self.assertEqual([HEAD.unpack_from(p)[8] for p in pages], [5, 9, 28, 33, 37, 56])
        self.assertTrue(all('trace_first_signal' not in r for r in decode(pages[1])['requests']))
        report = history(*pages)
        self.assertEqual((report['schema'], report['trace_wire_version']), ('kn.pending_io_trace.v9', 4))
        expected = [(10, 94, 'after_return', 'before', [-6, -5]), (20, 96, 'before_entry', 'after', [38, 39]),
                    (42, 301, 'inside_wait', 'before', [3, 4]), (50, 303, 'before_entry', 'after', [31, 32])]
        for r, (seq, tick, relation, removal, bounds) in zip(report['requests'], expected):
            signal = r['trace_first_signal']
            self.assertEqual(signal, dict(trace_signal_sequences=[seq, seq + 1], trace_signal_source='resume_command',
                                          trace_signal_span=[tick, tick + 1], trace_signal_vs_wait=relation,
                                          trace_dequeue_vs_signal=removal, trace_return_minus_signal_ticks=bounds,
                                          trace_wake_escalated=False))
            self.assertEqual(r['trace_lower_wait']['trace_decision_wake'], 'resume')
            events = [e for e in r['events'] if e['sequence'] in signal['trace_signal_sequences']]
            self.assertEqual([e['trace_signal_sample_qpc'] for e in events], [tick, tick + 1])
            for e in events:
                self.assertIsNone(e['status'])
                self.assertIsNone(e['transferred'])
                for ref in e['trace_origins']:
                    values = ROW.unpack_from(pages[ref['trace_file_index']], ref['source_offset'])
                    self.assertEqual((values[0], values[5]), (e['sequence'], e['trace_signal_sample_qpc']))
        self.assertEqual(report['requests'][0]['trace_lower_wait']['trace_wait_result'], 'cancelled')
        self.assertIsNone(report['requests'][2]['upper_status'])

    def test_signal_order_explanations_and_graph(self):
        samples = signal_samples()
        for drained in (False, True):
            pages = samples[3:] if drained else samples[:3]
            record = sampled_callers(pages, drained)
            record['trace_caller_replies'].reverse()
            report = compare_callers(pages, record, diagnose=True)
            self.assertEqual(report['schema'], 'kn.pending_io_trace.v9')
            rows = report['trace_read_diagnosis']['trace_read_explanations']
            results = [next(h['trace_assessment'] for h in row['trace_alternatives']
                            if h['trace_hypothesis'] == 'resume_during_lower_wait') for row in rows]
            self.assertEqual(results, ['consistent' if drained else 'contradicted', 'contradicted'])
            graph = GRAPH['build'](report)
            self.assertEqual((graph['schema'], graph['status']), ('kn.pending_io_graph.v3', 'evaluated'))
            self.assertFalse(graph['wait_cause_established'])
            edges = {e['edge_id']: e for e in graph['edges']}
            for read in graph['reads']:
                signal = read['trace_first_signal']
                edge = edges[read['trace_signal_edge']]
                self.assertEqual(edge['source_node'], read['trace_signal_node'])
                self.assertEqual(edge['target_node'], edges[read['trace_condition_edge']]['target_node'])
                self.assertEqual(edge['sequences'], signal['trace_signal_sequences'])
                self.assertEqual(edge['caller_pointers'], ['/trace_control_clock/trace_resume_qpc'])
                for i, tick in enumerate(signal['trace_signal_span']):
                    active = GRAPH['build'](report, str(tick))['point']['active_edge_ids']
                    self.assertEqual(edge['edge_id'] in active, i == 0)
            body, code = GRAPH['render'](report, None, None)
            raw, checked = GRAPH['render'](report, None, digest(body.encode()))
            self.assertEqual((code, checked, json.loads(raw)['schema']), (0, 0, 'kn.pending_io_graph_check.v3'))

    def test_signal_origins_and_escalation(self):
        final = snapshot_prefix(signal_samples()[2], 15)
        for source, label, flags in ((1, 'resume_command', 5), (2, 'owner_release', 6), (3, 'watch_retirement', 6),
                                     (4, 'target_exit', 6), (5, 'fixture_stop', 23), (6, 'instance_stop', 39)):
            for later in (flags, flags | 3 | 16):
                raw = change_event(change_event(final, 10, flags=source), 14, flags=later)
                r = decode(raw)['requests'][0]
                self.assertEqual(r['trace_first_signal']['trace_signal_source'], label)
                self.assertEqual(r['trace_first_signal']['trace_wake_escalated'], (later & 3) > (flags & 3))
                self.assertEqual(r['trace_lower_wait']['trace_wait_result'], 'cancelled')
        # The lower target has been admitted but may not yet be queued.
        early = change_event(change_event(final, 10, amount=31), 11, amount=32)
        self.assertEqual(decode(early)['requests'][0]['trace_first_signal']['trace_signal_vs_wait'], 'before_entry')
        with self.assertRaisesRegex(ValueError, 'signal clock order'):
            decode(change_event(change_event(early, 10, flags=2), 14, flags=6))

    def test_signal_publication_cuts_and_loss(self):
        first, both, final = signal_samples()[:3]
        for cut in range(1, 28):
            one = snapshot_prefix(final, cut)
            if 10 <= cut <= 14 or 20 <= cut <= 23:
                with self.subTest(cut=cut), self.assertRaisesRegex(ValueError, 'cuts through'):
                    history(one, final)
            else:
                self.assertEqual(history(one, final)['through_sequence'], 28)
        with self.assertRaises(ValueError):
            T['capture_pages'](lambda _: first, 3)
        with self.assertRaises(ValueError):
            history(versioned(first, 3), both)
        for original, version in ((final, 3), (queue_samples()[2], 4)):
            with self.assertRaises(ValueError):
                decode(b''.join(versioned(original[i:i + 648], version) for i in range(0, len(original), 648)))
        lost = bytearray(final)
        struct.pack_into('<Q', lost, len(final) - 648 + 64, 1)
        self.assertTrue(all('trace_first_signal' not in r for r in history(first, both, lost)['requests']))

    def test_signal_contradictions(self):
        final = signal_samples()[2]
        for seq, changes in ((10, dict(flags=0)), (10, dict(flags=7)), (10, dict(flags=2)), (10, dict(layer=1)),
                             (10, dict(amount=29)), (10, dict(amount=96)), (11, dict(amount=98)), (11, dict(flags=1)),
                             (11, dict(status=1)), (11, dict(kind=15, flags=1)), (11, dict(request=2)),
                             (14, dict(flags=4)), (14, dict(flags=7)), (14, dict(flags=21)), (20, dict(amount=94))):
            with self.subTest(seq=seq, changes=changes), self.assertRaises(ValueError):
                decode(change_event(final, seq, **changes))
        with self.assertRaisesRegex(ValueError, 'publication inside'):
            decode(change_event(final, 10, amount=79))
        with self.assertRaisesRegex(ValueError, 'event return before'):
            decode(change_event(change_event(final, 20, amount=136), 21, amount=137))
        with self.assertRaisesRegex(ValueError, 'source and decision'):
            decode(change_event(change_event(snapshot_prefix(final, 15), 10, flags=5), 14, flags=39))

    def test_signal_stops_and_atomic_controller_visit(self):
        pages = signal_samples()[:3]
        for source, flags in ((5, 23), (6, 39)):
            raw = change_event(change_event(pages[2], 10, flags=source), 14, flags=flags)
            with self.assertRaisesRegex(ValueError, 'stop state cleared'):
                decode(raw)
        # The gate can record cancellation on its own. It cannot acquire
        # the lock while the one resume command visits both operations.
        events = signal_rows(pages[2])
        events[10][5] = 94
        events[12][5], events[13][5] = 96, 97
        gate = events[11][:]
        gate[4] = 95
        events.insert(9, gate)
        cuts = [*pages[:2], signal_pages(pages[2], events)]
        report = compare_callers(cuts, sampled_callers(cuts), diagnose=True)
        self.assertTrue(all(r['trace_read_clock_issue'] == 'resume_visit_order_conflict'
                            for r in report['trace_read_timing']['trace_timed_reads']))
        graph = GRAPH['build'](report)
        self.assertEqual(graph['status'], 'partial')
        self.assertTrue(all(not e['caller_pointers'] for e in graph['edges'] if e['relation'] == 'sets_event'))

    def test_signal_absent_on_early_cancel(self):
        pages = signal_samples()[:3]
        events = signal_rows(pages[2])
        events[13][9] = 4  # Cancel poll, no signal by decision.
        del events[9:11]
        cuts = [*pages[:2], signal_pages(pages[2], events)]
        ambiguous = compare_callers(cuts, timed_callers(cuts))
        self.assertEqual(ambiguous['trace_read_timing']['trace_timed_reads'][0]['trace_read_clock_issue'],
                         'missing_signal_during_resume')
        # Move the first publication and choice before both sets.
        for e in events[9:13]:
            e[4] = 91
        cuts[-1] = signal_pages(pages[2], events)
        report = compare_callers(cuts, sampled_callers(cuts), diagnose=True)
        self.assertIsNone(report['requests'][0]['trace_first_signal'])
        graph = GRAPH['build'](report)
        self.assertEqual(graph['status'], 'evaluated')
        self.assertIsNone(graph['reads'][0]['trace_signal_node'])
        self.assertEqual(len([e for e in graph['edges'] if e['relation'] == 'sets_event']), 1)
        self.assertIsNotNone(graph['reads'][1]['trace_signal_edge'])

    def test_signal_ties_and_resume_conflicts(self):
        pages = signal_samples()[:3]
        tied = [*pages[:2], change_event(pages[2], 11, amount=94)]
        graph = GRAPH['build'](compare_callers(tied, sampled_callers(tied)))
        self.assertIsNone(graph['reads'][0]['trace_signal_edge'])
        self.assertIsNotNone(graph['reads'][0]['trace_signal_node'])
        record = sampled_callers(pages)
        record['trace_control_clock']['trace_resume_qpc'][1] = 96
        report = compare_callers(pages, record)
        self.assertTrue(all(r['trace_read_clock_issue'] == 'signal_outside_resume'
                            for r in report['trace_read_timing']['trace_timed_reads']))
        self.assertEqual(GRAPH['build'](report)['status'], 'partial')
        reverse = pages[2]
        for seq, tick in ((10, 96), (11, 97), (20, 94), (21, 95)):
            reverse = change_event(reverse, seq, amount=tick)
        cuts = [*pages[:2], reverse]
        rows = compare_callers(cuts, timed_callers(cuts))['trace_read_timing']['trace_timed_reads']
        self.assertTrue(all(r['trace_read_clock_issue'] == 'resume_visit_order_conflict' for r in rows))
        drain = signal_samples()[3:]
        drain[-1] = change_event(drain[-1], 45, amount=302)
        row = diagnosis_for(drain, sampled_callers(drain, True))['trace_read_explanations'][0]
        test = next(h for h in row['trace_alternatives'] if h['trace_hypothesis'] == 'resume_during_lower_wait')
        self.assertEqual(test['trace_assessment'], 'unresolved')

    def test_queue_timing_cuts(self):
        pages = queue_samples()
        self.assertEqual([HEAD.unpack_from(p)[8] for p in pages], [5, 9, 24, 29, 33, 48])
        self.assertTrue(all(HEAD.unpack_from(p, j)[1] == 3 for p in pages for j in range(0, len(p), 648)))
        held = decode(pages[1])['requests']
        self.assertTrue(all(r['layers']['lower']['last_stage'] == 'pre_pending' for r in held))
        self.assertEqual([r['trace_queue']['trace_queue_state'] for r in held], ['dequeued', 'queued'])
        self.assertIsNone(held[1]['trace_queue']['trace_queue_span'])
        self.assertIsNone(held[0]['trace_queue']['trace_dequeue_to_wait_ticks'])
        report = history(*pages)
        self.assertEqual((report['schema'], report['trace_wire_version']), ('kn.pending_io_trace.v8', 3))
        expected = [(4, 5, [40, 41], 44), (9, 17, [80, 131], 2),
                    (28, 29, [220, 221], 44), (33, 43, [260, 331], 2)]
        for request, (first, last, span, delay) in zip(report['requests'], expected):
            queue = request['trace_queue']
            self.assertEqual(queue, dict(trace_queue_state='disposition_selected', trace_enqueue_sequence=first,
                                         trace_dequeue_sequence=last, trace_queue_span=span,
                                         trace_queue_residence_ticks=span[1] - span[0], trace_dequeue_to_wait_ticks=delay))
            wait = request['trace_lower_wait']
            total = queue['trace_queue_residence_ticks'] + delay
            self.assertEqual(total, wait['trace_pending_to_wait_ticks'])
            self.assertEqual(total + wait['trace_pre_wait_ticks'] + wait['trace_wait_to_decision_ticks'],
                             request['layers']['lower']['pre_pending_qpc_ticks'])
        self.assertEqual(report['requests'][1]['trace_observations'][0]['trace_queue'], held[1]['trace_queue'])

    def test_queue_wire_and_incomplete_sources(self):
        first, both, final = queue_samples()[:3]
        def read(query):
            magic, ver, size, reserved, epoch, after = struct.unpack('<4I16sQ', query)
            self.assertEqual((magic, ver, size, reserved), (0x54494e4b, 3, 40, 0))
            self.assertEqual(epoch, HEAD.unpack_from(first)[4] if after else bytes(16))
            return final[after // 8 * 648:after // 8 * 648 + 648]
        self.assertEqual(T['capture_pages'](read, 3), final)
        for version in (1, 2, 5):
            with self.assertRaises(ValueError):
                decode(versioned(first, version))
        with self.assertRaisesRegex(ValueError, 'version echo'):
            T['capture_pages'](lambda _: versioned(first, 4), 3)
        with self.assertRaises(ValueError):
            T['capture_pages'](lambda _: wait_samples()[0], 3)
        for values in (dict(layer=1), dict(major=0, length=0), dict(flags=1), dict(status=42),
                       dict(amount=4096), dict(flags=2, amount=1)):
            with self.subTest(values=values), self.assertRaises(ValueError):
                decode(change_event(first, 5, **values))
        lost = bytearray(final)
        struct.pack_into('<Q', lost, len(final) - 648 + 64, 1)
        self.assertTrue(all('trace_queue' not in r for r in history(first, both, lost)['requests']))
        inline = versioned(page(0, 4, [row(1), row(2, 3), row(3, layer=2, instance=6),
                                      row(4, 4, layer=2, instance=6, status=0xc000009a)]), 3)
        self.assertNotIn('trace_queue', decode(inline)['requests'][0])
        before = snapshot_prefix(first, 4)
        self.assertEqual(decode(before)['requests'][0]['trace_queue']['trace_queue_state'], 'queued')
        invalid = [before, both, final]
        with self.assertRaisesRegex(ValueError, 'caller admission cuts'):
            compare_callers(invalid, caller_record(invalid))

    def test_queue_order_and_worker_exclusivity(self):
        # Submit both requests before either removal. Only FIFO is possible.
        events = []
        for key in (1, 2):
            for kind, layer in ((1, 1), (3, 1), (1, 2), (2, 2)):
                events.append(row(len(events) + 1, kind, request=key, layer=layer, instance=4 + layer))

        def partial(*keys):
            rows = events + [row(i, 14, request=key, layer=2, instance=6) for i, key in enumerate(keys, 9)]
            return b''.join(versioned(page(i, len(rows), rows[i:i + 8]), 3) for i in range(0, len(rows), 8))

        self.assertEqual(decode(partial(1))['requests'][0]['trace_queue']['trace_queue_span'], [28, 63])
        for keys in ((2,), (1, 2), (1, 1)):
            with self.assertRaisesRegex(ValueError, 'unexpected lower READ dequeue'):
                decode(partial(*keys))
        final = queue_samples()[2]
        for seq, changes in ((5, dict(kind=11)), (5, dict(qpc=39)), (5, dict(qpc=51)), (5, dict(instance=7)),
                             (5, dict(request=2)), (10, dict(kind=14)), (11, dict(amount=40)), (17, dict(qpc=134)),
                             (17, dict(request=1)), (17, dict(kind=11)), (18, dict(amount=130))):
            with self.subTest(seq=seq, changes=changes), self.assertRaises(ValueError):
                decode(change_event(final, seq, **changes))
        # A header change alone cannot supply the missing dequeue observations.
        prior = wait_samples()[2]
        with self.assertRaises(ValueError):
            decode(b''.join(versioned(prior[i:i + 648], 3) for i in range(0, len(prior), 648)))

    def test_queue_publication_boundaries(self):
        complete = queue_samples()[2]

        # One stand-alone cancellation is possible at TestGate. A second
        # requires a poll and cannot be separated from the wait result.
        self.assertEqual(decode(snapshot_prefix(complete, 10))['requests'][0]['trace_queue']['trace_queue_state'], 'dequeued')
        duplicate = change_event(complete, 11, kind=11, amount=0)
        with self.assertRaisesRegex(ValueError, 'duplicate cancellation'):
            decode(snapshot_prefix(duplicate, 11))
        for cut in range(1, 24):
            earlier = snapshot_prefix(complete, cut)
            if cut in (10, 11, 12, 18, 19):
                with self.subTest(cut=cut), self.assertRaisesRegex(ValueError, 'cuts through'):
                    history(earlier, complete)
            else:
                self.assertEqual(history(earlier, complete)['through_sequence'], 24)
        # A cancelled operation retires on the worker before another dequeue.
        early = change_event(complete, 16, request=2, kind=14)
        with self.assertRaisesRegex(ValueError, 'unexpected lower READ dequeue'):
            decode(snapshot_prefix(early, 16))

    def test_queue_clock_and_resume(self):
        pages = queue_samples()[:3]
        def claims(record):
            rows = diagnosis_for(pages, record)['trace_read_explanations']
            return [next(h['trace_assessment'] for h in r['trace_alternatives']
                         if h['trace_hypothesis'] == 'still_queued_through_resume') for r in rows]

        record = sampled_callers(pages)
        self.assertEqual(claims(record), ['contradicted', 'consistent'])
        self.assertEqual(claims(caller_record(pages)), ['unresolved', 'unresolved'])
        record['trace_control_clock']['trace_resume_qpc'][1] = 131
        self.assertEqual(claims(record)[1], 'unresolved')
        pages = [change_event(raw, 5, qpc=42) for raw in pages]
        report = compare_callers(pages, timed_callers(pages))
        self.assertTrue(all(r['trace_read_clock_issue'] == 'snapshot_order_conflict'
                            for r in report['trace_read_timing']['trace_timed_reads']))
        self.assertEqual(claims(timed_callers(pages)), ['unresolved', 'unresolved'])

    def test_queue_graph_handoff(self):
        all_pages = queue_samples()
        for drained, offset, removal, choice in ((False, 0, 131, 100), (True, 180, 331, 310)):
            pages = all_pages[3:] if drained else all_pages[:3]
            report = compare_callers(pages, sampled_callers(pages, drained))
            self.assertEqual(report['schema'], 'kn.pending_io_trace.v8')
            bindings = report['trace_caller_bindings']
            pairs = [(r['trace_caller_admission_sequence'], r['trace_caller_pending_sequence']) for r in bindings]
            self.assertEqual(pairs, [(25, 28), (30, 33)] if drained else [(1, 4), (6, 9)])
            graph = GRAPH['build'](report)
            self.assertEqual((graph['status'], graph['schema']), ('evaluated', 'kn.pending_io_graph.v2'))
            path = graph['trace_queue_path']
            self.assertEqual(path['trace_queue_span'], [80 + offset, removal])
            self.assertEqual(path['trace_queue_ticks'], [removal - 80 - offset] * 2)
            self.assertEqual(path['trace_fifo_qpc'], [80 + offset, choice])
            self.assertEqual(path['trace_choice_to_dequeue_qpc'], [choice, removal])
            self.assertEqual(path['trace_queue_majority'], 'consistent')
            self.assertEqual(path['trace_chain_qpc'], [268, 305] if drained else [88, 89])
            for read, end in zip(graph['reads'], (41 + offset, removal)):
                self.assertEqual(read['trace_queue_end_bounds'], [end, end])
                queue, service = read['trace_queued_edge'], read['trace_service_edge']
                for tick in (end - 1, end):
                    active = GRAPH['build'](report, str(tick))['point']['active_edge_ids']
                    self.assertEqual((queue in active, service in active), (tick < end, tick == end))
            raw, code = GRAPH['render'](report, None, digest(GRAPH['encode'](graph).encode()))
            self.assertEqual((code, json.loads(raw)['schema']), (0, 'kn.pending_io_graph_check.v2'))
        pages = [change_event(p, 5, qpc=40) for p in all_pages[:3]]
        tied = GRAPH['build'](compare_callers(pages, sampled_callers(pages)))
        self.assertIsNone(tied['reads'][0]['trace_queued_edge'])
        self.assertEqual(tied['reads'][0]['trace_queue']['trace_queue_residence_ticks'], 0)

    def test_lower_wait_publications(self):
        pages = wait_samples()
        self.assertEqual([HEAD.unpack_from(p)[8] for p in pages], [4, 8, 22, 26, 30, 44])
        self.assertTrue(all(HEAD.unpack_from(p, j)[1] == 2 for p in pages for j in range(0, len(p), 648)))
        self.assertTrue(all('trace_lower_wait' not in r for r in history(*pages[:2])['requests']))
        result = history(*pages)
        self.assertEqual((result['schema'], result['trace_wire_version']), ('kn.pending_io_trace.v7', 2))
        expected = [([4, 10, 11, 12], [50, 89], (10, 39, 11)), ([8, 16, 17, 18], [131, 135], (51, 4, 5)),
                    ([26, 35, 36, 37], [225, 305], (5, 80, 5)), ([30, 40, 41, 42], [331, 335], (71, 4, 5))]
        for i, request in enumerate(result['requests']):
            wait = request['trace_lower_wait']
            seq, span, split = expected[i]
            self.assertEqual((wait['trace_wait_sequences'], wait['trace_wait_span']), (seq, span))
            self.assertEqual((wait['trace_pending_to_wait_ticks'], wait['trace_pre_wait_ticks'],
                              wait['trace_wait_to_decision_ticks']), split)
            self.assertEqual(request['layers']['lower']['pre_pending_qpc_ticks'], sum(split))
            self.assertEqual(wait['trace_cancel_polled'], i == 0)
            self.assertEqual(wait['trace_decision_wake'], 'none' if i == 0 else 'resume')
            self.assertEqual(wait['trace_wait_result'], 'cancelled' if i == 0 else 'event_signaled')
            for j in (1, 2):
                event = next(e for e in request['events'] if e['sequence'] == seq[j])
                self.assertIsNone(event['status'])
                self.assertIsNone(event['transferred'])
                for origin in event['trace_origins']:
                    raw = pages[origin['trace_file_index']]
                    v = ROW.unpack_from(raw, origin['source_offset'])
                    self.assertEqual((v[0], v[1], v[5], v[6]), (seq[j], i + 1, span[j - 1], 11 + j))
                    self.assertEqual(v[9:11], (0, 0) if j == 1 else ((4, 0xc0000120) if i == 0 else (1, 0)))

    def test_wait_negotiation_and_loss(self):
        first, both, final = wait_samples()[:3]
        def read(query):
            magic, ver, size, reserved, epoch, after = struct.unpack('<4I16sQ', query)
            self.assertEqual((magic, ver, size, reserved), (0x54494e4b, 2, 40, 0))
            self.assertEqual(epoch, HEAD.unpack_from(first)[4] if after else bytes(16))
            return final[after // 8 * 648:after // 8 * 648 + 648]
        self.assertEqual(T['capture_pages'](read, 2), final)
        for version in (0, 1, 3):
            with self.assertRaises(ValueError):
                T['capture_pages'](lambda _: versioned(first, version), 2)
        with self.assertRaises(ValueError):
            T['capture_pages'](lambda _: first)
        with self.assertRaises(ValueError):
            history(versioned(first, 1), both)
        with self.assertRaises(ValueError):
            decode(versioned(final, 1))
        with self.assertRaises(ValueError):
            decode(b''.join(versioned(final[j:j + 648], 1) for j in range(0, len(final), 648)))
        lost = bytearray(final)
        struct.pack_into('<Q', lost, 2 * 648 + 64, 1)
        self.assertTrue(all('trace_lower_wait' not in r for r in decode(lost)['requests']))
        inline = versioned(page(0, 4, [row(1), row(2, 3), row(3, layer=2, instance=6),
                                      row(4, 4, layer=2, instance=6, status=0xc000009a)]), 2)
        self.assertNotIn('trace_lower_wait', decode(inline)['requests'][0])

    def test_wait_status_and_later_decision_are_separate(self):
        pages = wait_samples()[:3]
        for flags, wake in enumerate(('none', 'resume')):
            alt = [*pages[:2], change_event(pages[-1], 17, status=0x102, flags=flags)]
            report = compare_callers(alt, sampled_callers(alt), diagnose=True)
            detail = report['requests'][1]['trace_lower_wait']
            self.assertEqual((detail['trace_wait_result'], detail['trace_decision_wake']), ('deadline_elapsed', wake))
            self.assertEqual(detail['trace_decision_guards'], [])
            self.assertEqual(report['trace_caller_bindings'][1]['trace_caller_lower']['comparison'], 'agrees')
            self.assertEqual(assessments(report['trace_read_diagnosis']['trace_read_explanations'][1])[5:7],
                             ['contradicted', 'consistent'])
        for flags, guards in ((6, ['wait_failed', 'release_or_stop']),
                              (63, ['wait_failed', 'release_or_stop', 'missing_mdl',
                                    'fixture_stopping', 'instance_stopping'])):
            raw = change_event(pages[-1], 11, flags=flags)
            self.assertEqual(decode(raw)['requests'][0]['trace_lower_wait']['trace_decision_guards'], guards)
        # A separate TestGate observation can precede a non-polled wait failure.
        early = change_event(pages[-1], 9, qpc=50)
        for status, flags, label in ((0xc0000120, 0, 'cancelled'), (0xc0000001, 0, 'other_failure'),
                                     (0, 2, 'event_signaled'), (0x102, 8, 'deadline_elapsed')):
            raw = change_event(early, 11, flags=flags, status=status)
            detail = decode(raw)['requests'][0]['trace_lower_wait']
            self.assertFalse(detail['trace_cancel_polled'])
            self.assertEqual(detail['trace_wait_result'], label)

    def test_wait_clock_and_diagnosis(self):
        pages = wait_samples()
        for drained in (False, True):
            p = pages[3:] if drained else pages[:3]
            report = compare_callers(p, sampled_callers(p, drained), diagnose=True)
            self.assertEqual(report['schema'], 'kn.pending_io_trace.v7')
            self.assertEqual(report['trace_wait_evidence']['trace_shared_hold_samples'], 2)
            a, b = (row['trace_latency'] for row in report['trace_read_timing']['trace_timed_reads'])
            self.assertEqual(a['trace_wait_entry_vs_resume'], 'before')
            self.assertEqual(a['trace_wait_return_vs_resume'], 'after' if drained else 'before')
            self.assertEqual((b['trace_wait_entry_vs_resume'], b['trace_wait_return_vs_resume']), ('after', 'after'))
            explanation = report['trace_read_diagnosis']['trace_read_explanations'][1]
            self.assertEqual(assessments(explanation)[5:7], ['consistent', 'contradicted'])
            for alt in explanation['trace_alternatives'][5:7]:
                for test in alt['trace_support'] + alt['trace_counterevidence']:
                    _, _, ri, _, ei = test['trace_source'].split('/')
                    event = report['requests'][int(ri)]['events'][int(ei)]
                    self.assertEqual((event['request'], event['kind']), (explanation['request'], 'pre_wait_returned'))
            self.assertEqual(report['requests'][-1]['upper_status'], None if drained else 0)
        changed = timed_callers(pages[:3])
        changed['trace_control_clock']['trace_control_hz'] = 1
        report = compare_callers(pages[:3], changed)
        self.assertTrue(all(r['trace_latency'] is None for r in report['trace_read_timing']['trace_timed_reads']))

    def test_wait_publication_cannot_be_split_by_a_capture(self):
        final = wait_samples()[2]
        for cut in (8, 9, 10, 11, 12, 15, 16, 17, 18):
            earlier = snapshot_prefix(final, cut)
            if cut in (8, 12, 15, 18):
                self.assertEqual(history(earlier, final)['through_sequence'], 22)
            else:
                with self.subTest(cut=cut), self.assertRaisesRegex(ValueError, 'cuts through'):
                    history(earlier, final)
        # Page breaks are fine. A later high-water mark inside another
        # publication is impossible even if it falls beyond this file's cut.
        first = bytearray(final[:2 * 648])
        struct.pack_into('<Q', first, 56, 12)
        struct.pack_into('<Q', first, 648 + 56, 17)
        with self.assertRaisesRegex(ValueError, 'cuts through'):
            history(bytes(first), final)

    def test_wait_contradictions(self):
        pages = wait_samples()[:3]
        for seq, changes in (
                (10, dict(flags=1)), (10, dict(status=1)), (11, dict(flags=64)), (11, dict(status=0)),
                (10, dict(layer=1)), (10, dict(amount=39)), (10, dict(amount=90)), (11, dict(amount=98)),
                (11, dict(amount=91)), (11, dict(flags=0)), (12, dict(status=1)), (16, dict(kind=13)),
                (17, dict(kind=12, flags=0)), (17, dict(flags=0)), (17, dict(flags=2)), (17, dict(flags=8)),
                (17, dict(flags=16)), (17, dict(flags=32)), (17, dict(status=0xc0000120)),
                (16, dict(amount=99)), (17, dict(qpc=136)), (9, dict(qpc=88))):
            with self.subTest(seq=seq, changes=changes), self.assertRaises(ValueError):
                raw = change_event(pages[-1], seq, **changes)
                decode(raw)
        for raw in (change_event(pages[-1], 17, request=1), change_event(pages[-1], 17, topology=6),
                    change_event(pages[-1], 17, instance=8), change_event(pages[-1], 11, length=4)):
            p = [*pages[:2], raw]
            with self.assertRaises(ValueError):
                compare_callers(p, timed_callers(p))
        # Changing just the page headers cannot upgrade a v1 capture with queued decisions.
        raw = caller_samples()[2]
        with self.assertRaises(ValueError):
            decode(b''.join(versioned(raw[j:j + 648], 2) for j in range(0, len(raw), 648)))

    def test_native_publication_and_sample(self):
        self.assertEqual(len(self.native), 648 * 3)
        q1 = HEAD.unpack_from(self.native)
        self.assertEqual(q1[:4], (0x54494e4b, 1, 648, 8))
        self.assertEqual(q1[4], bytes.fromhex('4433221188776655ccbbaa9900ffeedd'))
        self.assertEqual(q1[5:], (10000000, 0, 1, 18, 0))
        self.assertEqual([HEAD.unpack_from(self.native, i * 648)[6] for i in range(3)], [0, 8, 16])
        result = decode(self.native)
        self.assertEqual((result['through_sequence'], result['retained_events'], result['missing_sequences']), (18, 18, []))
        self.assertEqual(result['capture_epoch'], '11223344-7788-5566-ccbb-aa9900ffeedd')
        one, two = result['requests']
        for request in (one, two):
            self.assertEqual(request['observation'], 'upper_fixture_outcome_observed')
            self.assertEqual(set(request['layers']), {'upper', 'lower'})
            self.assertTrue(all(layer['retired'] for layer in request['layers'].values()))
            for event in request['events']:
                self.assertEqual(ROW.unpack_from(self.native, event['source_offset'])[:2],
                                 (event['sequence'], request['request']))
        self.assertEqual([one['request'], one['upper_status'], two['request'], two['upper_status']], [1, 0xc0000120, 2, 0])
        self.assertEqual(one['layers']['lower']['pre_pending_qpc_ticks'], 110)
        self.assertEqual(two['layers']['lower']['pre_pending_qpc_ticks'], 10)
        self.assertEqual([e['transferred'] for e in two['events'] if e['kind'] == 'post_observed'], [4096, 4096])
        self.assertEqual([e['sequence'] for e in one['events']], [1, 2, 3, 4, 14, 15, 16, 17, 18])

    def test_client_snapshot_and_file_publication(self):
        live = runpy.run_path(str(REPLAY.with_name('run-pending-io-trace-e2e.py')))
        port_type = live['p'].Port
        calls, written = [], []
        def connect(_name, _options, context, length, _attrs, out):
            calls.append(ctypes.string_at(context, length) if length else None)
            ctypes.cast(out, ctypes.POINTER(ctypes.c_void_p))[0] = 240
            return 0
        def read(handle, request, size, output, capacity, returned):
            self.assertEqual((handle.value, size, capacity), (240, 40, 648))
            magic, version, expected_size, reserved, epoch, after = struct.unpack('<4I16sQ', ctypes.string_at(request, size))
            self.assertEqual((magic, version, expected_size, reserved), (0x54494e4b, 1, 40, 0))
            self.assertEqual(epoch, self.native[16:32] if after else bytes(16))
            start = {0: 0, 8: 648, 16: 1296}[after]
            ctypes.memmove(output, self.native[start:start + 648], 648)
            ctypes.cast(returned, ctypes.POINTER(ctypes.c_uint32))[0] = 648
            return 0
        class Output:
            def record(self, kind, **detail):
                written.append((kind, detail))
        suite = Output()
        with tempfile.TemporaryDirectory() as directory, patch.object(live['p'].flt, 'FilterConnectCommunicationPort', connect), \
                patch.object(live['p'].flt, 'FilterSendMessage', read), \
                patch.object(live['p'].kernel, 'CloseHandle', return_value=1):
            suite.output = Path(directory)
            with port_type(), port_type(live['CONNECT']) as owner:
                raw = live['capture'](owner)
            self.assertEqual(calls, [None, struct.pack('<4I', 0x54494e4b, 1, 16, 0)])
            with self.assertRaises(ValueError):
                port_type(bytes(65536))
            self.assertEqual(raw, self.native)
            report = live['retain'](suite, raw, 'round')
            self.assertEqual(report, decode(self.native))
            with self.assertRaises(FileExistsError):
                live['retain'](suite, page(0, 0, []), 'round')
            with patch('os.fsync', side_effect=OSError('fixture write error')), self.assertRaises(OSError):
                live['retain'](suite, raw, 'failed')
            target, = suite.output.iterdir()
            self.assertEqual(target.name, 'round.kniotrace')
            self.assertEqual(target.read_bytes(), self.native)
            self.assertEqual(written, [('capture', dict(file=target.name, sha256=digest(self.native)))])

    def test_fixture_help_precedes_driver_access(self):
        for script in ('run-pending-io-trace-e2e.py', 'run-pending-io-e2e.py'):
            cmd = [sys.executable, '-I', '-B', REPLAY.with_name(script)]
            help_text = subprocess.run(cmd + ['--help'], capture_output=True, timeout=10)
            self.assertEqual(help_text.returncode, 0)
            self.assertIn(b'--output', help_text.stdout)
            if script == 'run-pending-io-trace-e2e.py':
                self.assertIn(b'--read-timing', help_text.stdout)
                self.assertIn(b'--read-waits', help_text.stdout)
            usage = subprocess.run(cmd, capture_output=True, timeout=10)
            self.assertEqual(usage.returncode, 2)
            self.assertNotIn(b'Traceback', usage.stderr)

    def test_cli_pin_and_source_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'trace sample.pages'
            path.write_bytes(self.native)
            cmd = [sys.executable, '-I', '-B', REPLAY, path, '--sha256']
            ok = subprocess.run(cmd + [digest(self.native).upper()], capture_output=True, timeout=10, check=True)
            self.assertEqual(json.loads(ok.stdout), decode(self.native))
            for pin in ('0' * 64, 'bad'):
                fail = subprocess.run(cmd + [pin], capture_output=True, timeout=10)
                self.assertNotEqual(fail.returncode, 0)
                self.assertEqual(fail.stdout, b'')
            path.write_bytes(self.native[:-1])
            fail = subprocess.run(cmd + [digest(self.native)], capture_output=True, timeout=10)
            self.assertIn(b'SHA-256 mismatch', fail.stderr)

    def test_cli_refuses_output_to_the_original(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source, link = root / '--original pages', root / 'output alias'
            source.write_bytes(self.native)
            os.link(source, link)
            pin = digest(self.native)
            command = [sys.executable, '-I', '-B', REPLAY.resolve()]
            cases = (['--sha256', pin, '--', source.name], ['--help', source.name],
                     [source, '--help'], [source, '--sha256'], [source, '--sha256', '0'*64])
            for target in (source, link):
                for channel in ('stdout', 'stderr'):
                    for args in cases:
                        with self.subTest(target=target.name, channel=channel, args=args[:1]), target.open('ab') as sink:
                            streams = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                            streams[channel] = sink
                            run = subprocess.run(command+args, cwd=root, timeout=10, **streams)
                            self.assertEqual(run.returncode, 2)
                            self.assertFalse(run.stdout or run.stderr)
                        self.assertEqual(source.read_bytes(), self.native)

    def test_cli_accepts_distinct_output_files(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'pending pages'
            source.write_bytes(self.native)
            pin = digest(self.native)
            command = [sys.executable, '-I', '-B', REPLAY.resolve(), source, '--sha256', pin]
            expected = subprocess.check_output(command, cwd=root, timeout=10)
            self.assertEqual(json.loads(expected), decode(self.native))
            # The digest operand can also be the name of an independent report.
            report = root / pin
            with report.open('wb') as out:
                run = subprocess.run(command, cwd=root, stdout=out, stderr=subprocess.STDOUT, timeout=10)
            self.assertEqual(run.returncode, 0)
            self.assertEqual(report.read_bytes(), expected)
            self.assertEqual(source.read_bytes(), self.native)
            buffer = io.StringIO()
            with (patch.object(sys, 'stdout', buffer), patch.object(sys, 'stderr', io.StringIO()),
                  patch.object(sys, 'argv', [str(REPLAY), str(source), '--sha256', pin])):
                self.assertEqual(T['main'](), 0)
            self.assertEqual(json.loads(buffer.getvalue()), decode(self.native))

    def test_cli_reports_a_disconnected_output(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / 'pending pages'
            for raw in (page(0, 0, []), self.native):
                source.write_bytes(raw)
                command = [sys.executable, '-I', '-B', REPLAY.resolve(), source, '--sha256', digest(raw)]
                for shared in (False, True):
                    reader, writer = os.pipe()
                    os.close(reader)
                    with os.fdopen(writer, 'wb') as sink:
                        run = subprocess.run(command, stdout=sink, stderr=subprocess.STDOUT if shared else subprocess.PIPE, timeout=10)
                    self.assertEqual(run.returncode, 1)
                    if not shared:
                        self.assertTrue(run.stderr)
                        self.assertNotIn(b'Exception ignored', run.stderr)
                        self.assertNotIn(b'Traceback', run.stderr)
                    self.assertEqual(source.read_bytes(), raw)
            for args, channel in ((['--help'], 'stdout'), ([], 'stderr')):
                reader, writer = os.pipe()
                os.close(reader)
                with os.fdopen(writer, 'wb') as sink:
                    streams = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    streams[channel] = sink
                    run = subprocess.run([sys.executable, '-I', '-B', REPLAY.resolve(), *args], timeout=10, **streams)
                self.assertEqual(run.returncode, 1)
                self.assertFalse(run.stdout or run.stderr)

    def test_cli_rechecks_its_opened_source(self):
        with tempfile.TemporaryDirectory() as folder:
            source, replacement = [Path(folder) / name for name in ('operand', 'replacement')]
            source.write_bytes(self.native)
            replacement.write_bytes(self.native)
            # The pathname lookup and the subsequent open see different files.
            with replacement.open('ab') as sink, replacement.open('rb') as actual:
                with (patch.object(sys, 'stdout', sink), patch.object(Path, 'open', return_value=actual),
                      patch.object(sys, 'argv', [str(REPLAY), str(source), '--sha256', digest(self.native)])):
                    self.assertEqual(T['main'](), 2)
            self.assertEqual(replacement.read_bytes(), self.native)

    def test_cli_rechecks_the_operand_before_writing(self):
        with tempfile.TemporaryDirectory() as folder:
            first, second = [Path(folder) / name for name in ('first', 'second')]
            first.mkdir()
            second.mkdir()
            for location in (first, second):
                (location / 'pages').write_bytes(self.native)
            original_replay = T['replay']

            def change_directory(raw, pin):
                report = original_replay(raw, pin)
                os.chdir(second)
                return report

            with chdir(first), (second / 'pages').open('a', encoding='utf-8') as sink:
                with (patch.object(sys, 'stdout', sink), patch.dict(T['main'].__globals__, replay=change_directory),
                      patch.object(sys, 'argv', [str(REPLAY), 'pages', '--sha256', digest(self.native)])):
                    self.assertEqual(T['main'](), 2)
            self.assertEqual((second / 'pages').read_bytes(), self.native)

    def test_bind_callers_before_comparing_outcomes(self):
        captures = caller_samples()
        self.assertEqual([HEAD.unpack_from(p)[8] for p in captures], [4, 8, 18, 22, 26, 36])
        for drained, pages in ((False, captures[:3]), (True, captures[3:])):
            record = caller_record(pages, drained)
            report = compare_callers(pages, record)
            self.assertEqual(report['schema'], 'kn.pending_io_trace.v3')
            self.assertEqual(report['trace_caller_record'], record)
            self.assertEqual(report['trace_caller_record_sha256'], digest(json.dumps(record).encode()))
            bindings = report['trace_caller_bindings']
            self.assertEqual([b['request'] for b in bindings], [3, 4] if drained else [1, 2])
            self.assertEqual([b['trace_caller_tid'] for b in bindings], [71, 72])
            self.assertEqual([b['trace_caller_reply_index'] for b in bindings], [1, 0])
            self.assertEqual([b['trace_caller_lower']['outcome_sequence'] for b in bindings],
                             [32, 35] if drained else [10, 15])
            self.assertEqual([b['trace_caller_upper']['outcome_sequence'] for b in bindings],
                             [None, None] if drained else [11, 16])
            for slot, b in enumerate(bindings):
                self.assertEqual(b['trace_caller_slot'], slot)
                self.assertEqual(b['trace_caller_lower']['comparison'], 'agrees')
                self.assertEqual(b['trace_caller_upper']['comparison'], 'unknown' if drained else 'agrees')
                first = (19 if drained else 1) + slot * 4
                self.assertEqual((b['trace_caller_admission_sequence'], b['trace_caller_pending_sequence']),
                                 (first, first + 3))
                request = report['requests'][b['request'] - 1]
                if drained:
                    self.assertIsNone(request['upper_status'])
                    self.assertEqual(request['observation'], 'unknown_outcome')
                # Decode actual on-wire coordinates independently of the replay parser.
                for event in request['events'][:4]:
                    origin = event['trace_origins'][0]
                    self.assertEqual(origin['trace_file_index'], slot)
                    decoded = ROW.unpack_from(pages[slot], origin['source_offset'])
                    self.assertEqual(decoded[:2], (event['sequence'], b['request']))

        # The old batch-level status set and successful byte count both survive this exchange.
        first, both, last = captures[:3]
        swapped = change_event(last, 11, amount=4096, flags=3, status=0)
        swapped = change_event(swapped, 16, amount=0, flags=1, status=0xc0000120)
        self.assertEqual({r['upper_status'] for r in decode(swapped)['requests']}, {0, 0xc0000120})
        changed = [first, both, swapped]
        bindings = compare_callers(changed, caller_record(changed))['trace_caller_bindings']
        self.assertEqual([b['trace_caller_upper']['comparison'] for b in bindings], ['differs'] * 2)
        self.assertEqual([b['trace_caller_lower']['comparison'] for b in bindings], ['agrees'] * 2)

    def test_caller_status_and_counts_are_distinct(self):
        pages = caller_samples()[:3]
        for changes, comparison, reason in [
                (dict(amount=0, flags=1), 'unknown', 'transfer_unobserved'),
                (dict(amount=0, flags=1, status=0xc000009a), 'unknown', 'unmapped_status'),
                (dict(amount=2048), 'differs', 'transfer')]:
            changed = [*pages[:2], change_event(pages[-1], 16, **changes)]
            result = compare_callers(changed, caller_record(changed))
            self.assertEqual(result['trace_caller_bindings'][1]['trace_caller_upper'],
                             dict(comparison=comparison, reason=reason, outcome_sequence=16))
        record = caller_record(pages)
        record['trace_caller_replies'][1]['error'] = 5
        # A successful cancel acknowledgement cannot fill in an unrelated Win32 result.
        first = compare_callers(pages, record)['trace_caller_bindings'][0]
        self.assertEqual(first['trace_caller_upper']['comparison'], 'unknown')
        record['trace_caller_replies'].reverse()
        self.assertEqual(compare_callers(pages, record)['trace_caller_bindings'][0]['trace_caller_reply_index'], 0)

    def test_caller_record_and_admission_constraints(self):
        first, both, last = pages = caller_samples()[:3]
        data = json.dumps(caller_record(pages)).encode()
        for bad in (data[:-1], b'\xff', data + b' ' * 8192, b'[' * 3000 + b']' * 3000,
                    b'{"schema":1,' + data[1:], data.replace(b'"slot": 0', b'"slot": 2, "slot": 0')):
            with self.assertRaises(ValueError):
                compare_callers(pages, bad)
        for path, value in [
                (('schema',), 'unexpected'), (('trace_caller_child', 'pid'), True),
                (('trace_caller_child', 'tids'), [71, 71]), (('trace_caller_clock', 2), 19),
                (('trace_caller_pages', 0), digest(both)), (('trace_caller_cancel', 'slot'), 1),
                (('trace_caller_cancel', 'started'), 39), (('trace_caller_cancel', 'error'), 995),
                (('trace_caller_replies', 0, 'slot'), 0), (('trace_caller_replies', 0, 'slot'), True),
                (('trace_caller_replies', 0, 'started'), 29), (('trace_caller_replies', 1, 'finished'), 39),
                (('trace_caller_replies', 0, 'finished'), 71), (('trace_caller_replies', 1, 'error'), 0),
                (('trace_caller_replies', 0, 'bytes'), 4097), (('trace_caller_replies', 0, 'bytes'), 1.0),
                (('trace_caller_replies', 0, 'data_matches'), 1), (('unexpected',), None)]:
            record = caller_record(pages)
            target = record
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            with self.subTest(path=path, value=value), self.assertRaises(ValueError):
                compare_callers(pages, record)
        # Matching fresh hashes cannot rescue an early cut, missing retirement,
        # changed generation, loss flag or admission that was never pending.
        three = page(0, 3, [first[i:i + 72] for i in (72, 144, 216)], epoch=first[16:32], hz=10000000)
        loss = b''.join(last[i:i + 64] + struct.pack('<Q', 2) + last[i + 72:i + 648]
                        for i in range(0, len(last), 648))
        for parts in ([both, last], [three, both, last], [first, both, loss],
                      [first, both, change_event(last, 18, kind=11)],
                      [first, both, change_event(last, 11, request=2)],
                      [change_event(raw, 4, kind=11) for raw in pages]):
            with self.assertRaises(ValueError):
                compare_callers(parts, caller_record(parts))

    def test_caller_batch_source_and_callback_order(self):
        pages = caller_samples()
        for field in ('topology', 'instance'):
            snapshots = []
            for raw in pages[:3]:
                # Change every occurrence of request 2 together, so its own
                # identity and overlapping bytes are still consistent.
                for pos in range(0, len(raw), 648):
                    for slot in range(HEAD.unpack_from(raw, pos)[3]):
                        event = ROW.unpack_from(raw, pos + 72 * (1 + slot))
                        if event[1] == 2 and (field == 'topology' or event[8] == 1):
                            raw = change_event(raw, event[0], **{field: 33})
                snapshots.append(raw)
            with self.assertRaisesRegex(ValueError, 'batch source'):
                compare_callers(snapshots, caller_record(snapshots))
        # Exchange layer actions without disturbing sequence or clock order.
        for drained, left, reason in ((False, 15, 'upper status'), (True, 30, 'lower released')):
            first, both, last = pages[3:] if drained else pages[:3]
            def action(n):
                offset = (n - 1) // 8 * 648 + (1 + (n - 1) % 8) * 72
                return dict(zip('instance kind layer'.split(),
                                [ROW.unpack_from(last, offset)[i] for i in (3, 6, 8)]))
            changed = change_event(last, left, **action(left + 1))
            changed = change_event(changed, left + 1, **action(left))
            snapshots = [first, both, changed]
            with self.assertRaisesRegex(ValueError, reason):
                compare_callers(snapshots, caller_record(snapshots, drained))

    def test_caller_cli_preserves_originals(self):
        pages = caller_samples()[:3]
        raw = json.dumps(caller_record(pages)).encode()
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            a, b, c, caller = files = [folder / name for name in ('first read', 'both', 'last', 'caller')]
            for path, data in zip(files, [*pages, raw]):
                path.write_bytes(data)
            base = [sys.executable, '-I', '-B', REPLAY, c, '--sha256', digest(pages[2]),
                    '--earlier', a, digest(pages[0]), '--earlier', b, digest(pages[1])]
            option = ['--callers', caller, digest(raw)]
            reply = subprocess.check_output(base + option, timeout=30)
            self.assertEqual(json.loads(reply), compare_callers(pages, raw))
            for args in (base + option * 2, base[:-3] + option, base + option[:2] + ['0' * 64]):
                failed = subprocess.run(args, capture_output=True, timeout=30)
                self.assertNotEqual(failed.returncode, 0)
                self.assertFalse(failed.stdout)
                self.assertNotIn(b'Traceback', failed.stderr)
            link = folder / 'report'
            os.link(caller, link)
            for suffix in ([], ['--help'], ['--bad']):
                for channel in ('stdout', 'stderr'):
                    with link.open('ab') as sink:
                        streams = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                        streams[channel] = sink
                        failed = subprocess.run(base + option + suffix, timeout=30, **streams)
                        self.assertEqual(failed.returncode, 2)
                        self.assertFalse(failed.stdout or failed.stderr)
            self.assertEqual([path.read_bytes() for path in files], [*pages, raw])

    def test_timing_capture_and_pinned_replay(self):
        live = runpy.run_path(str(REPLAY.with_name('run-pending-io-trace-e2e.py')))
        pages = caller_samples()[:3]
        expected = timed_callers(pages)
        sent = []
        target = SimpleNamespace(proc=SimpleNamespace(pid=70), ready=expected['trace_caller_child'],
                                 send=lambda **kw: sent.append(kw))
        before = SimpleNamespace(PreQueued=0, PreCompleted=0, RaceEntered=0, RaceCompleted=0)
        owner = SimpleNamespace(send=lambda *args, **kw: before)
        states = iter([SimpleNamespace(PreQueued=i, PreCompleted=0, LiveContexts=2 * i, ActiveWorkers=1,
                                       RaceEntered=1, RaceCompleted=0) for i in (1, 2)])
        observer = SimpleNamespace(send=lambda: next(states))
        raw = iter(pages)
        times = iter([10000000, 1, 41, 44, 46, 81, 84, 94, 97, 181, 185])
        with (patch.dict(live['hold_reads'].__globals__, capture=lambda port: next(raw)),
              patch.dict(live['race'], tick=lambda *args: next(times)),
              patch.object(live['time'], 'perf_counter_ns', side_effect=expected['trace_caller_clock'][:4])):
            control = live['start_timing'](True)
            _, _, stored, clock = live['hold_reads'](owner, observer, target, control)
            live['resume'](owner, control)
            last = live['snapshot'](owner, control)
        self.assertEqual(sent, [dict(read=True, slot=i, trace_read=True) for i in (0, 1)])
        self.assertEqual(control, expected['trace_control_clock'])
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            checks = []
            suite = SimpleNamespace(output=folder, record=lambda *a, **kw: None,
                                    check=lambda label, passed, **kw: checks.append((label, passed)))
            for name, data in zip(('first', 'pending', 'retired'), pages):
                live['retain'](suite, data, name)
            report = live['retain_callers'](suite, target, 'retired', stored, clock + [18100],
                                            expected['trace_caller_replies'], expected['trace_caller_cancel'],
                                            last, control)
            self.assertEqual(checks, [('retired-caller-bindings', True), ('retired-read-timing', True)])
            source = folder / 'retired.kniocaller'
            self.assertEqual(json.loads(source.read_bytes()), expected)
            command = [sys.executable, '-I', '-B', REPLAY, folder / 'retired.kniotrace', '--sha256', digest(last),
                       '--earlier', folder / 'first.kniotrace', digest(stored[0]),
                       '--earlier', folder / 'pending.kniotrace', digest(stored[1]),
                       '--callers', source, digest(source.read_bytes())]
            self.assertEqual(json.loads(subprocess.check_output(command, timeout=30)), report)
            explained = json.loads(subprocess.check_output([*command, '--diagnose'], timeout=30))
            self.assertEqual(explained, compare_callers(pages, source.read_bytes(), diagnose=True))
            for bad in ([*command[:-3], '--diagnose'], [*command, '--diagnose', '--diagnose']):
                failed = subprocess.run(bad, capture_output=True, timeout=30)
                self.assertEqual((failed.returncode, failed.stdout), (2, b''))
                self.assertIn(b'use --diagnose once with --callers', failed.stderr)

    def test_worker_samples_and_controls(self):
        all_pages = caller_samples()
        for drained, pages in ((False, all_pages[:3]), (True, all_pages[3:])):
            record = sampled_callers(pages, drained)
            report = compare_callers(pages, record, diagnose=True)
            self.assertEqual(report['schema'], 'kn.pending_io_trace.v6')
            self.assertEqual(report['trace_caller_record'], record)
            result = report['trace_wait_evidence']
            self.assertIsNone(result['trace_wait_clock_issue'])
            self.assertEqual((result['trace_qualified_holds'], result['trace_shared_hold_samples'],
                              result['trace_qualified_controls']), (3, 2, 3))
            first = 3 if drained else 1
            links = result['trace_sample_links']
            self.assertEqual([s['request'] for s in links], [first, None, first, first + 1, None, None])
            self.assertEqual([s['trace_sample_api'] for s in links],
                             ['between_calls', None, 'get_overlapped_result', 'get_overlapped_result', None, None])
            for i, link in enumerate(links):
                self.assertEqual((link['trace_sample_index'], link['trace_caller_slot']), (i, i % 2))
                self.assertEqual((link['trace_observed_state'], link['trace_wait_reason']), (5, 6))
                self.assertEqual(link['trace_io_flags'], [link['request'] is not None] * 2)
            for slot, row in enumerate(report['trace_read_diagnosis']['trace_read_explanations']):
                candidate = row['trace_alternatives'][-1]
                self.assertEqual(candidate['trace_hypothesis'], 'waiting_in_result_with_pending_flags')
                self.assertEqual(candidate['trace_assessment'], 'consistent')
                self.assertEqual(len(candidate['trace_support']), 5)
                for condition in candidate['trace_support']:
                    self.assertIn('/' + str(2 + slot), condition['trace_source'])
            if drained:
                self.assertEqual([r['upper_status'] for r in report['requests'][-2:]], [None, None])

    def test_worker_state_and_io_are_independent(self):
        pages = caller_samples()[:3]
        for mode in ('ready', 'flag_clear', 'flag_error', 'query_failed', 'liveness_error', 'missing_qpc', 'tied'):
            record = sampled_callers(pages)
            sample = record['trace_wait_capture']['trace_worker_samples'][3]
            native = sample['trace_native_sample']
            if mode == 'ready':
                row = native['thread_row']
                row['thread_state'] = 1
                row['native_fields']['state_reason_le'] = struct.pack('<II', 1, 6).hex()
            elif mode == 'flag_clear':
                native['pending_after']['pending_flag_le'] = '00000000'
            elif mode == 'flag_error':
                native['pending_before'].update(status='query_failed', win32_error=5, pending_flag_le=None)
            elif mode == 'query_failed':
                native.update(lookup='query_failed', thread_row=None)
                native['native_calls'][0].update(ntstatus=0xc0000001, returned_bytes=0)
            elif mode == 'liveness_error':
                native['after'] = dict(result=0xffffffff, win32_error=6)
            elif mode == 'missing_qpc':
                sample['trace_sample_qpc'][0] = None
            else:
                sample['trace_sample_qpc'][0] = 88
            with self.subTest(mode=mode):
                report = compare_callers(pages, record, diagnose=True)
                links = report['trace_wait_evidence']['trace_sample_links']
                rows = report['trace_read_diagnosis']['trace_read_explanations']
                self.assertEqual(assessments(rows[0])[-1], 'consistent')
                expected = 'contradicted' if mode in ('ready', 'flag_clear') else 'unresolved'
                self.assertEqual(assessments(rows[1])[-1], expected)
                self.assertEqual(assessments(rows[1])[1], 'consistent')
                if mode == 'ready':
                    self.assertIsNone(links[3]['trace_wait_reason'])
                    self.assertEqual(links[3]['trace_io_flags'], [True, True])
                if mode in ('query_failed', 'liveness_error', 'missing_qpc'):
                    self.assertIsNone(links[3]['request'])
                if mode == 'tied':
                    self.assertEqual(links[3]['trace_sample_api'], 'boundary_ambiguous')

    def test_worker_shared_hold_and_clock_conflict(self):
        first, both, final = caller_samples()[:3]
        final = change_event(change_event(final, 9, qpc=86), 10, qpc=87)
        pages = [first, both, final]
        record = sampled_callers(pages)
        samples = record['trace_wait_capture']['trace_worker_samples']
        samples[2]['trace_sample_qpc'] = [85, 86]
        report = compare_callers(pages, record, diagnose=True)
        result = report['trace_wait_evidence']
        # The second request was still held, but the first had already left the hold.
        self.assertEqual((result['trace_qualified_holds'], result['trace_shared_hold_samples']), (3, 1))
        self.assertIs(result['trace_sample_links'][3]['trace_in_shared_hold'], False)
        self.assertEqual(assessments(report['trace_read_diagnosis']['trace_read_explanations'][1])[-1], 'contradicted')
        samples[3]['trace_sample_qpc'] = [80, 83]
        report = compare_callers(pages, record, diagnose=True)
        self.assertEqual(report['trace_wait_evidence']['trace_wait_clock_issue'], 'worker_sample_order_conflict')
        self.assertEqual(report['trace_read_diagnosis']['trace_schedule_issue'], 'worker_sample_order_conflict')
        self.assertEqual(report['trace_wait_evidence']['trace_qualified_holds'], 0)
        self.assertEqual(report['requests'][0]['upper_status'], 0xc0000120)
        samples[3]['trace_sample_qpc'] = [91, 93]
        self.assertEqual(diagnosis_for(pages, record)['trace_schedule_issue'], 'cancel_outside_control_window')

    def test_worker_controller_and_lifetime_conflicts(self):
        pages = caller_samples()[:3]
        for position, late in ((1, 4499), (3, 8699)):
            record = sampled_callers(pages)
            record['trace_caller_clock'][position] = late
            report = compare_callers(pages, record, diagnose=True)
            self.assertEqual(report['trace_wait_evidence']['trace_wait_clock_issue'], 'worker_sample_clock_conflict')
            self.assertEqual(report['trace_wait_evidence']['trace_qualified_holds'], 0)
            self.assertIsNone(report['trace_read_diagnosis']['trace_cancel_qpc_bounds'])
            self.assertIsNotNone(report['trace_read_timing']['trace_pending_pair'])
        record = sampled_callers(pages)
        samples = record['trace_wait_capture']['trace_worker_samples']
        samples[3]['trace_native_sample']['after']['result'] = 0
        exited = dict(result=0, win32_error=0)
        samples[5]['trace_native_sample'].update(before=exited, after=exited, thread_row=None, pending_before=None,
                                                 pending_after=None, native_calls=[], lookup='not_queried')
        result = compare_callers(pages, record)['trace_wait_evidence']
        self.assertEqual(result['trace_qualified_holds'], 2)
        self.assertEqual(result['trace_qualified_controls'], 1)
        for link in result['trace_sample_links'][1::2]:
            self.assertEqual(link['trace_sample_relation'], 'lifetime_unqualified')
            self.assertIsNone(link['request'])

    def test_worker_sample_generation_and_bytes(self):
        pages = caller_samples()[:3]
        for key, value in [
                ('trace_process_created', '9002'), ('trace_worker_bindings.0.trace_worker_handle.thread_created', '9004'),
                ('trace_worker_bindings.0.trace_worker_plan.pid', True), ('trace_worker_bindings.1.trace_worker_plan.tid', 71),
                ('trace_worker_samples.0.trace_sample_phase', 'both'), ('trace_worker_samples.0.trace_sample_qpc', [44, True]),
                ('trace_worker_samples.0.trace_native_sample.slot', 1),
                ('trace_worker_samples.0.trace_native_sample.after.result', 0),
                ('trace_worker_samples.1.trace_native_sample.pending_before.pending_flag_le', '010000'),
                ('trace_worker_samples.2.trace_native_sample.thread_row.thread_state', 1),
                ('trace_worker_samples.2.trace_native_sample.thread_row.native_fields.owner_le', '0100000000000000'),
                ('trace_worker_samples.2.trace_native_sample.thread_row.native_fields.thread_index', 2),
                ('trace_worker_samples.3.trace_native_sample.native_calls.0.returned_bytes', 479),
                ('trace_worker_samples.4.trace_native_sample.thread_row.native_fields.client_id_le', '00' * 16),
                ('trace_worker_samples.5.trace_native_sample.start_tick_ms', '1')]:
            record = sampled_callers(pages)
            obj = record['trace_wait_capture']
            parts = key.split('.')
            for name in parts[:-1]:
                obj = obj[int(name) if name.isnumeric() else name]
            obj[parts[-1]] = value
            with self.subTest(field=key), self.assertRaises(ValueError):
                compare_callers(pages, record)

    def test_worker_sample_cli_and_bounds(self):
        pages = caller_samples()[:3]
        record = sampled_callers(pages)
        for entry, limit in ((record, 32768), (timed_callers(pages), 8192)):
            raw = json.dumps(entry).encode().ljust(limit)
            self.assertEqual(compare_callers(pages, raw)['trace_caller_record_sha256'], digest(raw))
            with self.assertRaisesRegex(ValueError, 'caller record length'):
                compare_callers(pages, raw + b' ')
        with tempfile.TemporaryDirectory() as tmp:
            a, b, c, caller = [Path(tmp) / name for name in ('first', 'both', 'last', 'caller')]
            data = json.dumps(record).encode().ljust(32768)
            for path, raw in zip((a, b, c, caller), [*pages, data]):
                path.write_bytes(raw)
            command = [sys.executable, '-I', '-B', REPLAY, c, '--sha256', digest(pages[2]),
                       '--earlier', a, digest(pages[0]), '--earlier', b, digest(pages[1]), '--callers', caller]
            output = subprocess.check_output([*command, digest(data), '--diagnose'], timeout=30)
            self.assertEqual(json.loads(output), compare_callers(pages, data, diagnose=True))
            caller.write_bytes(data + b' ')
            fail = subprocess.run([*command, digest(data + b' ')], capture_output=True, timeout=30)
            self.assertEqual((fail.returncode, fail.stdout), (1, b''))
            self.assertIn(b'caller record length', fail.stderr)

    def test_diagnosis_support_and_sources(self):
        pages = caller_samples()[:3]
        record = timed_callers(pages)
        for order in (0, 1):
            report = compare_callers(pages, record, diagnose=True)
            self.assertEqual(report['schema'], 'kn.pending_io_trace.v5')
            original = compare_callers(pages, record)
            projected = dict(report, schema=original['schema'])
            projected.pop('trace_read_diagnosis')
            self.assertEqual(projected, original)
            diagnosis = report['trace_read_diagnosis']
            self.assertIsNone(diagnosis['trace_schedule_issue'])
            self.assertEqual(diagnosis['trace_cancel_qpc_bounds'], dict(started=[84, 86], finished=[92, 94]))
            a, b = diagnosis['trace_read_explanations']
            self.assertEqual(a['trace_caller_reply_index'], 1 - order)
            self.assertEqual(a['trace_cancel_sequences'], [9])
            self.assertEqual(a['trace_cancel_comparisons'], [
                dict(sequence=9, trace_vs_cancel_start='after', trace_vs_cancel_return='before'),
                dict(sequence=10, trace_vs_cancel_start='after', trace_vs_cancel_return='after')])
            self.assertEqual(b['trace_cancel_comparisons'], [])
            self.assertEqual(assessments(a), ['consistent', 'contradicted', 'contradicted', 'consistent', 'consistent'])
            self.assertEqual(assessments(b), ['contradicted', 'consistent', 'contradicted', 'unresolved', 'consistent'])
            for result in (a, b):
                for hypothesis in result['trace_alternatives']:
                    self.assertTrue(hypothesis['trace_limit'] and hypothesis['trace_next_observation'])
                    for kind in ('trace_support', 'trace_counterevidence', 'trace_unobserved'):
                        for test in hypothesis[kind]:
                            obj = report
                            for part in test['trace_source'].split('/')[1:]:
                                obj = obj[int(part) if isinstance(obj, list) else part]
                            if isinstance(obj, dict) and 'sequence' in obj:
                                self.assertEqual(obj['request'], result['request'])
                                for origin in obj['trace_origins']:
                                    src = pages[origin['trace_file_index']]
                                    self.assertEqual(ROW.unpack_from(src, origin['source_offset'])[0], obj['sequence'])
                            if isinstance(obj, dict) and obj.get('kind') == 'io':
                                self.assertEqual(obj['slot'], result['trace_caller_slot'])
            record['trace_caller_replies'].reverse()

    def test_diagnosis_counterevidence(self):
        first, both, final = caller_samples()[:3]
        for changes, expected in ((dict(flags=1, amount=0), 'unresolved'), (dict(amount=4095), 'contradicted'),
                                  (dict(status=0xc0000120, flags=1, amount=0), 'contradicted')):
            pages = [first, both, change_event(final, 16, **changes)]
            row = diagnosis_for(pages, timed_callers(pages))['trace_read_explanations'][1]
            self.assertEqual(assessments(row)[1], expected)
        pages = [first, both, final]
        record = timed_callers(pages)
        record['trace_caller_replies'][0]['data_matches'] = False
        row = diagnosis_for(pages, record)['trace_read_explanations'][1]
        full_read = row['trace_alternatives'][1]
        self.assertEqual(full_read['trace_assessment'], 'contradicted')
        self.assertEqual([x['trace_condition'] for x in full_read['trace_counterevidence']], ['fixture_bytes_match'])
        # An acknowledged cancel can coexist with an independently successful reply.
        record['trace_caller_replies'][1].update(ok=True, error=0, bytes=4096, data_matches=True)
        row = diagnosis_for(pages, record)['trace_read_explanations'][0]
        self.assertEqual(assessments(row)[0], 'contradicted')
        self.assertEqual(assessments(row)[3], 'consistent')

    def test_diagnosis_cancel_order_and_ties(self):
        pages = caller_samples()[:3]
        for start, expected in ((8500, 'consistent'), (8900, 'unresolved'), (9000, 'unresolved'),
                                (9100, 'unresolved'), (9200, 'contradicted')):
            record = timed_callers(pages)
            record['trace_caller_cancel']['started'] = start
            row = diagnosis_for(pages, record)['trace_read_explanations'][0]
            self.assertEqual(assessments(row)[3], expected)
        # The controller can see a READ result before the cancel acknowledgement.
        record = timed_callers(pages)
        record['trace_caller_cancel']['finished'] = 13000
        record['trace_control_clock']['trace_resume_qpc'] = [135, 138]
        a, b = diagnosis_for(pages, record)['trace_read_explanations']
        self.assertEqual((assessments(a)[4], assessments(b)[4]), ('contradicted', 'consistent'))
        self.assertEqual(a['trace_cancel_comparisons'][1]['trace_vs_cancel_return'], 'before')
        record = timed_callers(pages)
        record['trace_control_clock']['trace_resume_qpc'] = [100, 105]
        row = diagnosis_for(pages, record)['trace_read_explanations'][0]
        self.assertEqual(assessments(row)[4], 'unresolved')

    def test_diagnosis_absent_and_repeated_cancellation_samples(self):
        first, both, last = caller_samples()[:3]
        epoch = HEAD.unpack_from(last)[4]
        rows = [list(ROW.unpack_from(last, block + i * 72))
                for block in range(0, len(last), 648)
                for i in range(1, HEAD.unpack_from(last, block)[3] + 1)]
        for count, expected in ((0, 'unresolved'), (2, 'contradicted')):
            # Retain the first observation even if the second supports the opposite order.
            copies = [list(rows[8]) for _ in range(count)]
            if count:
                copies[0][4], copies[1][4] = 85, 98
            records = rows[:8] + copies + rows[9:]
            packed = [ROW.pack(i, *values[1:]) for i, values in enumerate(records, 1)]
            final = b''.join(page(i, len(packed), packed[i:i + 8], epoch=epoch) for i in range(0, len(packed), 8))
            pages = [first, both, final]
            record = timed_callers(pages)
            record['trace_caller_cancel']['started'] = 8900
            result = diagnosis_for(pages, record)['trace_read_explanations'][0]
            self.assertEqual(assessments(result)[0], 'consistent')
            self.assertEqual(assessments(result)[3], expected)
            self.assertEqual(result['trace_cancel_sequences'], list(range(9, 9 + count)))
            self.assertEqual([e['sequence'] for e in result['trace_cancel_comparisons']], list(range(9, 10 + count)))

    def test_diagnosis_incomplete_clocks(self):
        pages = caller_samples()[:3]
        for reason in ('cancel_outside_control_window', 'api_clock_not_recorded', 'read_clocks_incompatible'):
            record = timed_callers(pages)
            if reason == 'cancel_outside_control_window':
                record['trace_caller_cancel']['finished'] = 11100
            elif reason == 'api_clock_not_recorded':
                record = caller_record(pages)
            else:
                record['trace_caller_replies'][0]['trace_read_api']['trace_worker_hz'] = None
            result = diagnosis_for(pages, record)
            self.assertEqual(result['trace_schedule_issue'], reason)
            self.assertIsNone(result['trace_cancel_qpc_bounds'])
            a, b = result['trace_read_explanations']
            self.assertEqual(assessments(a)[0], 'consistent')
            self.assertEqual(assessments(b)[1], 'consistent')
            self.assertEqual(assessments(a)[3:], ['unresolved', 'unresolved'])
            self.assertEqual(a['trace_cancel_comparisons'], [])

    def test_diagnosis_upper_drain(self):
        pages = caller_samples()[3:]
        record = timed_callers(pages, True)
        result = diagnosis_for(pages, record)
        self.assertIsNone(result['trace_schedule_issue'])
        self.assertIsNone(result['trace_cancel_qpc_bounds'])
        for i, row in enumerate(result['trace_read_explanations'], 3):
            self.assertEqual(row['request'], i)
            self.assertEqual(assessments(row), ['contradicted', 'unresolved', 'consistent', 'unresolved', 'consistent'])
            missing = row['trace_alternatives'][1]['trace_unobserved']
            self.assertEqual([test['trace_condition'] for test in missing], ['upper_returned_4096'])
        record['trace_control_clock']['trace_resume_qpc'] = [298, 304]
        result = diagnosis_for(pages, record)
        self.assertEqual(result['trace_schedule_issue'], 'upper_retirement_after_resume_start')
        self.assertEqual(assessments(result['trace_read_explanations'][0])[4], 'unresolved')

    def test_read_timing_phases_and_overlap(self):
        captures = caller_samples()
        for drained, pages in ((False, captures[:3]), (True, captures[3:])):
            record = timed_callers(pages, drained)
            report = compare_callers(pages, record)
            self.assertEqual(report['schema'], 'kn.pending_io_trace.v4')
            timing = report['trace_read_timing']
            pair = timing['trace_pending_pair']
            self.assertEqual(pair, dict(trace_overlap_ticks=50 if drained else 20,
                                        trace_union_ticks=120 if drained else 100,
                                        trace_api_overlap_ticks=99 if drained else 70))
            rows = timing['trace_timed_reads']
            self.assertEqual([r['trace_disposition_sequence'] for r in rows], [31, 34] if drained else [10, 14])
            for slot, row_info in enumerate(rows):
                self.assertEqual(row_info['trace_caller_slot'], slot)
                self.assertEqual(row_info['trace_event_state'], 'nonsignaled')
                self.assertIsNone(row_info['trace_read_clock_issue'])
                times = row_info['trace_latency']
                self.assertTrue(times['trace_probe_inside_pending'])
                self.assertEqual(times['trace_disposition_vs_resume'], 'after')
                remaining = ((84, 72) if drained else (54, 52))[slot]
                self.assertEqual(times['trace_pending_phase_ticks'],
                                 dict(read_file=(3, 5)[slot], between_calls=3, get_overlapped_result=remaining))
                start, stop = times['trace_api_span']
                self.assertEqual(sum(times['trace_api_phase_ticks'].values()), stop - start)
                if drained:
                    self.assertIsNone(report['requests'][slot + 2]['upper_status'])

    def test_read_timing_immediate_and_probe_boundaries(self):
        pages = caller_samples()[:3]
        record = timed_callers(pages)
        api = record['trace_caller_replies'][0]['trace_read_api']
        api.update(trace_submit_qpc=[47, 170], trace_submit_error=0, trace_event_probe=None, trace_result_qpc=None)
        def slot():
            return compare_callers(pages, record)['trace_read_timing']['trace_timed_reads'][1]
        self.assertEqual(slot()['trace_event_state'], 'not_queried')
        self.assertEqual(slot()['trace_latency']['trace_pending_phase_ticks'], dict(read_file=60))
        record = timed_callers(pages)
        api = record['trace_caller_replies'][0]['trace_read_api']
        api['trace_event_probe'].update(trace_probe_qpc=[160, 162], trace_probe_state=0)
        api['trace_result_qpc'][0] = 164
        self.assertEqual(slot()['trace_event_state'], 'signaled')
        times = slot()['trace_latency']
        self.assertFalse(times['trace_probe_inside_pending'])
        self.assertEqual(times['trace_pending_phase_ticks'],
                         dict(read_file=5, between_calls=55, get_overlapped_result=0))
        api['trace_event_probe'].update(trace_probe_state=0xffffffff, trace_probe_error=6)
        self.assertEqual(slot()['trace_event_state'], 'unavailable')
        record['trace_control_clock']['trace_resume_qpc'] = [100, 140]
        self.assertEqual(slot()['trace_latency']['trace_disposition_vs_resume'], 'overlaps_or_ties')
        record['trace_control_clock']['trace_resume_qpc'] = [150, 162]
        self.assertEqual(slot()['trace_latency']['trace_disposition_vs_resume'], 'before')

    def test_read_timing_withholds_conflicting_clocks_only(self):
        pages = caller_samples()[:3]
        inverted = [pages[0], *(change_event(p, 5, qpc=25) for p in pages[1:])]
        for kind in ('worker_clock_reversed', 'early_signal_conflict', 'worker_frequency_mismatch',
                     'worker_sample_missing', 'call_order_conflict', 'worker_clock_conflict',
                     'provider_clock_reversed', 'snapshot_order_conflict', 'control_frequency_mismatch',
                     'control_clock_reversed', 'control_sample_missing', 'control_clock_conflict',
                     'joint_clock_conflict'):
            cuts = inverted if kind == 'provider_clock_reversed' else pages
            record = timed_callers(cuts)
            ctrl = record['trace_control_clock']
            reply = record['trace_caller_replies'][1]
            api = reply['trace_read_api']
            if kind == 'worker_clock_reversed':
                api['trace_result_qpc'][0] = 30
            elif kind == 'early_signal_conflict':
                api['trace_event_probe']['trace_probe_state'] = 0
            elif kind == 'worker_frequency_mismatch':
                api['trace_worker_hz'] += 1
            elif kind == 'worker_sample_missing':
                api['trace_submit_qpc'][1] = None
            elif kind == 'call_order_conflict':
                api['trace_result_qpc'][1] = 108
            elif kind == 'worker_clock_conflict':
                reply['finished'] = 9000
            elif kind == 'snapshot_order_conflict':
                ctrl['trace_page_qpc'][0][0] = 39
            elif kind == 'control_frequency_mismatch':
                ctrl['trace_control_hz'] += 1
            elif kind == 'control_clock_reversed':
                ctrl['trace_resume_qpc'] = [201, 205]
            elif kind == 'control_sample_missing':
                ctrl['trace_page_qpc'][1][0] = None
            elif kind == 'control_clock_conflict':
                record['trace_caller_clock'][1] = 4300
            elif kind == 'joint_clock_conflict':
                # Each worker fits the controller, but their possible clock offsets are disjoint.
                record['trace_caller_clock'] = [0, 4490, 4500, 8450, 18000]
                reply.update(started=450, finished=11650)
                record['trace_caller_replies'][0]['started'] = 4720
            with self.subTest(reason=kind):
                report = compare_callers(cuts, record)
                self.assertEqual([r['upper_status'] for r in report['requests']], [0xc0000120, 0])
                timing = report['trace_read_timing']
                self.assertIsNone(timing['trace_pending_pair'])
                a, b = timing['trace_timed_reads']
                self.assertEqual(a['trace_read_clock_issue'], kind)
                self.assertIsNone(a['trace_latency'])
                self.assertEqual(b['trace_latency'] is None,
                                 kind.startswith(('control_', 'provider_', 'snapshot_', 'joint_')))

    def test_read_timing_rejects_malformed_sources(self):
        pages = caller_samples()[:3]
        for changes in (dict(trace_worker_tid=71), dict(trace_worker_hz=True), dict(trace_submit_error=5),
                        dict(trace_submit_error=0), dict(trace_result_qpc=None), dict(trace_reset_error=-1),
                        dict(trace_event_probe=None), dict(trace_submit_qpc=[47]), dict(trace_result_qpc=[1, 2.5]),
                        dict(unknown_field=1)):
            record = timed_callers(pages)
            record['trace_caller_replies'][0]['trace_read_api'].update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                compare_callers(pages, record)
        for state, error in ((0, 5), (258, 6), (False, 0), (0xffffffff, 0), (997, 0)):
            record = timed_callers(pages)
            probe = record['trace_caller_replies'][0]['trace_read_api']['trace_event_probe']
            probe.update(trace_probe_state=state, trace_probe_error=error)
            with self.assertRaises(ValueError):
                compare_callers(pages, record)
        for record, version in ((caller_record(pages), 'v2'), (timed_callers(pages), 'v1')):
            record['schema'] = 'kn.pending_io_callers.' + version
            with self.assertRaises(ValueError):
                compare_callers(pages, record)

    def test_pending_read_api_on_private_pipe(self):
        self.observe_pipe(False)

    def test_manual_read_events_on_private_pipe(self):
        self.observe_pipe(True)

    def observe_pipe(self, events):
        # Each worker must announce an actual pending result call before we
        # issue cancellation or write the other request's bytes.
        live = runpy.run_path(str(REPLAY.with_name('run-pending-io-trace-e2e.py')))
        win = ctypes.WinDLL('kernel32', use_last_error=True)
        create = win.CreateNamedPipeW
        create.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.DWORD, w.DWORD, w.DWORD, w.DWORD, ctypes.c_void_p]
        create.restype = w.HANDLE
        win.WriteFile.argtypes = [w.HANDLE, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD), ctypes.c_void_p]
        win.CloseHandle.argtypes = [w.HANDLE]
        name = '\\\\.\\pipe\\kn-read-test-' + uuid.uuid4().hex
        # One outbound instance with remote clients rejected.
        pipe = create(name, 0x80002, 8, 1, 8192, 8192, 1000, None)
        self.assertNotEqual(pipe, w.HANDLE(-1).value)
        try:
            child = live['p'].Child('--observe-read', name, script=__file__)
            stack = ExitStack()
            try:
                workers = live['ReadWorkers'](stack, child, events)
                keys = {}
                for cancelled in (0, 1):
                    capture = workers.start()
                    for slot in range(2):
                        child.send(read=True, trace_read=True, slot=slot)
                        self.assertEqual(child.receive(), dict(kind='entered', tid=child.ready['tids'][slot]))
                        workers.sample(capture, ('first', 'both')[slot])
                    if events:
                        cut = workers.sample_events(child)
                        probes = cut['trace_event_samples']
                        for slot, sample in enumerate(probes):
                            key = sample['trace_event_key']
                            self.assertEqual(keys.setdefault(slot, key), key)
                            self.assertEqual(sample['trace_event_basic'], '0000000000000000')
                            self.assertEqual(sample['trace_event_round'], cancelled + 1)
                            self.assertEqual([v[0] for v in sample['trace_event_matches']], [slot == 0, slot == 1])
                            self.assertTrue(cut['trace_event_cut_qpc'][0] <= min(sample['trace_event_qpc'])
                                            <= max(sample['trace_event_qpc']) <= cut['trace_event_cut_qpc'][1])
                        self.assertNotEqual(keys[0], keys[1])
                    release = live['race']['tick']()
                    child.send(cancel=True, slot=cancelled)
                    results = [child.receive(), child.receive()]
                    ack, = [r for r in results if r['kind'] == 'cancel']
                    failed, = [r for r in results if r['kind'] == 'io']
                    self.assertTrue(ack['ok'])
                    self.assertEqual((failed['slot'], failed['error'], failed['bytes']), (cancelled, 995, 0))
                    sent = w.DWORD()
                    self.assertTrue(win.WriteFile(pipe, b'P' * 4096, 4096, ctypes.byref(sent), None))
                    self.assertEqual(sent.value, 4096)
                    ok = child.receive()
                    self.assertEqual((ok['slot'], ok['bytes'], ok['data_matches']), (1 - cancelled, 4096, True))
                    workers.sample(capture, 'final')
                    observations = T['worker_samples'](dict(trace_wait_capture=capture, trace_caller_child=child.ready))
                    for i, (sample, state) in enumerate(observations):
                        self.assertEqual(state, 'observed')
                        row = sample['trace_native_sample']['thread_row']
                        native = row['native_fields']
                        pid, tid = struct.unpack('<QQ', bytes.fromhex(native['client_id_le']))
                        self.assertEqual((pid, tid), (child.proc.pid, child.ready['tids'][i % 2]))
                        if i in (0, 2, 3):
                            lo, hi = sample['trace_sample_qpc']
                            reply = next(r for r in (failed, ok) if r['slot'] == i % 2)
                            start, end = reply['trace_read_api']['trace_result_qpc']
                            self.assertTrue(start <= lo <= hi <= release <= end)
                    for result in (failed, ok):
                        api = result['trace_read_api']
                        if events:
                            initial = result['trace_event_reset']
                            final = result['trace_event_return']
                            self.assertEqual(initial['trace_event_key'], keys[result['slot']])
                            self.assertEqual(initial['trace_event_key'], final['trace_event_key'])
                            self.assertEqual(initial['trace_event_basic'], '0000000000000000')
                            self.assertEqual(final['trace_event_basic'], '0000000001000000')
                            self.assertLessEqual(initial['trace_event_qpc'][1], api['trace_submit_qpc'][0])
                            self.assertLessEqual(api['trace_result_qpc'][1], final['trace_event_qpc'][0])
                        else:
                            self.assertNotIn('trace_event_reset', result)
                            self.assertNotIn('trace_event_return', result)
                        T['check_read_api'](result, child.ready['tids'][result['slot']])
                        self.assertEqual(api['trace_submit_error'], 997)
                        self.assertEqual(api['trace_event_probe']['trace_probe_state'], 258)
                        self.assertLessEqual(api['trace_result_qpc'][0], release)
                        self.assertGreaterEqual(api['trace_result_qpc'][1], release)
            finally:
                stack.close()
                child.close(force=sys.exc_info()[0] is not None)
            self.assertFalse(child.reader.is_alive())
        finally:
            self.assertTrue(win.CloseHandle(pipe))

    def test_real_read_child_identity_and_shutdown(self):
        live = runpy.run_path(str(REPLAY.with_name('run-pending-io-trace-e2e.py')))
        child = live['p'].Child
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'private reads.dat'
            path.write_bytes(b'P' * 4096)
            for count in (1, 2, 4):
                script = REPLAY.with_name('run-pending-io-race-e2e.py') if count > 1 else None
                worker = child('--io-child', path, *([count] if script else []), script=script)
                try:
                    self.assertEqual(worker.proc.pid, worker.ready['pid'])
                    for i in range(count):
                        worker.send(read=True, slot=i)
                    results = [worker.receive() for _ in range(count)]
                    if script:
                        self.assertEqual(sorted(r['slot'] for r in results), list(range(count)))
                        self.assertEqual(len(set(worker.ready['tids'])), count)
                    self.assertTrue(all(r['ok'] and r['bytes'] == 4096 and r['data_matches'] for r in results))
                finally:
                    worker.close()
                self.assertEqual(worker.proc.returncode, 0)
                self.assertFalse(worker.reader.is_alive())
            self.assertEqual(path.read_bytes(), b'P' * 4096)

            wrong = Path(tmp) / 'wrong.py'
            wrong.write_text("import sys, json\nprint(json.dumps(dict(pid=0)), flush=True)\nsys.stdin.readline()\n",
                             encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'child identity'):
                child('--test', script=wrong)

    def test_collector_waits_for_observed_pending_and_records_replies(self):
        live = runpy.run_path(str(REPLAY.with_name('run-pending-io-trace-e2e.py')))
        captures = caller_samples()
        for drained, pages in ((False, captures[:3]), (True, captures[3:])):
            order, journal = [], []
            record = caller_record(pages, drained)
            target = SimpleNamespace(proc=SimpleNamespace(pid=70), ready=record['trace_caller_child'],
                                     send=lambda **kw: order.append(('read', kw['slot'])))
            before = SimpleNamespace(PreQueued=5, PreCompleted=5, RaceEntered=2, RaceCompleted=2)
            owner = SimpleNamespace(send=lambda *args, **kw: before)
            # Include a stale reply before each fresh state. Never enter a
            # real port, service or filter operation from the user-mode test.
            states = iter([5, 6, 6, 7])
            def observe():
                count = next(states)
                order.append(('seen', count))
                return SimpleNamespace(PreQueued=count, PreCompleted=5, LiveContexts=(count - 5) * 2,
                                       ActiveWorkers=1, RaceEntered=3, RaceCompleted=2)
            sources = iter(pages)
            def snapshot(port):
                self.assertIs(port, owner)
                order.append(('cut', None))
                return next(sources)
            with (patch.dict(live['hold_reads'].__globals__, capture=snapshot),
                  patch.object(live['time'], 'perf_counter_ns', side_effect=[10, 20, 30, 40])):
                _, held, stored, clock = live['hold_reads'](owner, SimpleNamespace(send=observe), target)
            self.assertEqual(order, [('read', 0), ('seen', 5), ('seen', 6), ('cut', None),
                                     ('read', 1), ('seen', 6), ('seen', 7), ('cut', None)])
            self.assertEqual((held.LiveContexts, stored, clock), (4, pages[:2], [10, 20, 30, 40]))
            name = 'drained' if drained else 'retired'
            with tempfile.TemporaryDirectory() as tmp:
                def check(label, passed, **details):
                    self.assertEqual(label, name + '-caller-bindings')
                    self.assertTrue(passed, details)
                suite = SimpleNamespace(output=Path(tmp), check=check,
                                        record=lambda kind, **data: journal.append((kind, data)))
                args = [suite, target, name, stored, clock + [70], record['trace_caller_replies'],
                        record['trace_caller_cancel'], pages[-1]]
                report = live['retain_callers'](*args)
                path = Path(tmp) / (name + '.kniocaller')
                data = path.read_bytes()
                self.assertEqual(json.loads(data), record)
                self.assertEqual(report, compare_callers(pages, data))
                self.assertEqual(journal, [('caller-record', dict(file=path.name, sha256=digest(data)))])
                with self.assertRaises(FileExistsError):
                    live['retain_callers'](*args)
                self.assertEqual(list(Path(tmp).iterdir()), [path])
                self.assertEqual(path.read_bytes(), data)
                self.assertEqual(len(journal), 1)

    def test_native_history_and_omitted_middle(self):
        data = subprocess.check_output([EXE, '--history'], timeout=30)
        self.assertEqual(len(data), 19 * 648)
        streams = [data[:648], data[648:3 * 648], data[3 * 648:]]
        latest = decode(streams[-1])
        self.assertEqual(latest['missing_sequences'], [[1, 10]])
        self.assertEqual([r['observation'] for r in latest['requests'][:2]], ['observation_gap'] * 2)

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            paths = [folder / f'cut {i}.kniotrace' for i in range(3)]
            for path, raw in zip(paths, streams):
                path.write_bytes(raw)
            earlier = ['--earlier', paths[0], digest(streams[0])]
            middle = ['--earlier', paths[1], digest(streams[1]).upper()]
            command = [sys.executable, '-I', '-B', REPLAY, paths[2], '--sha256', digest(streams[2])]
            report = json.loads(subprocess.check_output(command + earlier + middle, timeout=30))
            self.assertEqual(report, history(*streams))
            partial = json.loads(subprocess.check_output(command + earlier, timeout=30))
            self.assertEqual(partial['missing_sequences'], [[9, 10]])
            self.assertEqual(partial['trace_missing_events'], 2)
            self.assertEqual(partial['trace_pending_outcomes'], 0)
            for request in partial['requests'][:2]:
                self.assertEqual(request['observation'], 'observation_gap')
                self.assertIsNone(request['upper_status'])
                self.assertIsNone(request['layers']['lower']['pre_pending_qpc_ticks'])
            for args in (middle + earlier, earlier + earlier, earlier + ['--sha256', digest(streams[2])],
                         earlier[:-1] + ['0' * 64], earlier + middle[:-1] + ['not-a-pin'], earlier * 16):
                failed = subprocess.run(command + args, capture_output=True, timeout=30)
                self.assertNotEqual(failed.returncode, 0)
                self.assertFalse(failed.stdout)
                self.assertNotIn(b'Traceback', failed.stderr)
            self.assertEqual([path.read_bytes() for path in paths], streams)

        self.assertEqual(report['schema'], 'kn.pending_io_trace.v2')
        self.assertEqual([f['sha256'] for f in report['trace_files']], list(map(digest, streams)))
        self.assertEqual([f['through_sequence'] for f in report['trace_files']], [8, 13, 138])
        self.assertEqual([f['retained_events'] for f in report['trace_files']], [8, 13, 128])
        self.assertEqual(report['trace_files'][-1]['missing_sequences'], [[1, 10]])
        self.assertEqual(report['missing_sequences'], [])
        self.assertEqual((report['retained_events'], report['trace_duplicate_events'],
                          report['trace_earlier_only_events'], report['trace_pending_outcomes']), (138, 11, 10, 2))
        self.assertEqual(len(report['requests']), 42)
        one, two, *others = report['requests']
        self.assertEqual((one['upper_status'], two['upper_status']), (0xc0000120, 0))
        self.assertTrue(all(r['upper_status'] == 0xc000009a for r in others))
        self.assertEqual([view['trace_file_observation'] for view in two['trace_observations']],
                         ['unknown_outcome', 'upper_fixture_outcome_observed', 'observation_gap'])
        self.assertEqual(one['layers']['lower']['pre_pending_qpc_ticks'], 110)
        self.assertEqual(two['layers']['lower']['pre_pending_qpc_ticks'], 10)
        for request, outcome, retired in ((one, 16, 18), (two, 12, 13)):
            self.assertEqual(request['trace_pending_to_outcome'],
                             dict(trace_pending_file=0, trace_pending_layers=['lower'],
                                  trace_upper_outcome_sequence=outcome, trace_retirement_sequence=retired))
        # Resolve every occurrence against independently unpacked, unmodified
        # MSVC pages, including both copies of all overlapping sequences.
        expected, seen = {}, {}
        for i, stream in enumerate(streams):
            for pos in range(0, len(stream), 648):
                for j in range(HEAD.unpack_from(stream, pos)[3]):
                    offset = pos + HEAD.size + j * ROW.size
                    raw = ROW.unpack_from(stream, offset)
                    expected[i, offset] = raw[:2]
        for request in report['requests']:
            for event in request['events']:
                self.assertNotIn('source_offset', event)
                for origin in event['trace_origins']:
                    key = origin['trace_file_index'], origin['source_offset']
                    self.assertNotIn(key, seen)
                    seen[key] = event['sequence'], request['request']
        self.assertEqual(seen, expected)

    def test_all_inverted_generations_lose_their_results(self):
        groups = [(r, k) for r in (3, 4, 2, 5) for k in (1, 4, 9)]
        rows = [row(i, kind, request=r) for i, (r, kind) in enumerate(groups, 1)]
        end = page(0, 12, rows[:8]) + page(8, 12, rows[8:])
        for report in (decode(end), history(page(0, 6, rows[:6]), end)):
            self.assertEqual([r['request'] for r in report['requests']], [3, 4, 2, 5])
            for request in report['requests'][:3]:
                self.assertEqual(request['identity_conflicts'], ['generation_order'])
                self.assertIsNone(request['upper_status'])
            self.assertEqual(report['requests'][3]['upper_status'], 0)

    def test_history_identity_and_tails(self):
        first = page(0, 1, [row(1)])
        pair = [row(1), row(2, 2)]
        for other in (page(0, 2, pair, epoch=EPOCH[::-1]), page(0, 2, pair, hz=1),
                      page(0, 2, [row(1, qpc=0), row(2, 2)]), first, first[:-1]):
            with self.assertRaises(ValueError):
                history(first, other)
        with self.assertRaisesRegex(ValueError, 'loss flags cleared'):
            history(page(0, 1, [row(1)], loss=4), page(0, 2, pair))
        self.assertEqual(history(first, page(0, 2, pair, loss=4))['loss_reasons'], ['instance_exhausted'])
        many = [row(i, request=i) for i in range(1, 16)]
        early = page(0, 9, many[:8]) + page(8, 15, many[8:])
        final = page(0, 15, many[:8]) + page(8, 15, many[8:])
        result = history(early, final)
        self.assertEqual(result['trace_files'][0]['later_rows_in_original_pages'], 6)
        self.assertEqual(result['trace_duplicate_events'], 9)
        self.assertEqual([v['trace_file_index'] for v in result['requests'][9]['events'][0]['trace_origins']], [1])
        # A later row in the first stream can disprove consistency without
        # becoming a second observation at its earlier cut.
        with self.assertRaisesRegex(ValueError, 'conflicting event bytes'):
            history(early, final[:-144] + row(15, request=15, qpc=42) + bytes(72))
        with self.assertRaisesRegex(ValueError, 'high-water regressed'):
            history(early, page(0, 10, many[:8]) + page(8, 10, many[8:10]))

    def test_history_does_not_infer_terminal_events(self):
        for stages_after in ([1, 2, 11], [1, 2, 3, 8, 9], [1, 2, 3, 5], [1, 2, 3, 5, 9, 1]):
            result = history(stages([1, 2]), stages(stages_after))
            self.assertIsNone(result['requests'][0]['upper_status'])
            self.assertEqual(result['trace_pending_outcomes'], 0)
        post = [1, 3, 5, 6]
        result = history(stages(post), stages(post + [7, 9]))
        self.assertEqual(result['requests'][0]['upper_status'], 0)
        self.assertEqual(result['trace_pending_outcomes'], 0)
        before = stages([1, 2])
        backwards = page(0, 4, [row(1), row(2, 2), row(3, 4, qpc=1), row(4, 9)])
        request, = history(before, backwards)['requests']
        self.assertIsNone(request['layers']['upper']['pre_pending_qpc_ticks'])
        self.assertEqual(request['upper_status'], 0)

    def test_history_limits_use_sequence_ranges(self):
        maximum = (1 << 64) - 1
        late = b''
        for block in range(16):
            start = maximum - 127 + block * 8
            events = [row(i, request=i, qpc=0) for i in range(start, start + 8)]
            late += page(start - 1 if block else 0, maximum, events)
        history_inputs = [page(0, 0, [])] + [
            page(0, n, [row(i, request=i) for i in range(1, min(9, n + 1))]) +
            (page(8, n, [row(i, request=i) for i in range(9, n + 1)]) if n > 8 else b'')
            for n in range(1, 16)]
        report = history(*history_inputs[:15], late)
        self.assertEqual(report['missing_sequences'], [[15, maximum - 128]])
        self.assertEqual(report['trace_missing_events'], maximum - 142)
        self.assertEqual(report['retained_events'], 142)
        with self.assertRaises(ValueError):
            history(*history_inputs, late)

    def test_history_cli_preserves_all_originals(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            first, final = folder / 'first', folder / 'last'
            before, after = stages([1, 2]), stages([1, 2, 4, 9])
            first.write_bytes(before)
            final.write_bytes(after)
            link = folder / 'linked report'
            os.link(first, link)
            args = [str(final), '--sha256', digest(after), '--earlier', str(first), digest(before)]
            for suffix in ([], ['--help'], ['--bad']):
                for channel in ('stdout', 'stderr'):
                    with link.open('ab') as sink:
                        streams = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                        streams[channel] = sink
                        result = subprocess.run([sys.executable, '-I', '-B', REPLAY, *args, *suffix],
                                                timeout=10, **streams)
                        self.assertEqual(result.returncode, 2)
                        self.assertFalse(result.stdout or result.stderr)
            self.assertEqual(first.read_bytes(), before)
            self.assertEqual(final.read_bytes(), after)
            replay_history = T['replay_history']

            def replace_earlier(inputs):
                report = replay_history(inputs)
                # Substitute an equal-content path when the OS permits it.
                # Windows can deny the rename while the input is open.
                try:
                    first.rename(folder / 'prior')
                    first.write_bytes(before)
                except PermissionError:
                    first.write_bytes(before[:-1])
                return report

            buf, err = io.StringIO(), io.StringIO()
            with (patch.object(sys, 'argv', [str(REPLAY), *args]), patch.object(sys, 'stdout', buf),
                  patch.object(sys, 'stderr', err), patch.dict(T['main'].__globals__, replay_history=replace_earlier)):
                self.assertEqual(T['main'](), 1)
            self.assertFalse(buf.getvalue())
            self.assertIn('trace input changed', err.getvalue())
            self.assertEqual(final.read_bytes(), after)

    def test_explicit_status_and_retirement(self):
        for kinds in ([1, 2], [1, 2, 11], [1, 3, 5], [1, 3, 8, 9], [1, 2, 4], [1, 3, 5, 6, 11]):
            r, = decode(stages(kinds))['requests']
            self.assertEqual(r['observation'], 'unknown_outcome', kinds)
            self.assertIsNone(r['upper_status'])
        r, = decode(stages([1, 3, 5, 6, 7, 9]))['requests']
        self.assertEqual(r['upper_status'], 0)
        self.assertEqual(r['layers']['upper']['post_pending_qpc_ticks'], 7)
        r, = decode(page(0, 3, [row(1), row(2, 4, status=0xc000009a), row(3, 9)]))['requests']
        self.assertEqual(r['upper_status'], 0xc000009a)
        r, = decode(stages([1, 10]))['requests']
        self.assertEqual(r['observation'], 'observation_gap')

    def test_unknowns_conflicts_and_clock(self):
        for kinds in ([9], [1, 9], [1, 3, 5, 6, 9], [1, 3, 8, 5, 9], [1, 3, 5, 9, 11]):
            r, = decode(stages(kinds))['requests']
            self.assertEqual(r['observation'], 'transition_conflict', kinds)
            self.assertIsNone(r['upper_status'])
        r, = decode(stages([1, 3, 5, 9, 1]))['requests']
        self.assertEqual(r['observation'], 'identity_conflict')
        rows = [row(1), row(2, 3), row(3, 5, instance=9), row(4, 9)]
        r, = decode(page(0, 4, rows))['requests']
        self.assertIn('upper_source_changed', r['identity_conflicts'])
        rows[2] = row(3, 5, qpc=2)
        r, = decode(page(0, 4, rows))['requests']
        self.assertEqual(r['upper_status'], 0)
        self.assertIsNone(r['layers']['upper']['dispatch_to_outcome_qpc_ticks'])

    def test_cross_layer_and_generation_conflicts(self):
        records = [row(1), row(2, layer=2, instance=6), row(3, 4), row(4, 9)]
        r, = decode(page(0, 4, records))['requests']
        self.assertIn('lower_dispatch_without_upper_forward', r['transition_conflicts'])
        records = [row(1, request=2), row(2, request=1)]
        self.assertTrue(all(r['observation'] == 'identity_conflict' for r in decode(page(0, 2, records))['requests']))
        records = [row(1), row(2, 3), row(3, 1, request=2), row(4, 1, layer=2, instance=5)]
        self.assertTrue(all('instance_role_changed' in r['identity_conflicts'] for r in decode(page(0, 4, records))['requests']))

    def test_paging_pins_first_cut_with_later_rows_preserved(self):
        seen = []
        def read(query):
            header = struct.unpack('<4I16sQ', query)
            self.assertEqual(header[:4], (0x54494e4b, 1, 40, 0))
            epoch, after = header[4:]
            seen.append(after)
            self.assertEqual(epoch, EPOCH if after else bytes(16))
            high = 15 if after else 10
            return page(after, high, [row(i, request=i) for i in range(after + 1, min(high, after + 8) + 1)])
        raw = T['capture_pages'](read)
        self.assertEqual(seen, [0, 8])
        r = decode(raw)
        self.assertEqual((r['through_sequence'], r['retained_events'], HEAD.unpack_from(raw, 648)[8]), (10, 10, 15))
        self.assertEqual(len(r['requests']), 10)
        self.assertEqual(r['later_rows_in_original_pages'], 5)

    def test_overwrite_while_reading_and_missing_prefix(self):
        one = page(0, 10, [row(i, request=i) for i in range(1, 9)])
        two = page(8, 147, [row(i, request=i) for i in range(20, 28)])
        result = decode(one + two)
        self.assertEqual(result['missing_sequences'], [[9, 10]])
        self.assertEqual(result['retained_events'], 8)
        self.assertTrue(all(r['observation'] == 'observation_gap' for r in result['requests']))
        first = page(0, 129, [row(2, 5), row(3, 9)] + [row(i, request=i) for i in range(4, 10)])
        rest = page(9, 300, [row(i, request=i) for i in range(173, 181)])
        result = decode(first + rest)
        self.assertEqual(result['missing_sequences'], [[1, 1], [10, 129]])
        self.assertEqual(result['requests'][0]['observation'], 'observation_gap')
        self.assertIsNone(result['requests'][0]['upper_status'])

    def test_page_contract_and_identity(self):
        sample = self.native
        changes = [(0, b'xxxx'), (4, bytes(4)), (8, bytes(4)), (12, bytes(4)), (16, bytes(16)),
                   (32, bytes(8)), (48, bytes(8)), (64, bytes([16])), (72, bytes(8)),
                   (80, bytes(8)), (88, bytes(8)), (96, bytes(8)), (72 + 48, bytes(4)),
                   (648 + 16, bytes(16)), (648 + 32, bytes(8)), (648 + 40, bytes(8)),
                   (648 + 56, bytes(8)), (648 * 3 - 1, bytes([1]))]
        for offset, replacement in changes:
            data = bytearray(sample)
            data[offset:offset + len(replacement)] = replacement
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                decode(data)
        for invalid in (b'', sample[:-1], sample[:-648], sample + sample[-648:], bytes(648 * 17)):
            with self.assertRaises(ValueError):
                decode(invalid)
        mixed = sample[:648] + sample[648:664] + EPOCH + sample[680:]
        with self.assertRaisesRegex(ValueError, 'capture identity changed'):
            decode(mixed)
        raw = page(0, 0, [])
        self.assertEqual(decode(raw)['requests'], [])
        with self.assertRaises(ValueError):
            decode(raw + raw)

    def test_field_validity(self):
        for bad in (row(1, 5, flags=0), row(1, 8, flags=1), row(1, 4, flags=3), row(1, flags=4),
                    row(1, status=9), row(1, 5, flags=3, amount=4097), row(1, 5, amount=1),
                    row(1, 5, flags=3, status=0xc0000120), row(1, 5, flags=3, major=0, length=0),
                    row(1, major=0, layer=2, length=0), row(1, major=1), row(1, layer=3), row(1, kind=12)):
            with self.assertRaises(ValueError):
                decode(page(0, 1, [bad]))
        raw = stages([1, 3, 5, 9], major=0, length=0)
        r, = decode(raw)['requests']
        self.assertIsNone(r['events'][2]['transferred'])

    def test_retained_page_loss_flags_are_monotonic(self):
        rows = [row(i, request=i) for i in range(1, 10)]
        head = page(0, 9, rows[:8], loss=2)
        tail = page(8, 9, rows[8:], loss=6)
        result = decode(head + tail)
        self.assertEqual(result['loss_flags'], 6)
        self.assertEqual(result['loss_reasons'], ['generation_exhausted', 'instance_exhausted'])
        with self.assertRaises(ValueError):
            decode(head + page(8, 9, rows[8:], loss=4))


if __name__ == '__main__':
    if sys.argv[1:2] == ['--observe-read']:
        observe_read_worker(sys.argv[2])
        raise SystemExit(0)
    parser = argparse.ArgumentParser()
    parser.add_argument('--exe', type=Path, required=True)
    args, remaining = parser.parse_known_args()
    EXE = args.exe.resolve()
    unittest.main(argv=[sys.argv[0], *remaining], verbosity=2)
