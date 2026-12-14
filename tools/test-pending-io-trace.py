"""Independent wire and lifecycle expectations for the fixture ring and retained page decoder."""
import argparse
from contextlib import chdir
import ctypes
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
import unittest
from types import SimpleNamespace
from unittest.mock import patch

REPLAY = Path(__file__).with_name('replay-pending-io-trace.py')
T = runpy.run_path(str(REPLAY))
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


def caller_record(pages, drained=False):
    cancelled = dict(kind='io', slot=0, started=12, finished=52, ok=False, error=995, bytes=0)
    read = dict(kind='io', slot=1, started=36, finished=64, ok=True, error=0, bytes=4096, data_matches=True)
    ack = dict(kind='cancel', slot=0, started=45, finished=56, ok=True, error=0)
    return dict(schema='kn.pending_io_callers.v1', trace_caller_pages=list(map(digest, pages)),
                trace_caller_child=dict(pid=70, tids=[71, 72]), trace_caller_clock=[10, 20, 30, 40, 70],
                trace_caller_cancel=None if drained else ack,
                trace_caller_replies=[read, dict(read, slot=0, started=12, finished=52) if drained else cancelled])


def compare_callers(pages, record):
    raw = record if isinstance(record, bytes) else json.dumps(record).encode()
    return T['replay_callers']([(p, digest(p)) for p in pages], raw, digest(raw))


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


class Trace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        result = subprocess.run([EXE], capture_output=True, timeout=30)
        if result.returncode:
            raise RuntimeError(result.stderr.decode(errors='replace'))
        cls.native = result.stdout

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
    parser = argparse.ArgumentParser()
    parser.add_argument('--exe', type=Path, required=True)
    args, remaining = parser.parse_known_args()
    EXE = args.exe.resolve()
    unittest.main(argv=[sys.argv[0], *remaining], verbosity=2)
