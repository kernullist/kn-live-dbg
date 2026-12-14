"""Decode retained pages from one opted-in cooperative pending-I/O connection."""
import argparse
from contextlib import ExitStack
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import uuid

MAGIC, VERSION, CAPACITY, PAGE_ROWS = 0x54494E4B, 1, 128, 8
CONNECT = struct.Struct('<4I')
QUERY = struct.Struct('<4I16sQ')
HEADER = struct.Struct('<4I16s5Q')
EVENT = struct.Struct('<6Q6I')
PAGE_BYTES = HEADER.size + PAGE_ROWS * EVENT.size
MAX_PAGES = CAPACITY // PAGE_ROWS
MAX_FILES = 16
KINDS = (None, 'dispatch_observed', 'pre_pending', 'pre_forward_selected', 'pre_complete_selected',
         'post_observed', 'post_pending', 'post_resume_selected', 'draining', 'retired',
         'context_unavailable', 'cancel_observed')
SOURCE = 'KnLiveDbgMiniFilterFixture.PendingIo'
PREDECESSORS = {
    'dispatch_observed': (None,),
    'pre_pending': ('dispatch_observed',),
    'pre_forward_selected': ('dispatch_observed', 'pre_pending'),
    'pre_complete_selected': ('dispatch_observed', 'pre_pending'),
    'post_observed': ('pre_forward_selected',),
    'draining': ('pre_forward_selected',),
    'post_pending': ('post_observed',),
    'post_resume_selected': ('post_pending',),
    'retired': ('pre_complete_selected', 'post_observed', 'draining', 'post_resume_selected'),
    'context_unavailable': ('dispatch_observed',),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def decode_page(raw):
    require(len(raw) == PAGE_BYTES, 'trace page length')
    magic, version, size, count, epoch, frequency, after, first, last, loss = HEADER.unpack_from(raw)
    require((magic, version, size) == (MAGIC, VERSION, PAGE_BYTES), 'trace page header')
    require(any(epoch) and frequency and loss & ~7 == 0, 'capture epoch, clock or loss flags')
    require(after <= last and first == (max(1, last - CAPACITY + 1) if last else 0), 'ring bounds')
    start = max(after + 1, first)
    require(count == min(PAGE_ROWS, max(0, last - start + 1)), 'page count')
    events = []
    for index in range(count):
        seq, request, topology, instance, qpc, amount, kind, major, layer, flags, status, length = (
            EVENT.unpack_from(raw, HEADER.size + index * EVENT.size))
        require(seq == start + index and request and topology and instance, 'sequence or source identity')
        require(0 < kind < len(KINDS) and major in (0, 3) and layer in (1, 2), 'event discriminator')
        require(major == 3 or (length == 0 and layer == 1), 'unexpected CREATE shape')
        has_status, has_bytes = bool(flags & 1), bool(flags & 2)
        require(flags & ~3 == 0 and has_status == (kind in (4, 5)), 'status validity')
        require(has_status or status == 0, 'status outside completion')
        require((not has_bytes and amount == 0) or
                (has_bytes and kind == 5 and major == 3 and status == 0 and amount <= length),
                'invalid byte count')
        events.append(dict(sequence=seq, request=request, topology=topology, instance=instance,
                           qpc=qpc, kind=KINDS[kind], major=major, layer='upper' if layer == 1 else 'lower',
                           read_length=length if major == 3 else None, status=status if has_status else None,
                           transferred=amount if has_bytes else None))
    require(not any(raw[HEADER.size + count * EVENT.size:]), 'nonzero unused page slots')
    return dict(epoch=epoch, frequency=frequency, after=after, first=first, last=last,
                loss=loss, events=events)


def capture_pages(read):
    """Keep unmodified replies, ending at the first page's high-water mark."""
    epoch, after, cut = bytes(16), 0, None
    raw_pages = []
    for _ in range(MAX_PAGES):
        raw = read(QUERY.pack(MAGIC, VERSION, QUERY.size, 0, epoch, after))
        page = decode_page(raw)
        require(page['after'] == after, 'cursor echo')
        if cut is None:
            epoch, cut = page['epoch'], page['last']
        require(epoch == page['epoch'], 'capture epoch changed')
        raw_pages.append(raw)
        after = page['events'][-1]['sequence'] if page['events'] else after
        if after >= cut:
            result = b''.join(raw_pages)
            read_stream(result)  # Also check consecutive headers before saving.
            return result
    raise ValueError('fixed capture cut was unreachable')


def read_stream(raw, witnesses=None):
    require(0 < len(raw) <= MAX_PAGES * PAGE_BYTES and len(raw) % PAGE_BYTES == 0, 'capture length')
    epoch, frequency, cut, previous_last, cursor, loss = None, 0, 0, 0, 0, 0
    events, gaps, later_rows = [], [], 0
    for offset in range(0, len(raw), PAGE_BYTES):
        page = decode_page(raw[offset:offset + PAGE_BYTES])
        if offset == 0:
            epoch, frequency, cut = page['epoch'], page['frequency'], page['last']
        else:
            require(cursor < cut, 'pages after capture cut')
        require((page['epoch'], page['frequency']) == (epoch, frequency), 'capture identity changed')
        require(page['after'] == cursor and page['last'] >= previous_last, 'page cursor or high-water order')
        require(page['loss'] & loss == loss, 'loss flags cleared')
        if page['first'] > cursor + 1:
            gaps.append([cursor + 1, min(cut, page['first'] - 1)])
        for index, event in enumerate(page['events']):
            position = offset + HEADER.size + index * EVENT.size
            if witnesses is not None:
                # Later rows can contradict another file, but only events at
                # or below this file's own cut are evidence for the history.
                original = raw[position:position + EVENT.size]
                require(witnesses.setdefault(event['sequence'], original) == original,
                        'conflicting event bytes at the same sequence')
            if event['sequence'] <= cut:
                event['source_offset'] = position
                events.append(event)
            else:
                later_rows += 1
        if page['events']:
            cursor = page['events'][-1]['sequence']
        loss, previous_last = page['loss'], page['last']
    require(cursor >= cut, 'incomplete page stream')
    return epoch, frequency, cut, loss, gaps, events, later_rows


def describe_request(rows, gaps, source_conflicts):
    identity, transitions = set(source_conflicts), set()
    affected = any(begin <= rows[-1]['sequence'] and end >= rows[0]['sequence'] for begin, end in gaps)
    lost_prefix = bool(gaps and gaps[0][0] < rows[0]['sequence'])
    if len({(e['topology'], e['major']) for e in rows}) != 1:
        identity.add('topology_or_major_changed')
    by_layer = {}
    for row in rows:
        by_layer.setdefault(row['layer'], []).append(row)
    if 'lower' in by_layer and 'upper' in by_layer:
        if set(e['instance'] for e in by_layer['lower']) & set(e['instance'] for e in by_layer['upper']):
            identity.add('instance_has_both_roles')
        forwards = [e['sequence'] for e in by_layer['upper'] if e['kind'] == 'pre_forward_selected']
        lower_dispatch = [e['sequence'] for e in by_layer['lower'] if e['kind'] == 'dispatch_observed']
        if not forwards and lower_dispatch:
            if affected or (lost_prefix and by_layer['upper'][0]['kind'] != 'dispatch_observed'):
                affected = True
            else:
                transitions.add('lower_dispatch_without_upper_forward')
        if forwards and lower_dispatch and lower_dispatch[0] < forwards[0]:
            transitions.add('lower_dispatch_before_upper_forward')
        upper_ends = [e['sequence'] for e in by_layer['upper'] if e['kind'] in
                      ('post_observed', 'draining', 'pre_complete_selected', 'retired', 'context_unavailable')]
        if lower_dispatch and upper_ends and upper_ends[0] < lower_dispatch[0]:
            transitions.add('lower_dispatch_after_upper_outcome')
    layers = {}
    for layer, records in by_layer.items():
        if len({(e['instance'], e['read_length']) for e in records}) != 1:
            identity.add(layer + '_source_changed')
        if sum(e['kind'] == 'dispatch_observed' for e in records) > 1:
            identity.add(layer + '_generation_reused')
        previous = outcome = None
        milestones = {}
        prefix_missing = records[0]['kind'] != 'dispatch_observed'
        if prefix_missing and lost_prefix:
            affected = True
        for row in records:
            kind = row['kind']
            if kind == 'cancel_observed':
                if previous not in ('dispatch_observed', 'pre_pending', 'post_pending') and not affected:
                    transitions.add(layer + '_cancel_outside_context')
                continue
            if previous not in PREDECESSORS[kind] and not affected:
                transitions.add(layer + '_unexpected_' + kind)
            if kind in ('pre_complete_selected', 'post_observed'):
                outcome = row
            previous = kind
            milestones[kind] = row
        pre_ticks = post_ticks = elapsed = None
        ordered_clock = all(a['qpc'] <= b['qpc'] for a, b in zip(records, records[1:]))
        if ordered_clock and not prefix_missing and outcome:
            elapsed = outcome['qpc'] - records[0]['qpc']
        if ordered_clock:
            pre_end = milestones.get('pre_forward_selected') or milestones.get('pre_complete_selected')
            if pre_end and 'pre_pending' in milestones:
                pre_ticks = pre_end['qpc'] - milestones['pre_pending']['qpc']
            if 'post_pending' in milestones and 'post_resume_selected' in milestones:
                post_ticks = milestones['post_resume_selected']['qpc'] - milestones['post_pending']['qpc']
        layers[layer] = dict(pre_pending_qpc_ticks=pre_ticks, post_pending_qpc_ticks=post_ticks, last_stage=previous, outcome_sequence=outcome['sequence'] if outcome else None,
                             dispatch_to_outcome_qpc_ticks=elapsed, retired=previous == 'retired')
    if 'upper' not in by_layer:
        if lost_prefix:
            affected = True
        else:
            transitions.add('missing_upper_admission')
    if any(not layer['retired'] for layer in layers.values()) and any(start > rows[-1]['sequence'] for start, _ in gaps):
        affected = True
    upper = layers.get('upper', {})
    outcome_sequence = upper.get('outcome_sequence')
    observation = 'unknown_outcome'
    if identity:
        observation = 'identity_conflict'
    elif transitions:
        observation = 'transition_conflict'
    elif affected or any(e['kind'] == 'context_unavailable' for e in rows):
        observation = 'observation_gap'
    elif outcome_sequence and all(v['retired'] for v in layers.values()):
        observation = 'upper_fixture_outcome_observed'
    if identity or transitions or affected:
        for layer in layers.values():
            for field in ('dispatch_to_outcome_qpc_ticks', 'pre_pending_qpc_ticks', 'post_pending_qpc_ticks'):
                layer[field] = None
    outcome_row = next((e for e in rows if e['sequence'] == outcome_sequence), None)
    return dict(request=rows[0]['request'], observation=observation, identity_conflicts=sorted(identity),
                transition_conflicts=sorted(transitions), layers=layers,
                upper_status=outcome_row['status'] if observation == 'upper_fixture_outcome_observed' else None,
                events=rows)


def checked_stream(raw, expected_hash, witnesses=None):
    digest = hashlib.sha256(raw).hexdigest()
    require(isinstance(expected_hash, str) and re.fullmatch('[0-9a-fA-F]{64}', expected_hash) and
            expected_hash.lower() == digest, 'capture SHA-256 mismatch')
    return digest, read_stream(raw, witnesses)


def describe_requests(events, gaps):
    requests, roles, conflicts = {}, {}, {}
    admissions = []
    for event in events:
        request = event['request']
        requests.setdefault(request, []).append(event)
        roles.setdefault(event['instance'], set()).add(event['layer'])
        if event['kind'] == 'dispatch_observed' and event['layer'] == 'upper':
            admissions.append(request)

    # An inversion disputes both ends. A running maximum alone misses
    # generation 3 in the sequence 3, 4, 2. Check both directions.
    high = 0
    for request in admissions:
        if request < high:
            conflicts.setdefault(request, set()).add('generation_order')
        high = max(high, request)
    low = 1 << 64
    for request in reversed(admissions):
        if request > low:
            conflicts.setdefault(request, set()).add('generation_order')
        low = min(low, request)
    for request, rows in requests.items():
        if any(len(roles[e['instance']]) != 1 for e in rows):
            conflicts.setdefault(request, set()).add('instance_role_changed')
    return [describe_request(rows, gaps, conflicts.get(request, ())) for request, rows in requests.items()]


def losses(loss):
    return [name for bit, name in ((1, 'sequence_exhausted'), (2, 'generation_exhausted'),
                                   (4, 'instance_exhausted')) if loss & bit]


def replay(raw, expected_hash):
    digest, (epoch, frequency, cut, loss, gaps, events, later_rows) = checked_stream(raw, expected_hash)
    return dict(schema='kn.pending_io_trace.v1', provider=SOURCE, capture_epoch=str(uuid.UUID(bytes_le=epoch)), sha256=digest,
                qpc_frequency=frequency, through_sequence=cut, missing_sequences=gaps, loss_flags=loss, loss_reasons=losses(loss),
                retained_events=len(events), later_rows_in_original_pages=later_rows, requests=describe_requests(events, gaps))


def pending_transition(request, views, files):
    # A pending worker and a later fixture status are separate observations.
    # A post worker can already have an upper status at the earlier cut.
    if request['observation'] != 'upper_fixture_outcome_observed':
        return None
    outcome = request['layers']['upper']['outcome_sequence']
    for view in views:
        index = view['trace_file_index']
        if (view['trace_file_observation'] == 'unknown_outcome' and view['trace_pending_layers'] and
                files[index]['through_sequence'] < outcome):
            return dict(trace_pending_file=index, trace_pending_layers=view['trace_pending_layers'],
                        trace_upper_outcome_sequence=outcome, trace_retirement_sequence=request['events'][-1]['sequence'])
    return None


def replay_history(sources):
    """Reconcile ordered (original pages, pin) pairs from the same connection."""
    require(2 <= len(sources) <= MAX_FILES, 'expected two to sixteen trace files')
    witnesses, union, observations = {}, {}, {}
    files = []
    previous_last = previous_loss = 0
    identity = None
    for index, (raw, pin) in enumerate(sources):
        digest, (epoch, hz, cut, loss, gaps, events, later) = checked_stream(raw, pin, witnesses)
        if identity is None:
            identity = epoch, hz
        require(identity == (epoch, hz), 'capture identity changed across files')
        require(not files or cut > files[-1]['through_sequence'], 'trace cuts must strictly increase')
        require(cut >= previous_last, 'trace page high-water regressed across files')
        require(HEADER.unpack_from(raw)[-1] & previous_loss == previous_loss, 'loss flags cleared across files')
        previous_last = HEADER.unpack_from(raw, len(raw) - PAGE_BYTES)[-2]
        previous_loss = loss
        files.append(dict(trace_file_index=index, sha256=digest, through_sequence=cut, missing_sequences=gaps,
                          loss_flags=loss, retained_events=len(events), later_rows_in_original_pages=later))
        for request in describe_requests(events, gaps):
            stages = {k: v['last_stage'] for k, v in request['layers'].items()}
            pending = [k for k, stage in stages.items() if stage in ('pre_pending', 'post_pending')]
            observations.setdefault(request['request'], []).append(dict(
                trace_file_index=index, trace_file_observation=request['observation'],
                trace_file_upper_status=request['upper_status'], trace_layer_stages=stages, trace_pending_layers=pending))
        for event in events:
            offset = event.pop('source_offset')
            row = union.setdefault(event['sequence'], event)
            row.setdefault('trace_origins', []).append(dict(trace_file_index=index, source_offset=offset))

    # Never enumerate a missing interval. Sequence numbers can reach UINT64_MAX.
    rows, missing, cursor = [], [], 0
    for sequence, event in sorted(union.items()):
        if sequence > cursor + 1:
            missing.append([cursor + 1, sequence - 1])
        rows.append(event)
        cursor = sequence
    if cursor < cut:
        missing.append([cursor + 1, cut])
    requests = describe_requests(rows, missing)
    for request in requests:
        views = observations[request['request']]
        request.update(trace_observations=views, trace_pending_to_outcome=pending_transition(request, views, files))
    return dict(schema='kn.pending_io_trace.v2', provider=SOURCE, capture_epoch=str(uuid.UUID(bytes_le=epoch)),
                qpc_frequency=hz, through_sequence=cut, missing_sequences=missing, loss_flags=loss, loss_reasons=losses(loss),
                trace_files=files, retained_events=len(rows),
                trace_duplicate_events=sum(f['retained_events'] for f in files) - len(rows),
                trace_earlier_only_events=len(rows) - files[-1]['retained_events'],
                trace_missing_events=sum(last - first + 1 for first, last in missing),
                trace_pending_outcomes=sum(r['trace_pending_to_outcome'] is not None for r in requests),
                requests=requests)


def outputs_safe(operands, opened=()):
    try:
        sinks = [os.fstat(stream.fileno()) for stream in (sys.stdout, sys.stderr)
                 if stream is not None and type(stream) is not io.StringIO]
        regular = [sink for sink in sinks if stat.S_ISREG(sink.st_mode)]
        if not regular:
            return True
        for stream in opened:
            current = os.fstat(stream.fileno())
            if any(os.path.samestat(current, sink) for sink in regular):
                return False
        for operand in operands:
            try:
                info = os.stat(operand)
            except (FileNotFoundError, NotADirectoryError):
                continue
            if any(os.path.samestat(info, sink) for sink in regular):
                return False
    except (OSError, ValueError):
        return False
    return True


def write_text(value, stream):
    if stream is None:
        raise ValueError('output stream is unavailable')
    try:
        if stream.write(value) != len(value):
            raise OSError('incomplete replay output')
        stream.flush()
    except OSError:
        # The interpreter flushes standard streams again at shutdown.
        with open(os.devnull, 'wb') as discard:
            os.dup2(discard.fileno(), stream.fileno())
        raise


class ReplayArguments(argparse.ArgumentParser):
    def _print_message(self, message, file=None):
        # Help and usage can be emitted before argparse identifies the pages.
        if not outputs_safe(sys.argv[1:]):
            self.exit(2)
        if message:
            try:
                write_text(message, file if file is not None else sys.stderr)
            except (OSError, ValueError):
                self.exit(1)


def main():
    parser = ReplayArguments(description=__doc__)
    parser.add_argument('pages', type=Path)
    parser.add_argument('--sha256', required=True, action='append', help='SHA-256 of the final page stream')
    parser.add_argument('--earlier', action='append', nargs=2, default=[], metavar=('PAGES', 'SHA256'),
                        help='add a pinned stream from the same connection, oldest first (up to 15 earlier files)')
    args = parser.parse_args()
    if len(args.earlier) >= MAX_FILES or (args.earlier and len(args.sha256) != 1):
        parser.error('history needs 1 to 15 earlier streams and one final SHA-256')
    inputs = [(Path(name), pin) for name, pin in args.earlier] + [(args.pages, args.sha256[-1])]
    paths = [name for name, _ in inputs]
    streams, sources = [], []
    if not outputs_safe(paths):
        return 2
    with ExitStack() as stack:
        try:
            for path, pin in inputs:
                stream = stack.enter_context(path.open('rb'))
                streams.append(stream)
                if not outputs_safe(paths, streams):
                    return 2
                sources.append((stream.read(MAX_PAGES * PAGE_BYTES + 1), pin))
            result = replay_history(sources) if args.earlier else replay(*sources[0])
            report = json.dumps(result, indent=2)
            if args.earlier:
                for stream, path, (raw, _) in zip(streams, paths, sources):
                    stream.seek(0)
                    require(os.path.samestat(os.fstat(stream.fileno()), path.stat()) and
                            stream.read(len(raw) + 1) == raw, 'trace input changed during replay')
            if not outputs_safe(paths, streams):
                return 2
            write_text(report + '\n', sys.stdout)
        except (OSError, ValueError) as error:
            if not outputs_safe(paths, streams):
                return 2
            try:
                write_text(f'{parser.prog}: {error}\n', sys.stderr)
            except (OSError, ValueError):
                pass
            return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
