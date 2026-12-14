"""Decode retained pages from one opted-in cooperative pending-I/O connection."""
import argparse
from bisect import bisect_right
from collections import deque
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
WAIT_VERSION, QUEUE_VERSION, SIGNAL_VERSION = 2, 3, 4
WIRE_SCHEMAS = {WAIT_VERSION: 'kn.pending_io_trace.v7', QUEUE_VERSION: 'kn.pending_io_trace.v8',
                SIGNAL_VERSION: 'kn.pending_io_trace.v9'}
SIGNAL_KINDS = ('first_signal_entered', 'first_signal_returned')
SIGNAL_SOURCES = (None, 'resume_command', 'owner_release', 'watch_retirement',
                  'target_exit', 'fixture_stop', 'instance_stop')
SIGNAL_LEVELS = dict(resume_command=1, owner_release=2, watch_retirement=2, target_exit=2, fixture_stop=3, instance_stop=3)
WAIT_KINDS = ('pre_wait_entered', 'pre_wait_returned')
CONNECT = struct.Struct('<4I')
QUERY = struct.Struct('<4I16sQ')
HEADER = struct.Struct('<4I16s5Q')
EVENT = struct.Struct('<6Q6I')
PAGE_BYTES = HEADER.size + PAGE_ROWS * EVENT.size
MAX_PAGES = CAPACITY // PAGE_ROWS
MAX_FILES = 16
MAX_CALLER_BYTES = 8192
MAX_WAIT_BYTES = 32768
KINDS = (None, 'dispatch_observed', 'pre_pending', 'pre_forward_selected', 'pre_complete_selected',
         'post_observed', 'post_pending', 'post_resume_selected', 'draining', 'retired',
         'context_unavailable', 'cancel_observed', *WAIT_KINDS, 'pre_dequeued', *SIGNAL_KINDS)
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
    require((magic, size) == (MAGIC, PAGE_BYTES) and version in (VERSION, *WIRE_SCHEMAS), 'trace page header')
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
        detail = {}
        if kind == 14:
            require(version >= QUEUE_VERSION and major == 3 and layer == 2, 'unexpected dequeue source')
        if kind in (15, 16):
            require(version == SIGNAL_VERSION and major == 3 and layer == 2, 'unexpected signal source')
            require(amount <= qpc and not status, 'invalid signal sample')
            detail['trace_signal_sample_qpc'] = amount
            if kind == 15:
                require(0 < flags < len(SIGNAL_SOURCES), 'unknown signal source')
                detail['trace_signal_source'] = SIGNAL_SOURCES[flags]
            else:
                require(not flags, 'unexpected signal return flags')
            flags = amount = 0
        if kind in (12, 13):
            require(version >= WAIT_VERSION and major == 3 and layer == 2, 'unexpected wait source')
            require(amount <= qpc and flags & ~63 == 0, 'invalid lower wait sample')
            detail['trace_wait_sample_qpc'] = amount
            if kind == 12:
                require(not status and not flags, 'unexpected wait entry flags')
            else:
                detail.update(trace_wait_status=status, trace_decision_flags=flags)
            flags = status = amount = 0  # Neither a completion nor a byte count.
        has_status, has_bytes = bool(flags & 1), bool(flags & 2)
        require(flags & ~3 == 0 and has_status == (kind in (4, 5)), 'status validity')
        require(has_status or status == 0, 'status outside completion')
        require((not has_bytes and amount == 0) or
                (has_bytes and kind == 5 and major == 3 and status == 0 and amount <= length),
                'invalid byte count')
        events.append(dict(sequence=seq, request=request, topology=topology, instance=instance,
                           qpc=qpc, kind=KINDS[kind], major=major, layer='upper' if layer == 1 else 'lower',
                           read_length=length if major == 3 else None, status=status if has_status else None,
                           transferred=amount if has_bytes else None, **detail))
    require(not any(raw[HEADER.size + count * EVENT.size:]), 'nonzero unused page slots')
    return dict(version=version, epoch=epoch, frequency=frequency, after=after, first=first, last=last,
                loss=loss, events=events)


def capture_pages(read, version=VERSION):
    """Keep unmodified replies, ending at the first page's high-water mark."""
    epoch, after, cut = bytes(16), 0, None
    raw_pages = []
    for _ in range(MAX_PAGES):
        raw = read(QUERY.pack(MAGIC, version, QUERY.size, 0, epoch, after))
        page = decode_page(raw)
        require(page['version'] == version, 'trace version echo')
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


def read_stream(raw, witnesses=None, high_waters=None):
    require(0 < len(raw) <= MAX_PAGES * PAGE_BYTES and len(raw) % PAGE_BYTES == 0, 'capture length')
    epoch, frequency, cut, previous_last, cursor, loss = None, 0, 0, 0, 0, 0
    events, gaps, later_rows = [], [], 0
    if high_waters is None:
        high_waters = set()
    for offset in range(0, len(raw), PAGE_BYTES):
        page = decode_page(raw[offset:offset + PAGE_BYTES])
        if offset == 0:
            epoch, frequency, cut = page['epoch'], page['frequency'], page['last']
            version = page['version']
        else:
            require(cursor < cut, 'pages after capture cut')
            require(page['version'] == version, 'trace version changed')
        require((page['epoch'], page['frequency']) == (epoch, frequency), 'capture identity changed')
        require(page['after'] == cursor and page['last'] >= previous_last, 'page cursor or high-water order')
        require(page['loss'] & loss == loss, 'loss flags cleared')
        if page['first'] > cursor + 1:
            gaps.append([cursor + 1, min(cut, page['first'] - 1)])
        if version >= WAIT_VERSION and not page['loss'] & 1:
            high_waters.add(page['last'])
        for index, event in enumerate(page['events']):
            # Every reported Last was read under the publication lock.
            # It cannot split the poll witness, two samples and decision,
            # even if another file subsequently supplies the missing rows.
            if event['kind'] in SIGNAL_KINDS:
                # Signal pair, optional poll, wait pair and choice share one lock.
                # The wait pair also excludes the extra cut when a poll is present.
                start = event['sequence'] - SIGNAL_KINDS.index(event['kind'])
                require(high_waters.isdisjoint(range(start, start + 4)), 'capture cuts through signal publication')
            if event['kind'] in WAIT_KINDS:
                seq = event['sequence']
                if event['kind'] == 'pre_wait_entered':
                    interior = (seq, seq + 1)
                else:
                    interior = (seq - 2, seq - 1, seq) if event['trace_decision_flags'] & 4 else (seq - 1, seq)
                require(high_waters.isdisjoint(interior), 'capture cuts through lower wait publication')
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
            if kind in WAIT_KINDS or kind in SIGNAL_KINDS or kind == 'pre_dequeued':
                continue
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


def checked_digest(raw, expected_hash):
    digest = hashlib.sha256(raw).hexdigest()
    require(isinstance(expected_hash, str) and re.fullmatch('[0-9a-fA-F]{64}', expected_hash) and
            expected_hash.lower() == digest, 'capture SHA-256 mismatch')
    return digest


def checked_stream(raw, expected_hash, witnesses=None, high_waters=None):
    return checked_digest(raw, expected_hash), read_stream(raw, witnesses, high_waters)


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


def lower_wait(records):
    """The two samples and the choice are published together under the fixture lock."""
    pending = [e for e in records if e['kind'] == 'pre_pending']
    choices = [e for e in records if e['kind'] in ('pre_complete_selected', 'pre_forward_selected')]
    samples = [e for e in records if e['kind'] in WAIT_KINDS]
    if not samples and not (pending and choices):
        return None  # Still held, or an inline decision without a queued wait.
    require(len(pending) == len(choices) == 1 and tuple(e['kind'] for e in samples) == WAIT_KINDS,
            'missing or duplicate lower wait records')
    start, finish = samples
    held, choice = pending[0], choices[0]
    require(held['sequence'] < start['sequence'] == finish['sequence'] - 1 == choice['sequence'] - 2,
            'nonconsecutive lower wait publication')
    entered, returned = (e['trace_wait_sample_qpc'] for e in samples)
    require(ordered_ticks([held['qpc'], entered, returned, start['qpc'], finish['qpc'], choice['qpc']]),
            'lower wait clock order')
    status, flags = finish['trace_wait_status'], finish['trace_decision_flags']
    wake = flags & 3
    polled = bool(flags & 4)
    # TestGate may independently observe cancellation before WaitPre starts.
    cancelled = [e for e in records if e['kind'] == 'cancel_observed']
    if polled:
        require(status == 0xc0000120 and cancelled and cancelled[-1]['sequence'] == start['sequence'] - 1
                and returned <= cancelled[-1]['qpc'] <= start['qpc'], 'wait cancellation witness')
        cancelled.pop()
    require(len(cancelled) <= 1 and all(held['sequence'] < e['sequence'] < start['sequence'] and
            held['qpc'] <= e['qpc'] <= entered for e in cancelled), 'wait gate cancellation order')
    require(status or wake, 'signaled wait without wake state')
    guards = [name for test, name in (
        (status & 0x80000000, 'wait_failed'), (wake >= 2, 'release_or_stop'), (flags & 8, 'missing_mdl'),
        (flags & 16, 'fixture_stopping'), (flags & 32, 'instance_stopping')) if test]
    require((choice['kind'], choice['status']) == (('pre_complete_selected', 0xc0000120) if guards else
                                                   ('pre_forward_selected', None)), 'wait decision mismatch')
    # WaitPre consumes individual poll timeouts. Only its final return is observable.
    result = {0: 'event_signaled', 0x102: 'deadline_elapsed', 0xc0000120: 'cancelled'}.get(
        status, 'other_failure' if status & 0x80000000 else 'other_nonfailure')
    return dict(trace_wait_sequences=[held['sequence'], start['sequence'], finish['sequence'], choice['sequence']],
                trace_wait_span=[entered, returned], trace_wait_status=status, trace_wait_result=result,
                trace_cancel_polled=polled, trace_decision_guards=guards,
                trace_decision_wake=('none', 'resume', 'release_or_exit', 'teardown_or_stop')[wake],
                trace_pending_to_wait_ticks=entered - held['qpc'], trace_pre_wait_ticks=returned - entered,
                trace_wait_to_decision_ticks=choice['qpc'] - returned)


def annotate_queue(requests):
    """Validate the single lower READ worker in publication order, including unfinished cuts."""
    queued = deque()
    by_id = {r['request']: r for r in requests}
    events = sorted((e for r in requests for e in r['events']), key=lambda e: e['sequence'])
    require(not any(r['identity_conflicts'] or r['transition_conflicts'] for r in requests),
            'queue source or transition conflict')
    require(ordered_ticks([e['qpc'] for e in events]), 'queue publication clock order')
    active = completing = None
    for event in events:
        if event['layer'] != 'lower':
            continue
        key, kind = event['request'], event['kind']
        request = by_id[key]
        if kind == 'pre_pending':
            queued.append(event)
            request['trace_queue'] = dict(trace_queue_state='queued', trace_enqueue_sequence=event['sequence'],
                                          trace_dequeue_sequence=None, trace_queue_span=None,
                                          trace_queue_residence_ticks=None, trace_dequeue_to_wait_ticks=None)
        elif kind == 'pre_dequeued':
            require(active is None and completing is None and queued and queued[0]['request'] == key,
                    'unexpected lower READ dequeue')
            pending = queued.popleft()
            active = key
            start, end = pending['qpc'], event['qpc']
            request['trace_queue'].update(trace_queue_state='dequeued', trace_dequeue_sequence=event['sequence'],
                                          trace_queue_span=[start, end], trace_queue_residence_ticks=end - start)
        elif kind in ('cancel_observed', *WAIT_KINDS, *SIGNAL_KINDS):
            require(active == key, 'lower worker observation outside dequeue')
        elif kind in ('pre_forward_selected', 'pre_complete_selected') and 'trace_queue' in request:
            require(active == key, 'lower decision without dequeue')
            queue = request['trace_queue']
            entered = request['trace_lower_wait']['trace_wait_span'][0]
            end = queue['trace_queue_span'][1]
            require(end <= entered, 'wait entry before dequeue')
            queue.update(trace_queue_state='disposition_selected', trace_dequeue_to_wait_ticks=entered - end)
            active = None
            # Inline cancellation retires on this worker. A forwarded post
            # may finish asynchronously after another dequeue.
            if kind == 'pre_complete_selected':
                completing = key
        elif kind == 'retired' and completing == key:
            completing = None
    if active is not None:
        # Only TestGate can publish one cancellation on its own. A poll
        # observation shares the lock with both samples and the decision.
        in_flight = by_id[active]['events']
        require(sum(e['layer'] == 'lower' and e['kind'] == 'cancel_observed' for e in in_flight) <= 1,
                'duplicate cancellation before wait publication')


def annotate_signals(requests):
    """The first notification precedes its decision, but may follow the wait return."""
    spans = []
    events = sorted((e for r in requests for e in r['events']), key=lambda e: e['sequence'])
    # annotate_queue already checked that publication QPC follows sequence.
    published = [e['qpc'] for e in events]
    fixture_stopping = False
    stopping_instances = set()
    for event in events:
        if event['kind'] != 'pre_wait_returned':
            continue
        flags = event['trace_decision_flags']
        require((not fixture_stopping or flags & 16) and
                (event['instance'] not in stopping_instances or flags & 32), 'stop state cleared across decisions')
        fixture_stopping = bool(flags & 16)
        if flags & 32:
            stopping_instances.add(event['instance'])
    for request in requests:
        lower = [e for e in request['events'] if e['layer'] == 'lower']
        pair = [e for e in lower if e['kind'] in SIGNAL_KINDS]
        detail = request.get('trace_lower_wait')
        if not detail:
            require(not pair, 'signal without completed lower wait')
            continue
        finish = next(e for e in lower if e['kind'] == 'pre_wait_returned')
        flags = finish['trace_decision_flags']
        level = flags & 3
        require((level == 3) == bool(flags & 48), 'inconsistent stop signal')
        if not level:
            require(not pair, 'signal without decision wake state')
            request['trace_first_signal'] = None
            continue
        require(tuple(e['kind'] for e in pair) == SIGNAL_KINDS, 'missing or duplicate signal records')
        begin, end = pair
        source = begin['trace_signal_source']
        initial = SIGNAL_LEVELS[source]
        require(initial <= level and (source != 'fixture_stop' or flags & 16)
                and (source != 'instance_stop' or flags & 32), 'signal source and decision disagree')
        entry = detail['trace_wait_sequences'][1]
        require(begin['sequence'] + 1 == end['sequence'] == entry - 1 - int(detail['trace_cancel_polled']),
                'nonconsecutive signal publication')
        a, b = begin['trace_signal_sample_qpc'], end['trace_signal_sample_qpc']
        queue = request['trace_queue']
        pending, removed = queue['trace_queue_span']
        # Release and stop exclude admission. A resume may precede it.
        earliest = lower[0]['qpc'] if initial == 1 else pending
        require(earliest <= a <= b <= begin['qpc'], 'signal clock order')
        # Signal calls and every event publication hold the same lock.
        i = bisect_right(published, a)
        require(i == len(published) or published[i] >= b, 'publication inside signal call')
        spans.append((a, b))
        entered, returned = detail['trace_wait_span']
        require(detail['trace_wait_status'] != 0 or a <= returned, 'event return before first signal')
        if b < entered:
            relation = 'before_entry'
        elif a > returned:
            relation = 'after_return'
        elif entered < a and b < returned:
            relation = 'inside_wait'
        else:
            relation = 'overlaps_or_ties'
        request['trace_first_signal'] = dict(
            trace_signal_sequences=[begin['sequence'], end['sequence']],
            trace_signal_source=source, trace_signal_span=[a, b],
            trace_signal_vs_wait=relation, trace_dequeue_vs_signal=position(removed, (a, b)),
            trace_return_minus_signal_ticks=[returned - b, returned - a],
            trace_wake_escalated=initial < level)
    spans.sort()
    require(all(x[1] <= y[0] for x, y in zip(spans, spans[1:])), 'overlapping signal calls')


def annotate_waits(report, version):
    if version in WIRE_SCHEMAS:
        report.update(schema=WIRE_SCHEMAS[version], trace_wire_version=version)
        # A lost prefix or sequence exhaustion can cut through a publication.
        # Keep the raw events but make no duration or decision claim across loss.
        if not report['missing_sequences'] and not report['loss_flags']:
            previous = None
            previous_pending = 0
            for request in report['requests']:
                if request['identity_conflicts'] or request['transition_conflicts']:
                    continue
                records = [e for e in request['events'] if e['layer'] == 'lower']
                detail = lower_wait(records)
                if detail:
                    request['trace_lower_wait'] = detail
            # The fixture has one worker. Publication order can differ from admission order.
            waits = sorted((r['trace_lower_wait']['trace_wait_sequences'][-1], r)
                           for r in report['requests'] if 'trace_lower_wait' in r)
            for sequence, request in waits:
                wait = request['trace_lower_wait']
                entered = wait['trace_wait_span'][0]
                require(wait['trace_wait_sequences'][0] > previous_pending, 'fixture wait queue order')
                previous_pending = wait['trace_wait_sequences'][0]
                require(previous is None or previous <= entered, 'overlapping fixture worker waits')
                previous = next(e['qpc'] for e in request['events'] if e['sequence'] == sequence)
            if version >= QUEUE_VERSION:
                annotate_queue(report['requests'])
            if version == SIGNAL_VERSION:
                annotate_signals(report['requests'])
    return report


def replay(raw, expected_hash):
    digest, (epoch, frequency, cut, loss, gaps, events, later_rows) = checked_stream(raw, expected_hash)
    report = dict(schema='kn.pending_io_trace.v1', provider=SOURCE, capture_epoch=str(uuid.UUID(bytes_le=epoch)), sha256=digest,
                qpc_frequency=frequency, through_sequence=cut, missing_sequences=gaps, loss_flags=loss, loss_reasons=losses(loss),
                retained_events=len(events), later_rows_in_original_pages=later_rows, requests=describe_requests(events, gaps))
    return annotate_waits(report, HEADER.unpack_from(raw)[1])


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
    high_waters = set()
    files = []
    previous_last = previous_loss = 0
    identity = None
    for index, (raw, pin) in enumerate(sources):
        digest, (epoch, hz, cut, loss, gaps, events, later) = checked_stream(raw, pin, witnesses, high_waters)
        version = HEADER.unpack_from(raw)[1]
        if identity is None:
            identity = epoch, hz, version
        require(identity == (epoch, hz, version), 'capture identity changed across files')
        require(not files or cut > files[-1]['through_sequence'], 'trace cuts must strictly increase')
        require(cut >= previous_last, 'trace page high-water regressed across files')
        require(HEADER.unpack_from(raw)[-1] & previous_loss == previous_loss, 'loss flags cleared across files')
        previous_last = HEADER.unpack_from(raw, len(raw) - PAGE_BYTES)[-2]
        previous_loss = loss
        files.append(dict(trace_file_index=index, sha256=digest, through_sequence=cut, missing_sequences=gaps,
                          loss_flags=loss, retained_events=len(events), later_rows_in_original_pages=later))
        snapshot = describe_requests(events, gaps)
        if version >= QUEUE_VERSION:
            annotate_waits(dict(requests=snapshot, missing_sequences=gaps, loss_flags=loss), version)
        for request in snapshot:
            stages = {k: v['last_stage'] for k, v in request['layers'].items()}
            pending = [k for k, stage in stages.items() if stage in ('pre_pending', 'post_pending')]
            view = dict(trace_file_index=index, trace_file_observation=request['observation'],
                        trace_file_upper_status=request['upper_status'], trace_layer_stages=stages,
                        trace_pending_layers=pending)
            if 'trace_queue' in request:
                view['trace_queue'] = request['trace_queue']
            observations.setdefault(request['request'], []).append(view)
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
    report = dict(schema='kn.pending_io_trace.v2', provider=SOURCE, capture_epoch=str(uuid.UUID(bytes_le=epoch)),
                qpc_frequency=hz, through_sequence=cut, missing_sequences=missing, loss_flags=loss, loss_reasons=losses(loss),
                trace_files=files, retained_events=len(rows),
                trace_duplicate_events=sum(f['retained_events'] for f in files) - len(rows),
                trace_earlier_only_events=len(rows) - files[-1]['retained_events'],
                trace_missing_events=sum(last - first + 1 for first, last in missing),
                trace_pending_outcomes=sum(r['trace_pending_to_outcome'] is not None for r in requests),
                requests=requests)
    return annotate_waits(report, version)


def unique_record(pairs):
    record = dict(pairs)
    require(len(record) == len(pairs), 'duplicate caller field')
    return record


def caller_keys(record, keys):
    require(type(record) is dict and set(record) == set(keys.split()), 'unexpected caller fields')


def counter(value, limit=1 << 63):
    return type(value) is int and 0 <= value < limit


def clock_samples(values, count):
    require(type(values) is list and len(values) == count and
            all(t is None or counter(t) for t in values), 'caller QPC samples')


def check_control_clock(clock):
    caller_keys(clock, 'trace_control_hz trace_send_qpc trace_page_qpc trace_resume_qpc')
    clock_samples([clock['trace_control_hz']], 1)
    clock_samples(clock['trace_send_qpc'], 2)
    clock_samples(clock['trace_resume_qpc'], 2)
    pages = clock['trace_page_qpc']
    require(type(pages) is list and len(pages) == 3, 'caller page intervals')
    for span in pages:
        clock_samples(span, 2)


def check_read_api(reply, tid):
    api = reply['trace_read_api']
    caller_keys(api, 'trace_worker_hz trace_worker_tid trace_reset_error trace_submit_qpc '
                     'trace_submit_error trace_event_probe trace_result_qpc')
    require(type(api['trace_worker_tid']) is int and api['trace_worker_tid'] == tid, 'caller worker changed')
    clock_samples([api['trace_worker_hz']], 1)
    clock_samples(api['trace_submit_qpc'], 2)
    error, probe, wait = api['trace_submit_error'], api['trace_event_probe'], api['trace_result_qpc']
    require(counter(error, 1 << 32) and counter(api['trace_reset_error'], 1 << 32), 'caller API status')
    if error != 997:
        require(error == reply['error'] and probe is None and wait is None, 'unexpected result wait')
        return
    require(reply['error'] != 997, 'pending reply lacks terminal status')
    clock_samples(wait, 2)
    caller_keys(probe, 'trace_probe_qpc trace_probe_state trace_probe_error')
    clock_samples(probe['trace_probe_qpc'], 2)
    state, error = probe['trace_probe_state'], probe['trace_probe_error']
    require(type(state) is int and state in (0, 258, 0xffffffff) and counter(error, 1 << 32) and
            (state == 0xffffffff) == bool(error), 'invalid event probe')


def check_event_cut(record, slots, *, event_round=None):
    if event_round is None:
        event_round = 1 if record['trace_caller_cancel'] else 2
    cut = record['trace_event_cut']
    caller_keys(cut, 'trace_event_cut_qpc trace_event_samples')
    clock_samples(cut['trace_event_cut_qpc'], 2)
    held = cut['trace_event_samples']
    require(type(held) is list and len(held) == 2, 'expected two READ event observations')
    keys = set()
    for slot in range(2):
        reply = record['trace_caller_replies'][slots[slot]]
        for item in (reply['trace_event_reset'], held[slot], reply['trace_event_return']):
            caller_keys(item, 'trace_event_key trace_event_round trace_event_qpc trace_event_matches '
                              'trace_event_status trace_event_bytes trace_event_basic')
            clock_samples(item['trace_event_qpc'], 2)
            key, generation = item['trace_event_key'], item['trace_event_round']
            require(type(key) is str and re.fullmatch('[0-9a-f]{32}', key) and
                    key == reply['trace_event_reset']['trace_event_key'] and
                    type(generation) is int and generation == event_round,
                    'READ event generation changed')
            matches = item['trace_event_matches']
            require(type(matches) is list and len(matches) == 2, 'READ event comparisons')
            for i, pair in enumerate(matches):
                require(type(pair) is list and len(pair) == 2 and type(pair[0]) is bool and
                        counter(pair[1], 1 << 32) and (not pair[0] or not pair[1]), 'READ event comparison')
                if pair[1] in (0, 1656):
                    require(pair[0] == (i == slot), 'different READ event object')
            status, length, raw = (item[k] for k in ('trace_event_status', 'trace_event_bytes', 'trace_event_basic'))
            require(counter(status, 1 << 32) and counter(length, 1 << 32), 'READ event query status')
            if status or length != 8:
                require(raw is None, 'unexpected READ event data')
            else:
                require(type(raw) is str and re.fullmatch('0[01]0000000[01]000000', raw), 'READ event basic information')
        keys.add(key)
    require(len(keys) == 2, 'repeated READ event identity')


def read_callers(raw, pin, files):
    require(0 < len(raw) <= MAX_WAIT_BYTES, 'caller record length')
    digest = checked_digest(raw, pin)
    try:
        record = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_record)
    except (ValueError, RecursionError) as error:
        raise ValueError('invalid caller record') from error
    require(type(record) is dict and record.get('schema') in
            ('kn.pending_io_callers.v1', 'kn.pending_io_callers.v2', 'kn.pending_io_callers.v3',
             'kn.pending_io_callers.v4'), 'caller record version')
    events = record['schema'] == 'kn.pending_io_callers.v4'
    waits = events or record['schema'] == 'kn.pending_io_callers.v3'
    require(waits or len(raw) <= MAX_CALLER_BYTES, 'caller record length')
    timed = waits or record['schema'] == 'kn.pending_io_callers.v2'
    fields = 'schema trace_caller_pages trace_caller_child trace_caller_clock trace_caller_cancel trace_caller_replies'
    if events:
        fields += ' trace_event_cut'
    caller_keys(record, fields + (' trace_control_clock' if timed else '') + (' trace_wait_capture' if waits else ''))
    if timed:
        check_control_clock(record['trace_control_clock'])
    require(record['trace_caller_pages'] == [f['sha256'] for f in files], 'caller page pins')
    child = record['trace_caller_child']
    caller_keys(child, 'pid tids')
    tids = child['tids']
    require(counter(child['pid'], 1 << 32) and child['pid'] > 0 and type(tids) is list and len(tids) == 2 and
            all(counter(tid, 1 << 32) and tid for tid in tids) and tids[0] != tids[1], 'caller identities')
    clock = record['trace_caller_clock']
    require(type(clock) is list and len(clock) == 5 and all(map(counter, clock)) and
            all(a < b for a, b in zip(clock, clock[1:])), 'caller capture clock')
    replies = record['trace_caller_replies']
    require(type(replies) is list and len(replies) == 2, 'caller reply count')
    slots = {}
    for index, result in enumerate(replies):
        require(type(result) is dict, 'caller reply')
        fields = 'kind slot started finished ok error bytes' + (' trace_read_api' if timed else '')
        if events:
            fields += ' trace_event_reset trace_event_return'
        caller_keys(result, fields + (' data_matches' if result.get('ok') is True else ''))
        slot = result['slot']
        require(result['kind'] == 'io' and counter(slot, 2) and slot not in slots, 'caller slot')
        slots[slot] = index
        require(type(result['ok']) is bool and counter(result['error'], 1 << 32) and
                result['ok'] == (result['error'] == 0) and counter(result['bytes'], 4097), 'caller result')
        if result['ok']:
            require(type(result['data_matches']) is bool and
                    (not result['data_matches'] or result['bytes'] == 4096), 'caller content check')
        if timed:
            check_read_api(result, tids[slot])
        # Both processes use perf_counter_ns on the same fixture host. The
        # provider's raw QPC ticks never enter this ordering check.
        require(counter(result['started']) and counter(result['finished']) and
                clock[2 * slot] <= result['started'] <= clock[2 * slot + 1] and
                clock[3] <= result['finished'] <= clock[4], 'caller read outside pending window')
    ack = record['trace_caller_cancel']
    if ack is not None:
        caller_keys(ack, 'kind slot started finished ok error')
        require(ack['kind'] == 'cancel' and type(ack['slot']) is int and ack['slot'] == 0 and ack['ok'] is True and
                type(ack['error']) is int and ack['error'] == 0 and
                counter(ack['started']) and counter(ack['finished']) and
                clock[3] <= ack['started'] <= ack['finished'] <= clock[4], 'caller cancellation acknowledgement')
    if events:
        check_event_cut(record, slots)
    return digest, record, slots


def compare_caller(result, request, layer):
    seq = request['layers'][layer]['outcome_sequence']
    event = next((e for e in request['events'] if e['sequence'] == seq), None)
    verdict, reason = 'unknown', 'outcome_unobserved'
    if event:
        status = event['status']
        if status not in (0, 0xc0000120) or result['error'] not in (0, 995):
            reason = 'unmapped_status'
        elif (status == 0) != result['ok']:
            verdict, reason = 'differs', 'status'
        elif status == 0 and event['transferred'] is None:
            reason = 'transfer_unobserved'
        elif result['bytes'] != (event['transferred'] if status == 0 else 0):
            verdict, reason = 'differs', 'transfer'
        else:
            verdict, reason = 'agrees', 'success_and_length' if status == 0 else 'cancelled'
    return dict(comparison=verdict, reason=reason, outcome_sequence=seq)


def check_read_batch(batch, drained):
    # One two-READ arm pins the same topology and pair of instances. A normal
    # post travels up after the lower disposition. On detach the collector
    # observes both upper retirements before it resumes either lower READ.
    events = [e for request in batch for e in request['events']]
    require(len({e['topology'] for e in events}) == 1 and
            all(len({e['instance'] for e in events if e['layer'] == layer}) == 1
                for layer in ('upper', 'lower')), 'caller batch source changed')
    require(all(e['major'] == 3 and e['read_length'] == 4096 for e in events), 'caller READ shape')
    upper_end = max(e['sequence'] for e in events if e['layer'] == 'upper')
    for request in batch:
        upper = [e for e in request['events'] if e['layer'] == 'upper']
        lower = [e for e in request['events'] if e['layer'] == 'lower' and
                 e['kind'] not in ('cancel_observed', 'pre_dequeued', *WAIT_KINDS, *SIGNAL_KINDS)]
        require([e['kind'] for e in upper] == ['dispatch_observed', 'pre_forward_selected',
                                             'draining' if drained else 'post_observed', 'retired'],
                'caller upper stages')
        require([e['kind'] for e in lower] in (
            ['dispatch_observed', 'pre_pending', 'pre_complete_selected', 'retired'],
            ['dispatch_observed', 'pre_pending', 'pre_forward_selected', 'post_observed', 'retired']),
            'caller lower stages')
        if drained:
            require(upper_end < lower[2]['sequence'], 'lower released before upper detach')
        else:
            require(lower[-2]['sequence'] < upper[2]['sequence'], 'upper status before lower outcome')


def ordered_ticks(ticks):
    return all(a <= b for a, b in zip(ticks, ticks[1:]))


def overlap(a, b):
    return max(0, min(a[1], b[1]) - max(a[0], b[0]))


def signal_control_issue(pair, resume):
    """The controlled caller issues one resume, visiting active requests under one lock."""
    commands = []
    for request in pair:
        signal = request['trace_first_signal']
        if signal is not None and signal['trace_signal_source'] == 'resume_command':
            a, b = signal['trace_signal_span']
            if not resume[0] <= a <= b <= resume[1]:
                return 'signal_outside_resume'
            commands.append((a, b))
        else:
            commands.append(None)
        if signal is None and lower_choice(request['events'])['qpc'] > resume[1]:
            return 'missing_signal_during_resume'
    first, second = commands
    if first and second:
        # Both sets precede publication of even the first decision.
        published = next(e['qpc'] for e in pair[0]['events'] if e['kind'] == 'first_signal_entered')
        if (first[1] > second[0] or second[1] > published or
                any(first[0] < e['qpc'] < second[1] for r in pair for e in r['events'])):
            return 'resume_visit_order_conflict'
    elif first and pair[1]['trace_first_signal'] is None:
        return 'missing_signal_during_resume'
    elif second and pair[0]['trace_first_signal'] is None:
        if lower_choice(pair[0]['events'])['qpc'] > second[0]:
            return 'resume_visit_order_conflict'
    return None


def read_clock_issue(hz, control, pair):
    sends = control['trace_send_qpc']
    first, both, final = control['trace_page_qpc']
    ticks = [sends[0], *first, sends[1], *both, *control['trace_resume_qpc'], *final]
    if None in ticks or not control['trace_control_hz']:
        return 'control_sample_missing'
    if control['trace_control_hz'] != hz:
        return 'control_frequency_mismatch'
    if not ordered_ticks(ticks):
        return 'control_clock_reversed'
    events = sorted((e for r in pair for e in r['events']), key=lambda e: e['sequence'])
    if not ordered_ticks([e['qpc'] for e in events]):
        return 'provider_clock_reversed'
    # v3 observes the first dequeue before reading the first page. The
    # second admission must still be queued at the end of the shared cut.
    for i, request in enumerate(pair):
        rows = request['events']
        last = 4 if i == 0 and 'trace_queue' in request else 3
        if rows[last]['qpc'] > control['trace_page_qpc'][i][0] or rows[last + 1]['qpc'] < both[1]:
            return 'snapshot_order_conflict'
    if events[-1]['qpc'] > final[0]:
        return 'snapshot_order_conflict'
    if 'trace_first_signal' in pair[0]:
        return signal_control_issue(pair, control['trace_resume_qpc'])
    return None


def position(tick, interval):
    return 'before' if tick < interval[0] else 'after' if tick > interval[1] else 'overlaps_or_ties'


def lower_choice(events):
    return next(e for e in events[4:] if e['layer'] == 'lower' and
                e['kind'] in ('pre_complete_selected', 'pre_forward_selected'))


def time_read(request, binding, reply, control, hz, issue):
    slot = binding['trace_caller_slot']
    api = reply['trace_read_api']
    submit, wait = api['trace_submit_qpc'], api['trace_result_qpc']
    probe = api['trace_event_probe']
    events = request['events']
    disposition = lower_choice(events)
    pending = [events[3]['qpc'], disposition['qpc']]
    state = 'not_queried'
    if probe:
        state = 'unavailable'
        if not api['trace_reset_error'] and not probe['trace_probe_error']:
            state = 'signaled' if probe['trace_probe_state'] == 0 else 'nonsignaled'
    row = dict(request=request['request'], trace_caller_slot=slot,
               trace_disposition_sequence=disposition['sequence'], trace_event_state=state,
               trace_read_clock_issue=issue, trace_latency=None)
    if issue:
        return row
    marks = [*submit, *probe['trace_probe_qpc'], *wait] if wait else submit
    if not api['trace_worker_hz'] or None in marks:
        issue = 'worker_sample_missing'
    elif api['trace_worker_hz'] != hz:
        issue = 'worker_frequency_mismatch'
    elif not ordered_ticks(marks):
        issue = 'worker_clock_reversed'
    else:
        # A logical retirement may follow the worker reply. Bound the actual
        # status observations, not subsequent cleanup, by the API exit.
        outcomes = [e['qpc'] for e in events if e['status'] is not None]
        if not ordered_ticks([control['trace_send_qpc'][slot], submit[0], events[0]['qpc'],
                              *outcomes, marks[-1], control['trace_page_qpc'][2][0]]):
            issue = 'call_order_conflict'
        elif state == 'signaled' and probe['trace_probe_qpc'][1] < outcomes[-1]:
            issue = 'early_signal_conflict'
    if issue:
        row['trace_read_clock_issue'] = issue
        return row
    spans = dict(read_file=submit)
    if wait:
        spans.update(between_calls=[submit[1], wait[0]], get_overlapped_result=wait)
    resume = control['trace_resume_qpc']
    inside = None
    if probe:
        a, b = probe['trace_probe_qpc']
        inside = pending[0] < a and b < pending[1]
    row['trace_latency'] = dict(trace_api_span=[marks[0], marks[-1]], trace_pending_span=pending,
                                trace_api_phase_ticks={k: b - a for k, (a, b) in spans.items()},
                                trace_pending_phase_ticks={k: overlap(span, pending) for k, span in spans.items()},
                                trace_probe_inside_pending=inside, trace_disposition_vs_resume=position(pending[1], resume))
    if 'trace_lower_wait' in request:
        entry, exit_tick = request['trace_lower_wait']['trace_wait_span']
        row['trace_latency'].update(trace_wait_entry_vs_resume=position(entry, resume),
                                    trace_wait_return_vs_resume=position(exit_tick, resume))
    return row


def check_clock_envelopes(record, rows, hz):
    # The two counters can have different origins. Solve for one offset
    # consistent with all nested samples, using integer ns * Hz throughout.
    # Allow one ns per converted endpoint for perf_counter_ns quantization.
    def delta(tick, ns):
        return tick * 1_000_000_000 - ns * hz

    control = record['trace_control_clock']
    sent, pages = control['trace_send_qpc'], control['trace_page_qpc']
    clock = record['trace_caller_clock']
    lower = max(delta(pages[i][1], clock[i * 2 + 1]) for i in range(2)) - hz
    upper = min(delta(t, clock[i * 2]) for i, t in enumerate([*sent, pages[2][0]])) + hz
    windows = []
    for reply in record['trace_caller_replies']:
        slot = reply['slot']
        row = rows[slot]
        if row['trace_latency'] is None:
            continue
        begin, end = row['trace_latency']['trace_api_span']
        if 'trace_event_cut' in record:
            # These extra worker calls are inside the same perf_counter_ns envelope.
            reset = reply['trace_event_reset']['trace_event_qpc'][0]
            returned = reply['trace_event_return']['trace_event_qpc'][1]
            if reset is not None:
                begin = min(begin, reset)
            if returned is not None:
                end = max(end, returned)
        lo = max(lower, delta(sent[slot], reply['started']) - hz, delta(end, reply['finished']) - hz)
        hi = min(upper, delta(begin, reply['started']) + hz, delta(pages[2][0], reply['finished']) + hz)
        if lo > hi:
            reason = 'control_clock_conflict' if lower > upper else 'worker_clock_conflict'
            row.update(trace_latency=None, trace_read_clock_issue=reason)
        else:
            windows.append((lo, hi))
    if len(windows) != 2:
        return None
    common = max(lo for lo, _ in windows), min(hi for _, hi in windows)
    if common[0] > common[1]:
        for row in rows:
            row.update(trace_latency=None, trace_read_clock_issue='joint_clock_conflict')
        return None
    return common


def read_timing(report, record, bindings):
    control = record['trace_control_clock']
    requests = report['requests'][-2:]
    hz = report['qpc_frequency']
    issue = read_clock_issue(hz, control, requests)
    rows = [time_read(r, b, record['trace_caller_replies'][b['trace_caller_reply_index']], control, hz, issue)
            for r, b in zip(requests, bindings)]
    window = check_clock_envelopes(record, rows, hz)
    pair = None
    if all(row['trace_latency'] is not None for row in rows):
        p, q = [row['trace_latency']['trace_pending_span'] for row in rows]
        a, b = [row['trace_latency']['trace_api_span'] for row in rows]
        common = overlap(p, q)
        pair = dict(trace_overlap_ticks=common, trace_union_ticks=(p[1] - p[0]) + (q[1] - q[0]) - common,
                    trace_api_overlap_ticks=overlap(a, b))
    return dict(trace_timed_reads=rows, trace_pending_pair=pair), window


def schedule_window(record, pair, hz, window):
    """Bound the acknowledged action without using its proposed consequences as clock anchors."""
    if 'trace_control_clock' not in record:
        return 'api_clock_not_recorded', None, None
    if window is None:
        return 'read_clocks_incompatible', None, None
    control = record['trace_control_clock']
    resume = control['trace_resume_qpc'][0]
    ack = record['trace_caller_cancel']
    if 'trace_wait_capture' in record:
        # Each controller nanosecond mark follows its snapshot and precedes
        # both queries. Intersect these ceilings with the shared offset.
        samples = record['trace_wait_capture']['trace_worker_samples']
        low, high = window
        for i, sample in enumerate(samples[:4]):
            ns = record['trace_caller_clock'][1 if i < 2 else 3]
            for tick in sample['trace_sample_qpc']:
                if tick is not None:
                    high = min(high, tick * 1_000_000_000 - ns * hz + hz)
        if low > high:
            return 'worker_sample_clock_conflict', None, None
        window = low, high
    if ack is None:
        # The controller checks that both upper contexts drained before sending resume.
        if any(e['qpc'] > resume for r in pair for e in r['events'] if e['layer'] == 'upper'):
            return 'upper_retirement_after_resume_start', None, None
        return None, window, None

    # The controller requests cancellation after the second cut and receives
    # its acknowledgement before sampling resume. Do not assume the READ
    # reply arrived after the acknowledgement. One ns of slack per endpoint.
    both = control['trace_page_qpc'][1][1]
    if 'trace_wait_capture' in record:
        # The controller finishes both queries before requesting cancellation.
        spans = record['trace_wait_capture']['trace_worker_samples'][2:4]
        both = max([both] + [t for sample in spans for t in sample['trace_sample_qpc'] if t is not None])
    if 'trace_event_cut' in record:
        both = max([both] + [t for t in record['trace_event_cut']['trace_event_cut_qpc'] if t is not None])
    scale = 1_000_000_000
    low = max(window[0], both * scale - ack['started'] * hz - hz)
    high = min(window[1], resume * scale - ack['finished'] * hz + hz)
    if low > high:
        return 'cancel_outside_control_window', None, None

    return None, (low, high), both


def schedule(record, pair, hz, window):
    issue, limits, both = schedule_window(record, pair, hz, window)
    if issue or both is None:
        return issue, None
    ack = record['trace_caller_cancel']
    resume = record['trace_control_clock']['trace_resume_qpc'][0]
    scale = 1_000_000_000
    low, high = limits

    def bounds(ns):
        first = (ns * hz + low - hz) // scale
        last = (ns * hz + high + hz + scale - 1) // scale
        return [max(first, both), min(last, resume)]

    return None, dict(started=bounds(ack['started']), finished=bounds(ack['finished']))


def worker_samples(record, *, phases=('first', 'both', 'final')):
    # The same offline checks used by directory and completion-port replay.
    # Isolated Python (-I) omits the script directory from the search path.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        import io_wait_study as study
    finally:
        sys.path.pop(0)

    capture = record['trace_wait_capture']
    caller_keys(capture, 'trace_process_created trace_worker_bindings trace_worker_samples')
    workers, samples = capture['trace_worker_bindings'], capture['trace_worker_samples']
    require(type(workers) is list and len(workers) == 2 and type(samples) is list and len(samples) == 2 * len(phases),
            'expected two workers at each cut')
    child = record['trace_caller_child']
    created = capture['trace_process_created']
    require(study.decimal(created) > 0, 'missing process creation time')
    for slot, worker in enumerate(workers):
        caller_keys(worker, 'trace_worker_plan trace_worker_handle')
        plan, binding = worker['trace_worker_plan'], worker['trace_worker_handle']
        caller_keys(plan, 'pid tid process_created thread_created')
        caller_keys(binding, 'status win32_error owner_pid thread_id thread_created')
        tid, pid = child['tids'][slot], child['pid']
        require(study.uint(plan['pid']) == pid and study.uint(plan['tid']) == tid and
                plan['process_created'] == created and study.decimal(plan['thread_created']) > 0 and
                binding['status'] == 'bound' and study.uint(binding['win32_error']) == 0 and
                study.uint(binding['owner_pid']) == pid and study.uint(binding['thread_id']) == tid and
                binding['thread_created'] == plan['thread_created'], 'worker generation mismatch')

    observations = []
    previous = 0
    ended = [False, False]
    premature_exit = set()
    for i, sample in enumerate(samples):
        slot = i % 2
        caller_keys(sample, 'trace_sample_phase trace_sample_qpc trace_native_sample')
        require(sample['trace_sample_phase'] == phases[i // 2], 'worker sample phase')
        clock_samples(sample['trace_sample_qpc'], 2)
        native = sample['trace_native_sample']
        previous, status = study.sample_status(native, slot, workers[slot]['trace_worker_handle'], previous, True)
        for mark in (native['before'], native['after']):
            require(not ended[slot] or mark['result'] != 258, 'retained worker returned after exit')
            ended[slot] |= mark['result'] == 0
        if i < len(samples) - 2 and ended[slot]:
            premature_exit.add(slot)
        observations.append((sample, status))
    for slot in range(2):
        study.io_port_waits.validate_flag_source([s['trace_native_sample'] for s in samples[slot::2]])
    # A terminated issuer cannot go on to submit or finish the same READ.
    # Preserve the raw rows without qualifying that generation.
    return [(sample, 'lifetime_unqualified' if i % 2 in premature_exit else status)
            for i, (sample, status) in enumerate(observations)]


def sample_phase(api, span):
    submit, wait = api['trace_submit_qpc'], api['trace_result_qpc']
    if submit[0] < span[0] and span[1] < submit[1]:
        return 'read_file'
    if wait:
        if submit[1] < span[0] and span[1] < wait[0]:
            return 'between_calls'
        if wait[0] < span[0] and span[1] < wait[1]:
            return 'get_overlapped_result'
    return 'boundary_ambiguous'


def read_waits(report, window):
    record = report['trace_caller_record']
    samples = worker_samples(record)
    control = record['trace_control_clock']
    issue, _ = schedule(record, report['requests'][-2:], report['qpc_frequency'], window)
    # Queries are sequential. They need not capture the same scheduler state.
    # A missing stamp blocks that sample. Never use array order to fill it in.
    for cut, page in enumerate(control['trace_page_qpc']):
        marks = [page[1]]
        for sample, _ in samples[2 * cut:2 * cut + 2]:
            marks.extend(sample['trace_sample_qpc'])
        if cut < 2:
            marks.append(control['trace_send_qpc'][1] if cut == 0 else control['trace_resume_qpc'][0])
        if not ordered_ticks([m for m in marks if m is not None]):
            issue = 'worker_sample_order_conflict'

    def flag(row):
        if row and row['status'] == 'read':
            return bool(int.from_bytes(bytes.fromhex(row['pending_flag_le']), 'little'))
        return None

    reads = report['trace_read_timing']['trace_timed_reads']
    if not issue:
        holds = [r['trace_latency']['trace_pending_span'] for r in reads]
        shared = max(h[0] for h in holds), min(h[1] for h in holds)
    links = []
    for i, (sample, status) in enumerate(samples):
        slot = i % 2
        raw, span = sample['trace_native_sample'], sample['trace_sample_qpc']
        timed = reads[slot]
        binding = report['trace_caller_bindings'][slot]
        api = record['trace_caller_replies'][binding['trace_caller_reply_index']]['trace_read_api']
        state = reason = phase = request = in_shared = None
        relation = status
        if status == 'observed':
            state = raw['thread_row']['thread_state']
            if state == 5:
                reason = raw['thread_row']['raw_wait_reason']
            if issue:
                relation = issue
            elif None in span:
                relation = 'worker_sample_time_missing'
            elif i == 1:
                relation = 'before_submission' if span[1] < control['trace_send_qpc'][1] else 'boundary_ambiguous'
            elif i >= 4:
                end = timed['trace_latency']['trace_api_span'][1]
                relation = 'after_reply' if end < span[0] else 'boundary_ambiguous'
            else:
                if i in (2, 3):
                    if shared[0] < span[0] and span[1] < shared[1]:
                        in_shared = True
                    elif span[1] < shared[0] or span[0] > shared[1]:
                        in_shared = False
                a, b = holds[slot]
                if a < span[0] and span[1] < b:
                    relation = 'inside_lower_hold'
                    request = binding['request']
                    phase = sample_phase(api, span)
                else:
                    relation = 'outside_or_touching_hold'
        links.append(dict(trace_sample_index=i, trace_caller_slot=slot, request=request, trace_sample_relation=relation,
                          trace_in_shared_hold=in_shared, trace_sample_api=phase,
                          trace_observed_state=state, trace_wait_reason=reason,
                          trace_io_flags=[flag(raw['pending_before']), flag(raw['pending_after'])]))
    return dict(trace_wait_clock_issue=issue, trace_sample_links=links,
                trace_shared_hold_samples=sum(r['trace_in_shared_hold'] is True for r in links),
                trace_qualified_holds=sum(r['trace_sample_relation'] == 'inside_lower_hold' for r in links),
                trace_qualified_controls=sum(r['trace_sample_relation'] in ('before_submission', 'after_reply')
                                             for r in links))


def read_events(report):
    record = report['trace_caller_record']
    cut = record['trace_event_cut']
    workers = record['trace_wait_capture']['trace_worker_samples']
    waits = report['trace_wait_evidence']
    control = record['trace_control_clock']
    send, end = cut['trace_event_cut_qpc']
    marks = [workers[3]['trace_sample_qpc'][1], send]
    for item in cut['trace_event_samples']:
        marks.extend(item['trace_event_qpc'])
    marks.extend([end, control['trace_resume_qpc'][0]])
    shared = waits['trace_wait_clock_issue']
    if not shared and (None in marks or not ordered_ticks(marks)):
        shared = 'event_cut_clock_unconfirmed'
    if not shared and record['trace_caller_cancel'] is None:
        # The controller cannot detach until it has received both samples.
        draining = min(e['qpc'] for r in report['requests'][-2:] for e in r['events'] if e['kind'] == 'draining')
        if end > draining:
            shared = 'event_cut_after_drain_start'
    timed = report['trace_read_timing']['trace_timed_reads']
    if not shared:
        for row in timed:
            begin, stop = row['trace_latency']['trace_pending_span']
            if not begin < send <= end < stop:
                shared = 'event_cut_outside_shared_hold'
    reads, gaps = [], set()
    for slot, binding in enumerate(report['trace_caller_bindings']):
        index = binding['trace_caller_reply_index']
        reply = record['trace_caller_replies'][index]
        initial, final = reply['trace_event_reset'], reply['trace_event_return']
        held = cut['trace_event_samples'][slot]
        samples = [initial, held, final]
        api = reply['trace_read_api']
        states = []
        issue = shared
        for sample in samples:
            raw = sample['trace_event_basic']
            if any(error not in (0, 1656) for _, error in sample['trace_event_matches']):
                issue = issue or 'event_identity_unconfirmed'
            if raw is None or raw[:8] != '00000000':
                issue = issue or 'manual_event_state_unconfirmed'
                states.append(None)
            else:
                states.append(raw[8:] == '01000000')
        if not issue:
            lo, hi = timed[slot]['trace_latency']['trace_api_span']
            marks = [control['trace_send_qpc'][slot], *initial['trace_event_qpc'], lo, send, end, hi,
                     *final['trace_event_qpc'], control['trace_page_qpc'][2][0]]
            if None in marks or not ordered_ticks(marks):
                issue = 'event_sample_clock_unconfirmed'
            elif waits['trace_sample_links'][2 + slot]['trace_in_shared_hold'] is not True:
                issue = 'event_issuer_unconfirmed'
            elif api['trace_reset_error'] or states != [False, False, True]:
                issue = 'event_transition_unconfirmed'
        if issue:
            gaps.add(issue)
        # The observation can fall anywhere inside each query. Neither a
        # signal instant nor the cause of a worker's return is available.
        transition = None if issue else [held['trace_event_qpc'][0], final['trace_event_qpc'][1]]
        refs = [f'/trace_caller_replies/{index}/trace_event_reset', f'/trace_event_cut/trace_event_samples/{slot}',
                f'/trace_caller_replies/{index}/trace_event_return']
        reads.append(dict(request=binding['request'], trace_caller_slot=slot, trace_event_key=initial['trace_event_key'],
                          trace_event_round=initial['trace_event_round'], trace_event_states=states,
                          trace_event_change_qpc=transition, gap=issue, caller_pointers=refs))
    return dict(status='partial' if gaps else 'evaluated', gaps=sorted(gaps), reads=reads, wait_cause_established=False)


def explanation(name, tests, limit, follow_up):
    support, against, missing = [], [], []
    for condition, source, matched in tests:
        bucket = missing if matched is None else support if matched else against
        bucket.append(dict(trace_condition=condition, trace_source=source))
    return dict(trace_hypothesis=name, trace_support=support, trace_counterevidence=against,
                trace_unobserved=missing, trace_limit=limit, trace_next_observation=follow_up,
                trace_assessment='contradicted' if against else 'unresolved' if missing else 'consistent')


def diagnose_read(report, index, binding, issue, bounds):
    record = report['trace_caller_record']
    request = report['requests'][index]
    events = request['events']
    slot = binding['trace_caller_slot']
    ri = binding['trace_caller_reply_index']
    reply = record['trace_caller_replies'][ri]
    caller = f'/trace_caller_record/trace_caller_replies/{ri}'
    stream = f'/requests/{index}/events'
    ack = record['trace_caller_cancel']
    targeted = ack is not None and ack['slot'] == slot

    def source(event):
        return f'{stream}/{events.index(event)}'

    choice = lower_choice(events)
    lower = next(e for e in events if e['layer'] == 'lower' and e['status'] is not None)
    upper = next(e for e in events if e['layer'] == 'upper' and e['kind'] in ('draining', 'post_observed'))
    flags = [e for e in events if e['layer'] == 'lower' and e['kind'] == 'cancel_observed']
    drained = upper['kind'] == 'draining'

    def full(event):
        if event['status'] is None or (event['status'] == 0 and event['transferred'] is None):
            return None
        return event['status'] == 0 and event['transferred'] == 4096

    # Events from a different slot are never witnesses for this call. Keep
    # repeated observations, even if only the earliest tests the hypothesis.
    comparisons = []
    if targeted and bounds is not None:
        for event in [*flags, choice]:
            comparisons.append(dict(sequence=event['sequence'],
                                    trace_vs_cancel_start=position(event['qpc'], bounds['started']),
                                    trace_vs_cancel_return=position(event['qpc'], bounds['finished'])))
    relative = comparisons[0]['trace_vs_cancel_start'] if comparisons and flags else None
    resume = None
    if issue is None:
        resume = position(choice['qpc'], record['trace_control_clock']['trace_resume_qpc'])

    def after(relation):
        return None if relation in (None, 'overlaps_or_ties') else relation == 'after'

    alternatives = [
        explanation('lower_cancelled_before_forwarding', [
            ('lower_completed_here', source(choice), choice['kind'] == 'pre_complete_selected'),
            ('lower_cancelled', source(lower), lower['status'] == 0xc0000120),
            ('upper_cancelled', source(upper), None if drained else upper['status'] == 0xc0000120),
            ('caller_aborted_without_bytes', caller, reply['error'] == 995 and reply['bytes'] == 0)],
            'Status agreement does not identify the source of cancellation.',
            'Record the lower wait result and wake reason for this generation.'),
        explanation('forwarded_full_read', [
            ('lower_forwarded', source(choice), choice['kind'] == 'pre_forward_selected'),
            ('lower_returned_4096', source(lower), full(lower)),
            ('upper_returned_4096', source(upper), full(upper)),
            ('caller_received_4096', caller, reply['ok'] and reply['bytes'] == 4096),
            ('fixture_bytes_match', caller, reply.get('data_matches'))],
            'Only the caller checks the contents of the buffer.',
            'Compare the same generation with a separate record of the expected file bytes.'),
        explanation('upper_drained_before_lower_choice', [
            ('upper_draining', source(upper), drained),
            ('lower_choice_later_in_stream', source(choice), upper['sequence'] < choice['sequence'])],
            'Draining supplies no upper outcome.',
            'Retain the detach interval and the final status at a surviving layer.'),
        explanation('caller_cancel_started_before_first_observation', [
            ('targeted_acknowledgement', '/trace_caller_record/trace_caller_cancel', True if targeted else None),
            ('lower_cancel_after_start', source(flags[0]) if flags else stream, after(relative))],
            'A cancellation sample can lag the state change. Acknowledgement alone gives no READ result.',
            'Observe the first cancellation state change and its initiating operation.'),
        explanation('lower_choice_after_resume', [
            ('resume_returned_before_choice', source(choice), after(resume))],
            'Even strict ordering cannot distinguish a resume wake from timeout or teardown.',
            'Record the wake reason and the instant the lower wait ended.')]
    if 'trace_lower_wait' in request:
        detail = request['trace_lower_wait']
        finish = next(e for e in events if e['kind'] == 'pre_wait_returned')
        wake = detail['trace_decision_wake']
        result = detail['trace_wait_result']
        # The snapshot can have been upgraded after WaitPre returned.
        # A deadline and a later resume state can coexist.
        alternatives[0]['trace_next_observation'] = 'Identify the initiator independently of the sampled cancellation state.'
        alternatives[-1]['trace_next_observation'] = 'Compare the effective wait status and the decision snapshot.'
        alternatives.extend([
            explanation('event_return_with_resume_state', [
                ('event_signaled', source(finish), result == 'event_signaled'),
                ('resume_state', source(finish), wake == 'resume')],
                'A notification can already be set at entry. The snapshot reflects the highest wake state by decision.',
                'Observe the event transition separately to time the signal.'),
            explanation('effective_wait_deadline', [
                ('deadline_elapsed', source(finish), result == 'deadline_elapsed')],
                'An elapsed deadline can be followed by a resume or teardown before publication.',
                'Compare the recorded return and the subsequent decision guards.')])
    if 'trace_queue' in request:
        dequeue = next(e for e in events if e['kind'] == 'pre_dequeued')
        before = relative = None
        if issue is None:
            interval = record['trace_control_clock']['trace_resume_qpc']
            if events[3]['qpc'] != interval[0]:
                before = events[3]['qpc'] < interval[0]
            relative = position(dequeue['qpc'], interval)
        alternatives.append(explanation('still_queued_through_resume', [
            ('pending_before_resume', source(events[3]), before),
            ('dequeued_after_resume', source(dequeue), after(relative))],
            'A dequeue tied with or inside the controller interval cannot establish the order of the signal.',
            'Compare the subsequent wait result with the decision snapshot.'))
    if 'trace_first_signal' in request:
        signal = request['trace_first_signal']
        mark = f'/requests/{index}/trace_first_signal'
        origin = signal and signal['trace_signal_source']
        relation = signal and signal['trace_signal_vs_wait']
        alternatives.append(explanation('resume_during_lower_wait', [
            ('resume_sent_first', mark, origin == 'resume_command'),
            ('controller_clock_confirmed', '/trace_caller_record', True if issue is None else None),
            ('call_inside_wait', mark, None if relation in (None, 'overlaps_or_ties') else relation == 'inside_wait'),
            ('wait_returned_signaled', source(finish), result == 'event_signaled')],
            'The first set can precede entry or follow cancellation. A call during the wait cannot prove a thread wake.',
            'Compare this interval with the issuing thread and the scheduler ready event.'))
    if 'trace_wait_evidence' in report:
        # Test the two slots at the same cut but on their own query intervals.
        at = 2 + slot
        link = report['trace_wait_evidence']['trace_sample_links'][at]
        qualified = link['request'] == request['request']
        base = f'/trace_caller_record/trace_wait_capture/trace_worker_samples/{at}/trace_native_sample'
        phase = link['trace_sample_api']
        flags_before, flags_after = link['trace_io_flags']
        reference = f'/trace_wait_evidence/trace_sample_links/{at}'
        alternatives.append(explanation('waiting_in_result_with_pending_flags', [
            ('both_reads_held', reference, link['trace_in_shared_hold']),
            ('sample_during_result', reference,
             None if phase in (None, 'boundary_ambiguous') else phase == 'get_overlapped_result'),
            ('worker_waiting', base + '/thread_row', link['trace_observed_state'] == 5 if qualified else None),
            ('io_pending_before', base + '/pending_before', flags_before if qualified else None),
            ('io_pending_after', base + '/pending_after', flags_after if qualified else None)],
            'The two thread flags do not identify an IRP. A sample cannot measure continuous blocking.',
            'Capture switch-out, ready and dispatch events for the same worker generation.'))
    return dict(request=request['request'], trace_caller_slot=slot, trace_caller_reply_index=ri,
                trace_cancel_sequences=[e['sequence'] for e in flags], trace_cancel_comparisons=comparisons,
                trace_disposition_sequence=choice['sequence'], trace_alternatives=alternatives)


def diagnose(report, window):
    pair = report['requests'][-2:]
    issue, bounds = schedule(report['trace_caller_record'], pair, report['qpc_frequency'], window)
    if 'trace_wait_evidence' in report and report['trace_wait_evidence']['trace_wait_clock_issue']:
        issue, bounds = report['trace_wait_evidence']['trace_wait_clock_issue'], None
    rows = [diagnose_read(report, i, binding, issue, bounds)
            for i, binding in enumerate(report['trace_caller_bindings'], len(report['requests']) - 2)]
    return dict(trace_schedule_issue=issue, trace_cancel_qpc_bounds=bounds, trace_read_explanations=rows)


def replay_callers(sources, raw, pin, *, diagnose_reads=False):
    """Link the controlled two-slot READs by isolated admissions, before comparing results."""
    require(len(sources) == 3, 'caller replay needs first, both and final page streams')
    report = replay_history(sources)
    files = report['trace_files']
    digest, record, slots = read_callers(raw, pin, files)
    require(all(not (f['missing_sequences'] or f['loss_flags'] or f['later_rows_in_original_pages'])
                for f in files), 'caller binding requires complete, stable page streams')
    first, both, _ = [f['through_sequence'] for f in files]
    first_count = 5 if report.get('trace_wire_version', VERSION) >= QUEUE_VERSION else 4
    require(first >= first_count and both == first + 4, 'caller admission cuts')
    requests = report['requests']
    drained = record['trace_caller_cancel'] is None
    require(len(requests) == (4 if drained else 2) and
            all(r['request'] == i for i, r in enumerate(requests, 1)),
            'caller generation sequence')
    for request in requests:
        require(request['observation'] in ('upper_fixture_outcome_observed', 'unknown_outcome') and
                set(request['layers']) == {'upper', 'lower'} and
                all(v['retired'] for v in request['layers'].values()), 'incomplete caller request')
    check_read_batch(requests[:2], False)
    if drained:
        check_read_batch(requests[2:], True)
    require(all(r['events'][-1]['sequence'] <= first - first_count for r in requests[:-2]),
            'earlier request still active at submission')
    expected = [('upper', 'dispatch_observed'), ('upper', 'pre_forward_selected'),
                ('lower', 'dispatch_observed'), ('lower', 'pre_pending')]
    bindings = []
    for slot, request in enumerate(requests[-2:]):
        events = request['events']
        cut = files[slot]['through_sequence']
        admission = expected + ([('lower', 'pre_dequeued')] if slot == 0 and first_count == 5 else [])
        count = len(admission)
        require([(e['layer'], e['kind']) for e in events[:count]] == admission and
                [e['sequence'] for e in events[:count]] == list(range(cut - count + 1, cut + 1)) and
                events[count]['sequence'] > both, 'unisolated caller admission')
        reply_index = slots[slot]
        reply = record['trace_caller_replies'][reply_index]
        bindings.append(dict(trace_caller_slot=slot, trace_caller_reply_index=reply_index,
                             trace_caller_tid=record['trace_caller_child']['tids'][slot],
                             request=request['request'], trace_caller_admission_sequence=events[0]['sequence'],
                             trace_caller_pending_sequence=events[3]['sequence'],
                             trace_caller_upper=compare_caller(reply, request, 'upper'),
                             trace_caller_lower=compare_caller(reply, request, 'lower')))
    report.update(schema='kn.pending_io_trace.v3', trace_caller_record_sha256=digest,
                  trace_caller_record=record, trace_caller_bindings=bindings)
    window = None
    if 'trace_control_clock' in record:
        timing, window = read_timing(report, record, bindings)
        report.update(schema='kn.pending_io_trace.v4', trace_read_timing=timing)
    if 'trace_wait_capture' in record:
        report.update(schema='kn.pending_io_trace.v6', trace_wait_evidence=read_waits(report, window))
    if diagnose_reads:
        report['trace_read_diagnosis'] = diagnose(report, window)
        if 'trace_wait_evidence' not in report:
            report['schema'] = 'kn.pending_io_trace.v5'
    if report.get('trace_wire_version') in WIRE_SCHEMAS:
        report['schema'] = WIRE_SCHEMAS[report['trace_wire_version']]
    if 'trace_event_cut' in record:
        report.update(schema='kn.pending_io_trace.v10', trace_event_evidence=read_events(report))
    return report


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
    parser.add_argument('--callers', nargs=2, action='append', metavar=('RECORD', 'SHA256'),
                        help='compare the owned READ replies with first, both and final captures, including API timing, worker states and completion events')
    parser.add_argument('--diagnose', action='count', default=0,
                        help='with --callers, test cancellation, forwarding, drain and resume explanations per READ')
    parser.add_argument('--wait-graph', action='count', default=0,
                        help='with --callers, relate the READs to the fixture FIFO and bound queue residence')
    parser.add_argument('--at-qpc', action='append', metavar='TICK',
                        help='show supported --wait-graph edges at a fixture QPC tick')
    parser.add_argument('--check-graph', action='append', metavar='SHA256',
                        help='compare the exact --wait-graph output hash and emit only a receipt')
    args = parser.parse_args()
    if args.wait_graph and (args.wait_graph != 1 or not args.callers or args.diagnose):
        parser.error('use --wait-graph once with --callers and without --diagnose')
    if any(values and (len(values) != 1 or not args.wait_graph) for values in (args.at_qpc, args.check_graph)):
        parser.error('use --at-qpc or --check-graph at most once each with --wait-graph')
    if args.diagnose and (not args.callers or args.diagnose != 1):
        parser.error('use --diagnose once with --callers')
    if args.callers and (len(args.callers) != 1 or len(args.earlier) != 2):
        parser.error('use one --callers record and two --earlier streams')
    if len(args.earlier) >= MAX_FILES or (args.earlier and len(args.sha256) != 1):
        parser.error('history needs 1 to 15 earlier streams and one final SHA-256')
    inputs = [(Path(name), pin) for name, pin in args.earlier] + [(args.pages, args.sha256[-1])]
    if args.callers:
        name, pin = args.callers[0]
        inputs.append((Path(name), pin))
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
                limit = MAX_WAIT_BYTES if args.callers and len(streams) == len(inputs) else MAX_PAGES * PAGE_BYTES
                sources.append((stream.read(limit + 1), pin))
            if args.callers:
                result = replay_callers(sources[:-1], *sources[-1], diagnose_reads=bool(args.diagnose))
            else:
                result = replay_history(sources) if args.earlier else replay(*sources[0])
            if args.wait_graph:
                import runpy
                graph = runpy.run_path(str(Path(__file__).with_name('pending_read_graph.py')))
                report, code = graph['render'](result, args.at_qpc[0] if args.at_qpc else None,
                                               args.check_graph[0] if args.check_graph else None)
            else:
                report = json.dumps(result, indent=2) + '\n'
                code = int(result.get('trace_event_evidence', {}).get('status') == 'partial')
            if args.earlier:
                for stream, path, (raw, _) in zip(streams, paths, sources):
                    stream.seek(0)
                    require(os.path.samestat(os.fstat(stream.fileno()), path.stat()) and
                            stream.read(len(raw) + 1) == raw, 'trace input changed during replay')
            if not outputs_safe(paths, streams):
                return 2
            write_text(report, sys.stdout)
        except (OSError, ValueError) as error:
            if not outputs_safe(paths, streams):
                return 2
            try:
                write_text(f'{parser.prog}: {error}\n', sys.stderr)
            except (OSError, ValueError):
                pass
            return 1
    return code


if __name__ == '__main__':
    raise SystemExit(main())
