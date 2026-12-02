#pragma once
#include "EtlFileLifetime.h"
#include "EtlScheduleIntervals.h"

namespace etl_file_lifetime
{
    // The packet pass has already identified one OpEnd. Re-read both original
    // file events while following the issuer and the OpEnd header's thread.
    struct DirectoryDispatch
    {
        const Record& start;
        const Record& end;
        etl_profile::ThreadIndex threads;
        etl_profile::ScheduleHistory history;
        etl_profile::ScheduleSlice issuer{}, source{};
        etl_profile::ScheduleEdge issuerAtEnd{}, cpuAtEnd{}, cpuAtReady{};
        etl_profile::ReadyPoint ready{};
        uint32_t readyHeaderPid = UINT32_MAX, readyHeaderTid = UINT32_MAX;
        uint32_t switches = 0, unsupportedSwitches = 0;
        bool startVerified = false, endVerified = false;

        DirectoryDispatch(const Record& request, const Record& completion, uint32_t processors) : start(request), end(completion)
        {
            history.Prepare(processors, *start.tid, end.headerTid);
            history.allowDirectSwitch = true;
            threads.Prepare();
            source.running = true;
        }

        void Observe(PEVENT_RECORD event, uint32_t n)
        {
            using namespace etl_profile;
            if (n == start.number) { startVerified = start.SameContext(event, n); }
            if (n == end.number)
            {
                endVerified = end.SameContext(event, n);
                if (auto* thread = history.Watch(*start.tid)) { issuerAtEnd = thread->last; }
                if (end.cpu < history.cpus.size()) { cpuAtEnd = history.cpus[end.cpu].lastIn; }
            }
            if (!IsEqualGUID(event->EventHeader.ProviderId, ThreadProvider)) { return; }
            SwitchEvent sw{};
            const auto match = DecodeSwitch(*event, &sw);
            if (match == Match::Unsupported) { ++unsupportedSwitches; return; }
            if (match == Match::Decoded)
            {
                sw.record = n;
                sw.ordinal = ++switches;
                const bool incoming = n > end.number && !issuer.end.record && sw.fields.newTid == *start.tid;
                const bool outgoing = n > end.number && !source.end.record && sw.cpu == end.cpu;
                IntervalWitnesses witnesses;
                history.Observe(sw, incoming || outgoing ? &witnesses : nullptr);
                if (incoming) { issuer.end = sw; issuer.witnesses = witnesses; }
                if (outgoing) { source.end = sw; source.witnesses = witnesses; }
                return;
            }
            ReadyPoint p;
            if (n > end.number && !issuer.end.record && DecodeReady(*event, n, p) == Match::Decoded && p.tid == *start.tid)
            {
                ready = p;
                cpuAtReady = p.at.cpu < history.cpus.size() ? history.cpus[p.at.cpu].lastIn : ScheduleEdge{};
                readyHeaderPid = event->EventHeader.ProcessId;
                readyHeaderTid = event->EventHeader.ThreadId;
            }
            threads.Observe(*event, n);
            history.OtherThreadEvent(*event, n);
        }

        etl_profile::ThreadPair Bracket(uint32_t tid, bool issuerRole, bool covered) const
        {
            auto p = threads.Lookup(tid, end.number, end.tick, covered, !covered);
            if (p.pairedPid && (p.before->mixedLoggers || p.before->logger != end.logger))
            { p.pairedPid = false; p.relation = L"logger_conflict"; }
            if (p.pairedPid && issuerRole && (p.before->record >= start.number || p.before->tick >= start.tick))
            { p.pairedPid = false; p.relation = L"request_outside_thread_bracket"; }
            return p;
        }

        etl_profile::ReportedSpan AtCompletion(const etl_profile::ScheduleSlice& slice,
            const etl_profile::ThreadPair* pair, bool covered) const
        {
            if (!covered || !startVerified || !endVerified || unsupportedSwitches) { return {L"coverage_unqualified"}; }
            if (!slice.end.record) { return {L"following_switch_unobserved"}; }
            const auto& preceding = slice.Start();
            if (!preceding.switchOrdinal || !SameTransition(preceding, slice.running ? cpuAtEnd : issuerAtEnd))
            { return {L"completion_outside_switches"}; }
            if (preceding.at.record >= end.number || end.number >= slice.end.record ||
                preceding.at.tick >= end.tick || end.tick >= slice.end.timestamp) { return {L"completion_outside_switches"}; }
            if (end.cpu >= history.cpus.size() || history.indexed != ((end.flags & EVENT_HEADER_FLAG_PROCESSOR_INDEX) != 0))
            { return {L"processor_scope_unqualified"}; }
            if (preceding.at.logger != end.logger || slice.end.loggerId != end.logger) { return {L"logger_conflict"}; }
            if (slice.running && (slice.end.fields.oldTid != end.headerTid ||
                (pair && pair->pairedPid && pair->before->pid != end.headerPid)))
            { return {L"completion_header_conflict"}; }
            if (pair) { return slice.Assess(history, end.logger, *pair, true, false); }
            return etl_profile::AssessSpan(history, slice.end, slice.witnesses, slice.running, true, false);
        }

        etl_profile::ReportedSpan ReadyAfterCompletion(bool recordedOffCpu) const
        {
            const auto& sequence = issuer.witnesses.ready;
            const auto& out = issuer.Start();
            auto span = etl_profile::AssessReady(sequence, out, issuer.end, recordedOffCpu,
                history.unsupportedReady + history.unassignedReady, true);
            if (!span.measured) { return span; }
            if (sequence.invalidProcessorScope || sequence.last.at.indexed != history.indexed)
            { return {L"processor_scope_unqualified"}; }
            if (out.at.record >= sequence.first.at.record || sequence.last.at.record >= issuer.end.record ||
                !ready.at.record || ready.at.record != sequence.last.at.record ||
                ready.at.record <= end.number || ready.at.tick <= end.tick)
            { return {L"ready_order_unqualified"}; }
            return span;
        }

        bool SameScheduledContext(const etl_profile::ThreadPair& emitting, bool running, bool afterCompletion) const
        {
            // ReadyThread may omit both header IDs. The CPU switches still
            // identify the execution interval; a reported conflicting ID vetoes it.
            return running && afterCompletion && emitting.pairedPid && end.headerPid == emitting.before->pid &&
                end.headerTid == source.end.fields.oldTid && !(ready.flags & etl_profile::ReadyDpc) &&
                ready.at.cpu == end.cpu && ready.at.logger == end.logger && SameTransition(cpuAtEnd, cpuAtReady) &&
                ready.at.record < source.end.record && ready.at.tick < source.end.timestamp &&
                ((readyHeaderTid == UINT32_MAX && readyHeaderPid == UINT32_MAX) ||
                 (readyHeaderTid == end.headerTid && readyHeaderPid == end.headerPid));
        }
    };
}
