#pragma once

#include "EtlScheduleIntervals.h"
#include <map>

namespace etl_profile
{
    // A resume is a thread transition. Its earlier switch-out can be on
    // any CPU, including one with no samples in the selected page.
    struct SampleResume
    {
        ScheduleEdge departure{};
        uint32_t conflict = 0;
    };

    struct ResumeCode
    {
        uint32_t processStart = 0;
        struct Load
        {
            uint32_t record = 0;
            int64_t tick = 0;
            bool rundown = false;

            const wchar_t* Phase(uint32_t out, int64_t left, uint32_t in, int64_t right) const
            {
                if (!record) { return L"no_lifetime"; }
                if (rundown) { return L"rundown_bracket"; }
                if (record < out && tick < left) { return L"before_departure"; }
                if (out < record && record < in && left < tick && tick < right) { return L"while_off_cpu"; }
                if (record > in && tick > right) { return L"after_arrival"; }
                return L"clock_unqualified";
            }
        };
        Load image, method;
    };

    // Index only selected samples. Several samples can fall between the
    // same consecutive switches. The last switch-in survives an open end.
    struct SampleWindow
    {
        ScheduleEdge in{};
        ScheduleSlice span{};
        uint32_t conflictingRecord = 0;
        SampleResume resume{};
        size_t next = 0;

        ReportedSpan Assess(const Sample& s, const ScheduleHistory& history, const ThreadPair& thread,
            bool qpc, bool gap) const
        {
            if (!s.tid || s.tid == UINT32_MAX) { return {L"unusable_tid"}; }
            if (gap || history.unsupportedBoundaries || history.unknownSwitchTid) { return {L"coverage_unqualified"}; }
            if (!qpc || history.reversedClock || s.timestamp <= 0) { return {L"clock_unqualified"}; }
            const bool indexed = (s.flags & EVENT_HEADER_FLAG_PROCESSOR_INDEX) != 0;
            if (history.ambiguousScope || s.cpu >= history.cpus.size() || (!indexed && history.cpus.size() > 64) ||
                (history.seenSwitch && indexed != history.indexed)) { return {L"processor_scope_unqualified"}; }
            if (!in.at.record) { return {L"no_switch_in"}; }
            const auto& out = span.end;
            if (!out.record) { return {L"no_switch_out"}; }
            if (s.loggerId != in.at.logger || s.loggerId != out.loggerId) { return {L"logger_conflict"}; }
            if (s.cpu != in.at.cpu || s.cpu != out.cpu || span.Start().at.record != in.at.record ||
                in.at.record >= s.record || s.record >= out.record) { return {L"cpu_history_conflict"}; }
            if (in.tid != s.tid || out.fields.oldTid != s.tid) { return {L"sample_tid_conflict"}; }
            if (in.at.tick <= 0 || in.at.tick >= s.timestamp || s.timestamp >= out.timestamp) { return {L"clock_unqualified"}; }
            if (conflictingRecord) { return {L"sample_history_conflict"}; }
            if (!thread.pairedPid) { return {L"thread_bracket_unqualified"}; }
            if (thread.before->mixedLoggers || thread.before->logger != s.loggerId || thread.after->logger != s.loggerId)
            { return {L"logger_conflict"}; }
            return span.Assess(history, s.loggerId, thread, qpc, gap);
        }
    };

    struct SampleSchedule
    {
        uint32_t switches = 0, unsupported = 0;
        std::vector<SampleWindow> windows;
        std::vector<size_t> pending;
        struct Conflict { uint32_t record = 0; int64_t tick = 0; };
        std::vector<Conflict> conflicts;
        // Keys are restricted to the TIDs selected on the first pass.
        std::map<uint32_t, SampleResume> resumes;

        void Prepare(ScheduleHistory& history, uint32_t processors, const Sample* page, size_t used, bool migration = false)
        {
            history.PrepareProcessors(processors);
            pending.resize(history.cpus.size());
            conflicts.resize(history.cpus.size());
            windows.resize(used);
            std::vector<uint32_t> tids;
            tids.reserve(used);
            for (size_t i = 0; i < used; ++i)
            {
                if (page[i].tid && page[i].tid != UINT32_MAX) { tids.push_back(page[i].tid); }
            }
            history.WatchThreads(tids);
            if (migration)
            {
                for (const auto tid : tids) { resumes.try_emplace(tid); }
            }
        }

        static bool SameSample(const Sample& a, const Sample& b)
        {
            return a.record == b.record && a.ordinal == b.ordinal && a.timestamp == b.timestamp &&
                a.cpu == b.cpu && a.loggerId == b.loggerId && a.flags == b.flags && a.width == b.width &&
                a.tid == b.tid && a.ip == b.ip && a.count == b.count && a.reserved == b.reserved &&
                a.headerTid == b.headerTid && a.headerPid == b.headerPid && a.extendedItems == b.extendedItems &&
                a.stackItems == b.stackItems && a.task == b.task && a.level == b.level &&
                a.channel == b.channel && a.keyword == b.keyword;
        }

        void ObserveSample(const ScheduleHistory& history, const Sample& s, size_t index)
        {
            const auto resume = resumes.find(s.tid);
            if (resume != resumes.end() && !resume->second.conflict)
            {
                const auto& last = history.Find(s.tid)->last;
                if (last.kind == EdgeKind::Out || (last.kind == EdgeKind::In && last.at.cpu != s.cpu))
                { resume->second.conflict = s.record; }
            }
            if (s.cpu >= pending.size()) { return; }
            // Check the complete run even when the contradicting sample
            // precedes or follows the requested page.
            const auto& in = history.cpus[s.cpu].lastIn;
            auto& conflict = conflicts[s.cpu];
            if (!conflict.record && in.at.record && in.tid != s.tid && in.at.tick < s.timestamp)
            { conflict = {s.record, s.timestamp}; }
            if (index >= windows.size()) { return; }
            auto& w = windows[index];
            w.in = in;
            w.next = pending[s.cpu];
            pending[s.cpu] = index + 1;
        }

        void Observe(ScheduleHistory& history, const SwitchEvent& e)
        {
            const auto first = e.cpu < pending.size() ? pending[e.cpu] : 0;
            const auto leaving = resumes.find(e.fields.oldTid);
            const auto arriving = resumes.find(e.fields.newTid);
            const auto finished = leaving == resumes.end() ? SampleResume{} : leaving->second;
            IntervalWitnesses witnesses{};
            history.Observe(e, first || arriving != resumes.end() ? &witnesses : nullptr);
            if (leaving != resumes.end()) { leaving->second = {}; }
            if (arriving != resumes.end())
            {
                const auto& prior = witnesses.previousIncomingThread;
                if (prior.kind == EdgeKind::Out && prior.at.record != e.record)
                { arriving->second.departure = prior; }
                else { arriving->second = {}; }
            }
            if (e.cpu >= pending.size()) { return; }
            const auto conflict = conflicts[e.cpu];
            conflicts[e.cpu] = {};
            pending[e.cpu] = 0;
            for (size_t id = first; id; id = windows[id - 1].next)
            {
                windows[id - 1].span = {e, witnesses, true, witnesses.previousCpu.at.tick, e.timestamp};
                windows[id - 1].resume = finished;
                if (conflict.tick < e.timestamp) { windows[id - 1].conflictingRecord = conflict.record; }
            }
        }
    };
}
