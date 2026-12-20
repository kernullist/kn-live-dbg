#pragma once
#include "KmonAnalysisScheduling.h"
#include <optional>

// Owned by the analysis consumer like KmonAnalysisScheduling. Each top-level
// poll has its own sample. Scanner boundaries and shutdown drains have none.
// A status snapshot issued inside the poll sees only earlier resolved polls.
struct KmonAnalysisWork
{
    using Stage = KmonAnalysisStage;
    struct Poll
    {
        uint64_t Entry;
        bool Idle;
        Stage First = Stage::None;
        uint64_t Dispatch = 0;
        std::optional<uint64_t> Drain, Record;

        Poll(uint64_t entry, bool idle) noexcept : Entry(entry), Idle(idle) {}

        void Handler(Stage stage, uint64_t at) noexcept
        {
            if (First == Stage::None) { First = stage; Dispatch = at; }
            if (stage == Stage::Events) { Drain = at; }
        }

        bool Valid() const noexcept
        {
            if (First == Stage::None) { return !Drain && !Record; }
            return static_cast<size_t>(First) < KmonAnalysisStages && Entry <= Dispatch &&
                (First != Stage::Events || (Drain && *Drain == Dispatch)) &&
                (!Drain || Dispatch <= *Drain) && (!Record || (Drain && *Drain <= *Record));
        }
    };

    struct Peak
    {
        uint64_t Ordinal = 0;
        Poll Sample{0, false};
        uint64_t Delay = 0;
        void Observe(uint64_t ordinal, const Poll& p, uint64_t end) noexcept
        {
            // Retain the first maximum, including a measured zero.
            if (!Ordinal || end - p.Entry > Delay)
            {
                Ordinal = ordinal;
                Sample = p;
                Delay = end - p.Entry;
            }
        }
    };
    struct Group
    {
        uint64_t NoDispatch = 0, NoDrain = 0, NoRecord = 0, Recorded = 0;
        uint64_t Stopped = 0, Faulted = 0, Invalid = 0;
        Peak Dispatch, Drain, Record;
    };
    Group Ordinary, Idle;
    uint64_t Count = 0;

    enum class Outcome { Returned, Stopped, Faulted };

    void Finish(const Poll& poll, Outcome outcome) noexcept
    {
        auto& g = poll.Idle ? Idle : Ordinary;
        ++Count;
        if (outcome == Outcome::Faulted) { ++g.Faulted; return; }
        if (outcome == Outcome::Stopped) { ++g.Stopped; return; }
        if (!poll.Valid()) { ++g.Invalid; return; }
        if (poll.First == Stage::None) { ++g.NoDispatch; return; }
        g.Dispatch.Observe(Count, poll, poll.Dispatch);
        if (!poll.Drain) { ++g.NoDrain; return; }
        g.Drain.Observe(Count, poll, *poll.Drain);
        if (!poll.Record) { ++g.NoRecord; return; }
        ++g.Recorded;
        g.Record.Observe(Count, poll, *poll.Record);
    }

    std::wstring Json() const
    {
        const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
        const auto tick = [&](const std::optional<uint64_t>& x) { return x ? n(*x) : L"null"; };
        const auto peak = [&](const Peak& v) -> std::wstring
        {
            if (!v.Ordinal) { return L"null"; }
            const auto& p = v.Sample;
            return L"{\"poll_ordinal\":" + n(v.Ordinal) + L",\"poll_entry_us\":" + n(p.Entry) +
                L",\"first_stage\":" + mcpjson::Quote(KmonAnalysisStageName(static_cast<size_t>(p.First))) +
                L",\"first_dispatch_us\":" + n(p.Dispatch) + L",\"first_drain_us\":" + tick(p.Drain) +
                L",\"first_record_us\":" + tick(p.Record) + L",\"elapsed_us\":" + n(v.Delay) + L"}";
        };
        const auto group = [&](const Group& g)
        {
            return L"{\"no_dispatch\":" + n(g.NoDispatch) + L",\"dispatch_without_drain\":" + n(g.NoDrain) +
                L",\"drain_without_record\":" + n(g.NoRecord) + L",\"polls_with_record\":" + n(g.Recorded) +
                L",\"stopped_polls\":" + n(g.Stopped) + L",\"faulted_polls\":" + n(g.Faulted) +
                L",\"work_timing_errors\":" + n(g.Invalid) + L",\"slowest_dispatch\":" + peak(g.Dispatch) +
                L",\"slowest_drain\":" + peak(g.Drain) + L",\"slowest_record\":" + peak(g.Record) + L"}";
        };
        return L"{\"schema\":\"kn.analysis_work.v1\",\"clock_domain\":\"collector_steady_us\",\"resolved_polls\":" +
            n(Count) + L",\"ordinary\":" + group(Ordinary) + L",\"idle\":" + group(Idle) + L"}";
    }
};
