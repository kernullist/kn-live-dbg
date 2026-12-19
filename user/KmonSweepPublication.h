#pragma once

#include "KmonCaptureScheduling.h"
#include "ObservationPublicationClock.h"
#include "JournalPublicationTiming.h"
#include <optional>

// The writer owns a single terminal manifest between the source job and
// the next journal operation. An incomplete sweep is taken only at close.
struct KmonSweepIo
{
    using Tick = std::optional<uint64_t>;
    uint64_t Trigger = 0, OtherId = 0, OtherOffset = 0, Sequence = 0;
    Tick Ready, OtherStart, OtherEnd, Started, ClaimStart, ClaimEnd, SaveStart, Renamed, SaveEnd;
    Tick JournalStart, Accepted, JournalEnd, Finished;
    std::optional<JournalCommitSteps> Steps;
    bool Page = false, ReadyShutdown = false, Shutdown = false, AtClose = false;
    bool ClaimWritten = false, Written = false, Committed = false, Indexed = false, Reused = false;

    bool Ordered() const noexcept
    {
        if (!Ready || !Started || !Finished || (AtClose && (!Shutdown || Trigger)) ||
            OtherStart.has_value() != (OtherId != 0) || OtherEnd.has_value() != (OtherId != 0) ||
            (OtherId && (!Trigger || AtClose || ReadyShutdown)) || (Page && !OtherId) || (!Page && OtherOffset) ||
            ClaimStart.has_value() != ClaimEnd.has_value() || SaveStart.has_value() != SaveEnd.has_value() ||
            JournalStart.has_value() != JournalEnd.has_value() || Written != Renamed.has_value() ||
            (Written && !SaveStart) || (ClaimWritten && (!ClaimEnd || !Written)) || (JournalStart && !Written) ||
            Committed != (Sequence != 0) || (Committed && !JournalEnd) || (Indexed && !Committed) ||
            (Reused && !Committed) || Accepted.has_value() != (Committed && !Reused)) { return false; }
        Tick last;
        for (const auto& t : {Ready, OtherStart, OtherEnd, Started, ClaimStart, ClaimEnd, SaveStart, Renamed,
            SaveEnd, JournalStart, Accepted, JournalEnd, Finished})
        {
            if (!t) { continue; }
            if (last && *t < *last) { return false; }
            last = t;
        }
        return true;
    }

    std::wstring Json(const std::wstring& collection, const std::wstring& sweep) const
    {
        const auto n = [](uint64_t value) { return mcpjson::Quote(std::to_wstring(value)); };
        const auto t = [&](Tick v) { return v ? n(*v) : L"null"; };
        const auto b = [](bool v) { return v ? L"true" : L"false"; };
        const auto other = std::to_wstring(OtherId) + (Page ? L":" + std::to_wstring(OtherOffset) : L"");
        return L"{\"schema\":\"kn.sweep_io.v1\",\"clock_domain\":\"collector_steady_us\",\"collection_id\":" +
            mcpjson::Quote(collection) + L",\"sweep_id\":" + mcpjson::Quote(sweep) +
            L",\"trigger_read_set_id\":" + (Trigger ? n(Trigger) : L"null") +
            L",\"ready_us\":" + t(Ready) + L",\"ready_shutdown\":" + b(ReadyShutdown) +
            L",\"interleaved_family\":" + (OtherId ? mcpjson::Quote(Page ? L"captured_page" : L"evidence_bundle") : L"null") +
            L",\"interleaved_id\":" + (OtherId ? mcpjson::Quote(other) : L"null") +
            L",\"interleaved_start_us\":" + t(OtherStart) + L",\"interleaved_end_us\":" + t(OtherEnd) +
            L",\"manifest_start_us\":" + t(Started) + L",\"writer_shutdown\":" + b(Shutdown) +
            L",\"at_collection_close\":" + b(AtClose) +
            L",\"claim_start_us\":" + t(ClaimStart) + L",\"claim_end_us\":" + t(ClaimEnd) +
            L",\"claim_written\":" + b(ClaimWritten) + L",\"save_start_us\":" + t(SaveStart) +
            L",\"manifest_rename_us\":" + t(Renamed) + L",\"save_end_us\":" + t(SaveEnd) +
            L",\"journal_start_us\":" + t(JournalStart) + L",\"segment_accepted_us\":" + t(Accepted) +
            L",\"journal_return_us\":" + t(JournalEnd) + L",\"manifest_end_us\":" + t(Finished) +
            L",\"file_published\":" + b(Written) + L",\"journal_committed\":" + b(Committed) +
            L",\"journal_indexed\":" + b(Indexed) + L",\"journal_reused\":" + b(Reused) +
            L",\"segment_sequence\":" + (Sequence ? n(Sequence) : L"null") +
            (Committed && Indexed && !Reused ? JournalCommitSteps::Member(Steps, JournalStart, Accepted, JournalEnd) : L"") +
            L",\"timeline_valid\":" + b(Ordered()) + L"}";
    }
};

struct KmonSweepIoStats
{
    uint64_t Attempts = 0, Evidence = 0, Pages = 0, Claims = 0, Files = 0, Commits = 0, Indexed = 0;
    uint64_t Reused = 0, Invalid = 0;
    KmonLatencyHistogram Delay, Claim, Save, Acceptance, IndexTail, Service, Incomplete;

    void Record(const KmonSweepIo& io)
    {
        ++Attempts;
        if (io.OtherId) { if (io.Page) { ++Pages; } else { ++Evidence; } }
        Claims += io.ClaimWritten; Files += io.Written; Commits += io.Committed;
        Indexed += io.Indexed; Reused += io.Reused;
        if (!io.Ordered()) { ++Invalid; return; }
        if (!io.Committed) { Incomplete.Add(*io.Finished - *io.Started); return; }
        if (io.Reused || !io.ClaimWritten) { return; }
        Delay.Add(*io.Started - *io.Ready);
        Claim.Add(*io.ClaimEnd - *io.ClaimStart);
        Save.Add(*io.SaveEnd - *io.SaveStart);
        Acceptance.Add(*io.Accepted - *io.JournalStart);
        IndexTail.Add(*io.JournalEnd - *io.Accepted);
        Service.Add(*io.Finished - *io.Started);
    }

    std::wstring Json() const
    {
        const auto n = [](uint64_t v) { return mcpjson::Quote(std::to_wstring(v)); };
        const auto h = KmonHistogramUs;
        return L"{\"attempts\":" + n(Attempts) + L",\"interleaved_bundles\":" + n(Evidence) +
            L",\"interleaved_pages\":" + n(Pages) + L",\"claims\":" + n(Claims) + L",\"files\":" + n(Files) +
            L",\"commits\":" + n(Commits) + L",\"indexed\":" + n(Indexed) + L",\"reused\":" + n(Reused) +
            L",\"invalid_timelines\":" + n(Invalid) + L",\"ready_to_start\":" + h(Delay) +
            L",\"claim_call\":" + h(Claim) + L",\"save_call\":" + h(Save) +
            L",\"journal_to_acceptance\":" + h(Acceptance) + L",\"acceptance_to_return\":" + h(IndexTail) +
            L",\"manifest_service\":" + h(Service) + L",\"uncommitted_service\":" + h(Incomplete) + L"}";
    }
};
