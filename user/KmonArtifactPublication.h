#pragma once

#include "KmonCaptureScheduling.h"
#include "ObservationPublicationClock.h"
#include "JournalPublicationTiming.h"
#include <optional>

// Only the live caller supplies these endpoints. One bundle may share its
// confirmation reads with other bundles, but owns just its own target page.
struct KmonArtifactReads
{
    using Tick = std::optional<uint64_t>;
    Tick First, Last;
    uint64_t Count = 0, Bytes = 0;
    bool Shutdown = false, Invalid = false;

    template<typename Read>
    bool Observe(size_t bytes, Read read)
    {
        const auto start = ObservationPublicationNowUs();
        if (!read()) { return false; }
        const auto end = ObservationPublicationNowUs();
        if (!First) { First = start; }
        if (end < start || (Last && start < *Last)) { Invalid = true; }
        Last = end;
        ++Count;
        Bytes += bytes;
        return true;
    }

    void Append(const KmonArtifactReads& later)
    {
        Invalid |= later.Invalid || (Last && later.First && *Last > *later.First);
        if (!First) { First = later.First; }
        if (later.Last) { Last = later.Last; }
        Count += later.Count;
        Bytes += later.Bytes;
        Shutdown |= later.Shutdown;
    }
};

struct KmonArtifactIo
{
    using Tick = KmonArtifactReads::Tick;
    KmonArtifactReads Reads;
    uint64_t ExpectedCount = 0, ExpectedBytes = 0, Sequence = 0;
    Tick Queued, Dispatched, ReferenceReady, SaveStart, Renamed, SaveEnd, SliceReady;
    Tick JournalStart, Accepted, JournalEnd, Returned;
    std::optional<JournalCommitSteps> Steps;
    bool Image = false, Gaps = false, ReferenceReused = false, PrimaryMember = false;
    bool Reused = false, Indexed = false, WriterShutdown = false;
    bool Published = false, Committed = false, Complete = false;
    std::wstring Hash;

    void Expect(bool valid, uint64_t size)
    {
        if (valid) { ++ExpectedCount; ExpectedBytes += size; }
        else { Gaps = true; }
    }

    bool Ordered() const noexcept
    {
        if (!Queued || !Dispatched || !Returned || Reads.Invalid ||
            Reads.First.has_value() != (Reads.Count != 0) || Reads.Last.has_value() != (Reads.Count != 0) ||
            (Reads.Count && (!Reads.Bytes || Reads.Count != ExpectedCount || Reads.Bytes != ExpectedBytes)) ||
            (!Reads.Count && Reads.Bytes)) { return false; }
        Tick previous;
        for (const auto& t : {Reads.First, Reads.Last, Queued, Dispatched, ReferenceReady, SaveStart, Renamed, SaveEnd,
            SliceReady, JournalStart, Accepted, JournalEnd, Returned})
        {
            if (!t) { continue; }
            if (previous && *previous > *t) { return false; }
            previous = t;
        }
        if (SaveStart.has_value() != SaveEnd.has_value() || Published != Renamed.has_value() ||
            (Published && !SaveStart) || (!Published && !Hash.empty())) { return false; }
        if (!Image)
        {
            return Complete == Published && !ReferenceReady && !ReferenceReused && !SliceReady && !JournalStart &&
                !JournalEnd && !PrimaryMember && !Accepted && !Sequence && !Reused && !Committed && !Indexed;
        }
        return JournalStart && JournalEnd && (!ReferenceReused || ReferenceReady) &&
            (!PrimaryMember || Published) && (!Reused || Committed) && (!Indexed || Committed) &&
            Committed == (Sequence != 0) && Accepted.has_value() == (Committed && !Reused) &&
            (!Complete || (PrimaryMember && Committed));
    }

    // A complete storage operation on a gapped input, a historical file or
    // a replayed segment does not measure a fresh end-to-end publication.
    bool Eligible() const noexcept
    {
        return Reads.Count && !Gaps && Complete && !Reused && Ordered();
    }
    bool Partial() const noexcept { return !Complete && (Published || Committed || ReferenceReady || SliceReady); }
    Tick Completion() const noexcept { return Eligible() ? (Image ? Accepted : Renamed) : Tick{}; }

    static std::wstring Number(uint64_t value) { return mcpjson::Quote(std::to_wstring(value)); }
    static std::wstring Time(Tick t) { return t ? Number(*t) : L"null"; }

    std::wstring Json(uint64_t collection, const std::wstring& id) const
    {
        const auto b = [](bool v) -> std::wstring { return v ? L"true" : L"false"; };
        const auto end = Completion();
        return L"{\"schema\":\"kn.artifact_io.v1\",\"clock_domain\":\"collector_steady_us\",\"collection_id\":" +
            Number(collection) + L",\"id\":" + mcpjson::Quote(id) + L",\"family\":" +
            mcpjson::Quote(Image ? L"image_reads" : L"evidence_bundle") +
            L",\"timed_reads\":" + Number(Reads.Count) + L",\"timed_bytes\":" + Number(Reads.Bytes) +
            L",\"retained_reads\":" + Number(ExpectedCount) + L",\"retained_bytes\":" + Number(ExpectedBytes) +
            L",\"input_gaps\":" + b(Gaps) + L",\"producer_shutdown\":" + b(Reads.Shutdown) +
            L",\"writer_shutdown\":" + b(WriterShutdown) + L",\"timeline_valid\":" + b(Ordered()) +
            L",\"first_read_start_us\":" + Time(Reads.First) + L",\"last_read_end_us\":" + Time(Reads.Last) +
            L",\"queued_us\":" + Time(Queued) + L",\"dispatched_us\":" + Time(Dispatched) +
            L",\"reference_ready_us\":" + Time(ReferenceReady) + L",\"reference_reused\":" + b(ReferenceReused) +
            L",\"primary_save_start_us\":" + Time(SaveStart) + L",\"primary_rename_us\":" + Time(Renamed) +
            L",\"primary_save_end_us\":" + Time(SaveEnd) + L",\"slice_ready_us\":" + Time(SliceReady) +
            L",\"file_sha256\":" + (Hash.empty() ? L"null" : mcpjson::Quote(Hash)) +
            L",\"file_published\":" + b(Published) + L",\"primary_in_transaction\":" + b(PrimaryMember) +
            L",\"journal_start_us\":" + Time(JournalStart) + L",\"segment_accepted_us\":" + Time(Accepted) +
            L",\"journal_return_us\":" + Time(JournalEnd) + L",\"journal_committed\":" + b(Committed) +
            L",\"journal_reused\":" + b(Reused) + L",\"journal_indexed\":" + b(Indexed) +
            L",\"segment_sequence\":" + (Sequence ? Number(Sequence) : L"null") +
            (Image && Committed && Indexed && !Reused ? JournalCommitSteps::Member(Steps, JournalStart, Accepted, JournalEnd) : L"") +
            L",\"writer_return_us\":" + Time(Returned) + L",\"outcome\":" +
            mcpjson::Quote(Complete ? L"complete" : Partial() ? L"partial" : L"failed") +
            L",\"last_read_to_publication_us\":" + (end ? Number(*end - *Reads.Last) : L"null") + L"}";
    }
};

struct KmonArtifactStats
{
    uint64_t Attempts = 0, Complete = 0, Partial = 0, Failed = 0, NoRead = 0, Invalid = 0, Gaps = 0;
    uint64_t Files = 0, Commits = 0, Reused = 0, Indexed = 0;
    KmonLatencyHistogram Window, ToQueue, Wait, ToRename, ToJournal, JournalTail;
    KmonLatencyHistogram FirstToPublication, LastToPublication, AfterPublication, IncompleteReturn;

    void Record(const KmonArtifactIo& io)
    {
        ++Attempts;
        if (io.Complete) { ++Complete; }
        else if (io.Partial()) { ++Partial; }
        else { ++Failed; }
        Files += io.Published; Commits += io.Committed; Reused += io.Reused; Indexed += io.Indexed;
        NoRead += !io.Reads.Count;
        Gaps += io.Gaps;
        if (!io.Ordered()) { ++Invalid; return; }
        if (!io.Reads.Count) { return; }
        if (!io.Complete) { IncompleteReturn.Add(*io.Returned - *io.Reads.Last); return; }
        const auto end = io.Completion();
        if (!end) { return; }
        Window.Add(*io.Reads.Last - *io.Reads.First);
        ToQueue.Add(*io.Queued - *io.Reads.Last);
        Wait.Add(*io.Dispatched - *io.Queued);
        ToRename.Add(*io.Renamed - *io.Dispatched);
        if (io.Image)
        {
            ToJournal.Add(*io.Accepted - *io.Renamed);
            JournalTail.Add(*io.JournalEnd - *io.Accepted);
        }
        FirstToPublication.Add(*end - *io.Reads.First);
        LastToPublication.Add(*end - *io.Reads.Last);
        AfterPublication.Add(*io.Returned - *end);
    }

    std::wstring Json() const
    {
        const auto n = KmonArtifactIo::Number;
        const auto h = KmonHistogramUs;
        return L"{\"attempts\":" + n(Attempts) + L",\"complete\":" + n(Complete) + L",\"partial\":" + n(Partial) +
            L",\"failed\":" + n(Failed) + L",\"no_read_origin\":" + n(NoRead) + L",\"invalid_timelines\":" + n(Invalid) +
            L",\"input_gaps\":" + n(Gaps) + L",\"files\":" + n(Files) + L",\"commits\":" + n(Commits) +
            L",\"reused\":" + n(Reused) + L",\"indexed\":" + n(Indexed) +
            L",\"read_window\":" + h(Window) + L",\"last_read_to_queue\":" + h(ToQueue) +
            L",\"queue_wait\":" + h(Wait) + L",\"dispatch_to_rename\":" + h(ToRename) +
            L",\"rename_to_acceptance\":" + h(ToJournal) + L",\"acceptance_to_journal_return\":" + h(JournalTail) +
            L",\"first_read_to_publication\":" + h(FirstToPublication) +
            L",\"last_read_to_publication\":" + h(LastToPublication) +
            L",\"publication_to_return\":" + h(AfterPublication) +
            L",\"last_read_to_incomplete_return\":" + h(IncompleteReturn) + L"}";
    }
};
