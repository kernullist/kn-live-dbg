#pragma once

#include "KmonDiagnosticDrain.h"
#include <optional>

enum class KmonPageWriteOutcome : size_t { Exception, Budget, Create, Write, Flush, Close, Published, Count };

// The capture event and its later publication receipt are two distinct
// insertions. Losing either one cannot undo the file or its close timestamp.
struct KmonPageReporting
{
    using Tick = std::optional<uint64_t>;
    Tick HashStart, HashEnd, EventStart, Ready, WaitStart, PushStart, PushEnd;
    uint64_t Waits = 0, WaitUs = 0;
    size_t WaitPeak = 0, Depth = 0;
    bool StopObserved = false;
    std::optional<bool> Accepted;
    KmonDiagnosticWait Consumer;

    bool Ordered(Tick origin, Tick returned) const noexcept
    {
        if (!origin || !returned || !HashStart || !HashEnd || !EventStart || !Ready || !PushStart || !PushEnd ||
            !Accepted.has_value() || Depth > KmonDiagnosticCapacity || *Accepted != (Depth < KmonDiagnosticCapacity) ||
            *origin > *HashStart || *HashStart > *HashEnd || *HashEnd > *EventStart ||
            *EventStart > *Ready || *Ready > *PushStart || *PushStart > *PushEnd || *PushEnd > *returned) { return false; }
        if (!Waits) { return !WaitStart && !WaitPeak && !WaitUs; }
        return WaitStart && WaitPeak >= KmonDiagnosticThrottle && WaitPeak <= KmonDiagnosticCapacity &&
            *Ready <= *WaitStart && *WaitStart <= *PushStart &&
            WaitUs <= *PushStart - *WaitStart;
    }

    std::wstring Json(Tick origin, Tick returned) const
    {
        const auto n = [](uint64_t value) { return mcpjson::Quote(std::to_wstring(value)); };
        const auto tick = [&](Tick t) { return t ? n(*t) : L"null"; };
        const auto b = [](bool v) { return v ? L"true" : L"false"; };
        return L"{\"schema\":\"kn.page_reporting.v1\",\"hash_start_us\":" + tick(HashStart) +
            L",\"hash_end_us\":" + tick(HashEnd) + L",\"event_start_us\":" + tick(EventStart) +
            L",\"event_ready_us\":" + tick(Ready) + L",\"first_wait_us\":" + tick(WaitStart) +
            L",\"consumer_wait\":" + (WaitStart ? Consumer.Json() : L"null") +
            L",\"pressure_waits\":" + n(Waits) + L",\"pressure_sleep_us\":" + n(WaitUs) +
            L",\"pressure_peak\":" + n(WaitPeak) + L",\"stop_observed\":" + b(StopObserved) +
            L",\"push_start_us\":" + tick(PushStart) + L",\"push_end_us\":" + tick(PushEnd) +
            L",\"capture_depth_before\":" + (Accepted.has_value() ? n(Depth) : L"null") +
            L",\"capture_accepted\":" + (Accepted.has_value() ? b(*Accepted) : L"null") +
            L",\"timeline_valid\":" + b(Ordered(origin, returned)) + L"}";
    }
};

struct KmonPageReportingStats
{
    uint64_t CaptureAccepted = 0, CaptureRejected = 0, CaptureUnknown = 0;
    uint64_t ReceiptAccepted = 0, ReceiptRejected = 0, ReceiptUnknown = 0;
    uint64_t Stopping = 0, Invalid = 0, Throttled = 0, Waits = 0, WaitUs = 0;
    uint64_t WaitStopped = 0, WaitInvalid = 0, Refilled = 0;
    KmonLatencyHistogram ToRelief, ResumeDelay;
    KmonLatencyHistogram BeforeHash, Hash, BeforeEvent, Build, BeforePush, Sleep, Push, AfterPush, Total;

    void Receipt(std::optional<bool> accepted)
    {
        if (!accepted.has_value()) { ++ReceiptUnknown; }
        else if (*accepted) { ++ReceiptAccepted; }
        else { ++ReceiptRejected; }
    }

    void Record(const KmonPageReporting& r, KmonPageReporting::Tick origin, KmonPageReporting::Tick returned,
        bool published)
    {
        if (!r.Accepted.has_value()) { ++CaptureUnknown; }
        else if (*r.Accepted) { ++CaptureAccepted; }
        else { ++CaptureRejected; }
        Stopping += r.StopObserved;
        if (!r.Ordered(origin, returned)) { ++Invalid; return; }
        Throttled += r.Waits != 0;
        Waits += r.Waits;
        WaitUs += r.WaitUs;
        if (r.Waits)
        {
            const auto& c = r.Consumer;
            if (!c.Valid(*r.WaitStart, *r.PushStart, r.WaitUs, r.WaitPeak, r.StopObserved)) { ++WaitInvalid; }
            else if (r.StopObserved) { ++WaitStopped; }
            else
            {
                Refilled += c.End.Crossings - c.InitialCrossings > 1;
                ToRelief.Add(c.End.ReliefUs - *r.WaitStart);
                ResumeDelay.Add(*c.Resumed - c.End.ReliefUs);
            }
        }
        if (!published) { return; }
        BeforeHash.Add(*r.HashStart - *origin);
        Hash.Add(*r.HashEnd - *r.HashStart);
        BeforeEvent.Add(*r.EventStart - *r.HashEnd);
        Build.Add(*r.Ready - *r.EventStart);
        BeforePush.Add(*r.PushStart - *r.Ready);
        Sleep.Add(r.WaitUs);
        Push.Add(*r.PushEnd - *r.PushStart);
        AfterPush.Add(*returned - *r.PushEnd);
        Total.Add(*returned - *origin);
    }

    std::wstring Json() const
    {
        const auto n = [](uint64_t value) { return mcpjson::Quote(std::to_wstring(value)); };
        const auto h = KmonHistogramUs;
        return L"{\"capture_accepted\":" + n(CaptureAccepted) + L",\"capture_rejected\":" + n(CaptureRejected) +
            L",\"capture_unknown\":" + n(CaptureUnknown) + L",\"receipt_accepted\":" + n(ReceiptAccepted) +
            L",\"receipt_rejected\":" + n(ReceiptRejected) + L",\"receipt_unknown\":" + n(ReceiptUnknown) +
            L",\"stop_observed\":" + n(Stopping) + L",\"invalid_timelines\":" + n(Invalid) +
            L",\"wait_stopped\":" + n(WaitStopped) + L",\"wait_invalid\":" + n(WaitInvalid) +
            L",\"wait_refilled\":" + n(Refilled) + L",\"wait_to_relief\":" + h(ToRelief) +
            L",\"relief_to_resume\":" + h(ResumeDelay) +
            L",\"throttled_pages\":" + n(Throttled) + L",\"pressure_waits\":" + n(Waits) +
            L",\"pressure_sleep_us\":" + n(WaitUs) + L",\"close_to_hash\":" + h(BeforeHash) +
            L",\"hash_call\":" + h(Hash) + L",\"hash_to_event\":" + h(BeforeEvent) +
            L",\"event_build\":" + h(Build) + L",\"ready_to_push\":" + h(BeforePush) +
            L",\"pressure_sleep\":" + h(Sleep) + L",\"capture_push\":" + h(Push) +
            L",\"push_to_return\":" + h(AfterPush) + L",\"close_to_return\":" + h(Total) + L"}";
    }
};

struct KmonPageIo
{
    KmonPageReporting Reporting;
    using Tick = std::optional<uint64_t>;
    Tick ReadStart, ReadEnd, Queued, Dispatched, WriteStart, WriteEnd, FlushStart, FlushEnd, Closed, Returned;
    const wchar_t* Source = nullptr;
    bool CaptureShutdown = false, WriteOk = false, FlushOk = false, CloseOk = false;
    KmonPageWriteOutcome Outcome = KmonPageWriteOutcome::Exception;

    // A fallback that supplies the admitted bytes replaces the failed
    // call. Auxiliary identity/translation reads are outside this interval.
    template<typename Read>
    bool Observe(const wchar_t* source, Read read)
    {
        const auto start = ObservationPublicationNowUs();
        const bool ok = read();
        const auto end = ObservationPublicationNowUs();
        if (ok) { Source = source; ReadStart = start; ReadEnd = end; }
        return ok;
    }

    // The writer owns the open handle. Close exactly once, including on
    // short write or flush failure. Preserve the earliest failed step.
    template<typename Write, typename Flush, typename Close>
    bool Store(Write write, Flush flush, Close close) noexcept
    {
        WriteStart = ObservationPublicationNowUs();
        WriteOk = write();
        WriteEnd = ObservationPublicationNowUs();
        if (WriteOk)
        {
            FlushStart = ObservationPublicationNowUs();
            FlushOk = flush();
            FlushEnd = ObservationPublicationNowUs();
        }
        CloseOk = close();
        Closed = ObservationPublicationNowUs();
        Outcome = !WriteOk ? KmonPageWriteOutcome::Write : !FlushOk ? KmonPageWriteOutcome::Flush :
            !CloseOk ? KmonPageWriteOutcome::Close : KmonPageWriteOutcome::Published;
        return Outcome == KmonPageWriteOutcome::Published;
    }

    static const wchar_t* Name(KmonPageWriteOutcome value)
    {
        static const wchar_t* names[] = {L"exception", L"budget_exhausted", L"create_failed", L"write_failed",
            L"flush_failed", L"close_failed", L"published"};
        return names[static_cast<size_t>(value)];
    }

    bool Ordered() const noexcept
    {
        if (!Queued || !Dispatched || !Returned || *Queued > *Dispatched || *Dispatched > *Returned) { return false; }
        if (Source)
        {
            if (!ReadStart || !ReadEnd || *ReadStart > *ReadEnd || *ReadEnd > *Queued) { return false; }
        }
        else if (ReadStart || ReadEnd) { return false; }
        if (Outcome == KmonPageWriteOutcome::Exception || Outcome == KmonPageWriteOutcome::Budget ||
            Outcome == KmonPageWriteOutcome::Create)
        { return !WriteStart && !WriteEnd && !FlushStart && !FlushEnd && !Closed && !WriteOk && !FlushOk && !CloseOk; }
        if (!WriteStart || !WriteEnd || !Closed || *WriteStart < *Dispatched || *WriteEnd < *WriteStart ||
            *Closed < *WriteEnd || *Closed > *Returned) { return false; }
        if (!WriteOk) { return Outcome == KmonPageWriteOutcome::Write && !FlushStart && !FlushEnd && !FlushOk; }
        if (!FlushStart || !FlushEnd || *FlushStart < *WriteEnd || *FlushEnd < *FlushStart || *FlushEnd > *Closed) { return false; }
        return Outcome == (!FlushOk ? KmonPageWriteOutcome::Flush :
            !CloseOk ? KmonPageWriteOutcome::Close : KmonPageWriteOutcome::Published);
    }

    bool Eligible(bool complete) const noexcept
    {
        return Source && complete && Outcome == KmonPageWriteOutcome::Published && Ordered();
    }

    std::wstring Json(uint64_t collection, const std::wstring& id, size_t size, const std::wstring& hash,
        bool writerShutdown, bool complete) const
    {
        const auto n = [](uint64_t v) { return mcpjson::Quote(std::to_wstring(v)); };
        const auto tick = [&](const Tick& t) { return t ? n(*t) : L"null"; };
        const auto b = [](bool v) { return v ? L"true" : L"false"; };
        return L"{\"schema\":\"kn.page_io.v1\",\"clock_domain\":\"collector_steady_us\",\"collection_id\":" +
            n(collection) + L",\"id\":" + mcpjson::Quote(id) + L",\"bytes\":" + n(size) +
            L",\"content_sha256\":" + (hash.empty() ? L"null" : mcpjson::Quote(hash)) +
            L",\"read_source\":" + (Source ? mcpjson::Quote(Source) : L"null") +
            L",\"capture_shutdown\":" + b(CaptureShutdown) + L",\"writer_shutdown\":" + b(writerShutdown) +
            L",\"outcome\":" + mcpjson::Quote(Name(Outcome)) + L",\"write_ok\":" + b(WriteOk) +
            L",\"flush_ok\":" + b(FlushOk) + L",\"close_ok\":" + b(CloseOk) +
            L",\"read_start_us\":" + tick(ReadStart) + L",\"read_end_us\":" + tick(ReadEnd) +
            L",\"queued_us\":" + tick(Queued) + L",\"dispatched_us\":" + tick(Dispatched) +
            L",\"write_start_us\":" + tick(WriteStart) + L",\"write_end_us\":" + tick(WriteEnd) +
            L",\"flush_start_us\":" + tick(FlushStart) + L",\"flush_end_us\":" + tick(FlushEnd) +
            L",\"close_end_us\":" + tick(Closed) + L",\"writer_return_us\":" + tick(Returned) +
            L",\"read_end_to_close_us\":" + (Eligible(complete) ? n(*Closed - *ReadEnd) : L"null") +
            L",\"reporting\":" + Reporting.Json(Closed ? Closed : Dispatched, Returned) + L"}";
    }
};

// The page writer is serial. Keep a bounded history of completed flush
// intervals, including those of retained pages and failed publications.
// The queue timestamp precedes insertion, so history can be insufficient
// even when the queue itself has not lost a page.
struct KmonPageDelayPeak
{
    enum class Coverage { Complete, Evicted, Invalid };
    uint64_t Attempt = 0, Start = 0, Queued = 0, Dispatch = 0, Closed = 0, Flush = 0;
    uint64_t EarlierCount = 0, EarlierUs = 0;
    Coverage History = Coverage::Complete;

    std::wstring Json() const
    {
        if (!Attempt) { return L"null"; }
        const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
        const auto known = [&](uint64_t x) { return History == Coverage::Complete ? n(x) : L"null"; };
        const auto why = History == Coverage::Complete ? L"complete" :
            History == Coverage::Evicted ? L"evicted" : L"invalid";
        return L"{\"page_attempt\":" + n(Attempt) + L",\"read_start_us\":" + n(Start) +
            L",\"queued_us\":" + n(Queued) + L",\"dispatched_us\":" + n(Dispatch) +
            L",\"close_end_us\":" + n(Closed) + L",\"read_to_close_us\":" + n(Closed - Start) +
            L",\"queue_wait_us\":" + n(Dispatch - Queued) + L",\"own_flush_us\":" + n(Flush) +
            L",\"flush_history\":" + mcpjson::Quote(why) + L",\"earlier_flushes\":" + known(EarlierCount) +
            L",\"earlier_flush_us\":" + known(EarlierUs) + L"}";
    }
};

class KmonPageFlushHistory
{
public:
    void Record(const KmonPageIo& io, bool complete, KmonPageDelayPeak& peak) noexcept
    {
        ++Attempts;
        if (!io.Ordered()) { Invalid = true; return; }
        if (*io.Dispatched < LastReturn) { Invalid = true; }
        LastReturn = *io.Returned;
        if (io.Source && complete && io.Outcome == KmonPageWriteOutcome::Published &&
            (!peak.Attempt || *io.Closed - *io.ReadStart > peak.Closed - peak.Start))
        {
            peak = {Attempts, *io.ReadStart, *io.Queued, *io.Dispatched, *io.Closed, *io.FlushEnd - *io.FlushStart};
            if (Invalid) { peak.History = KmonPageDelayPeak::Coverage::Invalid; }
            else if (peak.Queued < EvictedEnd) { peak.History = KmonPageDelayPeak::Coverage::Evicted; }
            else
            {
                // LastReturn ordering proves each previous end precedes
                // dispatch. Clip only the first overlapping start.
                for (size_t i = 0; i < Used; ++i)
                {
                    const auto& prior = Recent[(Next + Capacity - 1 - i) % Capacity];
                    if (prior.End <= peak.Queued) { break; }
                    ++peak.EarlierCount;
                    peak.EarlierUs += prior.End - (std::max)(prior.Start, peak.Queued);
                }
            }
        }
        if (!Invalid && io.FlushStart && *io.FlushStart < *io.FlushEnd)
        {
            if (Used == Capacity) { EvictedEnd = Recent[Next].End; }
            else { ++Used; }
            Recent[Next] = {*io.FlushStart, *io.FlushEnd};
            Next = (Next + 1) % Capacity;
        }
    }

private:
    struct Interval { uint64_t Start, End; };
    static constexpr size_t Capacity = 512;
    std::array<Interval, Capacity> Recent{};
    size_t Next = 0, Used = 0;
    uint64_t Attempts = 0, LastReturn = 0, EvictedEnd = 0;
    bool Invalid = false;
};

struct KmonPageIoStats
{
    using Outcome = KmonPageWriteOutcome;
    KmonPageReportingStats Reporting;
    std::array<uint64_t, static_cast<size_t>(Outcome::Count)> Outcomes{};
    uint64_t Attempts = 0, NoRead = 0, Invalid = 0, CaptureShutdown = 0, WriterShutdown = 0;
    // The shared log2 accumulator stores the integer passed to Add without
    // scaling. All of these histograms have microsecond units.
    KmonLatencyHistogram Read, ToQueue, QueueWait, BeforeWrite, Write, ToFlush, Flush, AfterFlush;
    KmonLatencyHistogram StartToClose, EndToClose, FailedReturn;

    void Record(const KmonPageIo& io, bool writerShutdown, bool complete)
    {
        ++Attempts;
        ++Outcomes[static_cast<size_t>(io.Outcome)];
        NoRead += !io.Source;
        CaptureShutdown += io.CaptureShutdown;
        WriterShutdown += writerShutdown;
        Reporting.Record(io.Reporting, io.Closed ? io.Closed : io.Dispatched, io.Returned,
            complete && io.Outcome == Outcome::Published && io.Ordered());
        if (!io.Ordered() || complete != (io.Outcome == Outcome::Published)) { ++Invalid; return; }
        if (!io.Source) { return; }
        if (!complete) { FailedReturn.Add(*io.Returned - *io.ReadEnd); return; }
        Read.Add(*io.ReadEnd - *io.ReadStart);
        ToQueue.Add(*io.Queued - *io.ReadEnd);
        QueueWait.Add(*io.Dispatched - *io.Queued);
        BeforeWrite.Add(*io.WriteStart - *io.Dispatched);
        Write.Add(*io.WriteEnd - *io.WriteStart);
        ToFlush.Add(*io.FlushStart - *io.WriteEnd);
        Flush.Add(*io.FlushEnd - *io.FlushStart);
        AfterFlush.Add(*io.Closed - *io.FlushEnd);
        StartToClose.Add(*io.Closed - *io.ReadStart);
        EndToClose.Add(*io.Closed - *io.ReadEnd);
    }

    std::wstring Json() const
    {
        const auto n = [](uint64_t v) { return mcpjson::Quote(std::to_wstring(v)); };
        const auto h = KmonHistogramUs;
        std::wstring outcomes;
        for (size_t i = 0; i < Outcomes.size(); ++i)
        {
            if (i) { outcomes += L","; }
            outcomes += mcpjson::Quote(KmonPageIo::Name(static_cast<Outcome>(i))) + L":" + n(Outcomes[i]);
        }
        return L"{\"attempts\":" + n(Attempts) + L",\"no_read_origin\":" + n(NoRead) +
            L",\"invalid_timelines\":" + n(Invalid) + L",\"capture_shutdown\":" + n(CaptureShutdown) +
            L",\"writer_shutdown\":" + n(WriterShutdown) + L",\"outcomes\":{" + outcomes +
            L"},\"read_call\":" + h(Read) + L",\"read_end_to_queue\":" + h(ToQueue) +
            L",\"queue_wait\":" + h(QueueWait) + L",\"dispatch_to_write\":" + h(BeforeWrite) +
            L",\"write_call\":" + h(Write) + L",\"write_end_to_flush\":" + h(ToFlush) +
            L",\"flush_call\":" + h(Flush) + L",\"flush_end_to_close\":" + h(AfterFlush) +
            L",\"read_start_to_close\":" + h(StartToClose) + L",\"read_end_to_close\":" + h(EndToClose) +
            L",\"read_end_to_failed_return\":" + h(FailedReturn) + L",\"reporting\":" + Reporting.Json() + L"}";
    }
};
