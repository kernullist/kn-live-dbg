#pragma once

#include "KmonCaptureScheduling.h"
#include <chrono>
#include <optional>

// One local clock throughout. Values never cross into the millisecond
// acquisition windows, provider timestamps or another monitor session.
inline uint64_t KmonPageNowUs() noexcept
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}

enum class KmonPageWriteOutcome : size_t { Exception, Budget, Create, Write, Flush, Close, Published, Count };

struct KmonPageIo
{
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
        const auto start = KmonPageNowUs();
        const bool ok = read();
        const auto end = KmonPageNowUs();
        if (ok) { Source = source; ReadStart = start; ReadEnd = end; }
        return ok;
    }

    // The writer owns the open handle. Close exactly once, including on
    // short write or flush failure. Preserve the earliest failed step.
    template<typename Write, typename Flush, typename Close>
    bool Store(Write write, Flush flush, Close close) noexcept
    {
        WriteStart = KmonPageNowUs();
        WriteOk = write();
        WriteEnd = KmonPageNowUs();
        if (WriteOk)
        {
            FlushStart = KmonPageNowUs();
            FlushOk = flush();
            FlushEnd = KmonPageNowUs();
        }
        CloseOk = close();
        Closed = KmonPageNowUs();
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
            L",\"read_end_to_close_us\":" + (Eligible(complete) ? n(*Closed - *ReadEnd) : L"null") + L"}";
    }
};

struct KmonPageIoStats
{
    using Outcome = KmonPageWriteOutcome;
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
        const auto h = [&](const KmonLatencyHistogram& values)
        {
            return L"{\"samples\":" + n(values.Samples) + L",\"p50_upper_us\":" + n(values.UpperPercentile(50)) +
                L",\"p95_upper_us\":" + n(values.UpperPercentile(95)) + L",\"p99_upper_us\":" + n(values.UpperPercentile(99)) +
                L",\"max_us\":" + n(values.MaximumMs) + L"}";
        };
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
            L",\"read_end_to_failed_return\":" + h(FailedReturn) + L"}";
    }
};
