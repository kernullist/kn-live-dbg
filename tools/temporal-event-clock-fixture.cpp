#include "../user/TemporalFactStore.h"
#include "../user/ObservationWindows.h"
#include "../user/ThreatIntelSubscriber.h"
#include <array>
#include <filesystem>
#include <iostream>
#include <objbase.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")

namespace
{
    struct EtlEvents
    {
        GUID Provider{};
        std::array<TiEventRecord, 3> Records;
        TiRingDeliveryEpoch* Ring = nullptr;
        uint64_t* Next = nullptr;
        uint64_t Generation = 1;
        unsigned Matches = 0;
    };

    void WINAPI OnEvent(EVENT_RECORD* row)
    {
        auto& event = *static_cast<EtlEvents*>(row->UserContext);
        const auto& h = row->EventHeader;
        if (!IsEqualGUID(h.ProviderId, event.Provider)) { return; }
        if (++event.Matches > event.Records.size()) { return; }
        auto& record = event.Records[event.Matches - 1];
        record.Timestamp = static_cast<uint64_t>(h.TimeStamp.QuadPart);
        record.ProcessId = h.ProcessId;
        record.ThreadId = h.ThreadId;
        record.EtwHeader = TiEtwHeader::Capture(*row, event.Generation);
        if (event.Ring) { event.Ring->Assign(record, *event.Next, true); }
        else { record.Sequence = event.Matches; } // Historical receipt without an issued ring identity.
    }

    bool ReadOwnedEvents(const wchar_t* path, const wchar_t* provider, EtlEvents& event, unsigned expected = 1)
    {
        if (FAILED(IIDFromString(provider, &event.Provider))) { return false; }
        std::wstring input(path);
        EVENT_TRACE_LOGFILEW log{};
        log.LogFileName = input.data();
        log.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD;
        log.Context = &event;
        log.EventRecordCallback = OnEvent;
        auto trace = OpenTraceW(&log);
        if (trace == INVALID_PROCESSTRACE_HANDLE) { return false; }
        const auto read = ProcessTrace(&trace, 1, nullptr, nullptr);
        const auto closed = CloseTrace(trace);
        return read == ERROR_SUCCESS && closed == ERROR_SUCCESS && event.Matches == expected;
    }

    struct TimedRead
    {
        KmonClockRead Clock;
        LONGLONG Before = 0, After = 0;
        bool Sample(LONGLONG& previous)
        {
            LARGE_INTEGER current{};
            const auto start = GetTickCount64();
            do
            {
                if (!QueryPerformanceCounter(&current) || GetTickCount64() - start >= 1000) { return false; }
            } while (current.QuadPart <= previous + 4);
            Before = current.QuadPart;
            Clock = ReadKmonClock();
            if (!QueryPerformanceCounter(&current)) { return false; }
            previous = After = current.QuadPart;
            return Clock.Frequency > 0;
        }
    };

    struct Queued
    {
        KmonReferenceClock Source;
        TimedRead Surface, Queue;
        uint64_t ReferenceAt = 0;
        uint32_t Pid = 0;
    };

    int SaveReferences(const wchar_t* directory, const std::array<Queued, 32>& work, LONGLONG previous)
    {
        const std::filesystem::path root(directory);
        if (!std::filesystem::create_directory(root / L"cases")) { return 1; }
        KmonHuntIndex index;
        for (size_t ordinal = work.size(); ordinal; --ordinal)
        {
            const auto& w = work[ordinal - 1];
            TimedRead verifier;
            if (!verifier.Sample(previous)) { return 1; }
            EvidenceBundle b;
            b.CollectionId = L"event_clock_fixture";
            b.Acquisition = L"synthetic_fixture";
            b.CaptureStartedMs = b.CaptureEndedMs = verifier.Clock.TickMs;
            KmonHuntReference r;
            r.Address = r.Root = 0x11000 + ordinal;
            r.Role = L"etw_stack_return"; // Same label throughout, including sources with no native header.
            r.Context.Identity.BootId = ObservationBootId();
            r.Context.Identity.ProcessId = w.Pid;
            r.Context.Identity.CreateTime = 100;
            r.Context.Ownership = CodeOwnership::UnownedExecutable;
            r.Context.Source = r.Role;
            r.Context.Timestamp = verifier.Clock.FileTime;
            r.Context.MonotonicMs = verifier.Clock.TickMs;
            r.ReferenceTimestamp = w.ReferenceAt;
            IssuedEvidenceArrival arrival;
            ObserveEvidenceArrival(index, r, b.Receipt, arrival);
            const auto issued = IssueEventClocks(b.Receipt, w.Source, w.ReferenceAt, w.Queue.Clock, verifier.Clock);
            if (issued.ReceiptJson.empty()) { return 1; }
            const auto path = (root / L"cases" / (std::to_wstring(ordinal) + L".kncase")).wstring();
            ObservationFilePublication original;
            size_t written = 0;
            EtwDeliveryPublication delivery;
            const auto times = (root / L"case-event-times").wstring();
            if (!SaveEvidenceBundle(path, b, nullptr, &original) ||
                std::wstring(SaveEvidenceEventTime(times, path, original.BytesSha256, b.Receipt, issued, 12288, written, &delivery)) != L"recorded" || !written ||
                (w.Source.RingEpoch.empty() ? std::wstring(delivery.Status) != L"no_issued_delivery" || delivery.Bytes :
                    std::wstring(delivery.Status) != L"recorded" || !delivery.Bytes))
                { return 1; }
            if (ordinal <= 3)
            {
                size_t auxiliaryBytes = 0;
                if (std::wstring(SaveEvidenceArrival((root / L"case-arrival-times").wstring(), path, original.BytesSha256,
                        b.Receipt, arrival, 12288, auxiliaryBytes)) != L"recorded" ||
                    std::wstring(SaveEvidencePublication((root / L"case-publication-times").wstring(), path, original, 12288, auxiliaryBytes)) != L"recorded")
                    { return 1; }
            }
            if (ordinal == 1)
            {
                if (delivery.Bytes)
                {
                    EtwDeliveryPublication partial;
                    size_t baseBytes = 0;
                    const auto limited = (root / L"limited-clock-budget").wstring();
                    if (std::wstring(SaveEvidenceEventTime(limited, path, original.BytesSha256, b.Receipt, issued,
                            written + 128, baseBytes, &partial)) != L"recorded" || !baseBytes || partial.Bytes ||
                        std::wstring(partial.Status) != L"receipt_budget_exhausted" ||
                        ReadEvidenceEventTime(limited, path, original.BytesSha256, b.Receipt).Status != L"bound" ||
                        std::filesystem::exists(EvidenceEtwDeliveryPath(limited, path))) { return 1; }
                    const auto collision = (root / L"delivery-collision").wstring();
                    if (!std::filesystem::create_directory(collision)) { return 1; }
                    const auto taken = EvidenceEtwDeliveryPath(collision, path);
                    if (!SaveObservationJson(taken, L"{}", nullptr) ||
                        std::wstring(SaveEvidenceEventTime(collision, path, original.BytesSha256, b.Receipt, issued,
                            12288, baseBytes, &partial)) != L"recorded" || !baseBytes || partial.Bytes ||
                        std::wstring(partial.Status) != L"receipt_write_failed" || std::filesystem::file_size(taken) != 2) { return 1; }
                }
                auto different = b.Receipt;
                ++different.Reference.Root;
                if (std::wstring(SaveEvidenceEventTime(times, path, original.BytesSha256, different, issued, 12288, written)) != L"no_matching_event_clocks" ||
                    written || std::wstring(SaveEvidenceEventTime(times, path, original.BytesSha256, b.Receipt, issued, 1, written)) != L"receipt_budget_exhausted" ||
                    written || std::wstring(SaveEvidenceEventTime(times, path, original.BytesSha256, b.Receipt, issued, 12288, written)) != L"receipt_write_failed" ||
                    written) { return 1; }
            }
            std::wcout << ordinal << L' ' << w.Queue.Before << L' ' << w.Queue.After << L' ' << verifier.Before << L' ' << verifier.After <<
                L' ' << w.Surface.Before << L' ' << w.Surface.After << L'\n';
        }
        return 0;
    }

}

int WriteEventClockFixtures(const wchar_t* directory, const wchar_t* first, const wchar_t* firstProvider,
    const wchar_t* second, const wchar_t* secondProvider)
{
    std::array<EtlEvents, 2> events;
    if (!ReadOwnedEvents(first, firstProvider, events[0]) || !ReadOwnedEvents(second, secondProvider, events[1])) { return 1; }
    std::array<Queued, 32> work;
    LONGLONG previous = 0;
    for (size_t i = 0; i < work.size(); ++i)
    {
        auto& w = work[i];
        w.Pid = GetCurrentProcessId();
        if (i < 2)
        {
            const auto& native = events[i].Records.front();
            w.Source = EtwReferenceClock(native);
            if (w.Source.Kind != KmonReferenceClockKind::EtwHeader) { return 1; }
            w.ReferenceAt = native.Timestamp;
            w.Pid = native.ProcessId;
        }
        else if (i % 3 == 0)
        {
            if (!w.Surface.Sample(previous)) { return 1; }
            w.Source.Kind = KmonReferenceClockKind::SurfaceStart;
            w.Source.Surface = w.Surface.Clock;
            w.ReferenceAt = w.Source.Surface.FileTime;
        }
        else if (i % 3 == 1)
        {
            auto incomplete = events.front().Records.front();
            incomplete.EtwHeader.reset();
            w.Source = EtwReferenceClock(incomplete);
            w.ReferenceAt = incomplete.Timestamp;
        }
        else { w.Source.Kind = KmonReferenceClockKind::Queue; }
        if (!w.Queue.Sample(previous)) { return 1; }
        if (w.Source.Kind == KmonReferenceClockKind::Queue) { w.ReferenceAt = w.Queue.Clock.FileTime; }
    }

    return SaveReferences(directory, work, previous);
}

int WriteEtwDeliveryFixtures(const wchar_t* directory, const wchar_t* path, const wchar_t* provider)
{
    TiRingDeliveryEpoch ring, independent, rolling;
    uint64_t next = 1, otherNext = 1, nearWrap = UINT64_MAX;
    EtlEvents first, replay, second, restart, wrap;
    const auto read = [&](EtlEvents& events, TiRingDeliveryEpoch& owner, uint64_t& sequence, uint64_t generation) {
        events.Ring = &owner;
        events.Next = &sequence;
        events.Generation = generation;
        return ReadOwnedEvents(path, provider, events, 3);
    };
    if (!read(first, ring, next, 1) || !read(replay, ring, next, 1) || !read(second, independent, otherNext, 1) ||
        !read(restart, ring, next, 2) || !read(wrap, rolling, nearWrap, 1)) { return 1; }
    auto legacy = first.Records.front(), supplied = legacy;
    legacy.EtwHeader->RingEpoch = {};
    supplied.EtwHeader.reset();
    const std::array<const TiEventRecord*, 16> selection{
        &first.Records[0], &first.Records[0], &first.Records[1], &first.Records[2], &replay.Records[0], &replay.Records[2],
        &second.Records[0], &second.Records[1], &restart.Records[0], &restart.Records[1],
        &wrap.Records[0], &wrap.Records[1], &wrap.Records[2], &legacy, &supplied, nullptr};
    std::array<Queued, 32> work;
    LONGLONG previous = 0;
    for (size_t i = 0; i < work.size(); ++i)
    {
        auto& w = work[i];
        if (!w.Queue.Sample(previous)) { return 1; }
        const auto* record = selection[i % selection.size()];
        if (record)
        {
            w.Source = EtwReferenceClock(*record);
            w.ReferenceAt = record->Timestamp;
            w.Pid = record->ProcessId;
        }
        else
        {
            w.Source.Kind = KmonReferenceClockKind::Queue;
            w.ReferenceAt = w.Queue.Clock.FileTime;
            w.Pid = GetCurrentProcessId();
        }
    }
    return SaveReferences(directory, work, previous);
}
