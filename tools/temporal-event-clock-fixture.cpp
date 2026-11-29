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
    struct EtlEvent
    {
        GUID Provider{};
        TiEventRecord Record;
        unsigned Matches = 0;
    };

    void WINAPI OnEvent(EVENT_RECORD* row)
    {
        auto& event = *static_cast<EtlEvent*>(row->UserContext);
        const auto& h = row->EventHeader;
        if (!IsEqualGUID(h.ProviderId, event.Provider)) { return; }
        ++event.Matches;
        event.Record.Timestamp = static_cast<uint64_t>(h.TimeStamp.QuadPart);
        event.Record.ProcessId = h.ProcessId;
        event.Record.ThreadId = h.ThreadId;
        // Generation and sequence are consumer bookkeeping, not ETL header fields.
        event.Record.Sequence = event.Matches;
        event.Record.EtwHeader = TiEtwHeader{h.ProviderId, 1, h.EventDescriptor.Id, h.Flags,
            static_cast<uint16_t>(GetEventProcessorIndex(row)), row->BufferContext.LoggerId, h.EventDescriptor.Version};
    }

    bool ReadOwnedEvent(const wchar_t* path, const wchar_t* provider, EtlEvent& event)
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
        return read == ERROR_SUCCESS && closed == ERROR_SUCCESS && event.Matches == 1 && event.Record.Timestamp > 0;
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
}

int WriteEventClockFixtures(const wchar_t* directory, const wchar_t* first, const wchar_t* firstProvider,
    const wchar_t* second, const wchar_t* secondProvider)
{
    std::array<EtlEvent, 2> events;
    if (!ReadOwnedEvent(first, firstProvider, events[0]) || !ReadOwnedEvent(second, secondProvider, events[1])) { return 1; }
    const std::filesystem::path root(directory);
    if (!std::filesystem::create_directory(root / L"cases")) { return 1; }
    std::array<Queued, 32> work;
    LONGLONG previous = 0;
    for (size_t i = 0; i < work.size(); ++i)
    {
        auto& w = work[i];
        w.Pid = GetCurrentProcessId();
        if (i < 2)
        {
            const auto& native = events[i].Record;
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
            auto incomplete = events.front().Record;
            incomplete.EtwHeader.reset();
            w.Source = EtwReferenceClock(incomplete);
            w.ReferenceAt = incomplete.Timestamp;
        }
        else { w.Source.Kind = KmonReferenceClockKind::Queue; }
        if (!w.Queue.Sample(previous)) { return 1; }
        if (w.Source.Kind == KmonReferenceClockKind::Queue) { w.ReferenceAt = w.Queue.Clock.FileTime; }
    }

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
        const auto times = (root / L"case-event-times").wstring();
        if (!SaveEvidenceBundle(path, b, nullptr, &original) ||
            std::wstring(SaveEvidenceEventTime(times, path, original.BytesSha256, b.Receipt, issued, 12288, written)) != L"recorded" || !written)
            { return 1; }
        if (ordinal <= 3)
        {
            if (std::wstring(SaveEvidenceArrival((root / L"case-arrival-times").wstring(), path, original.BytesSha256,
                    b.Receipt, arrival, 12288, written)) != L"recorded" ||
                std::wstring(SaveEvidencePublication((root / L"case-publication-times").wstring(), path, original, 12288, written)) != L"recorded")
                { return 1; }
        }
        if (ordinal == 1)
        {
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
