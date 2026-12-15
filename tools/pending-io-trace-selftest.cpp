#include "../minifilter_fixture_driver/PendingIoTrace.h"
#include "../shared/KnLiveDbgPendingIo.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <io.h>
#include <initializer_list>

namespace
{
    using namespace KnIoTrace;

    void Check(bool value, const char* message)
    {
        if (!value)
        {
            std::fprintf(stderr, "%s\n", message);
            std::exit(1);
        }
    }

    Query Discovery()
    {
        Query request = {Magic, Version, sizeof(Query), 0, {}, 0};
        return request;
    }

    void Mark(Ring& ring, U64 request, Layer layer, Kind kind, U32 status = 0)
    {
        Event e = {};
        e.Request = request;
        e.Topology = 7;
        e.Instance = layer == Upper ? 5 : 6;
        e.Qpc = ring.WireVersion() >= WaitVersion && ring.Last
            ? (ring.Events[(ring.Last - 1) % Capacity].Qpc / 10 + 1) * 10
            : (ring.Last + 1) * 10;
        if (kind == PreDequeued) e.Qpc = ring.Events[(ring.Last - 1) % Capacity].Qpc + 1;
        e.Kind = kind;
        e.Major = 3;
        e.Layer = layer;
        e.ReadLength = 4096;
        if (kind == PostObserved || kind == PreCompleteSelected)
        {
            e.Flags = HasStatus;
            e.Status = status;
            if (kind == PostObserved && status == 0)
            {
                e.Flags |= HasBytes;
                e.Bytes = 4096;
            }
        }
        ring.Record(e);
    }

    void CheckPostTransfer()
    {
        U32 reads = 0;
        U64 value = 4096;
        const auto information = [&]() { ++reads; return value; };
        auto item = PostTransfer(ReadMajor, 0, 4096, information);
        Check(item.Flags == (HasStatus | HasBytes) && item.Bytes == 4096 && reads == 1, "successful read count");
        value = ~U64{0};
        item = PostTransfer(ReadMajor, 0, 4096, information);
        Check(item.Flags == HasStatus && !item.Bytes && reads == 2, "oversized information");
        item = PostTransfer(ReadMajor, 0x104, 4096, information);
        Check(item.Flags == HasStatus && !item.Bytes && reads == 2, "reparse information skipped");
        item = PostTransfer(0, 0, 0, information);
        Check(item.Flags == HasStatus && !item.Bytes && reads == 2, "create information skipped");
        value = 0;
        item = PostTransfer(ReadMajor, 0, 0, information);
        Check(item.Flags == (HasStatus | HasBytes) && !item.Bytes && reads == 3, "observed zero byte count");
    }

    void CheckBoundaries()
    {
        Ring ring = {};
        ring.Capture.Words[0] = 3;
        ring.Frequency = 10000000;
        Query q = Discovery();
        Page p;
        std::memset(&p, 0xCC, sizeof(p));
        Check(ring.Read(q, p) && !p.First && !p.Last && !p.Count, "empty capture");
        const Event blank = {};
        for (const auto& event : p.Events) Check(!std::memcmp(&event, &blank, sizeof(event)), "page initialization");
        q.Reserved = 1;
        Check(!ring.Read(q, p), "reserved flags");
        q = Discovery();
        q.Version = 2;
        Check(!ring.Read(q, p), "version");
        ring.SelectedVersion = WaitVersion;
        Check(ring.Read(q, p) && p.Version == WaitVersion, "wait version");
        Check(!ring.Read(Discovery(), p), "cannot downgrade a wait connection");
        q.Version = QueueVersion;
        Check(!ring.Read(q, p), "cannot upgrade a wait connection");
        ring.SelectedVersion = QueueVersion;
        Check(ring.Read(q, p) && p.Version == QueueVersion, "queue version");
        q.Version = WaitVersion;
        Check(!ring.Read(q, p) && !ring.Read(Discovery(), p), "cannot downgrade a queue connection");
        q.Version = SignalVersion;
        Check(!ring.Read(q, p), "cannot upgrade a queue connection");
        ring.SelectedVersion = SignalVersion;
        Check(ring.Read(q, p) && p.Version == SignalVersion, "signal version");
        for (U32 version : {Version, WaitVersion, QueueVersion, SignalVersion + 1})
        {
            q.Version = version;
            Check(!ring.Read(q, p), "signal connection version mismatch");
        }
        ring.SelectedVersion = Version;
        q = Discovery();
        q.Size -= 1;
        Check(!ring.Read(q, p), "query size");
        q = Discovery();
        q.Magic = 0;
        Check(!ring.Read(q, p), "magic");
        q = Discovery();
        q.Capture.Words[1] = 1;
        Check(!ring.Read(q, p), "foreign capture");
        q = Discovery();
        for (U32 i = 0; i < Capacity + 3; ++i) Mark(ring, ring.BeginRequest(), Upper, DispatchObserved);
        Check(ring.Read(q, p) && p.First == 4 && p.Events[0].Request == 4 && p.Count == PageSize, "overwrite");
        q.After = 1;
        Check(!ring.Read(q, p), "unbound cursor");
        q.Capture = ring.Capture;
        q.After = ring.Last + 1;
        Check(!ring.Read(q, p), "future cursor");
        q.After = ring.Last - 1;
        Check(ring.Read(q, p) && p.Count == 1 && p.Events[0].Sequence == ring.Last, "last page");
        const Page previous = p;
        Check(ring.Read(q, p) && std::memcmp(&p, &previous, sizeof(p)) == 0, "retry stability");
        for (U32 i = 1; i < PageSize; ++i) Check(!std::memcmp(&p.Events[i], &blank, sizeof(blank)), "unused slots");
        ring.NextRequest = ~U64{0} - 1;
        Check(ring.BeginRequest() == ~U64{0} && ring.BeginRequest() == 0, "generation exhaustion");
        Event missing = {};
        missing.Request = 1;
        ring.Record(missing);
        ring.Last = ~U64{0} - 1;
        Mark(ring, 1, Upper, Retired);
        Mark(ring, 1, Upper, Retired);
        q.After = ~U64{0} - 1;
        Check(ring.Read(q, p) && p.Count == 1 && p.Events[0].Sequence == ~U64{0} &&
              p.LossFlags == (LostSequence | LostRequest | LostInstance), "sequence exhaustion and loss");
        q.After = ~U64{0};
        Check(ring.Read(q, p) && p.Count == 0, "terminal cursor");
    }

    void CheckReceipts()
    {
        PageLedger ledger = {};
        const auto first = Reserve(ledger, 1);
        const auto last = Reserve(ledger, AuditLimit);
        Check(!Reserve(ledger, 0) && !Reserve(ledger, AuditLimit + 1) && !Reserve(ledger, ~U64{0}) &&
            first == ledger.Entries && last == &ledger.Entries[AuditLimit - 1], "receipt slots");
        Page page = {};
        page.Magic = Magic;
        // Deliberately finish the last slot before the first.
        RecordReceipt(last, PageResult::OutputFault, 0xC0000005, &page);
        RecordReceipt(first, PageResult::Returned, 0, &page);
        RecordReceipt(Reserve(ledger, AuditLimit + 1), PageResult::Returned, 0, &page);
        Check(!std::memcmp(first->Header, &page, HeaderBytes) && first->ReturnedBytes == sizeof(Page) &&
            last->Reason == PageResult::OutputFault && !last->ReturnedBytes &&
            !std::memcmp(last->Header, ledger.Entries[1].Header, HeaderBytes), "receipt publication");
        auto q = Discovery();
        Ring ring = {};
        Check(SelectPage(false, false, nullptr, q, page, nullptr) == PageResult::MissingClient, "missing client");
        q.Reserved = 1;
        Check(SelectPage(true, true, &ring, q, page, nullptr) == PageResult::BadQuery, "bad query");
        q.Reserved = 0;
        q.Version = ~0u;
        Check(SelectPage(true, true, &ring, q, page, last) == PageResult::WrongVersion && !last->RejectedVersion,
            "unknown version omitted");
    }

    void Probe(PageLedger& ledger, const Ring* ring, const Query& q, PageResult expected,
        Page& page, bool owner = true)
    {
        auto entry = Reserve(ledger, ++ledger.Started);
        const auto result = SelectPage(true, owner, ring, q, page, entry);
        Check(entry && result == expected, "unexpected page decision");
        const bool denied = result == PageResult::ForeignCaller || result == PageResult::NoTrace;
        const U32 status = result == PageResult::Returned ? 0 : denied ? 0xC0000022 : 0xC000000D;
        RecordReceipt(entry, result, status, status ? nullptr : &page);
        ++ledger.Completed;
    }

    void WritePages(const Ring& ring, PageLedger* ledger = nullptr)
    {
        Query q = Discovery();
        q.Version = ring.WireVersion();
        Page page;
        do
        {
            if (ledger) Probe(*ledger, &ring, q, PageResult::Returned, page);
            else
            {
                Check(ring.Read(q, page), "sample read");
                Check(std::fwrite(&page, sizeof(page), 1, stdout) == 1, "sample write");
            }
            q.Capture = page.Capture;
            q.After = page.Events[page.Count - 1].Sequence;
        } while (q.After < ring.Last);
    }

    U64 HoldRead(Ring& ring)
    {
        const auto request = ring.BeginRequest();
        Mark(ring, request, Upper, DispatchObserved);
        Mark(ring, request, Upper, PreForwardSelected);
        Mark(ring, request, Lower, DispatchObserved);
        Mark(ring, request, Lower, PrePending);
        return request;
    }

    void CheckSignals()
    {
        for (auto source : {ResumeCommand, OwnerRelease, WatchRetirement, TargetExit, FixtureStop, InstanceStop})
        {
            SignalWindow first = {};
            U64 tick = 0;
            U32 reads = 0, sets = 0, records = 0;
            auto clock = [&]() { ++reads; return tick++; };
            auto set = [&]() { ++sets; tick += 2; };
            auto publish = [&](Kind kind, U32 flags, U32 status, U64 sample)
            {
                Check(status == 0 && flags == (records ? 0u : static_cast<U32>(source)), "signal source");
                Check(kind == (records ? FirstSignalReturned : FirstSignalEntered), "signal order");
                Check(sample == (records ? 6u : 3u), "signal clock");
                ++records;
            };
            SignalResume(false, first, source, clock, set);
            RecordFirstSignal(first, publish);
            Check(reads == 0 && sets == 1 && records == 0, "disabled signal clock");
            tick = 3;
            SignalResume(true, first, source, clock, set);
            SignalResume(true, first, FixtureStop, clock, set);
            RecordFirstSignal(first, publish);
            Check(reads == 2 && sets == 3 && records == 2, "first signal only");
        }
    }

    void WaitSamples(Ring& ring, U64 request, bool cancel)
    {
        const bool signals = ring.WireVersion() == SignalVersion;
        // In v4 the polled cancellation publishes after the signal pair.
        const auto previous = ring.Events[(ring.Last - 1) % Capacity].Qpc / 10 * 10 + (signals && cancel ? 10 : 0);
        const U64 start = ring.WireVersion() >= QueueVersion
            ? (request == 1 ? 85 : request == 3 ? 265 : previous + 3)
            : (request == 1 ? 50 : request == 3 ? 225 : previous + 1);
        const U64 end = cancel ? previous - 1 : previous + 5;
        const auto publish = [&](Kind kind, U32 flags, U32 status, U64 sample)
        {
            Event event = {};
            event.Request = request;
            event.Topology = 7;
            event.Instance = 6;
            event.Qpc = previous + 7;
            event.Bytes = sample;
            event.Kind = kind;
            event.Major = ReadMajor;
            event.Layer = Lower;
            event.Flags = flags;
            event.Status = status;
            event.ReadLength = 4096;
            ring.Record(event);
        };
        if (signals)
        {
            // The cancelled wait has already returned. In the drain batch
            // the first wait is still in progress. Both partners are queued.
            U64 tick = request <= 2 ? 94 + (request - 1) * 2 : 301 + (request - 3) * 2;
            SignalWindow first = {};
            SignalResume(true, first, ResumeCommand, [&]() { return tick++; }, []() {});
            RecordFirstSignal(first, publish);
            if (cancel) publish(CancelObserved, 0u, 0u, 0);
        }
        RecordPreWait(start, end, cancel ? 0xC0000120u : 0u, cancel && !signals ? 0u : 1u,
            cancel, false, false, false, publish);
    }

    void EmitCallerCaptures(U32 version, PageLedger* ledger = nullptr)
    {
        Ring ring = {};
        ring.SelectedVersion = version;
        ring.Capture = {{0x11223344, 0x55667788, 0x99AABBCC, 0xDDEEFF00}};
        ring.Frequency = 10000000;
        Ring idle = ring;
        idle.Capture.Words[0] = 0x99887766;
        Query discovery = Discovery();
        discovery.Version = version;
        Page page = {};
        if (ledger)
        {
            Probe(*ledger, &idle, discovery, PageResult::ForeignCaller, page, false);
            Probe(*ledger, nullptr, discovery, PageResult::NoTrace, page);
            Probe(*ledger, &ring, discovery, PageResult::Returned, page);
            Probe(*ledger, &idle, discovery, PageResult::Returned, page);
            auto wrong = discovery;
            for (wrong.Version = Version; wrong.Version < version; ++wrong.Version)
                Probe(*ledger, &ring, wrong, PageResult::WrongVersion, page);
            wrong.Capture = ring.Capture;
            Probe(*ledger, &idle, wrong, PageResult::WrongEpoch, page);
        }
        for (bool drain : {false, true})
        {
            const auto first = HoldRead(ring);
            if (version >= QueueVersion) Mark(ring, first, Lower, PreDequeued);
            WritePages(ring, ledger);
            const auto second = HoldRead(ring);
            WritePages(ring, ledger);
            if (drain)
            {
                for (auto request : {second, first})
                {
                    Mark(ring, request, Upper, Draining);
                    Mark(ring, request, Upper, Retired);
                }
            }
            for (auto request : {first, second})
            {
                const bool cancel = !drain && request == first;
                if (cancel && version != SignalVersion) Mark(ring, request, Lower, CancelObserved);
                if (version >= QueueVersion && request == second) Mark(ring, second, Lower, PreDequeued);
                if (version >= WaitVersion) WaitSamples(ring, request, cancel);
                if (cancel)
                {
                    Mark(ring, request, Lower, PreCompleteSelected, 0xC0000120);
                }
                else
                {
                    Mark(ring, request, Lower, PreForwardSelected);
                    Mark(ring, request, Lower, PostObserved);
                }
                if (!drain)
                {
                    Mark(ring, request, Upper, PostObserved, cancel ? 0xC0000120 : 0);
                    Mark(ring, request, Upper, Retired);
                }
                Mark(ring, request, Lower, Retired);
            }
            WritePages(ring, ledger);
        }
        if (ledger) Probe(*ledger, &idle, discovery, PageResult::Returned, page);
    }

    void EmitCapture(bool history)
    {
        Ring ring = {};
        ring.Capture = {{0x11223344, 0x55667788, 0x99AABBCC, 0xDDEEFF00}};
        ring.Frequency = 10000000;
        const auto first = ring.BeginRequest(), second = ring.BeginRequest();
        for (auto request : {first, second})
        {
            Mark(ring, request, Upper, DispatchObserved);
            Mark(ring, request, Upper, PreForwardSelected);
            Mark(ring, request, Lower, DispatchObserved);
            Mark(ring, request, Lower, PrePending);
        }
        if (history) WritePages(ring);
        Mark(ring, second, Lower, PreForwardSelected);
        Mark(ring, second, Lower, PostObserved);
        Mark(ring, second, Lower, Retired);
        Mark(ring, second, Upper, PostObserved);
        Mark(ring, second, Upper, Retired);
        if (history) WritePages(ring);
        Mark(ring, first, Lower, CancelObserved);
        Mark(ring, first, Lower, PreCompleteSelected, 0xC0000120);
        // FltCompletePendedPreOperation may deliver the upper post before it returns.
        Mark(ring, first, Upper, PostObserved, 0xC0000120);
        Mark(ring, first, Upper, Retired);
        Mark(ring, first, Lower, Retired);
        if (history)
        {
            // Force the last snapshot to start at 11. Only the middle
            // snapshot can supply sequences 9 and 10 for request two.
            for (U32 i = 0; i < 40; ++i)
            {
                const auto request = ring.BeginRequest();
                Mark(ring, request, Upper, DispatchObserved);
                Mark(ring, request, Upper, PreCompleteSelected, 0xC000009A);
                Mark(ring, request, Upper, Retired);
            }
        }
        WritePages(ring);
    }
}

int main(int argc, char** argv)
{
    Check(_setmode(_fileno(stdout), _O_BINARY) != -1, "binary stdout");
    CheckPostTransfer();
    CheckBoundaries();
    CheckSignals();
    CheckReceipts();
    if (argc == 3 && std::strcmp(argv[1], "--page-audit") == 0)
    {
        Check(argv[2][0] >= '1' && argv[2][0] <= '4' && !argv[2][1], "expected page version 1 to 4");
        PageLedger ledger = {AuditMagic, AuditVersion, sizeof(PageLedger), AuditLimit, 0, 0, {}};
        EmitCallerCaptures(static_cast<U32>(argv[2][0] - '0'), &ledger);
        Check(std::fwrite(&ledger, sizeof(ledger), 1, stdout) == 1, "ledger write");
        return std::fflush(stdout) == 0 ? 0 : 1;
    }
    const bool history = argc == 2 && std::strcmp(argv[1], "--history") == 0;
    const bool callers = argc == 2 && std::strcmp(argv[1], "--callers") == 0;
    const bool waits = argc == 2 && std::strcmp(argv[1], "--waits") == 0;
    const bool queue = argc == 2 && std::strcmp(argv[1], "--queue") == 0;
    const bool signals = argc == 2 && std::strcmp(argv[1], "--signals") == 0;
    Check(argc == 1 || history || callers || waits || queue || signals,
        "expected no arguments, --history, --callers, --waits, --queue or --signals");
    if (signals || callers || waits || queue)
        EmitCallerCaptures(signals ? SignalVersion : queue ? QueueVersion : waits ? WaitVersion : Version);
    else EmitCapture(history);
    return std::fflush(stdout) == 0 ? 0 : 1;
}
