#include "ThreatIntelSubscriber.h"
#include "TimelineStore.h"

#include <iostream>
#include <combaseapi.h>
#include <evntprov.h>
#include <rpc.h>
#include <condition_variable>
#include <chrono>
#include <future>

namespace
{
    struct StopOverlap
    {
        std::mutex Mutex;
        std::condition_variable Changed;
        bool Entered = false;
        bool SecondAttempted = false;
    };

    struct Fixture
    {
        TRACEHANDLE Handle = 73;
        GUID Guid{};
        ULONG StartStatus = ERROR_ALREADY_EXISTS;
        ULONG EnableStatus = ERROR_ACCESS_DENIED;
        ULONG QueryStatus = ERROR_SUCCESS;
        ULONG StopStatus = ERROR_SUCCESS;
        ULONG CloseStatus = ERROR_SUCCESS;
        ULONG Starts = 0, Enables = 0, Queries = 0, Stops = 0;
        ULONG EventsLost = 0, LogLost = 0, RealTimeLost = 0;
        bool WrongGuid = false, WrongCall = false;
        bool Native = false, UseExistingGuid = false;
        StopOverlap* Overlap = nullptr;
        std::wstring Name;
    };
    thread_local Fixture* current;
    constexpr ULONG PrivateMode = EVENT_TRACE_PRIVATE_LOGGER_MODE | EVENT_TRACE_PRIVATE_IN_PROC | EVENT_TRACE_BUFFERING_MODE;
    constexpr ULONG PrivateFileMode = EVENT_TRACE_PRIVATE_LOGGER_MODE | EVENT_TRACE_PRIVATE_IN_PROC | EVENT_TRACE_FILE_MODE_SEQUENTIAL;
    constexpr GUID TiProvider = {0xf4e1897c,0xbb5d,0x5668,{0xf1,0xd8,0x04,0x0f,0x4d,0x8d,0xd3,0x44}};

    ULONG WINAPI StartFixture(PTRACEHANDLE out, LPCWSTR name, PEVENT_TRACE_PROPERTIES properties)
    {
        auto& f = *current;
        ++f.Starts;
        if (!name || std::wstring(name) != L"KnLiveDbg-Ti") { f.WrongCall = true; return ERROR_INVALID_PARAMETER; }
        if (f.Native)
        {
            struct { EVENT_TRACE_PROPERTIES Props; wchar_t Logger[1025]; } buffer{};
            buffer.Props = *properties;
            buffer.Props.Wnode.BufferSize = sizeof(buffer);
            buffer.Props.LogFileMode = PrivateMode;
            if (f.UseExistingGuid) { buffer.Props.Wnode.Guid = f.Guid; }
            const ULONG code = StartTraceW(out, f.Name.c_str(), &buffer.Props);
            if (code == ERROR_SUCCESS) { f.Handle = *out; f.Guid = buffer.Props.Wnode.Guid; }
            return code;
        }
        f.Guid = properties->Wnode.Guid;
        // Failed API output is intentionally nonzero. A caller cannot acquire it.
        *out = f.StartStatus == ERROR_SUCCESS ? f.Handle : 999;
        return f.StartStatus;
    }

    ULONG WINAPI EnableFixture(TRACEHANDLE handle, LPCGUID, ULONG code, UCHAR, ULONGLONG, ULONGLONG,
        ULONG, PENABLE_TRACE_PARAMETERS)
    {
        auto& f = *current;
        if (handle != f.Handle || code != EVENT_CONTROL_CODE_ENABLE_PROVIDER) { f.WrongCall = true; }
        ++f.Enables;
        return f.EnableStatus;
    }

    TRACEHANDLE WINAPI FailOpen(PEVENT_TRACE_LOGFILEW)
    {
        SetLastError(ERROR_INVALID_DATA);
        return INVALID_PROCESSTRACE_HANDLE;
    }

    constexpr TRACEHANDLE FixtureConsumer = 101;

    ULONG WINAPI CloseFixture(TRACEHANDLE handle)
    {
        if (handle != FixtureConsumer) { current->WrongCall = true; return ERROR_INVALID_HANDLE; }
        return current->CloseStatus;
    }

    ULONG WINAPI ControlFixture(TRACEHANDLE handle, LPCWSTR name, PEVENT_TRACE_PROPERTIES props, ULONG code)
    {
        auto& f = *current;
        if (!handle || handle != f.Handle || name || (code != EVENT_TRACE_CONTROL_QUERY && code != EVENT_TRACE_CONTROL_STOP))
        {
            f.WrongCall = true;
            return ERROR_INVALID_PARAMETER;
        }
        if (code == EVENT_TRACE_CONTROL_QUERY) { ++f.Queries; }
        else { ++f.Stops; }
        if (code == EVENT_TRACE_CONTROL_STOP)
        {
            if (f.Overlap)
            {
                auto& barrier = *f.Overlap;
                std::unique_lock<std::mutex> lock(barrier.Mutex);
                barrier.Entered = true;
                barrier.Changed.notify_all();
                if (!barrier.Changed.wait_for(lock, std::chrono::seconds(5), [&] { return barrier.SecondAttempted; }))
                { return ERROR_TIMEOUT; }
            }
        }
        if (f.Native && (code == EVENT_TRACE_CONTROL_QUERY || f.StopStatus == ERROR_SUCCESS))
        {
            props->LogFileMode = PrivateMode;
            return ControlTraceW(handle, nullptr, props, code);
        }
        props->Wnode.Guid = f.Guid;
        if (f.WrongGuid) { props->Wnode.Guid.Data1 ^= 1; }
        props->EventsLost = f.EventsLost;
        props->LogBuffersLost = f.LogLost;
        props->RealTimeBuffersLost = f.RealTimeLost;
        return code == EVENT_TRACE_CONTROL_QUERY ? f.QueryStatus : f.StopStatus;
    }

    // The sentinel releases only the in-process logger handle it acquired.
    struct Sentinel
    {
        struct Buffer { EVENT_TRACE_PROPERTIES Properties; wchar_t Logger[1025]; wchar_t File[1025]; };
        TRACEHANDLE Handle = 0;
        GUID Guid{};
        ULONG Mode = PrivateMode;
        ULONG Start(const std::wstring& name, ULONG bufferKb = 0, const wchar_t* file = nullptr)
        {
            Mode = file ? PrivateFileMode : PrivateMode;
            auto b = Properties();
            b.Properties.BufferSize = bufferKb;
            if (file)
            {
                if (wcscpy_s(b.File, file)) { return ERROR_BUFFER_OVERFLOW; }
                b.Properties.LogFileNameOffset = offsetof(Buffer, File);
            }
            TRACEHANDLE created = 0;
            const ULONG status = StartTraceW(&created, name.c_str(), &b.Properties);
            if (status == ERROR_SUCCESS) { Handle = created; }
            return status;
        }
        Buffer Properties() const
        {
            Buffer b{};
            b.Properties.Wnode.BufferSize = sizeof(b);
            b.Properties.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            b.Properties.Wnode.Guid = Guid;
            b.Properties.LogFileMode = Mode;
            b.Properties.LoggerNameOffset = offsetof(Buffer, Logger);
            return b;
        }
        ULONG Control(ULONG code)
        {
            auto b = Properties();
            b.Properties.LogFileNameOffset = offsetof(Buffer, File);
            const auto status = ControlTraceW(Handle, nullptr, &b.Properties, code);
            if (code == EVENT_TRACE_CONTROL_STOP && (status == ERROR_SUCCESS || status == ERROR_MORE_DATA ||
                status == ERROR_WMI_INSTANCE_NOT_FOUND)) { Handle = 0; }
            if (code == EVENT_TRACE_CONTROL_QUERY && status == ERROR_SUCCESS && !IsEqualGUID(b.Properties.Wnode.Guid, Guid))
            { return ERROR_INVALID_DATA; }
            return status;
        }
        ~Sentinel() { if (Handle) { Control(EVENT_TRACE_CONTROL_STOP); } }
    };
}

bool TiObserverOwnershipSelfTest(bool native)
{
    Fixture f;
    current = &f;
    struct Reset { ~Reset() { current = nullptr; } } reset;
    auto setup = [](TiSubscriber& sub)
    {
        sub.StartSession = StartFixture;
        sub.EnableProvider = EnableFixture;
        sub.OpenConsumer = FailOpen;
        sub.CloseConsumer = CloseFixture;
        sub.ControlSession = ControlFixture;
    };
    TiOptions options;
    std::wstring error;
    if (native)
    {
        Sentinel sentinel;
        const auto uuid = UuidCreate(&sentinel.Guid);
        if (uuid != RPC_S_OK && uuid != RPC_S_UUID_LOCAL_ONLY) { return false; }
        wchar_t guid[40]{};
        if (!StringFromGUID2(sentinel.Guid, guid, 40)) { return false; }
        f.Name = L"KnLiveDbg-ObserverTest-" + std::wstring(guid);
        f.Native = true;
        f.Guid = sentinel.Guid;
        const auto created = sentinel.Start(f.Name);
        if (created != ERROR_SUCCESS) { std::wcerr << L"private ETW sentinel start returned " << created << L"\n"; return false; }
        const auto queried = sentinel.Control(EVENT_TRACE_CONTROL_QUERY);
        if (queried != ERROR_SUCCESS) { std::wcerr << L"private ETW sentinel query returned " << queried << L"\n"; return false; }
        f.UseExistingGuid = true;
        {
            TiSubscriber contender;
            setup(contender);
            if (contender.Start(options, &error) || contender.HasTraceResources() || !contender.Stop(&error)) { return false; }
            const auto actions = contender.ObserverActions();
            if (actions.Total != 1 || actions.Actions.front().Status != ERROR_ALREADY_EXISTS)
            { std::wcerr << L"private ETW collision returned " << contender.SnapshotStats().Trace.StartStatus << L"\n"; return false; }
        }
        if (f.Starts != 1 || f.Enables || f.Queries || f.Stops || sentinel.Control(EVENT_TRACE_CONTROL_QUERY) != ERROR_SUCCESS) { return false; }
        if (sentinel.Control(EVENT_TRACE_CONTROL_STOP) != ERROR_SUCCESS) { return false; }
        // The operator's status path reads the native private session by its
        // acquired handle. A fixture provider issues one event larger than a
        // 4 KB buffer and one small event. Both writes finish before querying.
        for (bool fileSession : {false, true})
        {
            struct TempFile {
                wchar_t Path[MAX_PATH]{};
                bool Owned = false;
                ~TempFile() { if (Owned) { DeleteFileW(Path); } }
            } file;
            if (fileSession)
            {
                wchar_t dir[MAX_PATH]{};
                const DWORD length = GetTempPathW(MAX_PATH, dir);
                if (!length || length >= MAX_PATH || !GetTempFileNameW(dir, L"kti", 0, file.Path)) { return false; }
                file.Owned = true;
            }
            GUID providerId{};
            if (FAILED(CoCreateGuid(&providerId))) { return false; }
            struct Provider { REGHANDLE Handle = 0; ~Provider() { if (Handle) { EventUnregister(Handle); } } } provider;
            if (EventRegister(&providerId, nullptr, nullptr, &provider.Handle) != ERROR_SUCCESS ||
                sentinel.Start(f.Name, 4, fileSession ? file.Path : nullptr) != ERROR_SUCCESS) { return false; }
            TiSubscriber observed;
            observed.ControlSession = [](TRACEHANDLE handle, LPCWSTR name, PEVENT_TRACE_PROPERTIES props, ULONG op) -> ULONG {
                props->LogFileMode = EVENT_TRACE_PRIVATE_LOGGER_MODE | EVENT_TRACE_PRIVATE_IN_PROC;
                return ControlTraceW(handle, name, props, op);
            };
            observed.SessionGuid = sentinel.Guid;
            observed.SessionHandle = sentinel.Handle;
            sentinel.Handle = 0;
            observed.TraceLifecycle.Generation = observed.SessionLoss.Generation = 1;
            if (EnableTraceEx2(observed.SessionHandle, &providerId, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION, 1, 0, 5000, nullptr) != ERROR_SUCCESS ||
                !EventProviderEnabled(provider.Handle, TRACE_LEVEL_INFORMATION, 1)) { return false; }
            TimelineStore reader;
            reader.IngestTiRing(observed, L"recent");
            const auto before = reader.GetStats().TiRing.SessionLoss;
            EVENT_DESCRIPTOR event{};
            event.Id = 1; event.Level = TRACE_LEVEL_INFORMATION; event.Keyword = 1;
            std::array<BYTE, 16384> payload{};
            EVENT_DATA_DESCRIPTOR data{};
            EventDataDescCreate(&data, payload.data(), static_cast<ULONG>(payload.size()));
            if (EventWrite(provider.Handle, &event, 1, &data) != ERROR_MORE_DATA) { return false; }
            EventDataDescCreate(&data, payload.data(), 1);
            if (EventWrite(provider.Handle, &event, 1, &data) != ERROR_SUCCESS) { return false; }
            // Expire the cached pre-write sample. The cancellable reader must
            // query the same private session and see the oversized event loss.
            const auto expired = GetTickCount64() - 1001;
            observed.LastSessionLossTick = expired;
            for (auto* mutex : { &observed.StateMutex, &observed.TraceMutex, &observed.RingMutex })
            {
                std::future<std::optional<TiSubscriberStats>> attemptWorker;
                std::unique_lock<std::mutex> owner(*mutex);
                attemptWorker = std::async(std::launch::async, [&] { return observed.TrySnapshotStats(); });
                if (attemptWorker.wait_for(std::chrono::seconds(5)) != std::future_status::ready || attemptWorker.get())
                { return false; }
                if (observed.LastSessionLossTick != expired || observed.SessionLoss.Events != before.Events)
                {
                    std::wcerr << L"busy status attempt refreshed native loss counters\n";
                    return false;
                }
            }
            const auto attempt = observed.TrySnapshotStats();
            if (!attempt || !attempt->SessionLoss.LatestSucceeded() || attempt->EventsLost != 1 ||
                attempt->SessionLoss.Generation != before.Generation || attempt->SessionLoss.Sample != TiLossRequest::Query)
            { return false; }
            std::wcout << L"[ti.ownership] three busy attempts skipped native query, released attempt read session loss\n";
            const auto live = observed.SnapshotStats(true);
            if (!observed.Stop(&error)) { return false; }
            const auto final = observed.SnapshotStats().SessionLoss;
            reader.IngestTiRing(observed, L"recent");
            const auto recent = reader.GetStats().TiRing;
            if (!before.LatestSucceeded() || before.Events || !live.SessionLoss.LatestSucceeded() ||
                live.SessionLoss.Sample != TiLossRequest::Query || live.EventsLost != 1 ||
                !final.LatestSucceeded() || final.Sample != TiLossRequest::Stop || final.Events != 1 ||
                final.RealTimeBuffers || final.LogBuffers || observed.HasTraceResources() ||
                recent.Generation != final.Generation || recent.SessionLoss.Sample != TiLossRequest::Stop ||
                recent.LastPositiveSessionLoss.Events != 1 || recent.SessionLoss.SampleFileTime != final.SampleFileTime) { return false; }
            std::wcout << L"[ti.ownership] private provider write, live query and final loss agreed\n";
            if (fileSession)
            {
                const auto replay = [&](PEVENT_RECORD_CALLBACK callback, void* context) {
                    EVENT_TRACE_LOGFILEW log{};
                    log.LogFileName = file.Path;
                    log.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD;
                    log.Context = context;
                    log.EventRecordCallback = callback;
                    auto handle = OpenTraceW(&log);
                    if (handle == INVALID_PROCESSTRACE_HANDLE) { return false; }
                    const auto status = ProcessTrace(&handle, 1, nullptr, nullptr);
                    return CloseTrace(handle) == ERROR_SUCCESS && status == ERROR_SUCCESS;
                };
                struct Headers {
                    GUID Provider;
                    size_t Total = 0, Fixture = 0, Metadata = 0, Ti = 0;
                    bool ContextMatches = true;
                } headers{providerId};
                if (!replay([](PEVENT_RECORD e) {
                    auto& h = *static_cast<Headers*>(e->UserContext);
                    constexpr GUID trace = {0x68fdd900,0x4a3e,0x11d1,{0x84,0xf4,0,0,0xf8,0x04,0x64,0xe3}};
                    ++h.Total;
                    if (IsEqualGUID(e->EventHeader.ProviderId, h.Provider))
                    {
                        ++h.Fixture;
                        const auto context = TiEtwHeader::Capture(*e, 0);
                        const bool indexed = (e->EventHeader.Flags & EVENT_HEADER_FLAG_PROCESSOR_INDEX) != 0;
                        const auto cpu = indexed ? e->BufferContext.ProcessorIndex : e->BufferContext.ProcessorNumber;
                        h.ContextMatches = h.ContextMatches && IsEqualGUID(context.Provider, h.Provider) &&
                            context.EventId == 1 && context.Version == 0 && context.Flags == e->EventHeader.Flags &&
                            context.Processor == cpu && context.LoggerId == e->BufferContext.LoggerId;
                    }
                    if (IsEqualGUID(e->EventHeader.ProviderId, trace)) { ++h.Metadata; }
                    if (IsEqualGUID(e->EventHeader.ProviderId, TiProvider)) { ++h.Ti; }
                }, &headers) || headers.Ti || headers.Fixture != 1 || !headers.Metadata || !headers.ContextMatches) { return false; }
                observed.LogHandle = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    nullptr, OPEN_EXISTING, 0, nullptr);
                if (observed.LogHandle == INVALID_HANDLE_VALUE || !replay(TiSubscriber::EventRecordCallbackThunk, &observed)) { return false; }
                const auto replayed = observed.SnapshotStats();
                if (replayed.ExcludedCallbacks.Records != headers.Total || replayed.EventsReceived || replayed.EventsKept ||
                    replayed.EventsLogged || replayed.LastEventTickMs || replayed.LatestAssignedSequence ||
                    reader.IngestTiRing(observed, L"recent").SourceRecords) { return false; }
                if (!DeleteFileW(file.Path)) { return false; }
                file.Owned = false;
                std::wcout << L"[ti.ownership] replay excluded " << headers.Total << L" callbacks including "
                           << headers.Metadata << L" trace metadata records\n";
            }
        }
        f.UseExistingGuid = false;
        {
            TiSubscriber owner;
            setup(owner);
            if (owner.Start(options, &error) || owner.HasTraceResources() || f.Queries != 1 || f.Stops != 1) {
                std::wcerr << L"private ETW owner rollback: " << error << L"\n"; return false;
            }
            TimelineStore timeline;
            if (timeline.IngestTiObserverActions(owner.ObserverActions()).Added != 4) { return false; }
            for (const auto& row : timeline.AllEvents())
            {
                std::wcout << L"[ti.fixture.receipt] " << TimelineEventToJson(row) << L"\n";
            }
        }
        // Reacquire the same private name after rollback, proving release with
        // another native start rather than the subscriber's internal counters.
        sentinel.Guid = f.Guid;
        if (sentinel.Start(f.Name) != ERROR_SUCCESS) { return false; }
        if (sentinel.Control(EVENT_TRACE_CONTROL_STOP) != ERROR_SUCCESS || f.WrongCall) { return false; }

        // Keep the original controller alive while a second controller stops
        // the test logger through its captured handle and replaces the name.
        ULONG stopsBeforeRetry = 0;
        {
            TiSubscriber stale;
            setup(stale);
            f.StopStatus = ERROR_ACCESS_DENIED;
            if (stale.Start(options, &error) || !stale.HasTraceResources()) { return false; }
            sentinel.Handle = f.Handle;
            sentinel.Guid = f.Guid;
            if (sentinel.Control(EVENT_TRACE_CONTROL_STOP) != ERROR_SUCCESS) { return false; }
            const auto replaced = UuidCreate(&sentinel.Guid);
            if (replaced != RPC_S_OK && replaced != RPC_S_UUID_LOCAL_ONLY) { return false; }
            if (sentinel.Start(f.Name) != ERROR_SUCCESS) { return false; }
            stopsBeforeRetry = f.Stops;
            f.StopStatus = ERROR_SUCCESS;
            stale.Stop(&error);
        }
        const auto survivorStatus = sentinel.Control(EVENT_TRACE_CONTROL_QUERY);
        if (survivorStatus != ERROR_SUCCESS || f.Stops != stopsBeforeRetry || f.WrongCall)
        { std::wcerr << L"replacement survival query=" << survivorStatus << L" stop attempts=" << f.Stops - stopsBeforeRetry << L"\n"; return false; }
        if (sentinel.Control(EVENT_TRACE_CONTROL_STOP) != ERROR_SUCCESS) { return false; }
        std::wcout << L"[ti.ownership] native private ETW collision preserved, owned rollback released, name reacquired, replacement survived\n";
        return true;
    }

    TiSubscriber sub;
    setup(sub);
    for (size_t i = 0; i < 80; ++i)
    {
        if (sub.Start(options, &error) || sub.HasTraceResources() || !sub.Stop(&error)) { return false; }
    }
    auto collisions = sub.ObserverActions();
    if (f.Starts != 80 || f.Enables || f.Queries || f.Stops || collisions.Total != 80 || collisions.Actions.size() != 64) { return false; }
    {
        // Feed callback envelopes in memory. No provider is registered here.
        const auto& ti = TiProvider;
        constexpr GUID lost = {0x6a399ae0,0x4bc6,0x4de9,{0x87,0x0b,0x36,0x57,0xf8,0x94,0x7e,0x7e}};
        TiSubscriber feed;
        feed.StartSession = [](PTRACEHANDLE, LPCWSTR, PEVENT_TRACE_PROPERTIES) -> ULONG { return ERROR_ALREADY_EXISTS; };
        feed.SelfPidSnapshot.store(GetCurrentProcessId());
        feed.LogHandle = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_EXISTING, 0, nullptr);
        if (feed.LogHandle == INVALID_HANDLE_VALUE) { return false; }
        EVENT_RECORD row{};
        row.UserContext = &feed;
        row.EventHeader.ProcessId = GetCurrentProcessId();
        const auto deliver = [&](GUID id, USHORT flags, UCHAR opcode) {
            row.EventHeader.ProviderId = id;
            row.EventHeader.Flags = flags;
            row.EventHeader.EventDescriptor.Opcode = opcode;
            TiSubscriber::EventRecordCallbackThunk(&row);
        };
        GUID other = ti;
        other.Data4[7] ^= 1;
        deliver(other, 0, 32);
        deliver(ti, EVENT_HEADER_FLAG_CLASSIC_HEADER, 0);
        deliver(ti, EVENT_HEADER_FLAG_TRACE_MESSAGE, 0);
        deliver(lost, 0, 32);
        deliver(lost, EVENT_HEADER_FLAG_CLASSIC_HEADER | EVENT_HEADER_FLAG_TRACE_MESSAGE, 32);
        deliver(lost, EVENT_HEADER_FLAG_CLASSIC_HEADER, 35);
        for (UCHAR opcode : std::array<UCHAR, 4>{32, 32, 33, 34}) { deliver(lost, EVENT_HEADER_FLAG_CLASSIC_HEADER, opcode); }
        const auto rejected = feed.SnapshotStats();
        const auto counts = rejected.ExcludedCallbacks;
        if (counts.Records != 10 || counts.LostEvent != 2 || counts.LostBuffer != 1 || counts.LostFile != 1 ||
            rejected.EventsSelfExcluded || rejected.EventsReceived || rejected.LastEventTickMs || rejected.EventsKept ||
            rejected.EventsLogged || rejected.EventsWatchMatched || rejected.LatestAssignedSequence || rejected.EventsLost) { return false; }
        deliver(ti, 0, 32);
        const auto self = feed.SnapshotStats();
        if (self.EventsReceived != 1 || self.EventsSelfExcluded != 1 || !self.LastEventTickMs || self.EventsKept) { return false; }
        feed.ExcludeSelfSnapshot.store(false);
        feed.AddWatchPid(GetCurrentProcessId());
        feed.SetLiveOutput(true);
        row.EventHeader.EventDescriptor.Id = 65521;
        row.BufferContext.ProcessorIndex = 257;
        row.BufferContext.LoggerId = 19;
        deliver(ti, EVENT_HEADER_FLAG_PROCESSOR_INDEX, 32);
        const auto kept = feed.SnapshotStats();
        const auto queued = feed.DrainPrintQueue(2);
        const auto ring = feed.Recent(0, false);
        if (kept.EventsReceived != 2 || kept.EventsSelfExcluded != 1 || kept.EventsKept != 1 || kept.EventsLogged != 1 ||
            kept.EventsWatchMatched != 1 || kept.ExcludedCallbacks.Records != counts.Records ||
            queued.size() != 1 || ring.size() != 1 || kept.LatestAssignedSequence != 1 || !ring[0].EtwHeader ||
            !ring[0].EtwHeader->UsesProcessorIndex() || ring[0].EtwHeader->Processor != 257 || ring[0].EtwHeader->EventId != 65521 ||
            ring[0].EtwHeader->LoggerId != 19 || BuildTiEtwHeaderJson(ring[0].EtwHeader) != BuildTiEtwHeaderJson(queued[0].EtwHeader))
        { return false; }
        feed.Clear();
        if (feed.SnapshotStats().ExcludedCallbacks.Records != counts.Records || feed.Start(options, &error)) { return false; }
        const auto resetStats = feed.SnapshotStats();
        if (resetStats.Trace.Generation != 1 || resetStats.ExcludedCallbacks.Generation != 1 ||
            resetStats.ExcludedCallbacks.Records || resetStats.ExcludedCallbacks.HasLossNotice() || resetStats.EventsReceived ||
            resetStats.LastEventTickMs || resetStats.LatestAssignedSequence != 1) { return false; }
        if (!IsEqualGUID(ring.front().EtwHeader->RingEpoch, GUID_NULL)) { return false; }
        feed.ExcludeSelfSnapshot.store(false);
        FILETIME timestamp{};
        GetSystemTimeAsFileTime(&timestamp);
        row.EventHeader.TimeStamp.QuadPart = (uint64_t(timestamp.dwHighDateTime) << 32) | timestamp.dwLowDateTime;
        deliver(ti, 0, 0);
        const auto one = feed.Recent(1, true);
        if (one.size() != 1 || one.front().Sequence != 2 || !one.front().EtwHeader ||
            one.front().EtwHeader->SubscriptionGeneration != 1 || IsEqualGUID(one.front().EtwHeader->RingEpoch, GUID_NULL)) { return false; }
        const GUID epoch = one.front().EtwHeader->RingEpoch;
        {
            TiSubscriber independent;
            independent.TraceLifecycle.Generation = 1;
            independent.ExcludeSelfSnapshot.store(false);
            independent.LogHandle = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                nullptr, OPEN_EXISTING, 0, nullptr);
            if (independent.LogHandle == INVALID_HANDLE_VALUE) { return false; }
            row.UserContext = &independent;
            deliver(ti, 0, 0);
            deliver(ti, 0, 0);
            row.UserContext = &feed;
            const auto peer = independent.Recent(1, true);
            if (peer.size() != 1 || peer.front().Sequence != one.front().Sequence || peer.front().Timestamp != one.front().Timestamp ||
                !peer.front().EtwHeader || peer.front().EtwHeader->SubscriptionGeneration != 1 ||
                IsEqualGUID(peer.front().EtwHeader->RingEpoch, epoch) || IsEqualGUID(peer.front().EtwHeader->RingEpoch, GUID_NULL)) { return false; }
        }
        feed.Clear();
        deliver(ti, 0, 0);
        const auto cleared = feed.Recent(1, true);
        if (cleared.size() != 1 || cleared.front().Sequence != 3 || !IsEqualGUID(cleared.front().EtwHeader->RingEpoch, epoch)) { return false; }
        if (feed.Start(options, &error)) { return false; }
        feed.ExcludeSelfSnapshot.store(false);
        deliver(ti, 0, 0);
        const auto restarted = feed.Recent(1, true);
        if (restarted.size() != 1 || restarted.front().Sequence != 4 || restarted.front().EtwHeader->SubscriptionGeneration != 2 ||
            !IsEqualGUID(restarted.front().EtwHeader->RingEpoch, epoch)) { return false; }
        auto supplied = restarted.front();
        feed.RecordKeep(std::move(supplied));
        const auto copied = feed.Recent(1, true);
        if (copied.size() != 1 || !IsEqualGUID(copied.front().EtwHeader->RingEpoch, GUID_NULL) || feed.PeekNextSequence() != 5) { return false; }
        feed.NextRingSequence = UINT64_MAX;
        deliver(ti, 0, 0);
        deliver(ti, 0, 0);
        const auto wrapped = feed.Recent(2, true);
        if (wrapped.size() != 2 || wrapped[0].Sequence != 1 || wrapped[1].Sequence != UINT64_MAX ||
            !IsEqualGUID(wrapped[1].EtwHeader->RingEpoch, epoch) || IsEqualGUID(wrapped[0].EtwHeader->RingEpoch, epoch) ||
            IsEqualGUID(wrapped[0].EtwHeader->RingEpoch, GUID_NULL)) { return false; }
        feed.TraceLifecycle.Generation = UINT64_MAX;
        if (feed.Start(options, &error)) { return false; }
        feed.ExcludeSelfSnapshot.store(false);
        deliver(ti, 0, 0);
        const auto generationWrap = feed.Recent(1, true);
        if (generationWrap.size() != 1 || generationWrap[0].Sequence != 2 || generationWrap[0].EtwHeader->SubscriptionGeneration != 1 ||
            IsEqualGUID(generationWrap[0].EtwHeader->RingEpoch, wrapped[0].EtwHeader->RingEpoch) ||
            IsEqualGUID(generationWrap[0].EtwHeader->RingEpoch, GUID_NULL)) { return false; }
    }
    TimelineStore timeline;
    const auto ingest = timeline.IngestTiObserverActions(collisions);
    if (ingest.Added != 64 || ingest.Warnings.size() != 1 || ingest.Warnings.front().find(L"16 ") != 0 ||
        timeline.IngestTiObserverActions(collisions).Added) { return false; }
    const auto events = timeline.AllEvents();
    for (size_t i = 0; i < events.size(); ++i)
    {
        const auto& row = events[i];
        if (row.Domain != L"observer_action" || row.Source != L"observer" || row.Action != L"etw.session.start" ||
            row.ProcessId != GetCurrentProcessId() || row.TargetProcessId || !row.TimestampFileTime ||
            row.Risk != L"info" || row.Confidence != L"controller_reported" ||
            row.Evidence.at(L"controller_create_time") == L"0" || row.Evidence.at(L"requested_utc_filetime") == L"0" ||
            row.Evidence.at(L"returned_utc_filetime") != std::to_wstring(row.TimestampFileTime) ||
            row.Evidence.at(L"sequence") != std::to_wstring(i + 17) || row.Evidence.at(L"outcome") != L"collision" ||
            row.Evidence.at(L"effect_verified") != L"false" || row.Evidence.at(L"ingest_origin") != L"local_controller" ||
            row.Evidence.at(L"status") != std::to_wstring(ERROR_ALREADY_EXISTS)) { return false; }
    }
    if (timeline.IngestEvents({events.front()}).Added != 1 ||
        timeline.AllEvents().back().Evidence.at(L"ingest_origin") != L"supplied_record") { return false; }
    auto supplied = events.front();
    supplied.Source = L"OBSERVER";
    supplied.Evidence.emplace(L"Ingest-Origin", L"local_controller");
    if (timeline.IngestEvents({supplied}).Added != 1) { return false; }
    const auto imported = timeline.AllEvents().back();
    if (imported.Evidence.count(L"Ingest-Origin") || imported.Evidence.at(L"ingest_origin") != L"supplied_record") { return false; }
    f.StartStatus = ERROR_SUCCESS;
    f.StopStatus = ERROR_ACCESS_DENIED;
    if (sub.Start(options, &error) || !sub.HasTraceResources() || error.find(L"cleanup") == std::wstring::npos ||
        sub.Start(options, &error) || f.Starts != 81 || f.Enables != 1 || f.Stops != 2) { return false; }
    f.StopStatus = ERROR_MORE_DATA;
    if (!sub.Stop(&error) || sub.HasTraceResources() || !sub.Stop(&error) || f.Stops != 3) { return false; }
    if (timeline.IngestTiObserverActions(sub.ObserverActions()).Added != 8 || timeline.IngestTiObserverActions(collisions).Added) { return false; }
    const auto settlement = timeline.AllEvents().back();
    if (settlement.Evidence.at(L"outcome") != L"stopped_properties_truncated") { return false; }

    f.QueryStatus = ERROR_MORE_DATA;
    if (sub.Start(options, &error) || !sub.HasTraceResources() || f.Stops != 3) { return false; }
    f.QueryStatus = ERROR_SUCCESS;
    f.WrongGuid = true;
    if (sub.Stop(&error) || sub.HasTraceResources() || f.Stops != 3 || !sub.ObserverActions().Actions.back().IdentityMismatch) { return false; }
    f.WrongGuid = false;
    f.EnableStatus = ERROR_SUCCESS;
    f.StopStatus = ERROR_ACTIVE_CONNECTIONS;
    if (sub.Start(options, &error) || sub.SnapshotStats().Trace.StartStatus != ERROR_INVALID_DATA || !sub.HasTraceResources()) { return false; }
    f.QueryStatus = ERROR_WMI_INSTANCE_NOT_FOUND;
    if (!sub.Stop(&error) || sub.HasTraceResources() || f.Stops != 4) { return false; }
    timeline.Clear();
    if (timeline.IngestTiObserverActions(sub.ObserverActions()).Added != 64 || f.WrongCall) { return false; }

    f.QueryStatus = ERROR_SUCCESS;
    f.EnableStatus = ERROR_ACCESS_DENIED;
    f.StopStatus = ERROR_ACCESS_DENIED;
    if (sub.Start(options, &error) || !sub.HasTraceResources()) { return false; }
    const auto stopsBeforeOverlap = f.Stops;
    f.StopStatus = ERROR_SUCCESS;
    StopOverlap overlap;
    f.Overlap = &overlap;
    bool firstReleased = false;
    std::thread first([&] {
        current = &f;
        firstReleased = sub.Stop(nullptr);
        current = nullptr;
    });
    bool observed;
    {
        std::unique_lock<std::mutex> lock(overlap.Mutex);
        observed = overlap.Changed.wait_for(lock, std::chrono::seconds(5), [&] { return overlap.Entered; });
        overlap.SecondAttempted = true;
        overlap.Changed.notify_all();
    }
    const bool secondReleased = sub.Stop(nullptr);
    first.join();
    f.Overlap = nullptr;
    if (!observed || !firstReleased || !secondReleased || sub.HasTraceResources() || f.Stops != stopsBeforeOverlap + 1) { return false; }

    sub.ProcessHandle = FixtureConsumer;
    std::promise<void> entered, finish;
    auto ready = entered.get_future();
    auto finished = finish.get_future();
    bool timedOut = false;
    sub.TraceLifecycle.ThreadRunning = true;
    sub.TraceLifecycle.StopRequested = false;
    sub.Active.store(true);
    sub.ProcessThread = std::thread([&] {
        entered.set_value();
        timedOut = finished.wait_for(std::chrono::seconds(5)) != std::future_status::ready;
        std::lock_guard<std::mutex> lock(sub.TraceMutex);
        sub.TraceLifecycle.ThreadRunning = false;
    });
    ready.wait();
    const auto running = sub.SnapshotStats();
    f.CloseStatus = ERROR_ACCESS_DENIED;
    const bool pending = !sub.Stop(&error) && sub.HasTraceResources() &&
        error.find(L"CloseTrace returned 5") != std::wstring::npos;
    const auto stopping = sub.SnapshotStats();
    f.CloseStatus = ERROR_CTX_CLOSE_PENDING;
    finish.set_value();
    const bool settled = sub.Stop(&error);
    if (!pending || !settled || sub.HasTraceResources() || timedOut || f.WrongCall ||
        !running.Active || running.Trace.StopRequested || stopping.Active || !stopping.Trace.StopRequested ||
        !stopping.Trace.ThreadRunning || running.Trace.Generation != stopping.Trace.Generation) { return false; }
    timeline.IngestTiObserverActions(sub.ObserverActions());
    const auto closed = timeline.AllEvents().back();
    if (closed.Action != L"etw.consumer.close" || closed.Evidence.at(L"outcome") != L"close_pending" ||
        closed.Evidence.at(L"status") != std::to_wstring(ERROR_CTX_CLOSE_PENDING)) { return false; }
    {
        TiSubscriber counts;
        setup(counts);
        if (counts.SnapshotStats().SessionLoss.HasSample()) { return false; }
        counts.SessionHandle = f.Handle;
        counts.SessionGuid = f.Guid;
        counts.TraceLifecycle.Generation = counts.SessionLoss.Generation = 10;
        f.EventsLost = 8; f.LogLost = 3; f.RealTimeLost = 2;
        const auto sample = counts.SnapshotStats(true).SessionLoss;
        if (!sample.LatestSucceeded() || sample.Generation != 10 || sample.Events != 8 || sample.LogBuffers != 3 ||
            sample.RealTimeBuffers != 2 || !sample.SampleFileTime) { return false; }
        EVENT_TRACE_LOGFILEW unused{};
        unused.Context = &counts; unused.EventsLost = 444;
        TiSubscriber::BufferCallbackThunk(&unused);
        f.QueryStatus = ERROR_MORE_DATA;
        f.EventsLost = 99;
        const auto partial = counts.SnapshotStats(true).SessionLoss;
        if (partial.LatestSucceeded() || partial.Win32Status != ERROR_MORE_DATA || partial.Events != 8 ||
            partial.SampleFileTime != sample.SampleFileTime || partial.Sample != TiLossRequest::Query) { return false; }
        f.QueryStatus = ERROR_SUCCESS;
        f.WrongGuid = true;
        const auto replaced = counts.SnapshotStats(true).SessionLoss;
        if (!replaced.IdentityMismatch || replaced.Events != 8 || replaced.LatestSucceeded()) { return false; }
        f.WrongGuid = false;
        f.EventsLost = 11;
        f.StopStatus = ERROR_MORE_DATA;
        if (!counts.Stop(&error)) { return false; }
        const auto stopped = counts.SnapshotStats().SessionLoss;
        if (stopped.Attempt != TiLossRequest::Stop || stopped.Win32Status != ERROR_MORE_DATA ||
            stopped.Sample != TiLossRequest::Query || stopped.Events != 11 || counts.HasTraceResources()) { return false; }
        f.StartStatus = ERROR_ALREADY_EXISTS;
        if (counts.Start(options, &error)) { return false; }
        const auto resetLoss = counts.SnapshotStats().SessionLoss;
        if (resetLoss.Generation != 11 || resetLoss.HasSample() || resetLoss.Attempt != TiLossRequest::None) { return false; }
    }
    std::wcout << L"[ti.ownership] collision, settlement, overlapping stops, stale handle and observer history passed\n";
    return true;
}
