#include "EtlProfile.h"
#include "ArtifactOutput.h"
#include "CommandInput.h"
#include "RuntimeCapabilities.h"
#include "SavedEtlInput.h"

#include <evntrace.h>
#include <evntcons.h>
#include <evntprov.h>
#include <objbase.h>
#include <array>
#include <cstddef>
#include <iostream>
#include <optional>
#include <thread>

namespace
{
    constexpr unsigned WritesPerCpu = 5, MaxCpus = 64;
    constexpr ULONG PrivateFile = EVENT_TRACE_PRIVATE_LOGGER_MODE | EVENT_TRACE_PRIVATE_IN_PROC | EVENT_TRACE_FILE_MODE_SEQUENTIAL;
    constexpr std::array<BYTE, 16 * 1024> Padding{};

    struct Marker
    {
        GUID Session;
        ULONG Id;
        USHORT Group;
        UCHAR Number, Version;
    };
    static_assert(sizeof(Marker) == 24);

    struct Attempt
    {
        std::optional<ULONG> Code;
        ULONG Bytes = 0, Deliveries = 0;
        std::optional<PROCESSOR_NUMBER> Before, After;
        USHORT HeaderCpu = 0, Logger = 0;
        bool Indexed = false;
    };

    struct Lane
    {
        PROCESSOR_NUMBER Cpu{};
        std::optional<DWORD> Pin;
        std::array<Attempt, WritesPerCpu> Writes{};
    };

    struct Properties
    {
        EVENT_TRACE_PROPERTIES P{};
        wchar_t Name[1025]{}, File[1025]{};
        Properties()
        {
            P.Wnode.BufferSize = sizeof(*this);
            P.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            P.LogFileMode = PrivateFile;
            P.LoggerNameOffset = offsetof(Properties, Name);
            P.LogFileNameOffset = offsetof(Properties, File);
        }
    };

    bool SameCpu(const PROCESSOR_NUMBER& a, const PROCESSOR_NUMBER& b)
    {
        return a.Group == b.Group && a.Number == b.Number;
    }

    bool Oversized(bool probeLoss, size_t lane, unsigned slot)
    {
        return probeLoss && (slot == 1 || (lane % 2 == 1 && slot == 2));
    }

    std::wstring GuidText(const GUID& id)
    {
        wchar_t text[39]{};
        return StringFromGUID2(id, text, 39) == 39 ? std::wstring(text + 1, 36) : std::wstring{};
    }

    struct Session
    {
        const GUID& Id;
        TRACEHANDLE Handle = 0;
        REGHANDLE Registration = 0;

        ULONG Sample(ULONG operation, Properties& out)
        {
            // QUERY/STOP must return the identity themselves.
            const auto code = ControlTraceW(Handle, nullptr, &out.P, operation);
            if (operation == EVENT_TRACE_CONTROL_STOP &&
                (!code || code == ERROR_MORE_DATA || code == ERROR_WMI_INSTANCE_NOT_FOUND)) { Handle = 0; }
            return code;
        }

        ~Session()
        {
            if (Handle)
            {
                Properties owner, stop;
                if (!Sample(EVENT_TRACE_CONTROL_QUERY, owner) && IsEqualGUID(Id, owner.P.Wnode.Guid))
                    { Sample(EVENT_TRACE_CONTROL_STOP, stop); }
            }
            if (Registration) { EventUnregister(Registration); }
        }
    };

    struct LossSample
    {
        ULONG BufferKB, Events, LogBuffers, RealtimeBuffers;
        explicit LossSample(const EVENT_TRACE_PROPERTIES& p)
            : BufferKB(p.BufferSize), Events(p.EventsLost), LogBuffers(p.LogBuffersLost), RealtimeBuffers(p.RealTimeBuffersLost) {}
    };

    struct Run
    {
        GUID SessionId{}, ProviderId{};
        bool ProbeLoss = false, Replayed = false;
        DWORD WriterTid = 0;
        std::vector<Lane> Lanes;
        std::optional<LossSample> Initial, Final;
        std::optional<ULONG> Start, Enable, Stop, Cleanup, Unregister;
        std::wstring FileName, Digest;
        uint64_t FileBytes = 0;
        ULONG Foreign = 0, Invalid = 0;
        const wchar_t* Failure = nullptr;
        std::optional<ULONG> Error;

        void Fail(const wchar_t* stage, std::optional<ULONG> error = std::nullopt)
        {
            if (!Failure) { Failure = stage; Error = error; }
        }

        void WriteMarkers(REGHANDLE registration)
        {
            WriterTid = GetCurrentThreadId();
            if (Lanes.empty())
            {
                GROUP_AFFINITY allowed{};
                if (!GetThreadGroupAffinity(GetCurrentThread(), &allowed)) { Fail(L"allowed_processors", GetLastError()); return; }
                for (BYTE n = 0; n < sizeof(KAFFINITY) * 8 && Lanes.size() < 2; ++n)
                {
                    if (allowed.Mask & (KAFFINITY{1} << n)) { Lanes.push_back({{allowed.Group, n, 0}}); }
                }
            }
            if (Lanes.empty()) { Fail(L"allowed_processors"); return; }
            for (size_t i = 0; i < Lanes.size(); ++i)
            {
                auto& lane = Lanes[i];
                GROUP_AFFINITY affinity{};
                affinity.Group = lane.Cpu.Group;
                affinity.Mask = KAFFINITY{1} << lane.Cpu.Number;
                if (!SetThreadGroupAffinity(GetCurrentThread(), &affinity, nullptr))
                {
                    lane.Pin = GetLastError();
                    Fail(L"pin_writer", *lane.Pin);
                    continue;
                }
                lane.Pin = ERROR_SUCCESS;
                for (unsigned slot = 0; slot < WritesPerCpu; ++slot)
                {
                    auto& a = lane.Writes[slot];
                    const auto id = static_cast<USHORT>(i * WritesPerCpu + slot + 1);
                    const bool large = Oversized(ProbeLoss, i, slot);
                    const Marker marker{SessionId, id, lane.Cpu.Group, lane.Cpu.Number, 1};
                    EVENT_DESCRIPTOR descriptor{id, 1, 0, TRACE_LEVEL_INFORMATION, 0, 0, 1};
                    EVENT_DATA_DESCRIPTOR data[2]{};
                    EventDataDescCreate(&data[0], &marker, sizeof(marker));
                    EventDataDescCreate(&data[1], Padding.data(), static_cast<ULONG>(Padding.size()));
                    GetCurrentProcessorNumberEx(&a.Before.emplace());
                    if (!SameCpu(*a.Before, lane.Cpu)) { Fail(L"writer_affinity"); break; }
                    const ULONG code = EventWrite(registration, &descriptor, large ? 2 : 1, data);
                    GetCurrentProcessorNumberEx(&a.After.emplace());
                    a.Code = code;
                    a.Bytes = sizeof(marker) + (large ? static_cast<ULONG>(Padding.size()) : 0);
                    if (!SameCpu(*a.After, lane.Cpu)) { Fail(L"writer_affinity"); break; }
                }
            }
        }

        static VOID WINAPI Read(EVENT_RECORD* e)
        {
            auto& r = *static_cast<Run*>(e->UserContext);
            const auto& h = e->EventHeader;
            if (!IsEqualGUID(h.ProviderId, r.ProviderId)) { ++r.Foreign; return; }
            const auto& d = h.EventDescriptor;
            if (!d.Id || d.Id > r.Lanes.size() * WritesPerCpu || !e->UserData || e->UserDataLength < sizeof(Marker))
                { ++r.Invalid; return; }
            auto& lane = r.Lanes[(d.Id - 1) / WritesPerCpu];
            auto& a = lane.Writes[(d.Id - 1) % WritesPerCpu];
            Marker m{};
            std::memcpy(&m, e->UserData, sizeof(m));
            if (!a.Code || e->UserDataLength != a.Bytes || !IsEqualGUID(m.Session, r.SessionId) || m.Id != d.Id ||
                m.Group != lane.Cpu.Group || m.Number != lane.Cpu.Number || m.Version != 1 ||
                (h.Flags & (EVENT_HEADER_FLAG_CLASSIC_HEADER | EVENT_HEADER_FLAG_TRACE_MESSAGE | EVENT_HEADER_FLAG_STRING_ONLY)) ||
                h.ProcessId != GetCurrentProcessId() || h.ThreadId != r.WriterTid || d.Version != 1 || d.Channel ||
                d.Level != TRACE_LEVEL_INFORMATION || d.Opcode || d.Task || d.Keyword != 1)
                { ++r.Invalid; return; }
            if (++a.Deliveries == 1)
            {
                a.Indexed = (h.Flags & EVENT_HEADER_FLAG_PROCESSOR_INDEX) != 0;
                a.HeaderCpu = static_cast<USHORT>(GetEventProcessorIndex(e));
                a.Logger = e->BufferContext.LoggerId;
            }
        }

        void Replay(const std::wstring& file, HANDLE reserved)
        {
            etl_profile::SavedEtlInput input;
            DWORD error = ERROR_SUCCESS;
            FILE_ID_INFO original{}, opened{};
            if (!input.Open(file, 4ull << 20, &error))
                { Fail(L"pin_recording", error ? std::optional<ULONG>(error) : std::nullopt); return; }
            if (!GetFileInformationByHandleEx(reserved, FileIdInfo, &original, sizeof(original)) ||
                !GetFileInformationByHandleEx(input.File.Handle(), FileIdInfo, &opened, sizeof(opened)))
                { Fail(L"recording_identity", GetLastError()); return; }
            if (std::memcmp(&original, &opened, sizeof(original))) { Fail(L"recording_replaced"); return; }
            auto pinned = input.PinnedVolumePath();
            EVENT_TRACE_LOGFILEW log{};
            log.LogFileName = pinned.data();
            log.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD;
            log.Context = this;
            log.EventRecordCallback = Read;
            auto reader = OpenTraceW(&log);
            bool complete = false;
            if (reader == INVALID_PROCESSTRACE_HANDLE) { Fail(L"open_recording", GetLastError()); }
            else
            {
                const auto processed = ProcessTrace(&reader, 1, nullptr, nullptr);
                const auto closed = CloseTrace(reader);
                if (processed) { Fail(L"process_recording", processed); }
                if (closed) { Fail(L"close_reader", closed); }
                complete = !processed && !closed;
            }
            if (!input.Revalidated()) { Fail(L"recording_changed"); return; }
            Digest = input.File.Sha256;
            FileBytes = input.File.Bytes();
            Replayed = complete;
        }

        void Capture(const std::filesystem::path& dir)
        {
            if (FAILED(CoCreateGuid(&SessionId)) || FAILED(CoCreateGuid(&ProviderId)))
                { Fail(L"create_identity"); return; }
            const std::wstring id = GuidText(SessionId);
            const std::wstring name = L"KnLiveDbg-Canary-" + id;
            const auto leaf = L"kn-etw-canary-" + id + L".etl";
            const auto path = dir / leaf;
            symbol_artifacts::Directories parents;
            DWORD error = ERROR_SUCCESS;
            if (!parents.Pin(dir, false, FILE_SHARE_READ, &error))
                { Fail(L"open_directory", error ? std::optional<ULONG>(error) : std::nullopt); return; }
            HANDLE raw = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if (raw == INVALID_HANDLE_VALUE) { Fail(L"reserve_recording", GetLastError()); return; }
            std::unique_ptr<void, decltype(&CloseHandle)> reservation(raw, &CloseHandle);
            FileName = leaf;
            Properties start;
            const DWORD len = GetFinalPathNameByHandleW(raw, start.File, static_cast<DWORD>(std::size(start.File)), VOLUME_NAME_GUID);
            if (!len) { Fail(L"recording_path", GetLastError()); return; }
            if (len >= std::size(start.File)) { Fail(L"recording_path_too_long"); return; }
            start.P.Wnode.Guid = SessionId;
            start.P.Wnode.ClientContext = 1;
            start.P.BufferSize = 4;
            start.P.MinimumBuffers = 4;
            start.P.MaximumBuffers = 16;
            start.P.MaximumFileSize = 4;
            REGHANDLE registered = 0;
            // The session and registration settle before the reserved file and directory leases are released.
            Session trace{SessionId};
            auto code = EventRegister(&ProviderId, nullptr, nullptr, &registered);
            if (code) { Fail(L"register_provider", code); return; }
            trace.Registration = registered;
            TRACEHANDLE owned = 0;
            Start = StartTraceW(&owned, name.c_str(), &start.P);
            if (*Start) { Fail(L"start_session", Start); return; }
            trace.Handle = owned;
            Enable = EnableTraceEx2(owned, &ProviderId, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION, 1, 0, 5000, nullptr);
            if (*Enable) { Fail(L"enable_provider", Enable); }
            else if (!EventProviderEnabled(registered, TRACE_LEVEL_INFORMATION, 1)) { Fail(L"provider_not_enabled"); }
            Properties initial;
            code = trace.Sample(EVENT_TRACE_CONTROL_QUERY, initial);
            if (code) { Fail(L"initial_query", code); }
            else if (!IsEqualGUID(initial.P.Wnode.Guid, SessionId)) { Fail(L"initial_identity"); }
            else { Initial.emplace(initial.P); }
            if (!Failure)
            {
                // Only this short-lived OS thread changes its group affinity.
                try
                {
                    std::thread writer([&] {
                        try { WriteMarkers(registered); } catch (...) { Fail(L"writer"); }
                    });
                    writer.join();
                }
                catch (const std::system_error&) { Fail(L"start_writer"); }
            }
            Properties current, final;
            code = trace.Sample(EVENT_TRACE_CONTROL_QUERY, current);
            if (code) { Fail(L"verify_session", code); return; }
            if (!IsEqualGUID(current.P.Wnode.Guid, SessionId)) { trace.Handle = 0; Fail(L"session_identity"); return; }
            Stop = trace.Sample(EVENT_TRACE_CONTROL_STOP, final);
            if (*Stop) { Fail(L"stop_session", Stop); }
            else if (!IsEqualGUID(final.P.Wnode.Guid, SessionId)) { Fail(L"stop_identity"); }
            else { Final.emplace(final.P); }
            if (!trace.Handle)
            {
                Properties gone;
                Cleanup = ControlTraceW(0, name.c_str(), &gone.P, EVENT_TRACE_CONTROL_QUERY);
                if (*Cleanup != ERROR_WMI_INSTANCE_NOT_FOUND) { Fail(L"verify_stop", Cleanup); }
            }
            Unregister = EventUnregister(registered);
            if (*Unregister) { Fail(L"unregister_provider", Unregister); }
            else { trace.Registration = 0; }
            // STOP can settle ownership while returning an incomplete control
            // buffer. A closed, pinned file remains an independent observation.
            if (!trace.Handle && Cleanup == ERROR_WMI_INSTANCE_NOT_FOUND) { Replay(path.wstring(), raw); }
        }
    };

    std::wstring Number(const std::optional<ULONG>& value)
    {
        return value ? std::to_wstring(*value) : L"null";
    }

    std::wstring LossJson(const std::optional<LossSample>& sample)
    {
        if (!sample) { return L"null"; }
        return L"{\"buffer_kb\":" + std::to_wstring(sample->BufferKB) + L",\"events_lost\":" + std::to_wstring(sample->Events) +
            L",\"log_buffers_lost\":" + std::to_wstring(sample->LogBuffers) +
            L",\"realtime_buffers_lost\":" + std::to_wstring(sample->RealtimeBuffers) + L"}";
    }

    std::wstring CpuJson(const PROCESSOR_NUMBER& cpu)
    {
        return L"{\"group\":" + std::to_wstring(cpu.Group) + L",\"number\":" + std::to_wstring(cpu.Number) + L"}";
    }

    std::wstring Report(const Run& r, bool& matched)
    {
        std::wstring processors = L"[";
        unsigned totalRejected = 0;
        const bool available = !r.Failure && r.Replayed && r.Initial && r.Final && !r.Lanes.empty();
        matched = available && !r.Invalid;
        for (size_t i = 0; i < r.Lanes.size(); ++i)
        {
            const auto& lane = r.Lanes[i];
            unsigned succeeded = 0, rejectedHere = 0, unplaced = 0, missing = 0;
            std::wstring writes = L"[";
            for (unsigned slot = 0; slot < WritesPerCpu; ++slot)
            {
                const auto& a = lane.Writes[slot];
                const bool placed = a.Code && a.Before && a.After && SameCpu(lane.Cpu, *a.Before) && SameCpu(lane.Cpu, *a.After);
                if (a.Code && *a.Code)
                {
                    ++totalRejected;
                    if (placed) { ++rejectedHere; } else { ++unplaced; }
                }
                if (a.Code && !*a.Code) { ++succeeded; if (!a.Deliveries) { ++missing; } }
                const bool large = Oversized(r.ProbeLoss, i, slot);
                const ULONG expected = large ? ERROR_MORE_DATA : ERROR_SUCCESS;
                matched &= placed && *a.Code == expected && a.Bytes == sizeof(Marker) + (large ? Padding.size() : 0) &&
                    a.Deliveries == (large ? 0u : 1u);
                if (slot) { writes += L","; }
                writes += L"{\"event_id\":" + std::to_wstring(i * WritesPerCpu + slot + 1) +
                    L",\"payload_bytes\":" + (a.Code ? std::to_wstring(a.Bytes) : L"null") +
                    L",\"write_win32\":" + Number(a.Code) + L",\"cpu_before\":" + (a.Before ? CpuJson(*a.Before) : L"null") +
                    L",\"cpu_after\":" + (a.After ? CpuJson(*a.After) : L"null") +
                    L",\"deliveries\":" + (r.Replayed ? std::to_wstring(a.Deliveries) : L"null") + L",\"etl_header\":";
                if (r.Replayed && a.Deliveries == 1)
                {
                    const auto cpu = std::to_wstring(a.HeaderCpu);
                    writes += L"{\"logger_id\":" + std::to_wstring(a.Logger) +
                        L",\"processor_index\":" + (a.Indexed ? cpu : L"null") +
                        L",\"processor_number\":" + (a.Indexed ? L"null" : cpu) + L"}";
                }
                else { writes += L"null"; }
                writes += L"}";
            }
            if (i) { processors += L","; }
            processors += L"{\"requested_cpu\":" + CpuJson(lane.Cpu) + L",\"pin_win32\":" + Number(lane.Pin) +
                L",\"write_success\":" + std::to_wstring(succeeded) + L",\"rejected_on_cpu\":" + std::to_wstring(rejectedHere) +
                L",\"unplaced_rejections\":" + std::to_wstring(unplaced) + L",\"accepted_unseen\":" +
                (r.Replayed ? std::to_wstring(missing) : L"null") + L",\"writes\":" + writes + L"]}";
        }
        matched &= r.Initial && r.Final && static_cast<uint64_t>(r.Initial->Events) + totalRejected == r.Final->Events &&
            r.Initial->LogBuffers == r.Final->LogBuffers && r.Initial->RealtimeBuffers == r.Final->RealtimeBuffers;
        const wchar_t* status = !available ? L"unavailable" : matched ? L"matched" : L"discrepancy";
        const auto guid = [](const GUID& id) { return IsEqualGUID(id, GUID_NULL) ? L"null" : mcpjson::Quote(GuidText(id)); };
        return L"{\"schema\":\"kn.etl_canary.v1\",\"status\":" + mcpjson::Quote(status) +
            L",\"stage\":" + (r.Failure ? mcpjson::Quote(r.Failure) : L"null") +
            L",\"win32\":" + Number(r.Error) +
            L",\"probe_loss\":" + (r.ProbeLoss ? L"true" : L"false") +
            L",\"session_id\":" + guid(r.SessionId) + L",\"provider_id\":" + guid(r.ProviderId) +
            L",\"etl_name\":" + (r.FileName.empty() ? L"null" : mcpjson::Quote(r.FileName)) +
            L",\"etl_sha256\":" + (r.Digest.empty() ? L"null" : mcpjson::Quote(r.Digest)) +
            L",\"etl_bytes\":" + (r.Digest.empty() ? L"null" : std::to_wstring(r.FileBytes)) +
            L",\"replay_complete\":" + (r.Replayed ? L"true" : L"false") +
            L",\"writer_tid\":" + (r.WriterTid ? std::to_wstring(r.WriterTid) : L"null") +
            L",\"initial_loss\":" + LossJson(r.Initial) + L",\"final_loss\":" + LossJson(r.Final) +
            L",\"start_win32\":" + Number(r.Start) + L",\"enable_win32\":" + Number(r.Enable) +
            L",\"stop_win32\":" + Number(r.Stop) + L",\"cleanup_query_win32\":" + Number(r.Cleanup) +
            L",\"unregister_win32\":" + Number(r.Unregister) +
            L",\"other_provider_records\":" + (r.Replayed ? std::to_wstring(r.Foreign) : L"null") +
            L",\"invalid_canary_records\":" + (r.Replayed ? std::to_wstring(r.Invalid) : L"null") +
            L",\"processors\":" + processors + L"]}";
    }

    bool Parse(const std::vector<std::wstring>& args, Run& run)
    {
        if (args.empty() || args[0].empty() || args[0].rfind(L"--", 0) == 0) { return false; }
        for (size_t i = 1; i < args.size(); ++i)
        {
            if (args[i] == L"--probe-loss" && !run.ProbeLoss) { run.ProbeLoss = true; continue; }
            if (args[i] != L"--cpu" || ++i == args.size() || run.Lanes.size() >= MaxCpus) { return false; }
            const auto& value = args[i];
            const auto colon = value.find(L':');
            uint64_t group = 0, number = 0;
            if (colon == value.npos || !commandinput::ParseDigits(value.substr(0, colon), 10, &group) ||
                !commandinput::ParseDigits(value.substr(colon + 1), 10, &number) || group > UINT16_MAX ||
                number >= sizeof(KAFFINITY) * 8) { return false; }
            const PROCESSOR_NUMBER cpu{static_cast<WORD>(group), static_cast<BYTE>(number), 0};
            if (std::any_of(run.Lanes.begin(), run.Lanes.end(), [&](const Lane& lane) { return SameCpu(lane.Cpu, cpu); }))
                { return false; }
            run.Lanes.push_back({cpu});
        }
        return true;
    }
}

int RunEtlCanary(const std::vector<std::wstring>& args)
{
    Run run;
    if (!Parse(args, run))
    {
        return WriteWithDistinctInput(STD_ERROR_HANDLE, args.empty() ? L"" : args[0], [] {
            std::wcerr << L"Usage: --etl-canary <local-directory> [--cpu <group:number>]... [--probe-loss]\n";
            return 2;
        }, true);
    }
    return WriteWithDistinctInput(STD_OUTPUT_HANDLE, args[0], [&] {
        std::filesystem::path dir;
        if (!symbol_artifacts::LocalRoot(args[0], &dir)) { run.Fail(L"local_directory"); }
        else
        {
            try { run.Capture(dir); } catch (...) { run.Fail(L"capture"); }
        }
        bool matched = false;
        if (!WriteCapabilityJson(Report(run, matched))) { return 3; }
        return matched ? 0 : 1;
    }, true);
}

bool EtlCanaryReceiptSelfTest()
{
    Run run;
    run.SessionId.Data1 = 101;
    run.ProviderId.Data1 = 102;
    run.WriterTid = GetCurrentThreadId();
    run.Replayed = true;
    run.Initial.emplace(EVENT_TRACE_PROPERTIES{});
    run.Final = run.Initial;
    run.Lanes.push_back({{3, 2, 0}});
    auto& lane = run.Lanes.front();
    lane.Pin = ERROR_SUCCESS;
    bool matched = false;
    const auto has = [&](const wchar_t* text) { return Report(run, matched).find(text) != std::wstring::npos; };
    Marker marker{run.SessionId, 0, 3, 2, 1};
    EVENT_RECORD row{};
    row.UserData = &marker;
    row.UserDataLength = sizeof(marker);
    row.UserContext = &run;
    auto& h = row.EventHeader;
    h.ProviderId = run.ProviderId;
    h.ThreadId = run.WriterTid;
    h.ProcessId = GetCurrentProcessId();
    h.EventDescriptor = {0, 1, 0, TRACE_LEVEL_INFORMATION, 0, 0, 1};
    h.Flags = EVENT_HEADER_FLAG_PROCESSOR_INDEX;
    row.BufferContext.ProcessorIndex = 257;
    for (USHORT id = 1; id <= WritesPerCpu; ++id)
    {
        auto& a = lane.Writes[id - 1];
        a.Code = ERROR_SUCCESS;
        a.Bytes = sizeof(marker);
        a.Before = a.After = lane.Cpu;
        marker.Id = h.EventDescriptor.Id = id;
        Run::Read(&row);
    }
    if (!has(L"\"processor_index\":257") || !matched) { return false; }
    Run::Read(&row);
    if (!has(L"\"deliveries\":2,\"etl_header\":null") || matched) { return false; }
    lane.Writes.back().Deliveries = 1;
    ++marker.Id;
    Run::Read(&row);
    if (!has(L"\"invalid_canary_records\":1") || matched || lane.Writes.back().Deliveries != 1) { return false; }
    run.Invalid = 0;
    h.ProviderId.Data1 ^= 1;
    Run::Read(&row);
    if (!has(L"\"other_provider_records\":1") || !matched) { return false; }
    auto& probe = lane.Writes[1];
    probe.Deliveries = 0;
    if (!has(L"\"accepted_unseen\":1") || matched) { return false; }
    run.ProbeLoss = true;
    probe.Code = ERROR_MORE_DATA;
    probe.Bytes += static_cast<ULONG>(Padding.size());
    if (!has(L"\"rejected_on_cpu\":1") || matched) { return false; } // The controller still reports zero.
    run.Final->Events = 1;
    if (!has(L"\"accepted_unseen\":0") || !matched) { return false; }
    ++probe.After->Group;
    if (!has(L"\"rejected_on_cpu\":0,\"unplaced_rejections\":1") || matched) { return false; }
    run.Replayed = false;
    run.Digest = std::wstring(64, L'a');
    run.FileBytes = 27;
    return has(L"\"accepted_unseen\":null") && !matched && has(L"\"status\":\"unavailable\"") &&
        has(L"\"deliveries\":null,\"etl_header\":null") && has(L"\"etl_bytes\":27,\"replay_complete\":false");
}
