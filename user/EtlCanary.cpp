#include "EtlProfile.h"
#include "ArtifactOutput.h"
#include "CommandInput.h"
#include "RuntimeCapabilities.h"
#include "SavedEtlInput.h"
#include "TraceCpuProbe.h"

#include <evntrace.h>
#include <evntcons.h>
#include <evntprov.h>
#include <objbase.h>
#include <array>
#include <cstddef>
#include <iostream>
#include <mutex>
#include <optional>
#include <thread>
#include <type_traits>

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

    struct TimedMarker
    {
        Marker Prefix;
        ULONGLONG ProcessCreated, ThreadCreated;
        LONGLONG IssuedQpc;
    };
    static_assert(sizeof(TimedMarker) == 48);

    ULONGLONG FileTicks(FILETIME value)
    {
        return (static_cast<ULONGLONG>(value.dwHighDateTime) << 32) | value.dwLowDateTime;
    }

    struct Attempt
    {
        std::optional<ULONG> Code;
        ULONG Bytes = 0, Deliveries = 0;
        std::optional<PROCESSOR_NUMBER> Before, After;
        USHORT HeaderCpu = 0, Logger = 0;
        bool Indexed = false;
        LONGLONG Begin = 0, End = 0, Recorded = 0;
        ULONG Record = 0;
    };

    struct Lane
    {
        PROCESSOR_NUMBER Cpu{};
        std::optional<DWORD> Pin;
        std::array<Attempt, WritesPerCpu> Writes{};
        const wchar_t* Placement = L"not_checked";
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

    // Retain only the scalar header fields used after CloseTrace.
    struct TraceCounts
    {
        ULONG ReservedFlags = 0, NumberOfProcessors = 0, LogFileMode = 0;
        ULONG BuffersWritten = 0, EventsLost = 0, BuffersLost = 0;
        LARGE_INTEGER PerfFreq{};
    };

    // Owned by the controller. Keep a reference to the original thread
    // object across join, even when Windows has already recycled its ID.
    struct WriterLifetime
    {
        DWORD Owner = 0, Tid = 0;
        ULONGLONG ProcessCreated = 0, Created = 0, CreatedAtExit = 0, Exited = 0;
        LONGLONG Release = 0, ExitObserved = 0;
        std::optional<ULONG> StartQuery, ExitQuery, ExitCode;

        DWORD ObserveStart(HANDLE thread)
        {
            const auto state = WaitForSingleObject(thread, 0);
            if (state != WAIT_TIMEOUT) { return state == WAIT_FAILED ? GetLastError() : ERROR_INVALID_STATE; }
            FILETIME process{}, created{}, ignored{}, kernel{}, user{};
            if (!(Owner = GetProcessIdOfThread(thread)) || !(Tid = GetThreadId(thread)) ||
                !GetProcessTimes(GetCurrentProcess(), &process, &ignored, &kernel, &user) ||
                !GetThreadTimes(thread, &created, &ignored, &kernel, &user)) { return GetLastError(); }
            ProcessCreated = FileTicks(process);
            Created = FileTicks(created);
            if (Owner != GetCurrentProcessId() || !ProcessCreated || Created < ProcessCreated) { return ERROR_INVALID_DATA; }
            LARGE_INTEGER qpc{};
            if (!QueryPerformanceCounter(&qpc) || qpc.QuadPart <= 0) { return ERROR_GEN_FAILURE; }
            Release = qpc.QuadPart;
            return ERROR_SUCCESS;
        }

        DWORD ObserveExit(HANDLE thread)
        {
            const auto state = WaitForSingleObject(thread, 0);
            if (state != WAIT_OBJECT_0) { return state == WAIT_FAILED ? GetLastError() : ERROR_INVALID_STATE; }
            LARGE_INTEGER qpc{};
            if (!QueryPerformanceCounter(&qpc) || qpc.QuadPart <= 0) { return ERROR_GEN_FAILURE; }
            ExitObserved = qpc.QuadPart;
            FILETIME created{}, exited{}, kernel{}, user{};
            DWORD code = 0;
            if (!GetThreadTimes(thread, &created, &exited, &kernel, &user) ||
                !GetExitCodeThread(thread, &code)) { return GetLastError(); }
            CreatedAtExit = FileTicks(created);
            Exited = FileTicks(exited);
            ExitCode = code;
            return ERROR_SUCCESS;
        }

        bool SameWriter(DWORD tid, ULONGLONG process, ULONGLONG thread) const
        {
            return StartQuery == 0u && Owner == GetCurrentProcessId() && Tid && Tid == tid &&
                ProcessCreated && ProcessCreated == process && Created >= ProcessCreated && Created == thread;
        }

        bool Complete() const
        {
            return ExitQuery == 0u && ExitCode == 0u && CreatedAtExit == Created && Exited >= Created &&
                Release > 0 && ExitObserved >= Release;
        }
    };

    struct Run
    {
        GUID SessionId{}, ProviderId{};
        bool ProbeLoss = false, Replayed = false, VerifyPlacement = false;
        DWORD WriterTid = 0;
        WriterLifetime Lifetime;
        ULONGLONG ProcessCreated = 0, ThreadCreated = 0;
        LONGLONG Frequency = 0;
        trace_cpu::Groups Before, After;
        std::optional<TraceCounts> Header;
        ULONG Records = 0, Buffers = 0;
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

        ULONG MarkerBytes() const { return VerifyPlacement ? sizeof(TimedMarker) : sizeof(Marker); }

        bool IdentifyWriter()
        {
            FILETIME process{}, thread{}, exit{}, kernel{}, user{};
            LARGE_INTEGER frequency{};
            if (!GetProcessTimes(GetCurrentProcess(), &process, &exit, &kernel, &user) ||
                !GetThreadTimes(GetCurrentThread(), &thread, &exit, &kernel, &user) ||
                !QueryPerformanceFrequency(&frequency))
            {
                Fail(L"writer_identity", GetLastError());
                return false;
            }
            ProcessCreated = FileTicks(process);
            ThreadCreated = FileTicks(thread);
            Frequency = frequency.QuadPart;
            if (!ProcessCreated || !ThreadCreated || Frequency <= 0) { Fail(L"writer_identity"); return false; }
            if (!Lifetime.SameWriter(WriterTid, ProcessCreated, ThreadCreated)) { Fail(L"writer_generation"); return false; }
            const auto error = trace_cpu::Topology(Before);
            if (error) { Fail(L"writer_topology", error); return false; }
            return true;
        }

        bool ClockMatches() const
        {
            return Header && Header->ReservedFlags == 1 && Frequency > 0 && Header->PerfFreq.QuadPart == Frequency;
        }

        bool CpuMapMatches() const
        {
            // No global index arithmetic for sparse or multi-group hosts.
            if (!Header || Before.size() != 1 || Before != After) { return false; }
            const auto count = Header->NumberOfProcessors;
            return count && count <= 64 && Before[0] == (~KAFFINITY{0} >> (64 - count));
        }

        bool FileMatches() const
        {
            return Header && Final && Header->LogFileMode == PrivateFile && Header->BuffersWritten &&
                Header->BuffersWritten == Buffers && Header->EventsLost == Final->Events &&
                Header->BuffersLost == Final->LogBuffers;
        }

        void PlanProcessors()
        {
            if (Lanes.empty())
            {
                GROUP_AFFINITY allowed{};
                if (!GetThreadGroupAffinity(GetCurrentThread(), &allowed)) { Fail(L"allowed_processors", GetLastError()); return; }
                const auto error = trace_cpu::AllowedMask(allowed.Group, 0, allowed.Mask);
                if (error) { Fail(L"allowed_processors", error); return; }
                for (BYTE n = 0; n < sizeof(KAFFINITY) * 8 && Lanes.size() < 2; ++n)
                {
                    if (allowed.Mask & (KAFFINITY{1} << n)) { Lanes.push_back({{allowed.Group, n, 0}}); }
                }
            }
            if (Lanes.empty()) { Fail(L"allowed_processors"); return; }
            // Inspect every requested group before the first pin narrows the
            // worker's mask. A hard group assignment alone can widen affinity.
            for (auto& lane : Lanes)
            {
                KAFFINITY allowed = 0;
                const auto error = trace_cpu::AllowedMask(lane.Cpu.Group, lane.Cpu.Number, allowed);
                if (error) { lane.Placement = L"query_failed"; lane.Pin = error; }
                else if (!(allowed & (KAFFINITY{1} << lane.Cpu.Number)))
                {
                    lane.Placement = L"outside_affinity";
                    lane.Pin = ERROR_ACCESS_DENIED;
                }
                else { lane.Placement = L"permitted"; }
            }
        }

        static DWORD Pin(const PROCESSOR_NUMBER& cpu)
        {
            GROUP_AFFINITY current{};
            if (!GetThreadGroupAffinity(GetCurrentThread(), &current)) { return GetLastError(); }
            GROUP_AFFINITY desired{};
            desired.Group = cpu.Group;
            desired.Mask = KAFFINITY{1} << cpu.Number;
            if (current.Group == cpu.Group)
            {
                if (SetThreadAffinityMask(GetCurrentThread(), desired.Mask)) { return ERROR_SUCCESS; }
            }
            else if (SetThreadGroupAffinity(GetCurrentThread(), &desired, nullptr)) { return ERROR_SUCCESS; }
            const DWORD error = GetLastError();
            return error ? error : ERROR_GEN_FAILURE;
        }

        void WriteMarkers(REGHANDLE registration)
        {
            WriterTid = GetCurrentThreadId();
            if (VerifyPlacement && !IdentifyWriter()) { return; }
            PlanProcessors();
            for (size_t i = 0; i < Lanes.size(); ++i)
            {
                auto& lane = Lanes[i];
                if (!lane.Pin) { lane.Pin = Pin(lane.Cpu); }
                if (*lane.Pin)
                {
                    Fail(L"pin_writer", *lane.Pin);
                    continue;
                }
                for (unsigned slot = 0; slot < WritesPerCpu; ++slot)
                {
                    auto& a = lane.Writes[slot];
                    const auto id = static_cast<USHORT>(i * WritesPerCpu + slot + 1);
                    const bool large = Oversized(ProbeLoss, i, slot);
                    const BYTE version = VerifyPlacement ? 2 : 1;
                    TimedMarker marker{{SessionId, id, lane.Cpu.Group, lane.Cpu.Number, version}, ProcessCreated, ThreadCreated, 0};
                    EVENT_DESCRIPTOR descriptor{id, version, 0, TRACE_LEVEL_INFORMATION, 0, 0, 1};
                    EVENT_DATA_DESCRIPTOR data[2]{};
                    EventDataDescCreate(&data[0], &marker, MarkerBytes());
                    EventDataDescCreate(&data[1], Padding.data(), static_cast<ULONG>(Padding.size()));
                    GetCurrentProcessorNumberEx(&a.Before.emplace());
                    if (!SameCpu(*a.Before, lane.Cpu)) { Fail(L"writer_affinity"); break; }
                    LARGE_INTEGER tick{};
                    if (VerifyPlacement)
                    {
                        if (!QueryPerformanceCounter(&tick)) { Fail(L"clock_before", GetLastError()); break; }
                        marker.IssuedQpc = a.Begin = tick.QuadPart;
                    }
                    const ULONG code = EventWrite(registration, &descriptor, large ? 2 : 1, data);
                    if (VerifyPlacement)
                    {
                        if (!QueryPerformanceCounter(&tick)) { Fail(L"clock_after", GetLastError()); }
                        else { a.End = tick.QuadPart; }
                    }
                    GetCurrentProcessorNumberEx(&a.After.emplace());
                    a.Code = code;
                    a.Bytes = MarkerBytes() + (large ? static_cast<ULONG>(Padding.size()) : 0);
                    if (!SameCpu(*a.After, lane.Cpu)) { Fail(L"writer_affinity"); break; }
                }
            }
            if (VerifyPlacement)
            {
                const auto error = trace_cpu::Topology(After);
                if (error) { Fail(L"recheck_topology", error); }
            }
        }

        static ULONG WINAPI Buffer(EVENT_TRACE_LOGFILEW* file)
        {
            ++static_cast<Run*>(file->Context)->Buffers;
            return TRUE;
        }

        static VOID WINAPI Read(EVENT_RECORD* e)
        {
            auto& r = *static_cast<Run*>(e->UserContext);
            ++r.Records;
            const auto& h = e->EventHeader;
            if (!IsEqualGUID(h.ProviderId, r.ProviderId)) { ++r.Foreign; return; }
            const auto& d = h.EventDescriptor;
            if (!d.Id || d.Id > r.Lanes.size() * WritesPerCpu || !e->UserData || e->UserDataLength < r.MarkerBytes())
                { ++r.Invalid; return; }
            auto& lane = r.Lanes[(d.Id - 1) / WritesPerCpu];
            auto& a = lane.Writes[(d.Id - 1) % WritesPerCpu];
            TimedMarker timed{};
            std::memcpy(&timed, e->UserData, r.MarkerBytes());
            const auto& m = timed.Prefix;
            if (r.VerifyPlacement && (timed.ProcessCreated != r.ProcessCreated || timed.ThreadCreated != r.ThreadCreated ||
                timed.IssuedQpc != a.Begin)) { ++r.Invalid; return; }
            if (!a.Code || e->UserDataLength != a.Bytes || !IsEqualGUID(m.Session, r.SessionId) || m.Id != d.Id ||
                m.Group != lane.Cpu.Group || m.Number != lane.Cpu.Number || m.Version != (r.VerifyPlacement ? 2 : 1) ||
                (h.Flags & (EVENT_HEADER_FLAG_CLASSIC_HEADER | EVENT_HEADER_FLAG_TRACE_MESSAGE | EVENT_HEADER_FLAG_STRING_ONLY)) ||
                h.ProcessId != GetCurrentProcessId() || h.ThreadId != r.WriterTid || d.Version != m.Version || d.Channel ||
                d.Level != TRACE_LEVEL_INFORMATION || d.Opcode || d.Task || d.Keyword != 1)
                { ++r.Invalid; return; }
            if (++a.Deliveries == 1)
            {
                a.Indexed = (h.Flags & EVENT_HEADER_FLAG_PROCESSOR_INDEX) != 0;
                a.HeaderCpu = static_cast<USHORT>(GetEventProcessorIndex(e));
                a.Logger = e->BufferContext.LoggerId;
                a.Recorded = h.TimeStamp.QuadPart;
                a.Record = r.Records;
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
            log.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD | (VerifyPlacement ? PROCESS_TRACE_MODE_RAW_TIMESTAMP : 0);
            if (VerifyPlacement) { log.BufferCallback = Buffer; }
            log.Context = this;
            log.EventRecordCallback = Read;
            auto reader = OpenTraceW(&log);
            bool complete = false;
            if (reader == INVALID_PROCESSTRACE_HANDLE) { Fail(L"open_recording", GetLastError()); }
            else
            {
                const auto processed = ProcessTrace(&reader, 1, nullptr, nullptr);
                if (VerifyPlacement)
                {
                    const auto& h = log.LogfileHeader;
                    Header = TraceCounts{h.ReservedFlags, h.NumberOfProcessors, h.LogFileMode, h.BuffersWritten,
                        h.EventsLost, h.BuffersLost, h.PerfFreq};
                }
                const auto closed = CloseTrace(reader);
                if (processed) { Fail(L"process_recording", processed); }
                if (closed) { Fail(L"close_reader", closed); }
                complete = !processed && !closed;
            }
            if (!input.Revalidated()) { Fail(L"recording_changed"); return; }
            Digest = input.File.Sha256;
            FileBytes = input.File.Bytes();
            Replayed = complete;
            if (Replayed && VerifyPlacement)
            {
                if (!ClockMatches()) { Fail(L"clock_contract"); }
                if (!CpuMapMatches()) { Fail(L"processor_mapping"); }
            }
        }

        void StartWriter(REGHANDLE registration)
        {
            // The controller takes the live sample before the worker may
            // identify itself or emit any marker. No polling by thread ID.
            std::mutex gate;
            std::unique_lock hold(gate);
            std::thread writer([&] {
                try
                {
                    if (VerifyPlacement)
                    {
                        std::lock_guard ready(gate);
                        if (Lifetime.StartQuery != 0u) { return; }
                    }
                    WriteMarkers(registration);
                }
                catch (...) { Fail(L"writer"); }
            });
            std::unique_ptr<void, decltype(&CloseHandle)> observed(nullptr, &CloseHandle);
            if (VerifyPlacement)
            {
                HANDLE handle = nullptr;
                if (!DuplicateHandle(GetCurrentProcess(), writer.native_handle(), GetCurrentProcess(), &handle,
                    THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, 0)) { Lifetime.StartQuery = GetLastError(); }
                else
                {
                    observed.reset(handle);
                    Lifetime.StartQuery = Lifetime.ObserveStart(handle);
                }
                if (*Lifetime.StartQuery) { Fail(L"writer_lifetime_start", Lifetime.StartQuery); }
            }
            hold.unlock();
            writer.join();
            if (observed)
            {
                Lifetime.ExitQuery = Lifetime.ObserveExit(observed.get());
                if (*Lifetime.ExitQuery) { Fail(L"writer_lifetime_exit", Lifetime.ExitQuery); }
            }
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
                try { StartWriter(registered); }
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
            if (!trace.Handle && Cleanup == static_cast<ULONG>(ERROR_WMI_INSTANCE_NOT_FOUND)) { Replay(path.wstring(), raw); }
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

    const wchar_t* Boolean(bool value) { return value ? L"true" : L"false"; }

    std::wstring MasksJson(const trace_cpu::Groups& masks)
    {
        std::wstring json = L"[";
        for (auto mask : masks)
        {
            if (json.size() > 1) { json += L","; }
            json += mcpjson::Quote(std::to_wstring(mask));
        }
        return json + L"]";
    }

    std::wstring LifetimeJson(const Run& r, bool& matched)
    {
        const auto& life = r.Lifetime;
        if (!life.StartQuery) { matched = false; return L"null"; }
        const bool observed = life.StartQuery == 0u && life.ExitQuery == 0u && r.WriterTid && r.ProcessCreated && r.ThreadCreated;
        const bool same = observed && life.SameWriter(r.WriterTid, r.ProcessCreated, r.ThreadCreated) && life.Complete();
        bool attempted = false, enclosed = true;
        for (const auto& lane : r.Lanes)
        {
            for (const auto& write : lane.Writes)
            {
                if (!write.Code) { continue; }
                attempted = true;
                enclosed &= life.Release <= write.Begin && write.Begin <= write.End && write.End <= life.ExitObserved;
            }
        }
        matched &= same && attempted && enclosed;
        const auto ticks = [](auto value) { return value ? mcpjson::Quote(std::to_wstring(value)) : L"null"; };
        return L"{\"start_query_win32\":" + Number(life.StartQuery) + L",\"exit_query_win32\":" + Number(life.ExitQuery) +
            L",\"owner_pid\":" + (life.Owner ? std::to_wstring(life.Owner) : L"null") +
            L",\"thread_id\":" + (life.Tid ? std::to_wstring(life.Tid) : L"null") +
            L",\"process_create_filetime\":" + ticks(life.ProcessCreated) + L",\"thread_create_filetime\":" + ticks(life.Created) +
            L",\"thread_create_filetime_at_exit\":" + ticks(life.CreatedAtExit) +
            L",\"thread_exit_filetime\":" + ticks(life.Exited) + L",\"thread_exit_code\":" + Number(life.ExitCode) +
            L",\"writer_release_qpc\":" + ticks(life.Release) + L",\"writer_exit_observed_qpc\":" + ticks(life.ExitObserved) +
            L",\"lifetime_matched\":" + (observed ? Boolean(same) : L"null") +
            L",\"writes_enclosed\":" + (attempted && life.Release && life.ExitObserved ? Boolean(enclosed) : L"null") + L"}";
    }

    std::wstring PlacementJson(const Run& r, const std::wstring& lifetime)
    {
        const auto ticks = [](auto value) { return value ? mcpjson::Quote(std::to_wstring(value)) : L"null"; };
        std::wstring info = L",\"canary_placement\":{\"writer_pid\":" +
            (r.WriterTid ? std::to_wstring(GetCurrentProcessId()) : L"null") +
            L",\"process_create_filetime\":" + ticks(r.ProcessCreated) + L",\"thread_create_filetime\":" + ticks(r.ThreadCreated) +
            L",\"qpc_frequency\":" + ticks(r.Frequency) +
            L",\"cpu_masks_before\":" + MasksJson(r.Before) + L",\"cpu_masks_after\":" + MasksJson(r.After) +
            L",\"writer_lifetime\":" + lifetime + L",\"execution_observed\":false,\"etl_accounting\":";
        if (!r.Header || !r.Replayed) { return info + L"null}"; }
        const auto& h = *r.Header;
        return info + L"{\"clock_type\":" + std::to_wstring(h.ReservedFlags) +
            L",\"perf_frequency\":" + mcpjson::Quote(std::to_wstring(h.PerfFreq.QuadPart)) +
            L",\"processors\":" + std::to_wstring(h.NumberOfProcessors) + L",\"log_mode\":" + std::to_wstring(h.LogFileMode) +
            L",\"events_lost\":" + std::to_wstring(h.EventsLost) + L",\"buffers_lost\":" + std::to_wstring(h.BuffersLost) +
            L",\"buffers_written\":" + std::to_wstring(h.BuffersWritten) + L",\"buffers_processed\":" + std::to_wstring(r.Buffers) +
            L",\"records\":" + std::to_wstring(r.Records) +
            L",\"qpc_clock_matched\":" + Boolean(r.ClockMatches()) +
            L",\"processor_map_matched\":" + Boolean(r.CpuMapMatches()) +
            L",\"file_counts_matched\":" + (r.Final ? Boolean(r.FileMatches()) : L"null") + L"}}";
    }

    std::wstring Report(const Run& r, bool& matched)
    {
        std::wstring processors = L"[";
        unsigned totalRejected = 0;
        const bool available = !r.Failure && r.Replayed && r.Initial && r.Final && !r.Lanes.empty();
        matched = available && !r.Invalid;
        std::wstring lifetime;
        if (r.VerifyPlacement)
        {
            lifetime = LifetimeJson(r, matched);
            matched &= r.WriterTid && r.ProcessCreated && r.ThreadCreated && r.ClockMatches() && r.CpuMapMatches() &&
                r.FileMatches();
        }
        LONGLONG previous = 0;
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
                matched &= lane.Pin == 0u && placed && *a.Code == expected && a.Bytes == r.MarkerBytes() + (large ? Padding.size() : 0) &&
                    a.Deliveries == (large ? 0u : 1u);
                if (slot) { writes += L","; }
                writes += L"{\"event_id\":" + std::to_wstring(i * WritesPerCpu + slot + 1) +
                    L",\"payload_bytes\":" + (a.Code ? std::to_wstring(a.Bytes) : L"null") +
                    L",\"write_win32\":" + Number(a.Code) + L",\"cpu_before\":" + (a.Before ? CpuJson(*a.Before) : L"null") +
                    L",\"cpu_after\":" + (a.After ? CpuJson(*a.After) : L"null");
                if (r.VerifyPlacement)
                {
                    const bool bracket = a.Code && a.Begin > 0 && a.Begin >= previous && a.End >= a.Begin;
                    matched &= bracket;
                    if (a.Code) { previous = a.End; }
                    writes += L",\"canary_begin_qpc\":" + (a.Begin ? mcpjson::Quote(std::to_wstring(a.Begin)) : L"null") +
                        L",\"canary_end_qpc\":" + (a.End ? mcpjson::Quote(std::to_wstring(a.End)) : L"null") +
                        L",\"ordered_bracket\":" + (a.Code ? std::wstring(Boolean(bracket)) : L"null");
                }
                writes += L",\"deliveries\":" + (r.Replayed ? std::to_wstring(a.Deliveries) : L"null") + L",\"etl_header\":";
                if (r.Replayed && a.Deliveries == 1)
                {
                    const auto cpu = std::to_wstring(a.HeaderCpu);
                    writes += L"{\"logger_id\":" + std::to_wstring(a.Logger) +
                        L",\"processor_index\":" + (a.Indexed ? cpu : L"null") +
                        L",\"processor_number\":" + (a.Indexed ? L"null" : cpu);
                    if (r.VerifyPlacement)
                    {
                        const bool same = !lane.Cpu.Group && a.HeaderCpu == lane.Cpu.Number &&
                            r.Header && a.HeaderCpu < r.Header->NumberOfProcessors;
                        const bool enclosed = a.Begin > 0 && a.Begin <= a.Recorded && a.Recorded <= a.End;
                        matched &= same && enclosed && a.Record && a.Record <= r.Records;
                        writes += L",\"record_ordinal\":" + std::to_wstring(a.Record) +
                            L",\"canary_raw_timestamp\":" + mcpjson::Quote(std::to_wstring(a.Recorded)) +
                            L",\"etl_cpu_matched\":" + (r.CpuMapMatches() ? Boolean(same) : L"null") +
                            L",\"etl_time_enclosed\":" + (r.ClockMatches() ? Boolean(enclosed) : L"null");
                    }
                    writes += L"}";
                }
                else { writes += L"null"; }
                writes += L"}";
            }
            if (i) { processors += L","; }
            processors += L"{\"requested_cpu\":" + CpuJson(lane.Cpu) + L",\"pin_win32\":" + Number(lane.Pin) +
                ((r.VerifyPlacement || (lane.Pin && *lane.Pin)) ? L",\"pin_policy\":" + mcpjson::Quote(lane.Placement) : L"") +
                L",\"write_success\":" + std::to_wstring(succeeded) + L",\"rejected_on_cpu\":" + std::to_wstring(rejectedHere) +
                L",\"unplaced_rejections\":" + std::to_wstring(unplaced) + L",\"accepted_unseen\":" +
                (r.Replayed ? std::to_wstring(missing) : L"null") + L",\"writes\":" + writes + L"]}";
        }
        matched &= r.Initial && r.Final && static_cast<uint64_t>(r.Initial->Events) + totalRejected == r.Final->Events &&
            r.Initial->LogBuffers == r.Final->LogBuffers && r.Initial->RealtimeBuffers == r.Final->RealtimeBuffers;
        const wchar_t* status = !available ? L"unavailable" : matched ? L"matched" : L"discrepancy";
        const auto guid = [](const GUID& id) { return IsEqualGUID(id, GUID_NULL) ? L"null" : mcpjson::Quote(GuidText(id)); };
        return std::wstring(r.VerifyPlacement ? L"{\"schema\":\"kn.etl_canary.v2\"" : L"{\"schema\":\"kn.etl_canary.v1\"") +
            L",\"status\":" + mcpjson::Quote(status) +
            L",\"stage\":" + (r.Failure ? mcpjson::Quote(r.Failure) : L"null") +
            L",\"win32\":" + Number(r.Error) +
            L",\"probe_loss\":" + (r.ProbeLoss ? L"true" : L"false") +
            L",\"session_id\":" + guid(r.SessionId) + L",\"provider_id\":" + guid(r.ProviderId) +
            L",\"etl_name\":" + (r.FileName.empty() ? L"null" : mcpjson::Quote(r.FileName)) +
            L",\"etl_sha256\":" + (r.Digest.empty() ? L"null" : mcpjson::Quote(r.Digest)) +
            L",\"etl_bytes\":" + (r.Digest.empty() ? L"null" : std::to_wstring(r.FileBytes)) +
            L",\"replay_complete\":" + (r.Replayed ? L"true" : L"false") +
            L",\"writer_tid\":" + (r.WriterTid ? std::to_wstring(r.WriterTid) : L"null") +
            (r.VerifyPlacement ? PlacementJson(r, lifetime) : L"") +
            L",\"initial_loss\":" + LossJson(r.Initial) + L",\"final_loss\":" + LossJson(r.Final) +
            L",\"start_win32\":" + Number(r.Start) + L",\"enable_win32\":" + Number(r.Enable) +
            L",\"stop_win32\":" + Number(r.Stop) + L",\"cleanup_query_win32\":" + Number(r.Cleanup) +
            L",\"unregister_win32\":" + Number(r.Unregister) +
            L",\"other_provider_records\":" + (r.Replayed ? std::to_wstring(r.Foreign) : L"null") +
            L",\"invalid_canary_records\":" + (r.Replayed ? std::to_wstring(r.Invalid) : L"null") +
            L",\"processors\":" + processors + L"]}";
    }

    bool PlacementSelfTest()
    {
        Run r;
        r.VerifyPlacement = true;
        r.Replayed = true;
        r.SessionId.Data1 = 1;
        r.ProviderId.Data1 = 2;
        r.ProcessCreated = 100;
        r.ThreadCreated = 200;
        r.WriterTid = GetCurrentThreadId();
        auto& life = r.Lifetime;
        life.Owner = GetCurrentProcessId();
        life.Tid = r.WriterTid;
        life.ProcessCreated = r.ProcessCreated;
        life.Created = life.CreatedAtExit = r.ThreadCreated;
        life.Exited = 300;
        life.StartQuery = life.ExitQuery = life.ExitCode = 0;
        life.Release = 100;
        life.ExitObserved = 510;
        r.Before = r.After = {3};
        r.Initial.emplace(EVENT_TRACE_PROPERTIES{});
        r.Final = r.Initial;
        auto& h = r.Header.emplace();
        h.LogFileMode = PrivateFile;
        h.BuffersWritten = r.Buffers = 2;
        h.PerfFreq.QuadPart = r.Frequency = 1000;
        h.ReservedFlags = 1;
        h.NumberOfProcessors = 2;
        r.Lanes.push_back({{0, 1, 0}});
        auto& lane = r.Lanes.front();
        lane.Pin = ERROR_SUCCESS;
        lane.Placement = L"permitted";
        TimedMarker marker{{r.SessionId, 0, 0, 1, 2}, r.ProcessCreated, r.ThreadCreated, 0};
        EVENT_RECORD row{};
        row.UserData = &marker;
        row.UserDataLength = sizeof(marker);
        row.UserContext = &r;
        auto& event = row.EventHeader;
        event.ProviderId = r.ProviderId;
        event.ThreadId = r.WriterTid;
        event.ProcessId = GetCurrentProcessId();
        event.EventDescriptor = {0, 2, 0, TRACE_LEVEL_INFORMATION, 0, 0, 1};
        event.Flags = EVENT_HEADER_FLAG_PROCESSOR_INDEX;
        row.BufferContext.ProcessorIndex = 1;
        bool matched = false;
        const auto accepted = [&]() { Report(r, matched); return matched; };
        for (USHORT i = 1; i <= WritesPerCpu; ++i)
        {
            auto& a = lane.Writes[i - 1];
            a.Code = ERROR_SUCCESS;
            a.Bytes = sizeof(marker);
            a.Before = a.After = lane.Cpu;
            a.Begin = marker.IssuedQpc = 100 * i;
            a.End = a.Begin + 10;
            marker.Prefix.Id = event.EventDescriptor.Id = i;
            event.TimeStamp.QuadPart = a.Begin + 5;
            Run::Read(&row);
        }
        if (!accepted()) { return false; }
        auto& last = lane.Writes.back();
        const auto refuses = [&](auto& field, auto replacement)
        {
            const auto previous = field;
            field = static_cast<std::decay_t<decltype(field)>>(replacement);
            const bool rejected = !accepted();
            field = previous;
            return rejected;
        };
        // Even perfectly consistent ETL markers cannot certify the wrong
        // object, an unobserved termination or a write outside the gate.
        if (!refuses(life.Owner, life.Owner + 1) || !refuses(life.Tid, life.Tid + 1) ||
            !refuses(life.ProcessCreated, 101) || !refuses(life.Created, 201) ||
            !refuses(life.CreatedAtExit, 201) || !refuses(life.Exited, 199) ||
            !refuses(life.StartQuery, std::nullopt) || !refuses(life.ExitQuery, ERROR_INVALID_HANDLE) ||
            !refuses(life.ExitCode, std::nullopt) || !refuses(life.ExitCode, 1u) ||
            !refuses(life.Release, 101) || !refuses(life.ExitObserved, 509)) { return false; }
        if (!refuses(last.Recorded, last.Begin - 1) || !refuses(last.Recorded, last.End + 1) ||
            !refuses(last.HeaderCpu, 0) || !refuses(last.Begin, lane.Writes[3].End - 1) ||
            !refuses(h.ReservedFlags, 2) || !refuses(h.PerfFreq.QuadPart, 999) ||
            !refuses(h.BuffersWritten, 1) || !refuses(h.EventsLost, 1) || !refuses(h.BuffersLost, 1) ||
            !refuses(h.NumberOfProcessors, 3) || !refuses(r.After.front(), 1)) { return false; }
        r.Before = r.After = {3, 3};
        if (accepted()) { return false; }
        r.Before = r.After = {3};
        const auto rejectsEvent = [&]()
        {
            Run::Read(&row);
            const bool rejected = r.Invalid == 1 && last.Deliveries == 1 && !accepted();
            r.Invalid = 0;
            return rejected;
        };
        ++marker.ProcessCreated;
        if (!rejectsEvent()) { return false; }
        --marker.ProcessCreated;
        ++marker.ThreadCreated;
        if (!rejectsEvent()) { return false; }
        --marker.ThreadCreated;
        ++marker.IssuedQpc;
        if (!rejectsEvent()) { return false; }
        --marker.IssuedQpc;
        row.UserDataLength = sizeof(Marker);
        if (!rejectsEvent()) { return false; }
        row.UserDataLength = sizeof(marker);
        if (!accepted()) { return false; }
        Run::Read(&row);
        return last.Deliveries == 2 && !accepted();
    }

    bool Parse(const std::vector<std::wstring>& args, Run& run)
    {
        if (args.empty() || args[0].empty() || args[0].rfind(L"--", 0) == 0) { return false; }
        for (size_t i = 1; i < args.size(); ++i)
        {
            if (args[i] == L"--probe-loss" && !run.ProbeLoss) { run.ProbeLoss = true; continue; }
            if (args[i] == L"--verify-placement" && !run.VerifyPlacement) { run.VerifyPlacement = true; continue; }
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
            std::wcerr << L"Usage: --etl-canary <local-directory> [--cpu <group:number>]... [--probe-loss] [--verify-placement]\n";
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
    if (!PlacementSelfTest()) { return false; }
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
