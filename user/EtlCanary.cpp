#include "EtlProfile.h"
#include "ArtifactOutput.h"
#include "CommandInput.h"
#include "ContentHash.h"
#include "ExecutableImage.h"
#include "ReferenceArtifact.h"
#include "RuntimeCapabilities.h"
#include "SavedEtlInput.h"
#include "TraceCpuProbe.h"
#include "TraceJsonFields.h"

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

    // This site is fixed by the controller. No input supplies a PID or memory address.
    __declspec(noinline) uint64_t CaptureSite()
    {
#if defined(_M_X64) && !defined(_M_ARM64EC)
        CONTEXT context{};
        RtlCaptureContext(&context);
        if ((context.ContextFlags & CONTEXT_CONTROL) == CONTEXT_CONTROL) { return context.Rip; }
#endif
        return 0;
    }

    using CodeBytes = std::array<BYTE, 32>;

    struct ContextMarker
    {
        LONGLONG ReadBegin = 0, CaptureBegin = 0, CaptureEnd = 0, ReadEnd = 0;
        uint64_t ImageBase = 0, Pc = 0;
        CodeBytes Bytes{};
        std::array<char, 64> FileSha256{};
    };

    struct CodeMarker
    {
        TimedMarker Timed;
        ContextMarker Context;
    };
    static_assert(sizeof(ContextMarker) == 144 && offsetof(CodeMarker, Context) == 48 && sizeof(CodeMarker) == 192);

    struct ContextCheck
    {
        ContextMarker Marker;
        std::optional<bool> Before, After;

        bool Ordered(LONGLONG previous, LONGLONG issued) const
        {
            const auto& m = Marker;
            return m.ReadBegin > 0 && previous <= m.ReadBegin && m.ReadBegin <= m.CaptureBegin &&
                m.CaptureBegin <= m.CaptureEnd && m.CaptureEnd <= m.ReadEnd && m.ReadEnd <= issued;
        }
    };

    struct CodeSite
    {
        std::wstring Pin, Digest, WindowHash;
        uint64_t Base = 0, Pc = 0, Offset = 0;
        uint32_t Size = 0;
        CodeBytes Window{};
        std::optional<bool> Before, After, Revalidated;

        bool PageMatches(const MEMORY_BASIC_INFORMATION& page) const
        {
            const auto start = reinterpret_cast<uint64_t>(page.BaseAddress);
            return Base && reinterpret_cast<uint64_t>(page.AllocationBase) == Base && start >= Base && Pc >= start &&
                Pc - start < page.RegionSize && Window.size() <= page.RegionSize - (Pc - start) &&
                page.State == MEM_COMMIT && page.Type == MEM_IMAGE && page.Protect == PAGE_EXECUTE_READ;
        }

        bool Observe(CodeBytes& bytes) const
        {
            const auto p = reinterpret_cast<const void*>(Pc);
            MEMORY_BASIC_INFORMATION first{}, last{};
            SIZE_T read = 0;
            return Base == reinterpret_cast<uint64_t>(GetModuleHandleW(nullptr)) &&
                VirtualQuery(p, &first, sizeof(first)) == sizeof(first) && PageMatches(first) &&
                ReadProcessMemory(GetCurrentProcess(), p, bytes.data(), bytes.size(), &read) && read == bytes.size() &&
                VirtualQuery(p, &last, sizeof(last)) == sizeof(last) && PageMatches(last) &&
                first.BaseAddress == last.BaseAddress && first.RegionSize == last.RegionSize && bytes == Window;
        }

        const wchar_t* Prepare(etl_profile::SavedEtlInput& input)
        {
            std::wstring name(32768, L'\0');
            const auto length = GetModuleFileNameW(nullptr, name.data(), static_cast<DWORD>(name.size()));
            if (!length || length >= name.size()) { return L"executable_path"; }
            name.resize(length);
            if (!input.OpenForHandleReads(name, ReferenceArtifactMaxBytes)) { return L"executable_unavailable"; }
            Digest = input.File.Sha256;
            if (Digest != Pin) { return L"executable_digest_mismatch"; }
            Base = reinterpret_cast<uint64_t>(GetModuleHandleW(nullptr));
            Pc = CaptureSite();
            if (const auto failure = LoadWindow(input)) { return failure; }
            CodeBytes bytes{};
            Before = Observe(bytes);
            return *Before ? nullptr : L"controller_code_before";
        }

        // File-only path shared with replay. Recorded addresses are coordinates
        // in the saved image and must never reach Observe or CaptureSite.
        const wchar_t* LoadWindow(const etl_profile::SavedEtlInput& input)
        {
            if (!Base || Pc <= Base || Pc - Base > UINT32_MAX) { return L"context_site_unavailable"; }
            const auto rva = static_cast<uint32_t>(Pc - Base);
            executable_image::DiskPeMetadata pe;
            if (!executable_image::ReadDiskPeIdentityHandle(input.File.Handle(), &pe, nullptr) ||
                pe.Machine != IMAGE_FILE_MACHINE_AMD64 || pe.OptionalMagic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
                !executable_image::FileBackedRvaRange(pe, rva, static_cast<uint32_t>(Window.size()), Offset))
            { return L"context_image_layout"; }
            const auto* section = executable_image::FindDiskSectionForRva(pe, rva);
            std::vector<uint8_t> fileBytes;
            if (!section || !section->Executable || section->Writable || rva < pe.SizeOfHeaders ||
                !executable_image::ReadFileBytesAt(input.File.Handle(), Offset, static_cast<uint32_t>(Window.size()), &fileBytes) ||
                fileBytes.size() != Window.size()) { return L"context_file_window"; }
            Size = pe.SizeOfImage;
            std::copy(fileBytes.begin(), fileBytes.end(), Window.begin());
            WindowHash = ContentHash::Bytes(fileBytes);
            return WindowHash.empty() ? L"context_window_hash" : nullptr;
        }

        static bool Clock(LONGLONG& value)
        {
            LARGE_INTEGER qpc{};
            if (!QueryPerformanceCounter(&qpc) || qpc.QuadPart <= 0) { return false; }
            value = qpc.QuadPart;
            return true;
        }

        const wchar_t* Capture(ContextCheck& sample) const
        {
            auto& m = sample.Marker;
            if (!Clock(m.ReadBegin)) { return L"context_clock"; }
            sample.Before = Observe(m.Bytes);
            if (!*sample.Before) { return L"writer_code_before"; }
            if (!Clock(m.CaptureBegin)) { return L"context_clock"; }
            m.Pc = CaptureSite();
            if (!Clock(m.CaptureEnd)) { return L"context_clock"; }
            CodeBytes after{};
            sample.After = Observe(after);
            if (!Clock(m.ReadEnd)) { return L"context_clock"; }
            if (!*sample.After) { return L"writer_code_after"; }
            if (m.Pc != Pc) { return L"writer_context_site"; }
            m.ImageBase = Base;
            // Pin is canonical lowercase ASCII after NormalizeDigest.
            if (Pin.size() != m.FileSha256.size()) { return L"executable_digest_mismatch"; }
            std::transform(Pin.begin(), Pin.end(), m.FileSha256.begin(), [](wchar_t c) { return static_cast<char>(c); });
            return nullptr;
        }

        bool Matches(const ContextCheck& sample) const
        {
            const auto& m = sample.Marker;
            return sample.Before == true && sample.After == true && Pc > Base && Base && m.Pc == Pc &&
                m.ImageBase == Base && m.Bytes == Window && Pin.size() == m.FileSha256.size() &&
                std::equal(Pin.begin(), Pin.end(), m.FileSha256.begin());
        }

        void Finish(etl_profile::SavedEtlInput& input)
        {
            CodeBytes bytes{};
            After = CaptureSite() == Pc && Observe(bytes);
            Revalidated = input.Revalidated();
        }
    };

    ULONGLONG FileTicks(FILETIME value)
    {
        return (static_cast<ULONGLONG>(value.dwHighDateTime) << 32) | value.dwLowDateTime;
    }

    struct Attempt
    {
        std::optional<ContextCheck> Context;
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

        bool SameWriter(DWORD pid, DWORD tid, ULONGLONG process, ULONGLONG thread) const
        {
            return StartQuery == 0u && Owner && Owner == pid && Tid && Tid == tid &&
                ProcessCreated && ProcessCreated == process && Created >= ProcessCreated && Created == thread;
        }

        bool Complete() const
        {
            return ExitQuery == 0u && ExitCode == 0u && CreatedAtExit == Created && Exited >= Created &&
                Release > 0 && ExitObserved >= Release;
        }
    };

    // The optional parent already holds the child's process handle. It
    // duplicates this limited thread handle while the worker waits on the
    // start mutex. Neither side opens another process or thread by number.
    DWORD WaitForWriterWitness(HANDLE thread, const GUID& session)
    {
        const auto input = GetStdHandle(STD_INPUT_HANDLE);
        const auto channel = GetStdHandle(STD_ERROR_HANDLE);
        const auto tid = GetThreadId(thread);
        if (!tid) { return GetLastError(); }
        struct Greeting
        {
            ULONG Magic, Pid, Tid, Reserved;
            uint64_t Thread;
            GUID Session;
        };
        static_assert(sizeof(Greeting) == 40);
        const Greeting hello{0x31574e4b, GetCurrentProcessId(), tid, 0, reinterpret_cast<uint64_t>(thread), session};
        DWORD count = 0;
        if (!WriteFile(channel, &hello, sizeof(hello), &count, nullptr)) { return GetLastError(); }
        if (count != sizeof(hello)) { return ERROR_WRITE_FAULT; }
        const auto start = GetTickCount64();
        while (GetTickCount64() - start < 10000)
        {
            if (!PeekNamedPipe(input, nullptr, 0, nullptr, &count, nullptr)) { return GetLastError(); }
            if (!count) { Sleep(5); continue; }
            // Requiring this session prevents a stale or prewritten release.
            GUID release{};
            if (count != sizeof(release)) { return ERROR_INVALID_DATA; }
            if (!ReadFile(input, &release, sizeof(release), &count, nullptr)) { return GetLastError(); }
            return count == sizeof(release) && IsEqualGUID(release, session) ? ERROR_SUCCESS : ERROR_CANCELLED;
        }
        return ERROR_TIMEOUT;
    }

    struct Run
    {
        GUID SessionId{}, ProviderId{};
        bool ProbeLoss = false, Replayed = false, VerifyPlacement = false, WitnessWriter = false;
        std::optional<CodeSite> Site;
        DWORD WriterPid = GetCurrentProcessId(), WriterTid = 0;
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

        BYTE Version() const { return Site ? 3 : VerifyPlacement ? 2 : 1; }
        ULONG MarkerBytes() const { return Site ? sizeof(CodeMarker) : VerifyPlacement ? sizeof(TimedMarker) : sizeof(Marker); }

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
            if (!Lifetime.SameWriter(GetCurrentProcessId(), WriterTid, ProcessCreated, ThreadCreated)) { Fail(L"writer_generation"); return false; }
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
                    const BYTE version = Version();
                    CodeMarker marker{{{SessionId, id, lane.Cpu.Group, lane.Cpu.Number, version}, ProcessCreated, ThreadCreated, 0}, {}};
                    EVENT_DESCRIPTOR descriptor{id, version, 0, TRACE_LEVEL_INFORMATION, 0, 0, 1};
                    EVENT_DATA_DESCRIPTOR data[2]{};
                    EventDataDescCreate(&data[0], &marker, MarkerBytes());
                    EventDataDescCreate(&data[1], Padding.data(), static_cast<ULONG>(Padding.size()));
                    GetCurrentProcessorNumberEx(&a.Before.emplace());
                    if (!SameCpu(*a.Before, lane.Cpu)) { Fail(L"writer_affinity"); break; }
                    if (Site)
                    {
                        if (const auto error = Site->Capture(a.Context.emplace())) { Fail(error); return; }
                        marker.Context = a.Context->Marker;
                    }
                    LARGE_INTEGER tick{};
                    if (VerifyPlacement)
                    {
                        if (!QueryPerformanceCounter(&tick)) { Fail(L"clock_before", GetLastError()); break; }
                        marker.Timed.IssuedQpc = a.Begin = tick.QuadPart;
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
            CodeMarker marker{};
            std::memcpy(&marker, e->UserData, r.MarkerBytes());
            if (r.Site && (!a.Context || !r.Site->Matches(*a.Context) ||
                std::memcmp(&marker.Context, &a.Context->Marker, sizeof(ContextMarker)))) { ++r.Invalid; return; }
            const auto& timed = marker.Timed;
            const auto& m = timed.Prefix;
            if (r.VerifyPlacement && (timed.ProcessCreated != r.ProcessCreated || timed.ThreadCreated != r.ThreadCreated ||
                timed.IssuedQpc != a.Begin)) { ++r.Invalid; return; }
            if (!a.Code || e->UserDataLength != a.Bytes || !IsEqualGUID(m.Session, r.SessionId) || m.Id != d.Id ||
                m.Group != lane.Cpu.Group || m.Number != lane.Cpu.Number || m.Version != r.Version() ||
                (h.Flags & (EVENT_HEADER_FLAG_CLASSIC_HEADER | EVENT_HEADER_FLAG_TRACE_MESSAGE | EVENT_HEADER_FLAG_STRING_ONLY)) ||
                h.ProcessId != r.WriterPid || h.ThreadId != r.WriterTid || d.Version != m.Version || d.Channel ||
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
            Decode(input);
        }

        void Decode(etl_profile::SavedEtlInput& input)
        {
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
                    const auto gateError = WitnessWriter ? WaitForWriterWitness(handle, SessionId) : ERROR_SUCCESS;
                    if (gateError) { Fail(L"writer_witness_gate", gateError); }
                    Lifetime.StartQuery = gateError ? gateError : Lifetime.ObserveStart(handle);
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
        const bool same = observed && life.SameWriter(r.WriterPid, r.WriterTid, r.ProcessCreated, r.ThreadCreated) && life.Complete();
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
            (r.WriterTid ? std::to_wstring(r.WriterPid) : L"null") +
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

    std::wstring OptionalCheck(const std::optional<bool>& value)
    {
        return value ? Boolean(*value) : L"null";
    }

    std::wstring Coordinate(uint64_t value)
    {
        return value ? mcpjson::Quote(std::to_wstring(value)) : L"null";
    }

    std::wstring CodeJson(const CodeSite& site, unsigned contexts)
    {
        const auto text = [](const std::wstring& s) { return s.empty() ? L"null" : mcpjson::Quote(s); };
        return L",\"canary_code\":{\"source\":\"writer_context\",\"contexts_checked\":" + std::to_wstring(contexts) +
            L",\"reported_level\":" + (contexts ? L"\"X1\"" : L"null") + L",\"verified_level\":\"unqualified\""
            L",\"collector_authenticated\":false,\"continuous_mapping_verified\":false,\"cpu_sample\":false"
            L",\"expected_exe_sha256\":" + text(site.Pin) + L",\"exe_sha256\":" + text(site.Digest) +
            L",\"image_base\":" + Coordinate(site.Base) + L",\"image_size\":" + Coordinate(site.Size) +
            L",\"canary_site_pc\":" + Coordinate(site.Pc) + L",\"site_rva\":" +
            (site.Pc > site.Base && site.Size ? Coordinate(site.Pc - site.Base) : L"null") +
            L",\"file_offset\":" + (site.WindowHash.empty() ? L"null" : Coordinate(site.Offset)) +
            L",\"window_bytes\":" + (site.WindowHash.empty() ? L"null" : std::to_wstring(site.Window.size())) +
            L",\"canary_window_sha256\":" + text(site.WindowHash) +
            L",\"controller_code_before\":" + OptionalCheck(site.Before) + L",\"controller_code_after\":" + OptionalCheck(site.After) +
            L",\"exe_rechecked\":" + OptionalCheck(site.Revalidated) + L"}";
    }

    std::wstring ContextJson(const Run& run, const Attempt& a, LONGLONG previous, unsigned& contexts, bool& matched)
    {
        if (!a.Context) { matched = false; return L",\"canary_context\":null"; }
        const auto& check = *a.Context;
        const auto& m = check.Marker;
        const bool ordered = a.Code && check.Ordered((std::max)(previous, run.Lifetime.Release), a.Begin);
        if (ordered && run.Site->Matches(check)) { ++contexts; }
        else { matched = false; }
        return L",\"canary_context\":{\"canary_site_pc\":" + Coordinate(m.Pc) +
            L",\"context_read_begin_qpc\":" + Coordinate(m.ReadBegin) +
            L",\"context_capture_begin_qpc\":" + Coordinate(m.CaptureBegin) +
            L",\"context_capture_end_qpc\":" + Coordinate(m.CaptureEnd) +
            L",\"context_read_end_qpc\":" + Coordinate(m.ReadEnd) +
            L",\"canary_code_before\":" + OptionalCheck(check.Before) + L",\"canary_code_after\":" + OptionalCheck(check.After) +
            L",\"ordered_context\":" + (a.Code ? std::wstring(Boolean(ordered)) : L"null") + L"}";
    }

    std::wstring Report(const Run& r, bool& matched)
    {
        std::wstring processors = L"[";
        unsigned totalRejected = 0, contexts = 0;
        const bool available = !r.Failure && r.Replayed && r.Initial && r.Final && !r.Lanes.empty();
        matched = available && !r.Invalid;
        if (r.Site)
        {
            const auto& site = *r.Site;
            matched &= r.VerifyPlacement && site.Pin == site.Digest && site.WindowHash.size() == 64 &&
                site.Before == true && site.After == true && site.Revalidated == true && site.Pc > site.Base &&
                site.Pc - site.Base < site.Size && site.Window.size() <= site.Size - (site.Pc - site.Base);
        }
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
                if (r.Site) { writes += ContextJson(r, a, previous, contexts, matched); }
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
        return L"{\"schema\":\"kn.etl_canary.v" + std::to_wstring(r.Version()) + L"\"" +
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
            (r.Site ? CodeJson(*r.Site, contexts) : L"") +
            L",\"initial_loss\":" + LossJson(r.Initial) + L",\"final_loss\":" + LossJson(r.Final) +
            L",\"start_win32\":" + Number(r.Start) + L",\"enable_win32\":" + Number(r.Enable) +
            L",\"stop_win32\":" + Number(r.Stop) + L",\"cleanup_query_win32\":" + Number(r.Cleanup) +
            L",\"unregister_win32\":" + Number(r.Unregister) +
            L",\"other_provider_records\":" + (r.Replayed ? std::to_wstring(r.Foreign) : L"null") +
            L",\"invalid_canary_records\":" + (r.Replayed ? std::to_wstring(r.Invalid) : L"null") +
            L",\"processors\":" + processors + L"]}";
    }

    // Only accept the native matched v3 report. Decode the controller-only
    // inputs below, then require the entire report reconstructed from the
    // Windows callbacks and PE bytes to equal the original, including all
    // derived fields. Controller assertions remain assertions on replay.
    using trace_json::Object;

    bool RecordedGuid(const std::wstring& raw, GUID& id)
    {
        std::wstring text;
        return trace_json::Text(raw, &text, 36) && text.size() == 36 &&
            text.find_first_not_of(L"0123456789ABCDEF-") == text.npos &&
            SUCCEEDED(IIDFromString((L"{" + text + L"}").c_str(), &id)) &&
            !IsEqualGUID(id, GUID_NULL) && text == GuidText(id);
    }

    bool RecordedId(const std::wstring& raw, DWORD& value)
    {
        uint64_t number = 0;
        if (!trace_json::Decimal(raw, &number) || !number || number > MAXDWORD) { return false; }
        value = static_cast<DWORD>(number);
        return true;
    }

    bool RecordedTick(const std::wstring& raw, LONGLONG& tick)
    {
        uint64_t value = 0;
        if (!trace_json::Number(raw, &value) || !value || value > INT64_MAX) { return false; }
        tick = static_cast<LONGLONG>(value);
        return true;
    }

    bool RecordedWriter(Object& report, Run& r)
    {
        Object placement, lifetime;
        std::vector<std::wstring> masks;
        KAFFINITY mask = 0;
        auto& life = r.Lifetime;
        if (!RecordedGuid(report[L"session_id"], r.SessionId) || !RecordedGuid(report[L"provider_id"], r.ProviderId) ||
            IsEqualGUID(r.SessionId, r.ProviderId) || !RecordedId(report[L"writer_tid"], r.WriterTid) ||
            !trace_json::ReadObject(report[L"canary_placement"], &placement) ||
            !RecordedId(placement[L"writer_pid"], r.WriterPid) ||
            !trace_json::Number(placement[L"process_create_filetime"], &r.ProcessCreated) ||
            !trace_json::Number(placement[L"thread_create_filetime"], &r.ThreadCreated) ||
            !RecordedTick(placement[L"qpc_frequency"], r.Frequency) ||
            !trace_json::Array(placement[L"cpu_masks_before"], 1, &masks) || masks.empty() ||
            !trace_json::Number(masks.front(), &mask) || !mask ||
            !trace_json::ReadObject(placement[L"writer_lifetime"], &lifetime) ||
            !trace_json::Number(lifetime[L"thread_exit_filetime"], &life.Exited) ||
            !RecordedTick(lifetime[L"writer_release_qpc"], life.Release) ||
            !RecordedTick(lifetime[L"writer_exit_observed_qpc"], life.ExitObserved)) { return false; }

        r.Before = r.After = {mask};
        r.FileName = L"kn-etw-canary-" + GuidText(r.SessionId) + L".etl";
        life.Owner = r.WriterPid;
        life.Tid = r.WriterTid;
        life.ProcessCreated = r.ProcessCreated;
        life.Created = life.CreatedAtExit = r.ThreadCreated;
        life.StartQuery = life.ExitQuery = life.ExitCode = ERROR_SUCCESS;
        return life.SameWriter(r.WriterPid, r.WriterTid, r.ProcessCreated, r.ThreadCreated) && life.Complete();
    }

    bool RecordedWrite(const std::wstring& raw, Attempt& a, const CodeSite& site, PROCESSOR_NUMBER cpu, bool rejected)
    {
        Object write, context;
        auto& check = a.Context.emplace();
        auto& m = check.Marker;
        if (!trace_json::ReadObject(raw, &write) || !trace_json::ReadObject(write[L"canary_context"], &context) ||
            !RecordedTick(write[L"canary_begin_qpc"], a.Begin) || !RecordedTick(write[L"canary_end_qpc"], a.End) ||
            !RecordedTick(context[L"context_read_begin_qpc"], m.ReadBegin) ||
            !RecordedTick(context[L"context_capture_begin_qpc"], m.CaptureBegin) ||
            !RecordedTick(context[L"context_capture_end_qpc"], m.CaptureEnd) ||
            !RecordedTick(context[L"context_read_end_qpc"], m.ReadEnd)) { return false; }
        a.Before = a.After = cpu;
        a.Code = rejected ? ERROR_MORE_DATA : ERROR_SUCCESS;
        a.Bytes = sizeof(CodeMarker) + (rejected ? static_cast<ULONG>(Padding.size()) : 0u);
        check.Before = check.After = true;
        m.ImageBase = site.Base;
        m.Pc = site.Pc;
        m.Bytes = site.Window;
        std::transform(site.Pin.begin(), site.Pin.end(), m.FileSha256.begin(), [](wchar_t c) { return static_cast<char>(c); });
        return true;
    }

    bool RecordedLanes(Object& report, Run& r)
    {
        std::vector<std::wstring> lanes;
        if (!trace_json::Array(report[L"processors"], MaxCpus, &lanes) || lanes.empty()) { return false; }
        KAFFINITY seen = 0;
        EVENT_TRACE_PROPERTIES counts{};
        counts.BufferSize = 4;
        r.Initial.emplace(counts);
        for (size_t i = 0; i < lanes.size(); ++i)
        {
            Object row, cpu;
            uint64_t number = 0;
            std::vector<std::wstring> writes;
            if (!trace_json::ReadObject(lanes[i], &row) || !trace_json::ReadObject(row[L"requested_cpu"], &cpu) ||
                cpu[L"group"] != L"0" || !trace_json::Decimal(cpu[L"number"], &number) || number >= MaxCpus ||
                !trace_json::Array(row[L"writes"], WritesPerCpu, &writes) || writes.size() != WritesPerCpu) { return false; }
            const auto bit = KAFFINITY{1} << number;
            if ((seen & bit) || !(r.Before.front() & bit)) { return false; }
            seen |= bit;
            auto& lane = r.Lanes.emplace_back();
            lane.Cpu.Number = static_cast<BYTE>(number);
            lane.Pin = ERROR_SUCCESS;
            lane.Placement = L"permitted";
            for (unsigned slot = 0; slot < WritesPerCpu; ++slot)
            {
                const bool rejected = Oversized(r.ProbeLoss, i, slot);
                if (!RecordedWrite(writes[slot], lane.Writes[slot], *r.Site, lane.Cpu, rejected)) { return false; }
                if (rejected) { ++counts.EventsLost; }
            }
        }
        r.Final.emplace(counts);
        return true;
    }

    bool RecordedRun(const std::wstring& json, const etl_profile::SavedEtlInput& image, const SchemaArtifact& etl, Run& r)
    {
        Object report, code;
        auto& site = r.Site.emplace();
        site.Pin = site.Digest = image.File.Sha256;
        constexpr uint64_t addressLimit = 1ull << 47;
        if (!trace_json::ReadObject(json, &report) || report[L"schema"] != L"\"kn.etl_canary.v3\"" ||
            report[L"status"] != L"\"matched\"" || report[L"etl_sha256"] != mcpjson::Quote(etl.Sha256) ||
            !RecordedWriter(report, r) || !trace_json::ReadObject(report[L"canary_code"], &code) ||
            code[L"exe_sha256"] != mcpjson::Quote(site.Pin) || site.Pin.size() != ContextMarker{}.FileSha256.size() ||
            !trace_json::Number(code[L"image_base"], &site.Base) || !trace_json::Number(code[L"canary_site_pc"], &site.Pc) ||
            site.Base >= addressLimit || site.Base % 65536 || site.LoadWindow(image) ||
            site.Size > addressLimit - site.Base) { return false; }
        site.Before = site.After = site.Revalidated = true;
        r.VerifyPlacement = true;
        r.ProbeLoss = report[L"probe_loss"] == L"true";
        r.Start = r.Enable = r.Stop = r.Unregister = ERROR_SUCCESS;
        r.Cleanup = ERROR_WMI_INSTANCE_NOT_FOUND;
        return RecordedLanes(report, r);
    }

    // These values come from the parent of the recorded process. The pin
    // authenticates the selected bytes only. It does not identify the parent.
    struct WriterWitness
    {
        DWORD Observer = 0;
        ULONGLONG Created = 0, ProcessExit = 0;
        LONGLONG Begin = 0, Ready = 0, End = 0;

        bool Matches(const std::wstring& json, const Run& r, const std::wstring& reportPin, const std::wstring& etlPin)
        {
            Object o;
            if (!trace_json::Members(json, {
                L"schema", L"status", L"observer_pid", L"observer_create_filetime", L"witness_begin_qpc",
                L"witness_ready_qpc", L"witness_end_qpc", L"qpc_frequency", L"writer_pid", L"writer_tid",
                L"thread_owner_pid", L"process_create_filetime", L"process_create_filetime_at_exit", L"process_exit_filetime",
                L"thread_create_filetime", L"thread_create_filetime_at_exit", L"thread_exit_filetime",
                L"process_exit_code", L"thread_exit_code", L"image_identity_matched", L"process_wait_before",
                L"thread_wait_before", L"process_wait_after", L"thread_wait_after", L"exe_sha256",
                L"canary_report_sha256", L"etl_sha256", L"session_id", L"provider_id"}, &o)) { return false; }

            const auto pid = std::to_wstring(r.WriterPid);
            const auto process = Coordinate(r.ProcessCreated), thread = Coordinate(r.ThreadCreated);
            return o[L"schema"] == L"\"kn.etl_canary_writer_witness.v1\"" && o[L"status"] == L"\"observed\"" &&
                o[L"canary_report_sha256"] == mcpjson::Quote(reportPin) && o[L"etl_sha256"] == mcpjson::Quote(etlPin) &&
                o[L"exe_sha256"] == mcpjson::Quote(r.Site->Digest) && o[L"session_id"] == mcpjson::Quote(GuidText(r.SessionId)) &&
                o[L"provider_id"] == mcpjson::Quote(GuidText(r.ProviderId)) && o[L"image_identity_matched"] == L"true" &&
                RecordedId(o[L"observer_pid"], Observer) && Observer != r.WriterPid &&
                trace_json::Number(o[L"observer_create_filetime"], &Created) && Created && Created <= r.ProcessCreated &&
                o[L"writer_pid"] == pid && o[L"thread_owner_pid"] == pid && o[L"writer_tid"] == std::to_wstring(r.WriterTid) &&
                o[L"process_create_filetime"] == process && o[L"process_create_filetime_at_exit"] == process &&
                o[L"thread_create_filetime"] == thread && o[L"thread_create_filetime_at_exit"] == thread &&
                o[L"thread_exit_filetime"] == Coordinate(r.Lifetime.Exited) &&
                trace_json::Number(o[L"process_exit_filetime"], &ProcessExit) && ProcessExit >= r.Lifetime.Exited &&
                o[L"thread_exit_code"] == L"0" && o[L"process_exit_code"] == L"0" &&
                o[L"process_wait_before"] == L"258" && o[L"thread_wait_before"] == L"258" &&
                o[L"process_wait_after"] == L"0" && o[L"thread_wait_after"] == L"0" &&
                o[L"qpc_frequency"] == Coordinate(r.Frequency) && RecordedTick(o[L"witness_begin_qpc"], Begin) &&
                RecordedTick(o[L"witness_ready_qpc"], Ready) && RecordedTick(o[L"witness_end_qpc"], End) &&
                Begin <= Ready && Ready <= r.Lifetime.Release && r.Lifetime.ExitObserved <= End;
        }

        std::wstring Result(const Run& r, const std::wstring& pin, const std::wstring& supervision) const
        {
            return L",\"writer_witness\":{\"status\":\"matched\",\"writer_witness_sha256\":" + mcpjson::Quote(pin) +
                L",\"observer_authenticated\":" + Boolean(!supervision.empty()) + supervision +
                L",\"observer_pid\":" + std::to_wstring(Observer) +
                L",\"observer_create_filetime\":" + Coordinate(Created) +
                L",\"thread_exit_filetime\":" + Coordinate(r.Lifetime.Exited) +
                L",\"process_exit_filetime\":" + Coordinate(ProcessExit) +
                L",\"witness_begin_qpc\":" + Coordinate(Begin) +
                L",\"witness_ready_qpc\":" + Coordinate(Ready) +
                L",\"witness_end_qpc\":" + Coordinate(End) + L"}";
        }
    };

    std::wstring ReplayResult(const Run& r, const std::wstring& reportHash, const std::wstring& witness,
        const std::wstring& schema, bool lifetimeVerified)
    {
        std::wstring delivered = L"[";
        unsigned count = 0;
        for (size_t i = 0; i < r.Lanes.size(); ++i)
        {
            for (unsigned slot = 0; slot < WritesPerCpu; ++slot)
            {
                const auto& a = r.Lanes[i].Writes[slot];
                if (!a.Deliveries) { continue; }
                const auto& m = a.Context->Marker;
                if (count++) { delivered += L","; }
                delivered += L"{\"event_id\":" + std::to_wstring(i * WritesPerCpu + slot + 1) +
                    L",\"record_ordinal\":" + std::to_wstring(a.Record) +
                    L",\"logger_id\":" + std::to_wstring(a.Logger) +
                    (a.Indexed ? L",\"processor_index\":" : L",\"processor_number\":") + std::to_wstring(a.HeaderCpu) +
                    L",\"context_capture_begin_qpc\":" + Coordinate(m.CaptureBegin) +
                    L",\"context_capture_end_qpc\":" + Coordinate(m.CaptureEnd) +
                    L",\"canary_raw_timestamp\":" + Coordinate(a.Recorded) + L"}";
            }
        }
        const auto& site = *r.Site;
        return L"{\"schema\":" + schema + L",\"status\":\"matched\",\"stage\":null"
            L",\"source\":\"writer_context\",\"reported_level\":\"X1\",\"verified_level\":\"unqualified\""
            L",\"collector_authenticated\":false,\"continuous_mapping_verified\":false,\"execution_observed\":false"
            L",\"cpu_sample\":false,\"writer_lifetime_independently_verified\":" + Boolean(lifetimeVerified) + witness +
            L",\"etl_sha256\":" + mcpjson::Quote(r.Digest) + L",\"canary_report_sha256\":" + mcpjson::Quote(reportHash) +
            L",\"exe_sha256\":" + mcpjson::Quote(site.Digest) +
            L",\"session_id\":" + mcpjson::Quote(GuidText(r.SessionId)) +
            L",\"provider_id\":" + mcpjson::Quote(GuidText(r.ProviderId)) +
            L",\"writer_pid\":" + std::to_wstring(r.WriterPid) + L",\"writer_tid\":" + std::to_wstring(r.WriterTid) +
            L",\"process_create_filetime\":" + Coordinate(r.ProcessCreated) +
            L",\"thread_create_filetime\":" + Coordinate(r.ThreadCreated) +
            L",\"qpc_frequency\":" + Coordinate(r.Frequency) +
            L",\"site_rva\":" + Coordinate(site.Pc - site.Base) + L",\"file_offset\":" + Coordinate(site.Offset) +
            L",\"window_bytes\":" + std::to_wstring(site.Window.size()) +
            L",\"canary_window_sha256\":" + mcpjson::Quote(site.WindowHash) +
            L",\"events_lost\":" + std::to_wstring(r.Header->EventsLost) +
            L",\"rejected_writes_reported\":" + std::to_wstring(r.Lanes.size() * WritesPerCpu - count) +
            L",\"contexts_replayed\":" + std::to_wstring(count) + L",\"delivered_markers\":" + delivered + L"]}";
    }

    struct CanaryReplay
    {
        static constexpr uint32_t MaxReportBytes = 512u << 10;
        etl_profile::SavedEtlInput Etl, Receipt, Image, Witness, Statement;
        std::wstring EtlPin, ReportPin, ExePin, WitnessPin, WitnessResult, StatementPin;
        etl_profile::StatementAuthority Supervisor;
        etl_profile::CanaryObservation Observation;
        bool RequireLifetime = false, LifetimeVerified = false;
        Run Saved;

        std::wstring Schema() const
        {
            if (RequireLifetime) { return L"\"kn.etl_canary_replay.v4\""; }
            if (!StatementPin.empty()) { return L"\"kn.etl_canary_replay.v3\""; }
            return WitnessPin.empty() ? L"\"kn.etl_canary_replay.v1\"" : L"\"kn.etl_canary_replay.v2\"";
        }

        bool ParseArgs(const std::vector<std::wstring>& args)
        {
            const auto path = [](const std::wstring& value) { return !value.empty() && value.rfind(L"--", 0) != 0; };
            RequireLifetime = args.size() == 20 && args[19] == L"--require-writer-lifetime";
            if (args.size() != 9 && args.size() != 12 && args.size() != 19 && !RequireLifetime) { return false; }
            if (args.size() > 9 && (args[9] != L"--writer-witness" || !path(args[10]) ||
                !etl_profile::NormalizeDigest(args[11], WitnessPin))) { return false; }
            if (args.size() >= 19 && (args[12] != L"--observer-statement" || !path(args[13]) ||
                !etl_profile::NormalizeDigest(args[14], StatementPin) || !etl_profile::ParseCanarySupervisor(args[15], Supervisor) ||
                !etl_profile::NormalizeDigest(args[16], Observation.Challenge) ||
                Observation.Challenge.find_first_not_of(L'0') == std::wstring::npos ||
                !etl_profile::NormalizeDigest(args[17], Observation.PythonSha256) ||
                !etl_profile::NormalizeDigest(args[18], Observation.PackageSha256))) { return false; }
            return path(args[0]) && args[1] == L"--sha256" &&
                etl_profile::NormalizeDigest(args[2], EtlPin) && args[3] == L"--report" && path(args[4]) &&
                etl_profile::NormalizeDigest(args[5], ReportPin) && args[6] == L"--reference-image" &&
                path(args[7]) && etl_profile::NormalizeDigest(args[8], ExePin);
        }

        const wchar_t* CheckWitness()
        {
            WriterWitness witness;
            std::vector<uint8_t> bytes;
            if (!Witness.ReadStatement(bytes, 8192) ||
                std::any_of(bytes.begin(), bytes.end(), [](uint8_t c) { return c > 126; }) ||
                !witness.Matches(std::wstring(bytes.begin(), bytes.end()), Saved, ReportPin, EtlPin)) { return L"witness_mismatch"; }
            std::wstring result;
            if (!StatementPin.empty())
            {
                Observation.SessionId = GuidText(Saved.SessionId);
                Observation.ProviderId = GuidText(Saved.ProviderId);
                Observation.EtlSha256 = EtlPin;
                Observation.ExeSha256 = ExePin;
                Observation.ReportSha256 = ReportPin;
                Observation.WitnessSha256 = WitnessPin;
                Observation.ObserverPid = witness.Observer;
                Observation.ObserverCreated = witness.Created;
                Observation.WriterExited = witness.ProcessExit;
                Observation.Frequency = Saved.Frequency;
                Observation.WitnessBegin = witness.Begin;
                Observation.WitnessEnd = witness.End;
                if (RequireLifetime)
                {
                    Observation.Writer = etl_profile::CanaryWriterObservation{
                        Saved.WriterPid, Saved.WriterTid, Saved.ProcessCreated, Saved.ThreadCreated, Saved.Lifetime.Exited,
                        witness.Ready, Saved.Lifetime.Release, Saved.Lifetime.ExitObserved};
                }
                if (!Statement.ReadStatement(bytes, etl_profile::MaxStatementBytes)) { return L"supervisor_input"; }
                const auto signedRun = etl_profile::VerifyCanarySupervision(bytes, Supervisor, Observation);
                if (!signedRun) { return L"supervisor_mismatch"; }
                result = L",\"observer_authentication\":\"supervisor_signed_launch\",\"observer_runtime_attested\":false"
                    L",\"supervisor_signature_verified\":true,\"supervisor_key_sha256\":" + mcpjson::Quote(Supervisor.Sha256) +
                    L",\"observer_statement_sha256\":" + mcpjson::Quote(StatementPin) +
                    L",\"observer_python_sha256\":" + mcpjson::Quote(Observation.PythonSha256) +
                    L",\"observer_package_sha256\":" + mcpjson::Quote(Observation.PackageSha256) +
                    L",\"observer_exit_filetime\":" + Coordinate(signedRun->ObserverExited) +
                    L",\"supervisor_begin_qpc\":" + Coordinate(signedRun->Begin) +
                    L",\"supervisor_end_qpc\":" + Coordinate(signedRun->End);
                if (RequireLifetime)
                {
                    if (!signedRun->WriterReady || !signedRun->WriterExitObserved) { return L"supervisor_mismatch"; }
                    result += L",\"writer_lifetime_source\":\"supervisor_held_handles\""
                        L",\"supervisor_writer_ready_qpc\":" + Coordinate(signedRun->WriterReady) +
                        L",\"supervisor_writer_exit_observed_qpc\":" + Coordinate(signedRun->WriterExitObserved);
                    LifetimeVerified = true;
                }
            }
            WitnessResult = witness.Result(Saved, WitnessPin, result);
            return nullptr;
        }

        const wchar_t* Check(const std::vector<std::wstring>& args)
        {
            if (!Etl.Open(args[0], 4ull << 20) || Etl.File.Sha256 != EtlPin) { return L"etl_input"; }
            if (!Receipt.OpenForHandleReads(args[4], MaxReportBytes) || Receipt.File.Sha256 != ReportPin) { return L"report_input"; }
            if (!Image.OpenForHandleReads(args[7], ReferenceArtifactMaxBytes) || Image.File.Sha256 != ExePin) { return L"exe_input"; }
            if (!WitnessPin.empty() && (!Witness.OpenForHandleReads(args[10], 8192) ||
                Witness.File.Sha256 != WitnessPin)) { return L"witness_input"; }
            if (!StatementPin.empty() && (!Statement.OpenForHandleReads(args[13], etl_profile::MaxStatementBytes) ||
                Statement.File.Sha256 != StatementPin)) { return L"supervisor_input"; }

            std::vector<uint8_t> bytes;
            if (!executable_image::ReadFileBytesAt(Receipt.File.Handle(), 0, static_cast<uint32_t>(Receipt.File.Bytes()), &bytes) ||
                bytes.size() != Receipt.File.Bytes() || ContentHash::Bytes(bytes) != ReportPin) { return L"report_read"; }
            if (bytes.empty() || bytes.back() != '\n') { return L"report_format"; }
            bytes.pop_back();
            if (!bytes.empty() && bytes.back() == '\r') { bytes.pop_back(); }
            if (std::any_of(bytes.begin(), bytes.end(), [](uint8_t c) { return c < 32 || c > 126; })) { return L"report_format"; }
            const std::wstring json(bytes.begin(), bytes.end());
            if (!RecordedRun(json, Image, Etl.File, Saved)) { return L"report_inputs"; }

            // When a supervisor is required, check the signed bindings before
            // giving the ETL to Windows. Preserve error precedence for v2.
            if (!StatementPin.empty())
            {
                if (const auto error = CheckWitness()) { return error; }
            }
            Saved.Decode(Etl);
            if (!Saved.Replayed || Saved.Failure) { return L"etl_decode"; }
            bool matched = false;
            if (Report(Saved, matched) != json || !matched) { return L"report_mismatch"; }
            if (!WitnessPin.empty() && StatementPin.empty())
            {
                if (const auto error = CheckWitness()) { return error; }
            }
            if (!Etl.Revalidated() || !Receipt.Revalidated() || !Image.Revalidated() ||
                (!WitnessPin.empty() && !Witness.Revalidated()) ||
                (!StatementPin.empty() && !Statement.Revalidated())) { return L"input_changed"; }
            return nullptr;
        }
    };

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
        if (last.Deliveries != 2 || accepted()) { return false; }

        auto& site = r.Site.emplace();
        site.Pin = site.Digest = site.WindowHash = std::wstring(64, L'a');
        site.Base = 0x10000;
        site.Pc = 0x11000;
        site.Size = 0x2000;
        site.Offset = 512;
        site.Before = site.After = site.Revalidated = true;
        MEMORY_BASIC_INFORMATION page{};
        page.AllocationBase = reinterpret_cast<void*>(site.Base);
        page.BaseAddress = reinterpret_cast<void*>(site.Pc);
        page.RegionSize = site.Window.size();
        page.State = MEM_COMMIT;
        page.Type = MEM_IMAGE;
        page.Protect = PAGE_EXECUTE_READ;
        if (!site.PageMatches(page)) { return false; }
        page.Protect = PAGE_EXECUTE_READWRITE;
        if (site.PageMatches(page)) { return false; }
        page.Protect = PAGE_EXECUTE_READ;
        --page.RegionSize;
        if (site.PageMatches(page)) { return false; }
        ++page.RegionSize;
        page.Type = MEM_PRIVATE;
        if (site.PageMatches(page)) { return false; }

        CodeMarker coded{marker, {}};
        row.UserData = &coded;
        row.UserDataLength = sizeof(coded);
        event.EventDescriptor.Version = coded.Timed.Prefix.Version = 3;
        for (USHORT i = 1; i <= WritesPerCpu; ++i)
        {
            auto& a = lane.Writes[i - 1];
            a.Bytes = sizeof(coded);
            a.Deliveries = 0;
            auto& check = a.Context.emplace();
            check.Before = check.After = true;
            const auto start = i == 1 ? life.Release : a.Begin - 5;
            check.Marker = {start, start, a.Begin, a.Begin, site.Base, site.Pc, site.Window, {}};
            check.Marker.FileSha256.fill('a');
            coded.Context = check.Marker;
            coded.Timed.IssuedQpc = a.Begin;
            coded.Timed.Prefix.Id = event.EventDescriptor.Id = i;
            event.TimeStamp.QuadPart = a.Begin + 5;
            Run::Read(&row);
        }
        auto& check = *last.Context;
        if (!accepted() || !refuses(site.Before, false) || !refuses(site.After, std::nullopt) ||
            !refuses(site.Revalidated, false) || !refuses(site.Size, 0x101f) ||
            !refuses(check.Before, false) || !refuses(check.After, false) ||
            !refuses(check.Marker.ReadBegin, lane.Writes[3].End - 1) ||
            !refuses(check.Marker.CaptureBegin, last.Begin + 1) || !refuses(check.Marker.CaptureEnd, last.Begin - 6) ||
            !refuses(check.Marker.ReadEnd, last.Begin + 1) || !refuses(check.Marker.Pc, site.Pc + 1) ||
            !refuses(check.Marker.ImageBase, site.Base + 1) || !refuses(check.Marker.Bytes.front(), 1) ||
            !refuses(check.Marker.FileSha256.back(), 'b')) { return false; }
        // Replay must check every byte of the additional marker payload.
        auto* data = reinterpret_cast<BYTE*>(&coded.Context);
        for (size_t i = 0; i < sizeof(coded.Context); ++i)
        {
            data[i] ^= 1;
            if (!rejectsEvent()) { return false; }
            data[i] ^= 1;
        }
        row.UserDataLength = sizeof(coded) - 1;
        return rejectsEvent() && accepted();
    }

    bool Parse(const std::vector<std::wstring>& args, Run& run)
    {
        if (args.empty() || args[0].empty() || args[0].rfind(L"--", 0) == 0) { return false; }
        for (size_t i = 1; i < args.size(); ++i)
        {
            if (args[i] == L"--probe-loss" && !run.ProbeLoss) { run.ProbeLoss = true; continue; }
            if (args[i] == L"--witness-writer" && !run.WitnessWriter) { run.WitnessWriter = true; continue; }
            if (args[i] == L"--verify-placement" && !run.VerifyPlacement) { run.VerifyPlacement = true; continue; }
            if (args[i] == L"--verify-code" && !run.Site)
            {
                if (++i == args.size() || !etl_profile::NormalizeDigest(args[i], run.Site.emplace().Pin)) { return false; }
                continue;
            }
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
        if (run.Site) { run.VerifyPlacement = true; }
        return !run.WitnessWriter || (run.Site && GetFileType(GetStdHandle(STD_INPUT_HANDLE)) == FILE_TYPE_PIPE &&
            GetFileType(GetStdHandle(STD_OUTPUT_HANDLE)) == FILE_TYPE_PIPE && GetFileType(GetStdHandle(STD_ERROR_HANDLE)) == FILE_TYPE_PIPE);
    }
}

int RunEtlCanary(const std::vector<std::wstring>& args)
{
    Run run;
    if (!Parse(args, run))
    {
        return WriteWithDistinctInput(STD_ERROR_HANDLE, args.empty() ? L"" : args[0], [] {
            std::wcerr << L"Usage: --etl-canary <local-directory> [--cpu <group:number>]... [--probe-loss] [--verify-placement] [--verify-code <exe-sha256> [--witness-writer]]\n";
            return 2;
        }, true);
    }
    return WriteWithDistinctInput(STD_OUTPUT_HANDLE, args[0], [&] {
        std::filesystem::path dir;
        if (!symbol_artifacts::LocalRoot(args[0], &dir)) { run.Fail(L"local_directory"); }
        else
        {
            try
            {
                etl_profile::SavedEtlInput image;
                if (run.Site)
                {
                    if (const auto error = run.Site->Prepare(image)) { run.Fail(error); }
                }
                if (!run.Failure)
                {
                    run.Capture(dir);
                    if (run.Site)
                    {
                        run.Site->Finish(image);
                        if (!*run.Site->After) { run.Fail(L"controller_code_after"); }
                        if (!*run.Site->Revalidated) { run.Fail(L"executable_changed"); }
                    }
                }
            }
            catch (...) { run.Fail(L"capture"); }
        }
        bool matched = false;
        if (!WriteCapabilityJson(Report(run, matched))) { return 3; }
        return matched ? 0 : 1;
    }, true);
}

int RunEtlCanaryReplay(const std::vector<std::wstring>& args)
{
    CanaryReplay replay;
    if (!replay.ParseArgs(args))
    {
        // Malformed arguments can put any of the three names anywhere in argv.
        if (GetFileType(GetStdHandle(STD_ERROR_HANDLE)) != FILE_TYPE_DISK)
        {
            std::wcerr << L"Usage: --etl-canary-replay <local.etl> --sha256 <digest> --report <v3.json> <report-sha256> --reference-image <local.exe> <exe-sha256> [--writer-witness <json> <sha256> [--observer-statement <jws> <sha256> <trusted-p256-point> <challenge> <python-sha256> <package-sha256> [--require-writer-lifetime]]]\n";
        }
        return 2;
    }
    std::vector<std::wstring> inputs{args[0], args[4], args[7]};
    if (!replay.WitnessPin.empty()) { inputs.push_back(args[10]); }
    if (!replay.StatementPin.empty()) { inputs.push_back(args[13]); }
    return WriteWithDistinctInputs(STD_OUTPUT_HANDLE, inputs, [&] {
        const wchar_t* failure = nullptr;
        try { failure = replay.Check(args); }
        catch (...) { failure = L"replay"; }
        if (failure)
        {
            return WriteCapabilityJson(L"{\"schema\":" + replay.Schema() + L",\"status\":\"unavailable\",\"stage\":" +
                mcpjson::Quote(failure) + L"}") ? 1 : 3;
        }
        return WriteCapabilityJson(ReplayResult(replay.Saved, replay.ReportPin, replay.WitnessResult,
            replay.Schema(), replay.LifetimeVerified)) ? 0 : 3;
    });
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
