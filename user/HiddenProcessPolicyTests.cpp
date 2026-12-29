#include "HiddenProcessPolicy.h"
#include "HiddenProcessInventory.h"
#include "ProcessHandleQuery.h"
#include "ProcessInventoryMemory.h"
#include "HiddenProcessReport.h"

#include <functional>
#include <cstdio>
#include <vector>

namespace
{
    constexpr uint64_t kObject = 0xffff800000010000ull;
    constexpr uint64_t kHead = 0xffff800000020000ull;

    HiddenProcessLayout TestLayout()
    {
        HiddenProcessLayout layout;
        layout.Pid = {0x10, 8, 0, 0, true};
        layout.CreateTime = {0x18, 8, 0, 0, true};
        layout.ActiveThreads = {0x20, 4, 0, 0, true};
        layout.ExitTime = {0x28, 8, 0, 0, true};
        layout.Auxiliary = {0x30, 1, 2, 1, true};
        layout.ProcessExiting = {0x31, 1, 0, 1, true};
        layout.ProcessDelete = {0x32, 1, 0, 1, true};
        layout.ProcessRundown = {0x33, 1, 0, 1, true};
        layout.LinksOffset = 0x40;
        layout.ListHead = kHead;
        layout.LinksAvailable = true;
        return layout;
    }

    class FixtureReader final : public HiddenProcessReader
    {
    public:
        FixtureReader()
        {
            Memory[kObject + 0x10] = 100;
            Memory[kObject + 0x18] = 123456;
            Memory[kObject + 0x20] = 4;
            Memory[kObject + 0x28] = 0;
            Memory[kObject + 0x30] = 0;
            Memory[kObject + 0x31] = 0;
            Memory[kObject + 0x32] = 0;
            Memory[kObject + 0x33] = 0;
            Memory[kObject + 0x40] = kHead;
            Memory[kObject + 0x48] = kHead;
            Memory[kHead] = kObject + 0x40;
            Memory[kHead + 8] = kObject + 0x40;
        }

        bool Read(uint64_t address, uint8_t bytes, uint64_t* value) override
        {
            ++Reads;
            if (OnRead)
            {
                OnRead(*this, address);
            }
            const auto found = Memory.find(address);
            if (found == Memory.end())
            {
                return false;
            }
            *value = found->second;
            if (bytes < 8)
            {
                *value &= (uint64_t{1} << (bytes * 8)) - 1;
            }
            return true;
        }

        bool Resolve(uint32_t pid, uint64_t* object) override
        {
            ++Resolves;
            if (ResolveFailure || pid != 100)
            {
                return false;
            }
            *object = ReplacedOnResolve && Resolves == 2 ? kObject + 0x1000 : kObject;
            return true;
        }

        bool Stopped() const override
        {
            return StopAfter != 0 && Reads >= StopAfter;
        }

        std::map<uint64_t, uint64_t> Memory;
        std::function<void(FixtureReader&, uint64_t)> OnRead;
        uint32_t Reads = 0;
        uint32_t Resolves = 0;
        uint32_t StopAfter = 0;
        bool ResolveFailure = false;
        bool ReplacedOnResolve = false;
    };

    struct InventoryApiFixture
    {
        enum class Mode
        {
            Normal, Module, Procedure, Resize, Denied, Oversize, NoLength, NoProgress, Broken,
            Snapshot, First, Walk, Duplicate, NoTerminator, Limit, Close, CancelQuery, LateEntry, InvalidSize, LateClose, Throw
        };
        Mode Test = Mode::Normal;
        const wchar_t* Stop = nullptr;
        unsigned Queries = 0;
        unsigned Entries = 0;
        unsigned Closed = 0;

        bool Module()
        {
            SetLastError(ERROR_MOD_NOT_FOUND);
            return Test != Mode::Module;
        }
        bool Procedure()
        {
            SetLastError(ERROR_PROC_NOT_FOUND);
            return Test != Mode::Procedure;
        }
        LONG Query(void* buffer, ULONG size, ULONG* needed)
        {
            using namespace process_inventory;
            ++Queries;
            if (Test == Mode::Denied) { return static_cast<LONG>(0xc0000022u); }
            if (Test == Mode::Oversize || Test == Mode::NoProgress)
            {
                *needed = Test == Mode::Oversize ? kMaxInfoBytes + 1 : 0;
                return static_cast<LONG>(0xc0000004u);
            }
            if (Test == Mode::Resize && Queries < 4)
            {
                *needed = size + 1;
                const uint32_t codes[] = {0xc0000004u, 0xc0000023u, 0x80000005u};
                return static_cast<LONG>(codes[Queries - 1]);
            }
            if (Test == Mode::CancelQuery) { Stop = L"cancelled"; }
            if (Test == Mode::InvalidSize) { *needed = size + 1; return 0; }
            if (Test == Mode::NoLength) { return 0; }
            *needed = static_cast<ULONG>(kSystemProcessInfoPrefix);
            auto* info = static_cast<SystemProcessInfoHeader*>(buffer);
            info->UniqueProcessId = ULongToHandle(100);
            if (Test == Mode::Broken) { info->NextEntryOffset = 3; }
            return 0;
        }
        HANDLE Snapshot()
        {
            SetLastError(ERROR_ACCESS_DENIED);
            return Test == Mode::Snapshot ? INVALID_HANDLE_VALUE : ULongToHandle(1);
        }
        bool Entry(HANDLE, PROCESSENTRY32W* entry, bool first)
        {
            if (Test == Mode::Throw) { throw std::bad_alloc(); }
            ++Entries;
            if (first != (Entries == 1) || entry->dwSize != sizeof(*entry))
            {
                SetLastError(ERROR_INVALID_PARAMETER);
                return false;
            }
            if (Test == Mode::First || (!first && Test == Mode::Walk))
            {
                SetLastError(first ? ERROR_NO_MORE_FILES : ERROR_ACCESS_DENIED);
                return false;
            }
            if (Entries > 2 && Test != Mode::Limit)
            {
                SetLastError(ERROR_NO_MORE_FILES);
                return false;
            }
            if (Test == Mode::LateEntry) { Stop = L"deadline"; }
            entry->th32ProcessID = Test == Mode::Duplicate ? 100 : 99 + Entries;
            if (Test == Mode::NoTerminator) { std::fill_n(entry->szExeFile, MAX_PATH, L'x'); }
            else { std::copy_n(L"private.exe", 12, entry->szExeFile); }
            SetLastError(ERROR_BAD_LENGTH);
            return true;
        }
        bool Close(HANDLE)
        {
            ++Closed;
            if (Test == Mode::LateClose) { Stop = L"deadline"; }
            SetLastError(ERROR_INVALID_HANDLE);
            return Test != Mode::Close;
        }
    };

    bool ExerciseInventories(std::wstring* json)
    {
        using namespace process_inventory;
        using Mode = InventoryApiFixture::Mode;
        struct RestoreLastError
        {
            DWORD Saved;
            ~RestoreLastError() { SetLastError(Saved); }
        };
        const RestoreLastError restore{GetLastError()};
        ObservationSourceCapabilities caps;
        caps.SourceId = L"owned-fixture";
        auto log = std::make_shared<HiddenProcessReadLog>(caps, 9, true);
        InventoryApiFixture api;
        const auto stop = [&]() { return api.Stop; };
        UserInventory output;
        std::wstring warning;
        const auto run = [&](Mode mode, ProcessReadPhase phase, bool spi, bool expected)
        {
            api = {};
            api.Test = mode;
            output.Images[555] = L"old";
            output.Count = 1;
            const bool ok = spi ? CollectSystemProcessInformation(api, *log, phase, stop, output, warning) :
                CollectToolhelpProcesses(api, *log, phase, stop, output, warning);
            const auto& receipt = log->Inventories.back();
            return ok == expected && receipt.Complete() == expected && warning.empty() == expected &&
                output.Count == (expected ? (spi ? 1u : 2u) : 0u) && receipt.Published == output.Count &&
                output.Images.size() == output.Count && !output.Images.count(555) &&
                api.Closed == (spi || mode == Mode::Snapshot ? 0u : 1u);
        };
        constexpr auto discovery = ProcessReadPhase::Discovery;
        constexpr auto comparison = ProcessReadPhase::Comparison;
        if (!run(Mode::Resize, discovery, true, true) || api.Queries != 4 ||
            !run(Mode::Normal, discovery, false, true) || api.Entries != 3 ||
            !CollectSupplement(*log, ProcessInventoryKind::HandleOwners, stop,
                []() { return SupplementResult{true, true, 3}; }) ||
            CollectSupplement(*log, ProcessInventoryKind::Cid, stop,
                []() { return SupplementResult{true, false, 2}; }) ||
            log->Inventories.back().Published != 2 ||
            !run(Mode::Broken, comparison, true, false) ||
            !run(Mode::Walk, comparison, false, false) || api.Entries != 2) { return false; }
        if (json)
        {
            HiddenProcessScanResult batch;
            batch.ReadLog = log;
            *json = L"{\"full\":" + BuildHiddenProcessJson(batch, true) +
                L",\"summary\":" + BuildHiddenProcessJson(batch) +
                L",\"event\":" + BuildHiddenProcessEventJson(batch, {}) + L",\"cases\":";
        }
        log = std::make_shared<HiddenProcessReadLog>(caps, 9, true);
        for (const auto mode : {Mode::Module, Mode::Procedure, Mode::Denied, Mode::Oversize,
            Mode::NoLength, Mode::CancelQuery, Mode::Snapshot, Mode::First, Mode::Duplicate,
            Mode::NoTerminator, Mode::Close, Mode::LateEntry, Mode::InvalidSize, Mode::LateClose})
        {
            const bool spi = mode == Mode::Module || mode == Mode::Procedure || mode == Mode::Denied ||
                mode == Mode::Oversize || mode == Mode::NoLength || mode == Mode::CancelQuery || mode == Mode::InvalidSize;
            if (!run(mode, comparison, spi, false)) { return false; }
            if (mode == Mode::Denied && api.Queries != 1) { return false; }
        }
        const auto calls = api.Entries;
        if (CollectToolhelpProcesses(api, *log, comparison, stop, output, warning) ||
            CollectSystemProcessInformation(api, *log, comparison, stop, output, warning) ||
            api.Entries != calls || api.Queries != 0 || api.Closed != 1) { return false; }
        api.Stop = nullptr;
        if (CollectSupplement(*log, ProcessInventoryKind::Cid, stop, [&]()
            {
                api.Stop = L"source_changed";
                return SupplementResult{true, true, 4};
            }) || log->Inventories.back().Published != 0) { return false; }
        bool reached = false;
        if (CollectSupplement(*log, ProcessInventoryKind::HandleOwners, stop, [&]()
            {
                reached = true;
                return SupplementResult{true, true, 1};
            }) || reached) { return false; }
        if (json)
        {
            *json += BuildHiddenProcessInventoryJson(*log, true) + L",\"limits\":";
            log = std::make_shared<HiddenProcessReadLog>(caps, 9, true);
            if (!run(Mode::NoProgress, comparison, true, false) || api.Queries != 8 ||
                !run(Mode::Limit, comparison, false, false) || api.Entries != kMaxProcesses)
            {
                return false;
            }
            *json += BuildHiddenProcessInventoryJson(*log, false) + L"}";
        }
        try
        {
            run(Mode::Throw, comparison, false, false);
        }
        catch (const std::bad_alloc&)
        {
            return api.Closed == 1;
        }
        return false;
    }

    struct SupplementSource final : IObservationSource
    {
        enum class Mode { Normal, Split, Short, Transport, Count, Malformed, Cancel, Epoch, Legacy };
        Mode Next = Mode::Normal;
        ObservationSourceCapabilities Caps;
        uint32_t Calls = 0;
        uint64_t Bytes = 0;

        SupplementSource()
        {
            Caps.SourceId = L"owned-supplement";
            Caps.Consistency = L"single_read";
            Caps.MayChangeResidency = Caps.KernelOnly = true;
        }
        const ObservationSourceCapabilities& Capabilities() const override { return Caps; }
        ObservationReadResult ReadSpans(const ObservationReadRequest& request) override
        {
            ++Calls;
            Bytes += request.Length;
            ObservationReadResult result;
            result.SourceEpoch = Next == Mode::Epoch ? 10 : 9;
            result.BackendContract = L"fixture";
            result.TransportAttempted = true;
            if (Next == Mode::Transport)
            {
                result.NativeStatusDomain = L"win32";
                result.NativeStatus = result.TransportStatus = 5;
                return result;
            }
            result.TransportSucceeded = true;
            result.BackendCopyAttemptKnown = result.BackendCopyAttempted = true;
            if (Next != Mode::Legacy) { result.NativeStatusDomain = L"ntstatus"; }
            result.NativeStatus = Next == Mode::Short ? 0x8000000du : 0;
            result.TransferredBytesKnown = true;
            result.TransferredBytes = Next == Mode::Short ? 17 : request.Length;
            if (Next == Mode::Count) { --result.TransferredBytes; }
            result.CancellationObserved = Next == Mode::Cancel;
            for (uint32_t at = 0; at < request.Length;)
            {
                if (Next == Mode::Short && at)
                {
                    result.Spans.push_back({request.Address + at, request.Length - at, ObservationReadState::Failed, {}});
                    break;
                }
                const auto length = Next == Mode::Split ? 256u : Next == Mode::Short ? 17u : request.Length;
                result.Spans.push_back({request.Address + at, length, ObservationReadState::Complete,
                    std::vector<uint8_t>(length, static_cast<uint8_t>(0xa0 + at / 256))});
                at += length;
            }
            if (Next == Mode::Malformed) { ++result.Spans.back().Address; }
            return result;
        }
    };

    struct SupplementReader final : HiddenProcessObservedReader
    {
        SupplementReader(SupplementSource& source, HiddenProcessReadLog& log)
            : HiddenProcessObservedReader(source, log, nullptr) {}
        const wchar_t* StopReason() const override { return nullptr; }
        void Lookup(uint32_t, uint64_t&, ProcessReadOutcome&) override {}
    };

    bool ExerciseSupplementLimit(bool bytes, std::wstring& json)
    {
        using namespace process_inventory;
        SupplementSource source;
        HiddenProcessReadLog log(source.Caps, 9, true);
        SupplementReader reader(source, log);
        const auto stop = [&]() { return reader.SupplementStop(); };
        const auto& ledger = log.Supplement;
        const uint32_t count = bytes ? static_cast<uint32_t>(ledger.ByteLimit / 4096) : ledger.CallLimit;
        const uint32_t length = bytes ? 4096 : 1;
        ProcessInventoryMemory first(reader);
        std::vector<uint8_t> value;
        reader.Enter(ProcessReadPhase::HandleOwners);
        if (!CollectSupplement(log, ProcessInventoryKind::HandleOwners, stop, [&]()
            {
                for (uint32_t i = 0; i < count - 1; ++i)
                {
                    if (!first.ReadMemory(kObject, length, &value, nullptr)) { return SupplementResult{false, false, 0}; }
                }
                return SupplementResult{true, true, 1};
            })) { return false; }
        reader.Enter(ProcessReadPhase::Cid);
        bool crossed = false;
        // A copied channel and a different collector cannot reset either budget.
        ProcessInventoryMemory second = first;
        if (CollectSupplement(log, ProcessInventoryKind::Cid, stop, [&]()
            {
                crossed = second.ReadMemory(kObject, length, &value, nullptr) &&
                    !second.ReadMemory(kObject, 1, &value, nullptr) && value.empty() &&
                    !first.ReadMemory(kObject, 1, &value, nullptr);
                return SupplementResult{true, true, 2};
            }) || !crossed || ledger.Refused != 1 || ledger.Rows.size() != count + 1 ||
            ledger.ChargedCalls != count || source.Calls != count || source.Bytes != ledger.ChargedBytes ||
            log.Inventories.back().Published || log.Inventories.back().Observed != 2) { return false; }
        const auto reason = bytes ? L"byte_limit" : L"call_limit";
        if (log.Inventories.back().Stopped != reason || !ledger.Stopped || std::wstring(ledger.Stopped) != reason)
        {
            return false;
        }
        reader.Enter(ProcessReadPhase::Before, 100);
        uint64_t scalar = 0;
        if (!reader.Read(kObject, 8, &scalar) || scalar != 0xa0a0a0a0a0a0a0a0ull || log.Rows.size() != 1 ||
            source.Calls != count + 1) { return false; }
        json = BuildProcessSupplementJson(log, false);
        return true;
    }

    bool ExerciseSupplementReads(std::wstring* json)
    {
        using namespace process_inventory;
        using Mode = SupplementSource::Mode;
        SupplementSource source;
        auto log = std::make_shared<HiddenProcessReadLog>(source.Caps, 9, true);
        SupplementReader reader(source, *log);
        const auto stop = [&]() { return reader.SupplementStop(); };
        std::vector<uint8_t> value;
        const auto run = [&](ProcessInventoryMemory memory, Mode mode, uint32_t length, bool expected)
        {
            source.Next = mode;
            value.assign(3, 0x55);
            std::wstring error;
            const bool ok = memory.ReadMemory(kObject, length, &value, &error);
            return ok == expected && value.size() == (expected ? length : 0u) && error.empty() == expected;
        };
        reader.Enter(ProcessReadPhase::HandleOwners);
        if (!CollectSupplement(*log, ProcessInventoryKind::HandleOwners, stop, [&]()
            {
                const bool ok = run(reader, Mode::Legacy, 8, true) &&
                    run(reader, Mode::Short, 2048, false) && run(reader, Mode::Transport, 8, false);
                return SupplementResult{ok, ok, 1};
            })) { return false; }
        const auto& rows = log->Supplement.Rows;
        if (rows.size() != 3 || rows[1].Spans.size() != 2 || rows[1].Spans[0].Bytes.size() != 17 ||
            !rows[1].Spans[1].Bytes.empty()) { return false; }
        reader.Enter(ProcessReadPhase::Cid);
        bool exercised = false;
        if (CollectSupplement(*log, ProcessInventoryKind::Cid, stop, [&]()
            {
                exercised = run(reader, Mode::Split, 4096, true) && value.front() == 0xa0 && value.back() == 0xaf &&
                    run(reader, Mode::Count, 4096, false) && run(reader, Mode::Malformed, 4096, false) &&
                    run(reader, Mode::Normal, 4097, false) && run(reader, Mode::Epoch, 8, false);
                return SupplementResult{true, true, 2};
            }) || !exercised || source.Calls != 7 || rows.size() != 8 ||
            log->Inventories.back().Stopped != L"source_changed" || log->Inventories.back().Published) { return false; }
        if (json)
        {
            HiddenProcessScanResult batch;
            batch.ReadLog = log;
            *json = L"{\"full\":" + BuildHiddenProcessJson(batch, true) +
                L",\"summary\":" + BuildHiddenProcessJson(batch) +
                L",\"event\":" + BuildHiddenProcessEventJson(batch, {});
        }
        HiddenProcessReadLog next(source.Caps, 9, true);
        SupplementReader other(source, next);
        other.Enter(ProcessReadPhase::Cid);
        if (!run(other, Mode::Cancel, 8, false) || !other.SupplementStop() ||
            !run(other, Mode::Normal, 8, false) || !value.empty() || source.Calls != 8 ||
            next.Supplement.Refused != 1 || next.Operation == log->Operation) { return false; }
        if (json)
        {
            std::wstring calls, bytes;
            if (!ExerciseSupplementLimit(false, calls) || !ExerciseSupplementLimit(true, bytes)) { return false; }
            *json += L",\"cancelled\":" + BuildProcessSupplementJson(next, true) +
                L",\"calls\":" + calls + L",\"bytes\":" + bytes + L"}";
        }
        return true;
    }

    struct ScalarSource final : IObservationSource
    {
        enum class Mode { Normal, Partial, Error, Malformed, Short, BadTransport, Status, Late, Cancel, Epoch, Change };
        Mode Next = Mode::Normal;
        FixtureReader Fixture;
        ObservationSourceCapabilities Caps;
        uint32_t Calls = 0;
        uint32_t Error = 5;

        ScalarSource()
        {
            Caps.SourceId = L"owned-fixture";
            Caps.Consistency = L"single_read";
            Caps.MayChangeResidency = Caps.KernelOnly = true;
        }
        const ObservationSourceCapabilities& Capabilities() const override { return Caps; }

        ObservationReadResult ReadSpans(const ObservationReadRequest& request) override
        {
            ++Calls;
            ObservationReadResult result;
            result.SourceEpoch = Next == Mode::Epoch ? 10 : 9;
            result.BackendContract = L"fixture";
            result.TransportAttempted = true;
            if (Next == Mode::Error)
            {
                result.NativeStatusDomain = L"win32";
                result.NativeStatus = result.TransportStatus = Error;
                return result;
            }
            result.TransportSucceeded = Next != Mode::BadTransport;
            result.BackendCopyAttemptKnown = result.BackendCopyAttempted = true;
            result.NativeStatusDomain = L"ntstatus";
            result.NativeStatus = Next == Mode::Partial || Next == Mode::Status ? 0x8000000du : 0;
            result.TransferredBytesKnown = true;
            result.TransferredBytes = Next == Mode::Partial ? 1 : request.Length - (Next == Mode::Short ? 1 : 0);
            result.OperationDeadlineExceeded = Next == Mode::Late;
            result.CancellationObserved = Next == Mode::Cancel;
            uint64_t value = Fixture.Memory.at(request.Address);
            const auto* data = reinterpret_cast<const uint8_t*>(&value);
            for (uint32_t i = 0; i < request.Length; ++i)
            {
                if (i && Next == Mode::Partial)
                {
                    result.Spans.push_back({request.Address + i, request.Length - i, ObservationReadState::Failed, {}});
                    break;
                }
                result.Spans.push_back({request.Address + i, 1, ObservationReadState::Complete, {data[i]}});
            }
            if (Next == Mode::Malformed) { ++result.Spans.back().Address; }
            if (Next == Mode::Change) { ++Caps.MaximumReadBytes; }
            return result;
        }
    };

    struct LoggedReader final : HiddenProcessObservedReader
    {
        LoggedReader(ScalarSource& source, HiddenProcessReadLog& log)
            : HiddenProcessObservedReader(source, log, nullptr) {}

        const wchar_t* Stop = nullptr;
        bool StopAfterLookup = false;
        const wchar_t* StopReason() const override { return Stop; }
        void Lookup(uint32_t pid, uint64_t& object, ProcessReadOutcome& out) override
        {
            if (pid == 101) { out.Rejection = L"layout_unavailable"; return; }
            ProcessResolveObservation receipt;
            ProcessAddressContext context{};
            const bool ok = ObserveProcessResolve(pid, 0x28, 0, &context, nullptr, nullptr, receipt,
                9, 9, true, AddressSpaceDescriptor::FromPagingLevels(4),
                [&](DWORD, void* data, DWORD, DWORD, DWORD* returned, DWORD* status)
            {
                if (pid == 102) { *status = ERROR_ACCESS_DENIED; return false; }
                *static_cast<KNDBG_PROCESS_RESOLVE_RESPONSE*>(data) = {
                    sizeof(KNDBG_PROCESS_RESOLVE_RESPONSE), 0, 100, 0, kObject, 0x4000, 0};
                *returned = sizeof(KNDBG_PROCESS_RESOLVE_RESPONSE);
                return true;
            });
            CompleteLookup(pid, ok, receipt, context, object, out);
            if (StopAfterLookup) { Stop = L"deadline"; }
        }
    };

    // All replies here come from the owned responder below. Never open a
    // device or enumerate real processes for a protocol regression test.
    struct LookupReader final : HiddenProcessObservedReader
    {
        enum class Mode
        {
            Good, Denied, Short, NoHeader, Long, Size, Reserved, Flags, WrongPid, MissingObject,
            UnalignedObject, UserObject, NoRoot, BadRoot, UserUnexpected, UserMissingFlag, UserNoRoot,
            UserBadRoot, UserValid, Closed, Unqualified, Replaced, Late, Cancelled, Count
        };
        Mode Test = Mode::Good;
        bool Valid = true;
        unsigned Sent = 0;
        const wchar_t* Stop = nullptr;
        ProcessResolveObservation Reply;

        LookupReader(ScalarSource& source, HiddenProcessReadLog& log)
            : HiddenProcessObservedReader(source, log, nullptr) {}
        const wchar_t* StopReason() const override { return Stop; }
        void Lookup(uint32_t pid, uint64_t& object, ProcessReadOutcome& out) override
        {
            constexpr auto userFlag = KNDBG_PROCESS_FLAG_USER_DTB_AVAILABLE;
            const bool requestUser = Test >= Mode::UserMissingFlag && Test <= Mode::UserValid;
            const uint32_t userOffset = requestUser ? 0x80u : 0u;
            const uint64_t epoch = Test == Mode::Closed ? 0 : Test == Mode::Replaced ? 10 : 9;
            const unsigned previous = Sent;
            DWORD status = ERROR_SUCCESS;
            ProcessAddressContext context{7, 11, 13, 17, 19};
            const bool ok = ObserveProcessResolve(pid, 0x28, userOffset, &context, nullptr, &status, Reply,
                9, epoch, Test != Mode::Unqualified, AddressSpaceDescriptor::FromPagingLevels(4),
                [&](DWORD code, void* buffer, DWORD input, DWORD output, DWORD* returned, DWORD* error)
            {
                ++Sent;
                KNDBG_PROCESS_RESOLVE_REQUEST request{};
                std::memcpy(&request, buffer, sizeof(request));
                Valid = Valid && code == IOCTL_KNDBG_RESOLVE_PROCESS && input == 24 && output == 40 &&
                    request.Size == input && !request.Flags && !request.Reserved && request.ProcessId == pid &&
                    request.DirectoryTableBaseOffset == 0x28 && request.UserDirectoryTableBaseOffset == userOffset &&
                    !*returned && !*error;
                auto& r = *static_cast<KNDBG_PROCESS_RESOLVE_RESPONSE*>(buffer);
                r = {40, 0, pid, 0, kObject, 0x12345000, 0};
                *returned = 40;
                switch (Test)
                {
                case Mode::Denied: *returned = 12; *error = ERROR_ACCESS_DENIED; return false;
                case Mode::Short: *returned = 39; break;
                case Mode::NoHeader: *returned = 3; break;
                case Mode::Long: *returned = 41; break;
                case Mode::Size: r.Size = 24; break;
                case Mode::Reserved: r.Reserved = 1; break;
                case Mode::Flags: r.Flags = 2; break;
                case Mode::WrongPid: ++r.ProcessId; break;
                case Mode::MissingObject: r.Eprocess = 0; break;
                case Mode::UnalignedObject: ++r.Eprocess; break;
                case Mode::UserObject: r.Eprocess = 0x4000; break;
                case Mode::NoRoot: r.DirectoryTableBase = 0; break;
                case Mode::BadRoot: r.DirectoryTableBase |= 1; break;
                case Mode::UserUnexpected:
                case Mode::UserValid: r.Flags = userFlag; r.UserDirectoryTableBase = 0x12346000; break;
                case Mode::UserMissingFlag: r.UserDirectoryTableBase = 0x12346000; break;
                case Mode::UserNoRoot: r.Flags = userFlag; break;
                case Mode::UserBadRoot: r.Flags = userFlag; r.UserDirectoryTableBase = 1ull << 60; break;
                case Mode::Late: Stop = L"deadline"; break;
                case Mode::Cancelled: Stop = L"cancelled"; break;
                default: break;
                }
                return true;
            });
            const bool submitted = Test != Mode::Closed && Test != Mode::Unqualified && Test != Mode::Replaced;
            const bool validReply = Test == Mode::Good || Test == Mode::UserValid ||
                Test == Mode::Late || Test == Mode::Cancelled;
            Valid = Valid && Reply.Attempted == submitted && Sent - previous == (submitted ? 1u : 0u) &&
                Reply.Epoch == epoch && validReply == ok;
            if (ok)
            {
                Valid = Valid && !status && context.ProcessId == pid && context.Eprocess == kObject &&
                    context.DirectoryTableBase == 0x12345000 && context.Flags == (requestUser ? userFlag : 0) &&
                    context.UserDirectoryTableBase == (requestUser ? 0x12346000ull : 0ull);
            }
            else
            {
                const DWORD expected = Test == Mode::Denied ? ERROR_ACCESS_DENIED :
                    Test == Mode::Short || Test == Mode::NoHeader ? ERROR_INSUFFICIENT_BUFFER :
                    Test == Mode::Closed || Test == Mode::Replaced ? ERROR_INVALID_HANDLE : ERROR_INVALID_DATA;
                Valid = Valid && status == expected && context.Flags == 7 && context.ProcessId == 11 &&
                    context.Eprocess == 13 && context.DirectoryTableBase == 17 && context.UserDirectoryTableBase == 19;
            }
            CompleteLookup(pid, ok, Reply, context, object, out);
        }
    };

    bool ExerciseProcessLookups(std::wstring* json)
    {
        using Mode = LookupReader::Mode;
        ScalarSource source;
        auto log = std::make_shared<HiddenProcessReadLog>(source.Caps, 9, true);
        log->Budget.Begin([]() { return 50ull; }, nullptr);
        LookupReader reader(source, *log);
        reader.Enter(ProcessReadPhase::Hint);
        for (unsigned i = 0; i < static_cast<unsigned>(Mode::Count); ++i)
        {
            reader.Test = static_cast<Mode>(i);
            reader.Stop = nullptr;
            uint64_t object = 71;
            const bool good = reader.Test == Mode::Good || reader.Test == Mode::UserValid;
            if (reader.Resolve(100 + i, &object) != good || object != (good ? kObject : 71) || !reader.Valid)
            {
                return false;
            }
        }
        log->Budget.Finish();
        if (reader.Sent != 21 || source.Calls || log->Rows.size() != 24 ||
            log->Budget.Total.Calls != 24 || log->Budget.Total.Bytes != 24 * 40) { return false; }
        if (json)
        {
            HiddenProcessScanResult batch;
            batch.ReadLog = log;
            *json = L"{\"full\":" + BuildHiddenProcessJson(batch, true) +
                L",\"summary\":" + BuildHiddenProcessJson(batch) +
                L",\"event\":" + BuildHiddenProcessEventJson(batch, {}) + L"}";
        }
        return true;
    }

    bool ExerciseHandleFailures(std::wstring* json)
    {
        using namespace process_inventory;
        enum class Mode { Denied, Oversize, MissingLength, BadCount, Late, Cancel, Stalled };
        for (const auto mode : {Mode::Denied, Mode::Oversize, Mode::MissingLength, Mode::BadCount,
            Mode::Late, Mode::Cancel, Mode::Stalled})
        {
            if (mode == Mode::Stalled && !json) { continue; }
            uint64_t now = 0;
            std::atomic<bool> cancel{false};
            SupplementSource source;
            HiddenProcessReadLog log(source.Caps, 9, true);
            log.Budget.Begin([&]() { return now; }, &cancel);
            const auto stop = [&]() { return log.Budget.Check(); };
            std::vector<NativeHandleEntry> entries(1);
            unsigned attempts = 0;
            const bool ok = CollectSupplement(log, ProcessInventoryKind::HandleOwners, stop, [&]()
            {
                ProcessHandleQuery trace{log.Inventories.back(), log.Budget, stop};
                const bool read = trace.Read([&](void* data, ULONG capacity, ULONG* returned) -> LONG
                {
                    ++attempts;
                    if (mode == Mode::Denied && attempts == 1) { return static_cast<LONG>(0xc0000022u); }
                    if (mode == Mode::Oversize || mode == Mode::Stalled)
                    {
                        *returned = mode == Mode::Oversize ? 64u * 1024 * 1024 + 1 : 0;
                        return static_cast<LONG>(0x80000005u);
                    }
                    if (mode == Mode::MissingLength)
                    {
                        if (attempts > 1) { return 0; }
                        *returned = capacity + 1;
                        return static_cast<LONG>(0xc0000023u);
                    }
                    *returned = sizeof(NativeHandleHeader);
                    static_cast<NativeHandleHeader*>(data)->NumberOfHandles = mode == Mode::BadCount ? 1 : 0;
                    if (mode == Mode::Late) { now = ProcessScanBudget::MaxAgeMs; }
                    if (mode == Mode::Cancel) { cancel.store(true); }
                    return 0;
                }, entries, nullptr);
                return SupplementResult{read, read, entries.size()};
            });
            log.Budget.Finish();
            const auto& row = log.Inventories.back();
            if (ok || !entries.empty() || row.Published || attempts != row.Calls.size() ||
                attempts != (mode == Mode::Stalled ? 7u : mode == Mode::MissingLength ? 2u : 1u)) { return false; }
            const auto& last = row.Calls.back();
            if (mode == Mode::Denied && (last.Status != 0xc0000022u || row.SnapshotReason != L"query_failed")) { return false; }
            if ((mode == Mode::Oversize || mode == Mode::Stalled) && row.SnapshotReason != L"size_limit") { return false; }
            if (mode == Mode::MissingLength && (last.Reported || row.SnapshotReason != L"invalid_length")) { return false; }
            if (mode == Mode::BadCount && (row.SnapshotParsed != false || row.SnapshotReason != L"invalid_snapshot")) { return false; }
            if ((mode == Mode::Late || mode == Mode::Cancel) &&
                (!last.Succeeded || row.SnapshotParsed || row.Stopped != (mode == Mode::Late ? L"deadline" : L"cancelled")))
            {
                return false;
            }
            if (json)
            {
                if (mode != Mode::Denied) { *json += L","; }
                *json += L"{\"budget\":" + BuildProcessBudgetJson(log) +
                    L",\"inventory\":" + BuildHiddenProcessInventoryJson(log, false) + L"}";
            }
        }
        return true;
    }

    bool ExerciseProcessBudget(std::wstring* json)
    {
        using namespace process_inventory;
        using Work = ProcessScanWork;
        uint64_t now = 175;
        const auto clock = [&]() { return now; };
        SupplementSource source;
        auto log = std::make_shared<HiddenProcessReadLog>(source.Caps, 9, true);
        auto& budget = log->Budget;
        budget.Begin(clock, nullptr, 100, 150);
        SupplementReader reader(source, *log);
        const auto stop = [&]() { return reader.ScanStop(); };
        InventoryApiFixture api;
        UserInventory inventory;
        std::wstring warning;
        reader.Enter(ProcessReadPhase::Discovery);
        uint64_t object = 0;
        if (!CollectSystemProcessInformation(api, *log, ProcessReadPhase::Discovery, stop, inventory, warning) ||
            !CollectToolhelpProcesses(api, *log, ProcessReadPhase::Discovery, stop, inventory, warning) ||
            !reader.Read(kObject, 8, &object) || reader.Resolve(100, &object)) { return false; }
        reader.Enter(ProcessReadPhase::HandleOwners);
        if (!CollectSupplement(*log, ProcessInventoryKind::HandleOwners, stop, [&]()
        {
            ProcessHandleQuery trace{log->Inventories.back(), budget, stop};
            std::vector<NativeHandleEntry> entries;
            std::vector<uint8_t> bytes;
            const bool ok = trace.Resolve(ProcessInventoryStep::Module, [&]() { return api.Module(); }) &&
                trace.Resolve(ProcessInventoryStep::Procedure, [&]() { return api.Procedure(); }) &&
                trace.Read([](void* buffer, ULONG size, ULONG* returned) -> LONG
                {
                    if (size == 1024 * 1024)
                    {
                        *returned = size + 1;
                        return static_cast<LONG>(0xc0000004u);
                    }
                    static_cast<NativeHandleHeader*>(buffer)->NumberOfHandles = 1;
                    *returned = sizeof(NativeHandleHeader) + sizeof(NativeHandleEntry);
                    return 0;
                }, entries, &warning) && entries.size() == 1 && reader.ReadMemory(kObject, 8, &bytes, &warning);
            return SupplementResult{ok, ok, entries.size()};
        })) { return false; }
        if (budget.Total.Calls != 14 || budget.Total.Bytes != 16 + sizeof(KNDBG_PROCESS_RESOLVE_RESPONSE) + 0x40000 + 3 * sizeof(PROCESSENTRY32W) + 3 * 1024 * 1024 ||
            budget.CleanupCalls != 1 || budget.QualificationMs() != 5000) { return false; }
        reader.Enter(ProcessReadPhase::Before, 100);
        now = 10099;
        if (budget.QualificationMs() != 1) { return false; }
        ++now;
        if (budget.QualificationMs() || reader.Read(kObject, 8, &object) || source.Calls != 2) { return false; }
        budget.Finish();
        ++now;
        if (budget.Last != 10100 || budget.Charge(Work::Scalar, 1)) { return false; }
        if (json)
        {
            HiddenProcessScanResult batch;
            batch.ReadLog = log;
            *json = L"{\"full\":" + BuildHiddenProcessJson(batch, true) +
                L",\"summary\":" + BuildHiddenProcessJson(batch) +
                L",\"event\":" + BuildHiddenProcessEventJson(batch, {}) + L",\"failures\":[";
        }
        if (!ExerciseHandleFailures(json)) { return false; }

        ProcessScanBudget stale, backwards, parse;
        stale.Begin(clock, nullptr, 100, now);
        if (stale.Charge(Work::Lookup, 0) || stale.Total.Calls || !stale.Reason ||
            std::wstring(stale.Reason) != L"deadline") { return false; }
        backwards.Begin(clock, nullptr);
        --now;
        if (backwards.Charge(Work::Lookup, 0) || backwards.ClockValid) { return false; }
        backwards.Finish();
        parse.Begin(clock, nullptr);
        if (!parse.ParseSnapshot([&]() { now += 999; return true; }) || parse.Check() ||
            !parse.ParseSnapshot([&]() { ++now; return true; }) || !parse.Reason ||
            std::wstring(parse.Reason) != L"parse_limit" || parse.Charge(Work::Handles, 1)) { return false; }

        // Even an already parsed, valid result cannot be published past the shared parse limit.
        ProcessInventoryReceipt pending;
        pending.CollectorSucceeded = pending.CollectorComplete = true;
        UserInventory ready;
        ready.Count = 1;
        ready.Images.emplace(100, L"private.exe");
        auto parseStop = [&]() { return parse.Check(); };
        inventory = {};
        if (Publish(pending, parseStop, ready, inventory, warning) || pending.Published ||
            pending.Stopped != L"parse_limit" || inventory.Count) { return false; }

        ProcessInventoryReceipt unresolved;
        ProcessScanBudget resolveBudget;
        resolveBudget.Begin(clock, nullptr);
        ProcessHandleQuery resolve{unresolved, resolveBudget, {}};
        if (resolve.Resolve(ProcessInventoryStep::Procedure, []()
            {
                SetLastError(ERROR_PROC_NOT_FOUND);
                return false;
            }) || unresolved.Calls.size() != 1 || unresolved.Calls.front().Status != static_cast<uint32_t>(ERROR_PROC_NOT_FOUND) ||
            unresolved.SnapshotReason != L"query_unavailable") { return false; }

        HiddenProcessReadLog capped(source.Caps, 9, true);
        auto& calls = capped.Budget;
        calls.Begin(clock, nullptr);
        for (uint64_t n = 1; n < calls.MaxCalls; ++n)
        {
            if (!calls.Charge(Work::Lookup, 0)) { return false; }
        }
        InventoryApiFixture limited;
        if (CollectToolhelpProcesses(limited, capped, ProcessReadPhase::Comparison, [&]() { return calls.Check(); },
            inventory, warning) || limited.Closed != 1 || limited.Entries || calls.CleanupCalls != 1 ||
            calls.Total.Calls != calls.MaxCalls || !inventory.Images.empty() ||
            capped.Inventories.back().Stopped != L"call_limit") { return false; }
        calls.Finish();
        HiddenProcessReadLog bytes(source.Caps, 9, true);
        auto& capacity = bytes.Budget;
        capacity.Begin(clock, nullptr);
        if (!capacity.Charge(Work::Handles, capacity.MaxBytes - 8) || !capacity.Charge(Work::Scalar, 8) ||
            capacity.Charge(Work::Supplement, 1) || capacity.Total.Bytes != capacity.MaxBytes ||
            capacity.Total.Calls != 2 || !capacity.Reason || std::wstring(capacity.Reason) != L"byte_limit") { return false; }
        capacity.Finish();
        if (json)
        {
            *json += L"],\"calls\":" + BuildProcessBudgetJson(capped) + L",\"bytes\":" + BuildProcessBudgetJson(bytes) + L"}";
        }
        return true;
    }

    bool ExerciseProcessReads(std::wstring* json)
    {
        using Mode = ScalarSource::Mode;
        ScalarSource source;
        auto log = std::make_shared<HiddenProcessReadLog>(source.Caps, 9, true);
        LoggedReader reader(source, *log);
        const auto field = kObject + 0x18;
        uint64_t value = 0;
        if (!reader.Read(field, 8, &value) || value != 123456 || log->Rows.front().Spans.size() != 8) { return false; }
        reader.Enter(ProcessReadPhase::Hint);
        for (uint32_t pid : {101u, 102u, 103u})
        {
            if (reader.Resolve(pid, &value) || value != 123456) { return false; }
        }
        reader.Enter(ProcessReadPhase::Before, 100);
        const auto sample = ReadHiddenProcessLifetime(reader, {}, TestLayout(), 100);
        if (!sample.IdentityValid || sample.CreateTime != value || sample.ActiveThreads != 4) { return false; }
        reader.Enter(ProcessReadPhase::Comparison);
        for (auto mode : {Mode::Partial, Mode::Error, Mode::Malformed, Mode::Short, Mode::BadTransport,
            Mode::Status, Mode::Late, Mode::Cancel, Mode::Epoch})
        {
            source.Next = mode;
            if (reader.Read(field, 8, &value) || value != 123456) { return false; }
        }
        reader.Enter(ProcessReadPhase::After, 100);
        source.Next = Mode::Change;
        if (reader.Read(field, 8, &value) || value != 123456) { return false; }
        const auto calls = source.Calls;
        if (reader.Read(field, 8, &value) || reader.Resolve(100, &value) || reader.Read(field, 9, &value) ||
            source.Calls != calls || value != 123456) { return false; }

        HiddenProcessReadLog denied(source.Caps, 9, false);
        LoggedReader blocked(source, denied);
        if (blocked.Read(field, 8, &value) || source.Calls != calls || denied.Operation == log->Operation ||
            denied.Outcomes.begin()->first.State != ObservationReadState::PolicyDenied) { return false; }

        if (json)
        {
            HiddenProcessScanResult batch;
            batch.ReadLog = log;
            HiddenProcessRecord record;
            record.ProcessId = 100;
            *json = L"{\"full\":" + BuildHiddenProcessJson(batch, true) +
                L",\"summary\":" + BuildHiddenProcessJson(batch) +
                L",\"event\":" + BuildHiddenProcessEventJson(batch, record) +
                L",\"denied\":" + BuildHiddenProcessReadsJson(denied, true);
        }
        HiddenProcessReadLog interrupted(source.Caps, 9, true);
        LoggedReader stopping(source, interrupted);
        stopping.StopAfterLookup = true;
        if (stopping.Resolve(100, &value) || !interrupted.Outcomes.begin()->first.Late) { return false; }
        stopping.Stop = L"cancelled";
        if (stopping.Read(field, 8, &value) || !interrupted.Outcomes.begin()->first.Cancelled ||
            source.Calls != calls || value != 123456) { return false; }

        HiddenProcessReadLog many(source.Caps, 9, true);
        LoggedReader limited(source, many);
        source.Next = Mode::Error;
        for (source.Error = 1; source.Error <= 27; ++source.Error)
        {
            if (limited.Read(field, 8, &value)) { return false; }
        }
        if (json) { *json += L",\"many\":" + BuildHiddenProcessReadsJson(many, false) + L"}"; }
        // Exercise the actual cap without issuing a full scan.
        many.Rows.resize(HiddenProcessReadLog::Limit - 1);
        return !limited.Read(field, 8, &value) && !limited.Read(field, 8, &value) &&
            !limited.Resolve(100, &value) && many.Refused == 2 && source.Calls == calls + 28 &&
            many.Rows.size() == HiddenProcessReadLog::Limit && value == 123456;
    }

    HiddenProcessQualification ValidQualification()
    {
        FixtureReader reader;
        HiddenProcessQualification q;
        q.Attempted = true;
        q.KernelComplete = true;
        q.SpiComplete = true;
        q.ToolhelpComplete = true;
        q.Before = ReadHiddenProcessLifetime(reader, {}, TestLayout(), 100);
        q.After = q.Before;
        return q;
    }
}

std::wstring BuildProcessLookupFixture()
{
    std::wstring json;
    return ExerciseProcessLookups(&json) ? json : L"";
}

std::wstring BuildProcessBudgetFixture()
{
    std::wstring json;
    return ExerciseProcessBudget(&json) ? json : L"";
}

std::wstring BuildProcessSupplementFixture()
{
    std::wstring json;
    return ExerciseSupplementReads(&json) ? json : L"";
}

std::wstring BuildHiddenProcessInventoryFixture()
{
    std::wstring json;
    return ExerciseInventories(&json) ? json : L"";
}

std::wstring BuildHiddenProcessReadsFixture()
{
    std::wstring json;
    return ExerciseProcessReads(&json) ? json : L"";
}

bool HiddenProcessPolicySelfTest(uint32_t* checks)
{
    uint32_t count = 0;
    bool passed = true;
    const auto check = [&](bool value)
    {
        ++count;
        passed = passed && value;
        if (!value)
        {
            std::fprintf(stderr, "hidden-process control failed: %u\n", count);
        }
    };
    check(ExerciseProcessReads(nullptr));
    check(ExerciseInventories(nullptr));
    check(ExerciseSupplementReads(nullptr));
    check(ExerciseProcessBudget(nullptr));
    check(ExerciseProcessLookups(nullptr));
    const auto base = ValidQualification();
    HiddenProcessMembership discovery;
    discovery.Cid = true;
    const auto expect = [&](const HiddenProcessQualification& q,
        HiddenProcessDisposition state, const wchar_t* reason)
    {
        const auto decision = QualifyHiddenProcess(100, discovery, q);
        check(decision.Disposition == state && std::wstring(decision.Reason) == reason);
    };
    using State = HiddenProcessDisposition;
    expect(base, State::CrossViewDiscrepancy, L"cid_only");
    auto q = base;
    q.Views.Spi = true;
    expect(q, State::CrossViewDiscrepancy, L"api_only");
    q = base;
    q.Views.Kernel = true;
    q.KernelIdentity = {kObject, base.Before.CreateTime, true};
    expect(q, State::CrossViewDiscrepancy, L"kernel_only");
    const auto kernelOnly = q;
    q.Views.Toolhelp = true;
    expect(q, State::Reconciled, L"reconciled");
    q = kernelOnly;
    q.Before.Auxiliary = q.After.Auxiliary = true;
    expect(q, State::Auxiliary, L"auxiliary");
    q.After.Auxiliary = false;
    expect(q, State::Unverified, L"auxiliary_unavailable");
    for (unsigned side = 0; side < 2; ++side)
    {
        q = kernelOnly;
        (side == 0 ? q.Before : q.After).HasAuxiliary = false;
        expect(q, State::Unverified, L"auxiliary_unavailable");
        q = base;
        (side == 0 ? q.Before : q.After).HasExitTime = false;
        expect(q, State::Unverified, L"lifecycle_unavailable");
        q = base;
        (side == 0 ? q.Before : q.After).HasActiveThreads = false;
        expect(q, State::Unverified, L"lifecycle_unavailable");
        q = base;
        (side == 0 ? q.Before : q.After).HasStateFlags = false;
        expect(q, State::Unverified, L"lifecycle_unavailable");
        q = base;
        (side == 0 ? q.Before : q.After).StateTransition = true;
        expect(q, State::Unverified, L"lifecycle_transition");
        q = base;
        (side == 0 ? q.Before : q.After).IdentityValid = false;
        expect(q, State::Unverified, L"identity_unavailable");
        q = base;
        (side == 0 ? q.Before : q.After).CreateTime = 0;
        expect(q, State::Unverified, L"identity_unavailable");
        q = base;
        (side == 0 ? q.Before : q.After).Pid = 101;
        expect(q, State::Unverified, L"identity_unavailable");
        q = base;
        (side == 0 ? q.Before : q.After).Eprocess = 0;
        expect(q, State::Unverified, L"identity_unavailable");
        q = base;
        (side == 0 ? q.Before : q.After).ExitTime = 1;
        expect(q, State::Terminating, L"terminating");
        q = base;
        (side == 0 ? q.Before : q.After).ActiveThreads = 0;
        expect(q, State::Terminating, L"terminating");
    }
    q = base;
    q.After.Eprocess += 0x1000;
    expect(q, State::Unverified, L"identity_changed");
    q = base;
    ++q.After.CreateTime;
    expect(q, State::Unverified, L"identity_changed");
    q = kernelOnly;
    ++q.KernelIdentity.CreateTime;
    expect(q, State::Unverified, L"identity_changed");
    q = kernelOnly;
    q.KernelIdentity.Eprocess += 0x1000;
    expect(q, State::Unverified, L"identity_changed");
    q = kernelOnly;
    q.KernelIdentity.HasCreateTime = false;
    expect(q, State::Unverified, L"identity_changed");
    q = base;
    q.Attempted = false;
    expect(q, State::Unverified, L"comparison_unavailable");
    q = base;
    q.BudgetExceeded = true;
    expect(q, State::Unverified, L"qualification_budget");
    for (unsigned mask = 0; mask < 7; ++mask)
    {
        q = base;
        q.KernelComplete = (mask & 1) != 0;
        q.SpiComplete = (mask & 2) != 0;
        q.ToolhelpComplete = (mask & 4) != 0;
        expect(q, State::Unverified, L"incomplete_comparison");
    }
    // Discovery can nominate a candidate, but it never supplies current proof.
    for (unsigned bits = 0; bits < 64; ++bits)
    {
        HiddenProcessMembership d;
        d.Kernel = (bits & 1) != 0;
        d.Spi = (bits & 2) != 0;
        d.Toolhelp = (bits & 4) != 0;
        d.Cid = (bits & 8) != 0;
        d.Handles = (bits & 16) != 0;
        d.ResolvedHint = (bits & 32) != 0;
        auto merged = d;
        merged.Cid = d.Cid || d.ResolvedHint;
        merged.ResolvedHint = false;
        const bool candidate = d.Kernel ? !d.Spi && !d.Toolhelp : (bits & 62) != 0;
        check(IsHiddenProcessCandidate(100, d) == candidate &&
            IsHiddenProcessCandidate(100, merged) == candidate);
        const auto decision = QualifyHiddenProcess(100, d, {});
        check(decision.Disposition == (candidate ? State::Unverified : State::None));
        check(QualifyHiddenProcess(100, d, base).Disposition ==
            (candidate ? State::CrossViewDiscrepancy : State::None));
        check(QualifyHiddenProcess(4, d, base).Disposition == State::None);
        check(QualifyHiddenProcess(0, d, base).Disposition == State::None);
    }

    const auto layout = TestLayout();
    FixtureReader good;
    const auto lifetime = ReadHiddenProcessLifetime(good, {}, layout, 100);
    check(lifetime.IdentityValid && lifetime.Eprocess == kObject && lifetime.CreateTime == 123456 &&
        lifetime.HasExitTime && lifetime.ExitTime == 0 && lifetime.HasActiveThreads &&
        lifetime.ActiveThreads == 4 && lifetime.HasAuxiliary && !lifetime.Auxiliary && good.Resolves == 2);
    FixtureReader badResolve;
    badResolve.ResolveFailure = true;
    check(!ReadHiddenProcessLifetime(badResolve, {}, layout, 100).IdentityValid && badResolve.Reads == 0);
    FixtureReader reused;
    reused.ReplacedOnResolve = true;
    check(!ReadHiddenProcessLifetime(reused, {}, layout, 100).IdentityValid);
    for (uint64_t offset : {0x10ull, 0x18ull})
    {
        FixtureReader changed;
        unsigned hits = 0;
        changed.OnRead = [&](FixtureReader& r, uint64_t address)
        {
            if (address == kObject + offset && ++hits == 2)
            {
                ++r.Memory[address];
            }
        };
        check(!ReadHiddenProcessLifetime(changed, {}, layout, 100).IdentityValid);
    }
    for (uint64_t offset : {0x10ull, 0x18ull, 0x20ull, 0x28ull, 0x30ull, 0x31ull, 0x32ull, 0x33ull})
    {
        FixtureReader missing;
        missing.Memory.erase(kObject + offset);
        const auto sample = ReadHiddenProcessLifetime(missing, {}, layout, 100);
        if (offset == 0x10 || offset == 0x18)
        {
            check(!sample.IdentityValid);
        }
        else
        {
            q = kernelOnly;
            q.After = sample;
            check(QualifyHiddenProcess(100, discovery, q).Disposition == State::Unverified);
        }
    }
    for (uint64_t offset : {0x31ull, 0x32ull, 0x33ull})
    {
        FixtureReader transition;
        transition.Memory[kObject + offset] = 1;
        q = base;
        q.After = ReadHiddenProcessLifetime(transition, {}, layout, 100);
        expect(q, State::Unverified, L"lifecycle_transition");
    }
    for (uint32_t stop = 1; stop <= 10; ++stop)
    {
        FixtureReader stopped;
        stopped.StopAfter = stop;
        check(!ReadHiddenProcessLifetime(stopped, {}, layout, 100).IdentityValid);
    }
    for (unsigned fieldIndex = 0; fieldIndex < 8; ++fieldIndex)
    {
        for (uint8_t bytes : {uint8_t{0}, uint8_t{3}, uint8_t{9}, uint8_t{255}})
        {
            auto invalidLayout = layout;
            HiddenProcessField* fields[] = {&invalidLayout.Pid, &invalidLayout.CreateTime,
                &invalidLayout.ActiveThreads, &invalidLayout.ExitTime, &invalidLayout.Auxiliary,
                &invalidLayout.ProcessExiting, &invalidLayout.ProcessDelete, &invalidLayout.ProcessRundown};
            fields[fieldIndex]->Bytes = bytes;
            FixtureReader invalid;
            q = kernelOnly;
            q.After = ReadHiddenProcessLifetime(invalid, {}, invalidLayout, 100);
            check(QualifyHiddenProcess(100, discovery, q).Disposition == State::Unverified);
        }
    }
    FixtureReader listed;
    auto list = ReadHiddenProcessKernelView(listed, {}, layout);
    check(list.Complete && list.Entries.size() == 1 && list.Entries.at(100).Eprocess == kObject &&
        list.Entries.at(100).HasCreateTime && list.Entries.at(100).CreateTime == 123456);
    for (uint64_t address : {kHead, kHead + 8, kObject + 0x40, kObject + 0x48, kObject + 0x10})
    {
        FixtureReader unreadable;
        unreadable.Memory.erase(address);
        check(!ReadHiddenProcessKernelView(unreadable, {}, layout).Complete);
    }
    for (uint64_t invalidLink : {uint64_t{0}, kObject + 0x40, uint64_t{0x800000000000}, kHead + 1})
    {
        FixtureReader corrupt;
        corrupt.Memory[kObject + 0x40] = invalidLink;
        check(!ReadHiddenProcessKernelView(corrupt, {}, layout).Complete);
    }
    FixtureReader back;
    back.Memory[kObject + 0x48] = kObject;
    check(!ReadHiddenProcessKernelView(back, {}, layout).Complete);
    FixtureReader duplicate;
    const auto second = kObject + 0x1000;
    duplicate.Memory[kObject + 0x40] = second + 0x40;
    duplicate.Memory[second + 0x40] = kHead;
    duplicate.Memory[second + 0x48] = kObject + 0x40;
    duplicate.Memory[second + 0x10] = 100;
    duplicate.Memory[second + 0x18] = 789;
    duplicate.Memory[kHead + 8] = second + 0x40;
    check(!ReadHiddenProcessKernelView(duplicate, {}, layout).Complete);
    duplicate.Memory[second + 0x10] = 104;
    check(ReadHiddenProcessKernelView(duplicate, {}, layout).Complete);
    check(!ReadHiddenProcessKernelView(duplicate, {}, layout, 1).Complete);
    check(!ReadHiddenProcessKernelView(duplicate, {}, layout, 0).Complete);
    check(!ReadHiddenProcessKernelView(duplicate, {}, layout, 8193).Complete);
    for (uint64_t address : {kHead, kHead + 8})
    {
        FixtureReader changedHead;
        unsigned hits = 0;
        changedHead.OnRead = [&](FixtureReader& r, uint64_t readAddress)
        {
            if (readAddress == address && ++hits == 2)
            {
                r.Memory[address] += 0x1000;
            }
        };
        check(!ReadHiddenProcessKernelView(changedHead, {}, layout).Complete);
    }
    for (uint32_t stop = 1; stop <= 8; ++stop)
    {
        FixtureReader stopped;
        stopped.StopAfter = stop;
        check(!ReadHiddenProcessKernelView(stopped, {}, layout).Complete);
    }
    FixtureReader missingCreated;
    missingCreated.Memory.erase(kObject + 0x18);
    list = ReadHiddenProcessKernelView(missingCreated, {}, layout);
    check(list.Complete && !list.Entries.at(100).HasCreateTime);
    q = kernelOnly;
    q.KernelIdentity = list.Entries.at(100);
    expect(q, State::Unverified, L"identity_changed");
    // A qualified LA57 source accepts the extended high-half list. LA48 must not.
    FixtureReader extended;
    const uint64_t delta = 0x00ff000000000000ull;
    std::map<uint64_t, uint64_t> relocated;
    for (const auto& item : extended.Memory)
    {
        relocated[item.first - delta] = item.second >= kObject ? item.second - delta : item.second;
    }
    extended.Memory = std::move(relocated);
    auto extendedLayout = layout;
    extendedLayout.ListHead -= delta;
    check(ReadHiddenProcessKernelView(extended, AddressSpaceDescriptor::FromPagingLevels(5), extendedLayout).Complete);
    check(!ReadHiddenProcessKernelView(extended, AddressSpaceDescriptor::FromPagingLevels(4), extendedLayout).Complete);
    if (checks != nullptr)
    {
        *checks = count;
    }
    return passed;
}
