#pragma once

#include "HiddenProcessReads.h"

#include <Windows.h>
#include <TlHelp32.h>

#include <iterator>
#include <limits>

namespace process_inventory
{
    constexpr ULONG kSystemProcessInformation = 5;
    constexpr uint32_t kMaxProcesses = 8192;
    constexpr uint32_t kMaxInfoBytes = 32u * 1024u * 1024u;
    constexpr size_t kSystemProcessInfoPrefix = 0x100;
    constexpr size_t kSystemThreadInformationSize = 0x50;

    typedef LONG NTSTATUS_LOCAL;
    typedef NTSTATUS_LOCAL (NTAPI* PfnNtQuerySystemInformation)(
        ULONG SystemInformationClass,
        PVOID SystemInformation,
        ULONG SystemInformationLength,
        PULONG ReturnLength);

    struct UnicodeStringLocal
    {
        USHORT Length;
        USHORT MaximumLength;
        PWSTR Buffer;
    };

    struct SystemProcessInfoHeader
    {
        ULONG NextEntryOffset;
        ULONG NumberOfThreads;
        BYTE Reserved1[48];
        UnicodeStringLocal ImageName;
        LONG BasePriority;
        HANDLE UniqueProcessId;
        HANDLE InheritedFromUniqueProcessId;
    };

    static_assert(
        sizeof(SystemProcessInfoHeader) <= kSystemProcessInfoPrefix,
        "SYSTEM_PROCESS_INFORMATION header must fit in the documented x64 prefix");
    static_assert(
        offsetof(SystemProcessInfoHeader, ImageName) == 0x38,
        "x64 SYSTEM_PROCESS_INFORMATION ImageName offset");
    static_assert(
        offsetof(SystemProcessInfoHeader, UniqueProcessId) == 0x50,
        "x64 SYSTEM_PROCESS_INFORMATION UniqueProcessId offset");

    struct UserInventory
    {
        std::map<uint32_t, std::wstring> Images;
        uint32_t Count = 0;
    };

    inline bool ParseSystemProcessInformationBuffer(
        const uint8_t* data,
        size_t validLength,
        UserInventory* inventory,
        std::wstring* warning)
    {
        if (inventory == nullptr)
        {
            return false;
        }
        *inventory = UserInventory{};

        if (data == nullptr || validLength < kSystemProcessInfoPrefix)
        {
            if (warning != nullptr)
            {
                *warning = L"SystemProcessInformation returned an invalid buffer length";
            }
            return false;
        }

        const uintptr_t bufferStart = reinterpret_cast<uintptr_t>(data);
        if (validLength > (std::numeric_limits<uintptr_t>::max)() - bufferStart)
        {
            if (warning != nullptr)
            {
                *warning = L"SystemProcessInformation buffer address overflow";
            }
            return false;
        }
        const uintptr_t bufferEnd = bufferStart + validLength;

        size_t offset = 0;
        uint32_t spiCount = 0;
        bool malformed = false;
        bool terminalEntrySeen = false;
        UserInventory parsed = {};
        while (offset <= validLength &&
            kSystemProcessInfoPrefix <= validLength - offset &&
            spiCount < kMaxProcesses)
        {
            const SystemProcessInfoHeader* info =
                reinterpret_cast<const SystemProcessInfoHeader*>(data + offset);
            const size_t entryLength = info->NextEntryOffset != 0
                ? static_cast<size_t>(info->NextEntryOffset)
                : validLength - offset;
            if (entryLength < kSystemProcessInfoPrefix ||
                entryLength > validLength - offset ||
                (info->NextEntryOffset != 0 &&
                    ((info->NextEntryOffset % alignof(void*)) != 0 ||
                        offset + info->NextEntryOffset < offset)) ||
                info->NumberOfThreads >
                    (entryLength - kSystemProcessInfoPrefix) / kSystemThreadInformationSize)
            {
                malformed = true;
                break;
            }

            const uintptr_t processId = reinterpret_cast<uintptr_t>(info->UniqueProcessId);
            if (processId > (std::numeric_limits<uint32_t>::max)())
            {
                malformed = true;
                break;
            }
            const uint32_t pid = static_cast<uint32_t>(processId);
            std::wstring image;
            if ((info->ImageName.Length % sizeof(wchar_t)) != 0 ||
                info->ImageName.MaximumLength < info->ImageName.Length ||
                (info->ImageName.Length != 0 && info->ImageName.Buffer == nullptr))
            {
                malformed = true;
                break;
            }
            if (info->ImageName.Buffer != nullptr && info->ImageName.Length > 0)
            {
                const uintptr_t nameStart =
                    reinterpret_cast<uintptr_t>(info->ImageName.Buffer);
                const size_t nameBytes = info->ImageName.Length;
                if (nameStart < bufferStart ||
                    nameStart > bufferEnd ||
                    nameBytes > static_cast<size_t>(bufferEnd - nameStart))
                {
                    malformed = true;
                    break;
                }
                image.assign(
                    info->ImageName.Buffer,
                    nameBytes / sizeof(wchar_t));
            }
            if (!parsed.Images.emplace(pid, std::move(image)).second)
            {
                malformed = true;
                break;
            }
            ++spiCount;

            if (info->NextEntryOffset == 0)
            {
                terminalEntrySeen = true;
                break;
            }
            offset += info->NextEntryOffset;
        }

        if (malformed || !terminalEntrySeen || spiCount == 0)
        {
            if (warning != nullptr)
            {
                *warning = malformed
                    ? L"SystemProcessInformation snapshot was malformed"
                    : L"SystemProcessInformation snapshot was incomplete";
            }
            return false;
        }

        parsed.Count = spiCount;
        *inventory = std::move(parsed);
        return true;
    }

    inline uint64_t Tick()
    {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
    }

    inline ProcessInventoryReceipt& Begin(HiddenProcessReadLog& log, ProcessReadPhase phase, ProcessInventoryKind kind)
    {
        auto& row = log.Inventories.emplace_back();
        row.Phase = phase;
        row.Kind = kind;
        row.Start = Tick();
        return row;
    }

    template<class Stop>
    bool Halted(ProcessInventoryReceipt& row, Stop& stop)
    {
        if (row.Stopped.empty())
        {
            if (const auto* reason = stop()) { row.Stopped = reason; }
        }
        return !row.Stopped.empty();
    }

    template<class Stop>
    bool Admit(ProcessInventoryReceipt& row, ProcessScanBudget& budget, ProcessScanWork work, uint64_t bytes, Stop& stop)
    {
        if (Halted(row, stop)) { return false; }
        if (budget.Charge(work, bytes)) { return true; }
        row.Stopped = budget.Check();
        return false;
    }

    inline ProcessInventoryCall& Request(ProcessInventoryReceipt& row, ProcessInventoryStep step)
    {
        auto& call = row.Calls.emplace_back();
        call.Step = step;
        call.Start = Tick();
        return call;
    }

    inline void FinishWin32(ProcessInventoryCall& call, bool succeeded)
    {
        if (!succeeded) { call.Status = GetLastError(); }
        call.End = Tick();
        call.Succeeded = succeeded;
    }

    template<class Stop>
    bool Publish(ProcessInventoryReceipt& row, Stop& stop, UserInventory& parsed,
        UserInventory& output, std::wstring& warning)
    {
        Halted(row, stop);
        if (row.Complete())
        {
            row.Published = parsed.Count;
            output = std::move(parsed);
        }
        else if (!row.Stopped.empty())
        {
            warning = L"process inventory stopped: " + row.Stopped;
        }
        row.End = Tick();
        return row.Complete();
    }

    inline bool SizeStatus(uint32_t status)
    {
        // STATUS_INFO_LENGTH_MISMATCH, STATUS_BUFFER_TOO_SMALL, STATUS_BUFFER_OVERFLOW.
        return status == 0xc0000004u || status == 0xc0000023u || status == 0x80000005u;
    }

    template<class Api, class Stop>
    bool CollectSystemProcessInformation(Api& api, HiddenProcessReadLog& log, ProcessReadPhase phase,
        Stop stopped, UserInventory& output, std::wstring& warning)
    {
        output = {};
        warning.clear();
        UserInventory parsed;
        auto& row = Begin(log, phase, ProcessInventoryKind::SystemInformation);
        const auto stop = [&]() -> const wchar_t*
        {
            if (const auto* reason = log.Budget.Check()) { return reason; }
            return stopped();
        };
        do
        {
            if (!Admit(row, log.Budget, ProcessScanWork::System, 0, stop)) { break; }
            auto& module = Request(row, ProcessInventoryStep::Module);
            FinishWin32(module, api.Module());
            if (!module.Succeeded)
            {
                row.Reason = L"module_unavailable";
                warning = L"SystemProcessInformation query was unavailable";
                break;
            }
            if (!Admit(row, log.Budget, ProcessScanWork::System, 0, stop)) { break; }
            auto& proc = Request(row, ProcessInventoryStep::Procedure);
            FinishWin32(proc, api.Procedure());
            if (!proc.Succeeded)
            {
                row.Reason = L"query_unavailable";
                warning = L"SystemProcessInformation query was unavailable";
                break;
            }
            // Geometric growth limits the scan to eight queries per phase.
            uint32_t cap = 0x40000;
            while (!Halted(row, stop))
            {
                if (!Admit(row, log.Budget, ProcessScanWork::System, cap, stop)) { break; }
                std::vector<uint8_t> buffer(cap);
                if (Halted(row, stop)) { break; }
                ULONG needed = 0;
                auto& call = Request(row, ProcessInventoryStep::Query);
                call.Capacity = cap;
                const auto status = api.Query(buffer.data(), cap, &needed);
                call.End = Tick();
                call.Status = static_cast<uint32_t>(status);
                call.Reported = needed;
                call.Succeeded = status >= 0;
                row.CollectorSucceeded = call.Succeeded;
                if (Halted(row, stop)) { break; }
                if (!call.Succeeded)
                {
                    if (!SizeStatus(*call.Status) || needed > kMaxInfoBytes || cap == kMaxInfoBytes)
                    {
                        row.Reason = SizeStatus(*call.Status) ? L"size_limit" : L"query_failed";
                        warning = L"SystemProcessInformation query failed";
                        break;
                    }
                    cap = (std::min)(kMaxInfoBytes, (std::max)(cap * 2u, call.Reported + 0x10000u));
                    continue;
                }
                row.CollectorComplete = false;
                if (!needed || needed > cap)
                {
                    row.Reason = L"invalid_length";
                    warning = L"SystemProcessInformation returned an invalid buffer length";
                    break;
                }
                if (!log.Budget.ParseSnapshot([&]()
                {
                    return ParseSystemProcessInformationBuffer(buffer.data(), needed, &parsed, &warning);
                }))
                {
                    if (!Halted(row, stop)) { row.Reason = L"invalid_snapshot"; }
                    break;
                }
                row.Observed = parsed.Count;
                row.CollectorComplete = true;
                break;
            }
        } while (false);
        return Publish(row, stop, parsed, output, warning);
    }

    inline bool ToolhelpProcessWalkComplete(size_t count, bool more, DWORD terminalError)
    {
        return count > 0 && count < kMaxProcesses && !more &&
            terminalError == ERROR_NO_MORE_FILES;
    }
    template<class Api, class Stop>
    bool CollectToolhelpProcesses(Api& api, HiddenProcessReadLog& log, ProcessReadPhase phase,
        Stop stopped, UserInventory& output, std::wstring& warning)
    {
        output = {};
        warning.clear();
        UserInventory parsed;
        auto& row = Begin(log, phase, ProcessInventoryKind::Toolhelp);
        const auto stop = [&]() -> const wchar_t*
        {
            if (const auto* reason = log.Budget.Check()) { return reason; }
            return stopped();
        };
        if (!Admit(row, log.Budget, ProcessScanWork::Toolhelp, 0, stop))
        {
            return Publish(row, stop, parsed, output, warning);
        }
        auto& create = Request(row, ProcessInventoryStep::Snapshot);
        const auto snap = api.Snapshot();
        FinishWin32(create, snap != INVALID_HANDLE_VALUE);
        row.CollectorSucceeded = create.Succeeded;
        if (!create.Succeeded)
        {
            row.Reason = L"snapshot_failed";
            warning = L"CreateToolhelp32Snapshot failed";
            return Publish(row, stop, parsed, output, warning);
        }

        struct SnapshotOwner
        {
            Api& Source;
            HANDLE Value;
            ~SnapshotOwner() { if (Value != INVALID_HANDLE_VALUE) { Source.Close(Value); } }
        };
        SnapshotOwner owner{api, snap};
        row.CollectorComplete = false;
        bool first = true;
        while (!Halted(row, stop))
        {
            PROCESSENTRY32W entry{};
            entry.dwSize = sizeof(entry);
            if (!Admit(row, log.Budget, ProcessScanWork::Toolhelp, sizeof(entry), stop)) { break; }
            auto& call = Request(row, first ? ProcessInventoryStep::First : ProcessInventoryStep::Next);
            FinishWin32(call, api.Entry(snap, &entry, first));
            if (Halted(row, stop)) { break; }
            if (!call.Succeeded)
            {
                if (!first && ToolhelpProcessWalkComplete(parsed.Images.size(), false, *call.Status))
                {
                    parsed.Count = static_cast<uint32_t>(parsed.Images.size());
                    row.CollectorComplete = true;
                }
                else
                {
                    row.Reason = first ? L"first_failed" : L"walk_failed";
                    warning = first ? L"CreateToolhelp32Snapshot returned no processes" :
                        L"CreateToolhelp32Snapshot enumeration failed";
                }
                break;
            }
            first = false;
            const auto* end = std::find(std::begin(entry.szExeFile), std::end(entry.szExeFile), L'\0');
            if (end == std::end(entry.szExeFile))
            {
                row.Reason = L"invalid_name";
                warning = L"CreateToolhelp32Snapshot contained an unterminated image name";
                break;
            }
            if (!parsed.Images.emplace(entry.th32ProcessID, entry.szExeFile).second)
            {
                row.Reason = L"duplicate_pid";
                warning = L"CreateToolhelp32Snapshot contained a duplicate PID";
                break;
            }
            row.Observed = parsed.Images.size();
            if (row.Observed >= kMaxProcesses)
            {
                row.Reason = L"row_limit";
                warning = L"CreateToolhelp32Snapshot was truncated";
                break;
            }
        }

        // Even a cancelled walk releases its snapshot. The scope guard still
        // owns it if recording the closing call itself throws.
        auto& close = Request(row, ProcessInventoryStep::Close);
        ++log.Budget.CleanupCalls;
        FinishWin32(close, api.Close(snap));
        owner.Value = INVALID_HANDLE_VALUE;
        if (!close.Succeeded && row.Reason.empty())
        {
            row.Reason = L"close_failed";
            warning = L"Toolhelp snapshot close failed";
        }
        return Publish(row, stop, parsed, output, warning);
    }

    struct SupplementResult
    {
        bool Succeeded;
        bool Complete;
        size_t Rows;
    };

    template<class Stop, class Collect>
    bool CollectSupplement(HiddenProcessReadLog& log, ProcessInventoryKind kind, Stop stop, Collect collect)
    {
        auto& row = Begin(log, ProcessReadPhase::Discovery, kind);
        if (!Halted(row, stop))
        {
            const auto result = collect();
            row.CollectorSucceeded = result.Succeeded;
            row.CollectorComplete = result.Complete;
            row.Observed = result.Rows;
            if (!result.Succeeded) { row.Reason = L"collector_failed"; }
            else if (!result.Complete) { row.Reason = L"partial"; }
            // Partial positive hints remain useful for discovery only. Never
            // merge them into a different connection or a cancelled scan.
            if (!Halted(row, stop)) { row.Published = result.Rows; }
        }
        row.End = Tick();
        return row.Complete();
    }
}
