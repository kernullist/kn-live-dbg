#pragma once

#include "HiddenProcessInventory.h"
#include "NativeHandleSnapshot.h"

#include <algorithm>
#include <utility>

// The outer collector result and the native snapshot result are independent.
// A structurally valid snapshot can still be too late to publish.
struct ProcessHandleQuery
{
    ProcessInventoryReceipt& Row;
    ProcessScanBudget& Budget;
    std::function<const wchar_t*()> Stop;

    bool Halted()
    {
        if (Row.Stopped.empty())
        {
            if (const auto* reason = Budget.Check()) { Row.Stopped = reason; }
            else if (Stop)
            {
                if (const auto* stop = Stop()) { Row.Stopped = stop; }
            }
        }
        return !Row.Stopped.empty();
    }

    bool Admit(uint32_t bytes)
    {
        if (Halted()) { return false; }
        if (Budget.Charge(ProcessScanWork::Handles, bytes)) { return true; }
        Row.Stopped = Budget.Check();
        return false;
    }

    template<class Invoke>
    bool Resolve(ProcessInventoryStep step, Invoke invoke)
    {
        Row.HandleQuery = true;
        if (!Admit(0)) { return false; }
        auto& call = process_inventory::Request(Row, step);
        process_inventory::FinishWin32(call, invoke());
        if (!call.Succeeded)
        {
            Row.SnapshotReason = step == ProcessInventoryStep::Module ? L"module_unavailable" : L"query_unavailable";
        }
        return !Halted() && call.Succeeded;
    }

    template<class Query>
    bool Read(Query query, std::vector<NativeHandleEntry>& entries, std::wstring* error)
    {
        constexpr uint32_t maximum = 64u * 1024 * 1024;
        uint32_t capacity = 1024u * 1024;
        Row.HandleQuery = true;
        entries.clear();
        while (Admit(capacity))
        {
            // A retry never inherits a previous buffer or return length.
            std::vector<uint8_t> buffer(capacity);
            if (Halted()) { break; }
            ULONG returned = 0;
            auto& call = process_inventory::Request(Row, ProcessInventoryStep::Query);
            call.Capacity = capacity;
            const LONG status = query(buffer.data(), capacity, &returned);
            call.End = process_inventory::Tick();
            call.Status = static_cast<uint32_t>(status);
            call.Reported = returned;
            call.Succeeded = status >= 0;
            if (Halted()) { break; }
            if (!call.Succeeded)
            {
                const bool resize = process_inventory::SizeStatus(*call.Status);
                if (!resize || returned > maximum || capacity == maximum)
                {
                    Row.SnapshotReason = resize ? L"size_limit" : L"query_failed";
                    if (error)
                    {
                        wchar_t message[64];
                        swprintf_s(message, L"NtQuerySystemInformation failed: 0x%08x", static_cast<unsigned int>(status));
                        *error = message;
                    }
                    return false;
                }
                capacity = (std::min)(maximum, (std::max)(2u * capacity, call.Reported + 65536u));
                continue;
            }
            std::vector<NativeHandleEntry> parsed;
            const bool valid = Budget.ParseSnapshot([&]()
            {
                Row.SnapshotParsed = ParseNativeHandleSnapshot(buffer.data(), capacity, returned, &parsed);
                return *Row.SnapshotParsed;
            });
            Row.SnapshotEntries = parsed.size();
            if (Halted()) { break; }
            if (!valid)
            {
                Row.SnapshotReason = returned < sizeof(NativeHandleHeader) || returned > capacity ?
                    L"invalid_length" : L"invalid_snapshot";
                if (error) { *error = L"native handle snapshot is truncated or inconsistent"; }
                return false;
            }
            entries = std::move(parsed);
            return true;
        }
        if (error) { *error = L"handle snapshot stopped: " + Row.Stopped; }
        return false;
    }
};

namespace process_inventory
{
    // Discovery needs only the PID already present in each native entry.
    // Keep the detailed handle scanner and its object reads out of this path.
    template<class Api, class Stop>
    bool CollectHandleOwners(Api& api, HiddenProcessReadLog& log, Stop stop,
        std::vector<uint32_t>& owners, std::wstring& warning)
    {
        owners.clear();
        warning.clear();
        const auto collect = [&]() -> SupplementResult
        {
            auto& row = log.Inventories.back();
            auto& projection = row.OwnerProjection.emplace();
            ProcessHandleQuery trace{row, log.Budget, stop};
            const auto module = [&]()
            {
                return api.Module();
            };
            const auto procedure = [&]()
            {
                return api.Procedure();
            };
            if (!trace.Resolve(ProcessInventoryStep::Module, module) ||
                !trace.Resolve(ProcessInventoryStep::Procedure, procedure))
            {
                warning = row.SnapshotReason;
                return {false, false, 0};
            }
            std::vector<NativeHandleEntry> entries;
            const auto query = [&](void* buffer, ULONG size, ULONG* needed)
            {
                return api.QueryHandles(buffer, size, needed);
            };
            if (!trace.Read(query, entries, &warning))
            {
                return {false, false, 0};
            }

            // The native parser has already bounded this prefix by the final return length.
            // Future extensions or an underreported count cannot establish full coverage.
            const auto prefix = sizeof(NativeHandleHeader) + entries.size() * sizeof(NativeHandleEntry);
            const auto extra = static_cast<uint32_t>(row.Calls.back().Reported - prefix);
            projection.TrailingBytes = extra;
            std::vector<uint32_t> selected;
            const bool parsed = log.Budget.ParseSnapshot([&]()
            {
                selected.reserve(entries.size());
                for (const auto& entry : entries)
                {
                    if ((projection.Examined % 256 == 0) && trace.Halted())
                    {
                        return false;
                    }
                    ++projection.Examined;
                    if (entry.UniqueProcessId > UINT32_MAX)
                    {
                        ++projection.OutOfRange;
                        continue;
                    }
                    selected.push_back(static_cast<uint32_t>(entry.UniqueProcessId));
                }
                if (trace.Halted())
                {
                    return false;
                }
                std::sort(selected.begin(), selected.end());
                const auto firstDuplicate = std::unique(selected.begin(), selected.end());
                projection.Duplicates = static_cast<uint64_t>(selected.end() - firstDuplicate);
                selected.erase(firstDuplicate, selected.end());
                projection.Finished = true;
                return true;
            });
            if (trace.Halted() || !parsed)
            {
                return {false, false, projection.Finished ? selected.size() : 0};
            }
            const bool exact = !extra && !projection.OutOfRange;
            if (!exact)
            {
                warning = L"snapshot contained unaccounted bytes or out-of-range owner PIDs";
            }
            owners = std::move(selected);
            return {true, exact, owners.size()};
        };
        const bool complete = CollectSupplement(log, ProcessInventoryKind::HandleOwners, stop, collect);
        const auto& row = log.Inventories.back();
        if (!row.Stopped.empty())
        {
            owners.clear();
            warning = row.Stopped;
        }
        return complete;
    }
}
