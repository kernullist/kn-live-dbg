#pragma once

#include "../user/ProcessHandleQuery.h"

#include <atomic>
#include <iostream>
#include <string>
#include <vector>

namespace owner_tests
{
    enum class Case
    {
        Normal, Empty, Mixed, OutOfRange, Large, Module, Procedure, Denied, Truncated,
        CancelQuery, Deadline, ChangeMidway, ParseLimit, ChangeBeforePublish, NoStart,
        UncountedEntry, TailByte
    };

    struct Snapshot
    {
        Case Mode;
        uint64_t& Now;
        std::atomic<bool>& Cancel;

        bool Module() const
        {
            if (Mode == Case::Module)
            {
                SetLastError(ERROR_MOD_NOT_FOUND);
                return false;
            }
            return true;
        }

        bool Procedure() const
        {
            if (Mode == Case::Procedure)
            {
                SetLastError(ERROR_PROC_NOT_FOUND);
                return false;
            }
            return true;
        }

        LONG QueryHandles(void* data, ULONG capacity, ULONG* returned)
        {
            if (Mode == Case::Denied)
            {
                return static_cast<LONG>(0xc0000022u);
            }
            std::vector<uint64_t> pids{44, 100, 4, 44, 0, 99, 0, 4, UINT32_MAX};
            if (Mode == Case::Empty)
            {
                pids.clear();
            }
            else if (Mode == Case::Mixed || Mode == Case::OutOfRange)
            {
                if (Mode == Case::OutOfRange)
                {
                    pids.clear();
                }
                pids.insert(pids.end(), {0x100000000ull, 0x100000011ull, UINT64_MAX});
            }
            else if (Mode == Case::Large || Mode == Case::ChangeMidway || Mode == Case::ParseLimit)
            {
                const uint32_t count = Mode == Case::Large ? 131089 : 513;
                pids.clear();
                for (uint32_t index = 0; index < count; ++index)
                {
                    pids.push_back(100 + (index % 1025));
                }
            }
            *returned = static_cast<ULONG>(sizeof(NativeHandleHeader) + pids.size() * sizeof(NativeHandleEntry));
            if (*returned > capacity)
            {
                return static_cast<LONG>(0xc0000004u);
            }
            auto* header = static_cast<NativeHandleHeader*>(data);
            header->NumberOfHandles = pids.size() + (Mode == Case::Truncated ? 1 : 0);
            if (Mode == Case::UncountedEntry)
            {
                --header->NumberOfHandles;
            }
            if (Mode == Case::TailByte)
            {
                ++*returned;
            }
            auto* bytes = static_cast<uint8_t*>(data) + sizeof(*header);
            for (const auto pid : pids)
            {
                NativeHandleEntry entry{};
                entry.UniqueProcessId = pid;
                entry.HandleValue = 0x700000000ull + (pid & UINT32_MAX);
                entry.GrantedAccess = 0x12345678u;
                std::memcpy(bytes, &entry, sizeof(entry));
                bytes += sizeof(entry);
            }
            if (Mode == Case::CancelQuery)
            {
                Cancel.store(true);
            }
            if (Mode == Case::Deadline)
            {
                Now += ProcessScanBudget::MaxAgeMs;
            }
            return 0;
        }
    };

    inline void Run(Case mode)
    {
        uint64_t now = 10;
        std::atomic<bool> cancel{false};
        Snapshot api{mode, now, cancel};
        HiddenProcessReadLog log({}, 1, true);
        log.Budget.Begin([&]()
        {
            return now;
        }, &cancel);
        bool changed = false;
        const auto stop = [&]() -> const wchar_t*
        {
            if (const auto* reason = log.Budget.Check())
            {
                return reason;
            }
            if (mode == Case::NoStart)
            {
                return L"cancelled";
            }
            const auto& row = log.Inventories.back();
            if (row.OwnerProjection)
            {
                const auto& view = *row.OwnerProjection;
                if (view.Examined == 256 && mode == Case::ParseLimit)
                {
                    now = 10 + ProcessScanBudget::MaxParseMs;
                }
                if ((mode == Case::ChangeMidway && view.Examined == 256) ||
                    (mode == Case::ChangeBeforePublish && row.CollectorSucceeded.has_value()))
                {
                    changed = true;
                }
            }
            return changed ? L"source_changed" : nullptr;
        };
        std::vector<uint32_t> owners{23};
        std::wstring warning = L"initial";
        const bool complete = process_inventory::CollectHandleOwners(api, log, stop, owners, warning);
        bool reached = false;
        const bool cid = process_inventory::CollectSupplement(log, ProcessInventoryKind::Cid, stop, [&]()
        {
            reached = true;
            return process_inventory::SupplementResult{true, true, 0};
        });
        log.Budget.Finish();
        std::wcout << L"{\"complete\":" << (complete ? L"true" : L"false")
            << L",\"warn\":" << (warning.empty() ? L"false" : L"true")
            << L",\"cid_called\":" << (reached ? L"true" : L"false")
            << L",\"cid_result\":" << (cid ? L"true" : L"false")
            << L",\"ordinary_rows\":" << log.Rows.size() << L",\"supplement_rows\":" << log.Supplement.Rows.size()
            << L",\"inventory\":" << BuildHiddenProcessInventoryJson(log, false)
            << L",\"detail\":" << BuildHiddenProcessInventoryJson(log, true)
            << L",\"budget\":" << BuildProcessBudgetJson(log) << L",\"pids\":[";
        for (size_t index = 0; index < owners.size(); ++index)
        {
            if (index)
            {
                std::wcout << L",";
            }
            std::wcout << owners[index];
        }
        std::wcout << L"]}";
    }

    inline void WriteCases()
    {
        std::wcout << L"[";
        for (unsigned i = 0; i <= static_cast<unsigned>(Case::TailByte); ++i)
        {
            if (i)
            {
                std::wcout << L",";
            }
            Run(static_cast<Case>(i));
        }
        std::wcout << L"]\n";
    }
}
