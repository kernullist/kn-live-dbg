#include "../user/HiddenProcessReport.h"
#include "../user/HiddenProcessReads.h"
#include "../user/HiddenProcessScheduler.h"
#include "handle-owner-selftest.h"
#include "cid-inventory-selftest.h"

#include <iostream>
#include <string>

namespace
{
    class DiscoveryReader final : public HiddenProcessReader
    {
    public:
        bool Read(uint64_t, uint8_t, uint64_t*) override
        {
            return false;
        }

        bool Resolve(uint32_t pid, uint64_t* object) override
        {
            ++Calls;
            if (pid == 900)
            {
                return false;
            }
            *object = 0x10000ull + pid;
            if (pid == 132 && ++Hits == 2)
            {
                *object += 0x1000;
            }
            return true;
        }

        bool Stopped() const override
        {
            return StopAfter && Calls >= StopAfter;
        }

        unsigned Calls = 0;
        unsigned Hits = 0;
        unsigned StopAfter = 0;
    };

    void WriteDiscoveryFixture()
    {
        std::wcout << L"{\"not_started\":" << BuildHiddenProcessJson({}) << L",\"runs\":[";
        for (unsigned index = 0; index < 5; ++index)
        {
            HiddenProcessScanResult result;
            std::map<uint32_t, HiddenProcessRecord> views;
            std::vector<uint32_t> cid;
            std::vector<uint32_t> extra;
            HiddenProcessHints hints;
            DiscoveryReader reader;
            uint64_t tick = 1;
            if (index == 0)
            {
                for (unsigned mask = 1; mask < 64; ++mask)
                {
                    const uint32_t pid = 100 + mask;
                    if (mask & 23)
                    {
                        auto& view = views[pid];
                        view.ProcessId = pid;
                        view.InKernelList = (mask & 1) != 0;
                        view.InSystemProcessInfo = (mask & 2) != 0;
                        view.InToolhelp = (mask & 4) != 0;
                        view.InHandleOwners = (mask & 16) != 0;
                        view.Eprocess = view.InKernelList ? 0x20000ull + pid : 0;
                    }
                    if (mask & 8)
                    {
                        cid.push_back(pid);
                    }
                    if (mask & 32)
                    {
                        extra.push_back(pid);
                    }
                }
                views[0].InSystemProcessInfo = views[0].InToolhelp = true;
                auto& system = views[4];
                system.ProcessId = 4;
                system.InSystemProcessInfo = system.InToolhelp = system.InKernelList = system.InHandleOwners = true;
                cid.push_back(108);
                extra.insert(extra.end(), {0, 4, 132, 900});
                hints.Create(132, tick++);
                hints.Create(900, tick++);
            }
            else if (index == 1)
            {
                extra = {132, 900, 132};
            }
            else if (index == 2)
            {
                cid = {108, 140};
                extra = {0, 140, 132, 900, 4};
                reader.StopAfter = 1;
            }
            else if (index == 4)
            {
                extra = {132, 140};
                reader.StopAfter = 1;
            }
            const auto clockMs = [&]()
            {
                return tick++;
            };
            const auto candidates = SelectHiddenProcessCandidates(views, cid, extra, reader,
                index == 0 ? &hints : nullptr, clockMs, result.Discovery);
            auto& d = result.Discovery;
            d.KernelComplete = d.SpiComplete = d.ToolhelpComplete = d.HandlesComplete = true;
            d.CidComplete = index == 0 || index >= 3;
            result.InventoryComplete = result.CoverageComplete = d.InventoriesComplete();
            result.Scheduling.Candidates = result.Scheduling.Deferred = d.Candidates;
            for (const auto& item : views)
            {
                result.KernelListCount += item.second.InKernelList ? 1 : 0;
                result.SystemProcessInfoCount += item.second.InSystemProcessInfo ? 1 : 0;
                result.ToolhelpCount += item.second.InToolhelp ? 1 : 0;
                result.HandleOwnerCount += item.second.InHandleOwners ? 1 : 0;
            }
            for (auto* record : candidates)
            {
                record->Qualification.BudgetExceeded = true;
                AddHiddenProcessDecision(result, *record);
            }
            if (index)
            {
                std::wcout << L",";
            }
            std::wcout << L"{\"calls\":" << reader.Calls << L",\"batch\":" << BuildHiddenProcessJson(result);
            if (index == 0)
            {
                std::wcout << L",\"notifications\":" << BuildHiddenProcessHintJson(
                    hints.Report(HiddenProcessHintScan::Complete, tick));
            }
            std::wcout << L",\"events\":[";
            bool first = true;
            for (const auto& record : result.Records)
            {
                if (!first)
                {
                    std::wcout << L",";
                }
                first = false;
                std::wcout << BuildHiddenProcessEventJson(result, record);
            }
            std::wcout << L"]}";
        }
        std::wcout << L"]}\n";
    }
}

int wmain(int argc, wchar_t** argv)
{
    uint32_t checks = 0;
    uint32_t schedulerChecks = 0;
    if (!HiddenProcessPolicySelfTest(&checks) || !HiddenProcessSchedulerSelfTest(&schedulerChecks))
    {
        std::wcerr << L"hidden-process policy controls failed\n";
        return 1;
    }
    if (argc == 1)
    {
        std::wcout << L"hidden-process policy controls passed: " << checks
            << L"; scheduler controls: " << schedulerChecks << L"\n";
        return 0;
    }
    if (argc == 2 && std::wstring(argv[1]) == L"--cid-json")
    {
        cid_tests::WriteCases();
        return 0;
    }
    if (argc == 2 && std::wstring(argv[1]) == L"--owners-json")
    {
        owner_tests::WriteCases();
        return 0;
    }
    if (argc == 2 && std::wstring(argv[1]) == L"--discovery-json")
    {
        WriteDiscoveryFixture();
        return 0;
    }
    if (argc == 2 && std::wstring(argv[1]) == L"--lookup-json")
    {
        const auto json = BuildProcessLookupFixture();
        if (json.empty()) { return 1; }
        std::wcout << json << L"\n";
        return 0;
    }
    if (argc == 2 && std::wstring(argv[1]) == L"--budget-json")
    {
        const auto json = BuildProcessBudgetFixture();
        if (json.empty()) { return 1; }
        std::wcout << json << L"\n";
        return 0;
    }
    if (argc == 2 && std::wstring(argv[1]) == L"--supplement-json")
    {
        const auto json = BuildProcessSupplementFixture();
        if (json.empty()) { return 1; }
        std::wcout << json << L"\n";
        return 0;
    }
    if (argc == 2 && std::wstring(argv[1]) == L"--inventory-json")
    {
        std::wcout << BuildHiddenProcessInventoryFixture() << L"\n";
        return 0;
    }
    if (argc == 2 && std::wstring(argv[1]) == L"--reads-json")
    {
        std::wcout << BuildHiddenProcessReadsFixture() << L"\n";
        return 0;
    }
    if (argc == 2 && std::wstring(argv[1]) == L"--schedule-json")
    {
        std::wcout << BuildHiddenProcessSchedulingFixture() << L"\n";
        return 0;
    }
    if (argc == 2 && std::wstring(argv[1]) == L"--boundary-json")
    {
        std::wcout << BuildHiddenProcessSchedulingFixture(true) << L"\n";
        return 0;
    }
    if (argc == 2 && std::wstring(argv[1]) == L"--revisit-json")
    {
        std::wcout << BuildHiddenProcessVisitFixture() << L"\n";
        return 0;
    }
    if (argc == 2 && std::wstring(argv[1]) == L"--hints-json")
    {
        std::wcout << BuildHiddenProcessHintFixture() << L"\n";
        return 0;
    }
    if (argc == 2 && std::wstring(argv[1]) == L"--gaps-json")
    {
        std::wcout << BuildHiddenProcessGapFixture() << L"\n";
        return 0;
    }
    if (argc == 2 && std::wstring(argv[1]) == L"--session-json")
    {
        std::wcout << BuildHiddenProcessSessionFixture() << L"\n";
        return 0;
    }
    if (argc == 2 && std::wstring(argv[1]) == L"--turnover-json")
    {
        std::wcout << BuildHiddenProcessTurnoverFixture() << L"\n";
        return 0;
    }
    if (argc == 2 && std::wstring(argv[1]) == L"--interrupted-service-json")
    {
        std::wcout << BuildHiddenProcessServiceFixture(true) << L"\n";
        return 0;
    }
    if (argc == 2 && std::wstring(argv[1]) == L"--service-json")
    {
        std::wcout << BuildHiddenProcessServiceFixture() << L"\n";
        return 0;
    }
    if (argc != 2 || std::wstring(argv[1]) != L"--json")
    {
        return 2;
    }
    HiddenProcessScanResult result;
    result.InventoryComplete = true;
    result.Discovery.Measured = true;
    result.Discovery.KernelComplete = result.Discovery.SpiComplete = result.Discovery.ToolhelpComplete = true;
    result.Discovery.CidComplete = result.Discovery.HandlesComplete = true;
    result.Discovery.Observed = result.Discovery.CidPids = result.Discovery.Candidates = 7;
    result.Discovery.EligibleByMask[8] = 7;
    auto& scheduling = result.Scheduling;
    scheduling.SourceEpoch = 1;
    scheduling.BatchLimit = 128;
    result.CoverageComplete = true;
    result.Warnings.push_back(L"synthetic \"warning\"\nwith newline");
    for (uint32_t i = 0; i < 7; ++i)
    {
        HiddenProcessRecord record;
        record.ProcessId = 100 + i;
        record.ImageName = L"fixture.exe";
        record.InCidTable = true;
        auto& q = record.Qualification;
        q.Attempted = true;
        q.AfterAttempted = true;
        q.BoundaryComplete = i != 6;
        q.KernelComplete = true;
        q.SpiComplete = true;
        q.ToolhelpComplete = true;
        q.Before.Pid = record.ProcessId;
        q.Before.Eprocess = 0xffff800000010000ull + i * 0x1000;
        q.Before.CreateTime = 123456 + i;
        q.Before.IdentityValid = true;
        q.Before.HasActiveThreads = true;
        q.Before.ActiveThreads = 4;
        q.Before.HasExitTime = true;
        q.Before.HasAuxiliary = true;
        q.Before.HasStateFlags = true;
        q.After = q.Before;
        if (i == 1)
        {
            q.After.HasExitTime = false;
        }
        else if (i == 2)
        {
            ++q.After.CreateTime;
        }
        else if (i == 3)
        {
            q.After.ExitTime = 999;
        }
        else if (i == 4)
        {
            q.Views.Kernel = true;
            q.Views.Spi = true;
            q.KernelIdentity = {q.Before.Eprocess, q.Before.CreateTime, true};
        }
        else if (i == 5)
        {
            q.Views.Kernel = true;
            q.KernelIdentity = {q.Before.Eprocess, q.Before.CreateTime, true};
            q.Before.Auxiliary = q.After.Auxiliary = true;
        }
        else if (i == 6)
        {
            q.BudgetExceeded = true;
            q.After.IdentityValid = false;
        }
        ++scheduling.Candidates;
        ++scheduling.Selected;
        ++scheduling.Attempted;
        ++scheduling.BeforeOnTime;
        ++scheduling.AfterAttempted;
        if (q.BoundaryComplete)
        {
            ++scheduling.CompletedBoundaries;
        }
        AddHiddenProcessDecision(result, std::move(record));
    }
    std::wcout << BuildHiddenProcessJson(result) << L"\n";
    return 0;
}
