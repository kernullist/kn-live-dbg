#include "HiddenProcessScheduler.h"

#include <algorithm>
#include <cstdio>
#include <functional>
#include <sstream>

namespace
{
    class Source final : public HiddenProcessQualificationSource
    {
    public:
        uint64_t NowMs() const override { return Now; }
        uint64_t Epoch() const override { return Connection; }
        bool Cancelled() const override { return Stop; }
        HiddenProcessLifetime ReadLifetime(uint32_t pid, uint64_t deadline) override
        {
            const bool after = Compared;
            (after ? After : Before).push_back(pid);
            Now += Cost;
            if (OnRead)
            {
                OnRead(pid, after);
            }
            HiddenProcessLifetime value;
            if (Failed.count(pid) != 0 || Now >= deadline || Stop)
            {
                return value;
            }
            value.Pid = pid;
            value.Eprocess = 0xffff800000000000ull + uint64_t{pid} * 4096;
            value.CreateTime = Generation + pid;
            value.IdentityValid = true;
            value.HasExitTime = true;
            value.HasActiveThreads = true;
            value.ActiveThreads = 3;
            value.HasAuxiliary = true;
            value.HasStateFlags = true;
            return value;
        }
        HiddenProcessComparison Compare(uint64_t deadline) override
        {
            HiddenProcessComparison result;
            result.StartedMs = Now;
            Now += ComparisonCost;
            Compared = true;
            if (OnCompare)
            {
                OnCompare();
            }
            result.Kernel.Complete = result.SpiComplete = result.ToolhelpComplete = Now < deadline && !Stop;
            result.FinishedMs = Now;
            return result;
        }
        void Begin()
        {
            Before.clear();
            After.clear();
            Compared = false;
            Stop = false;
            Now += 5000;
        }
        uint64_t Now = 100;
        uint64_t Connection = 1;
        uint64_t Generation = 100000;
        uint64_t Cost = 1;
        uint64_t ComparisonCost = 10;
        bool Stop = false;
        bool Compared = false;
        std::set<uint32_t> Failed;
        std::vector<uint32_t> Before;
        std::vector<uint32_t> After;
        std::function<void(uint32_t, bool)> OnRead;
        std::function<void()> OnCompare;
    };

    std::vector<HiddenProcessRecord> Candidates(uint32_t count, uint32_t first = 100)
    {
        std::vector<HiddenProcessRecord> values(count);
        for (uint32_t i = 0; i < count; ++i)
        {
            values[i].ProcessId = first + i;
            values[i].InCidTable = true;
        }
        return values;
    }

    HiddenProcessScanResult Run(HiddenProcessScheduler& scheduler, Source& source,
        std::vector<HiddenProcessRecord>& values, uint64_t budget = 5000)
    {
        source.Begin();
        HiddenProcessScanResult result;
        result.InventoryComplete = result.CoverageComplete = true;
        std::vector<HiddenProcessRecord*> pointers;
        for (auto& value : values)
        {
            pointers.push_back(&value);
        }
        scheduler.Qualify(source, pointers, result, budget);
        for (const auto& value : values)
        {
            AddHiddenProcessDecision(result, value);
        }
        return result;
    }
}

bool HiddenProcessSchedulerSelfTest(uint32_t* checks)
{
    uint32_t count = 0;
    bool passed = true;
    const auto check = [&](bool condition, const char* name)
    {
        ++count;
        if (!condition)
        {
            passed = false;
            std::fprintf(stderr, "hidden-process scheduler: %s (%u)\n", name, count);
        }
    };
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(256);
        // Each batch admits 128, but only 32 after calls fit before the deadline.
        // Looking at the first pass alone would report two full rotations in four scans.
        source.ComparisonCost = 4839;
        std::set<uint32_t> finished;
        for (uint32_t round = 0; round < 8; ++round)
        {
            auto result = Run(scheduler, source, values);
            check(result.Scheduling.Attempted == 128 && result.Scheduling.CompletedBoundaries == 32 &&
                result.UnverifiedCount == 224 && source.After.size() == 33, "partial comparison denominators");
            for (const auto& record : result.Records)
            {
                if (record.Suspicious)
                {
                    finished.insert(record.ProcessId);
                }
            }
        }
        check(finished.size() == 256, "all candidates get a timely second read with a sustained short tail");
        if (finished.size() != 256)
        {
            std::fprintf(stderr, "timely second reads covered %zu of 256 candidates\n", finished.size());
        }
    }
    for (uint32_t size : {257u, 1025u})
    {
        for (uint32_t arrivals : {0u, 64u})
        {
            HiddenProcessScheduler scheduler;
            Source source;
            source.ComparisonCost = 4839;
            const uint32_t stable = size - arrivals;
            auto values = Candidates(stable);
            for (auto& record : values)
            {
                record.InSystemProcessInfo = true;
            }
            source.Failed.insert(100);
            std::vector<uint32_t> last(stable, 0);
            uint32_t longest = 0;
            uint32_t fewest = UINT32_MAX;
            std::vector<uint32_t> visits(stable, 0);
            const uint32_t rounds = 3 * ((size + 31) / 32);
            bool valid = true;
            for (uint32_t round = 1; round <= rounds; ++round)
            {
                values.resize(stable);
                auto fresh = Candidates(arrivals, 10000 + round * 100);
                values.insert(values.end(), fresh.begin(), fresh.end());
                source.Generation += 100000;
                const auto result = Run(scheduler, source, values);
                const auto& s = result.Scheduling;
                valid = valid && s.Candidates == size && s.Attempted == 128 && s.AfterAttempted == 33 &&
                    s.CompletedBoundaries == 32 && result.UnverifiedCount + result.SuspiciousCount == size;
                uint32_t completed = 0;
                for (const auto& record : result.Records)
                {
                    const auto& q = record.Qualification;
                    if (!q.BoundaryComplete)
                    {
                        valid = valid && record.Unverified && !q.After.IdentityValid;
                        continue;
                    }
                    ++completed;
                    valid = valid && q.AfterAttempted && q.Attempted && !q.Cancelled && !q.BudgetExceeded &&
                        (record.ProcessId == 100 ? record.Unverified && !q.After.IdentityValid :
                            record.Suspicious && q.Before.CreateTime == source.Generation + record.ProcessId &&
                            q.Before.CreateTime == q.After.CreateTime);
                    if (record.ProcessId < 10000)
                    {
                        const uint32_t i = record.ProcessId - 100;
                        longest = (std::max)(longest, round - last.at(i));
                        last.at(i) = round;
                        ++visits.at(i);
                    }
                }
                valid = valid && completed == s.CompletedBoundaries;
            }
            for (uint32_t i = 0; i < stable; ++i)
            {
                fewest = (std::min)(fewest, visits[i]);
                longest = (std::max)(longest, rounds - last[i]);
            }
            check(valid, "partial batches preserve fresh generations and failed reads");
            check(fewest >= 2 && longest <= 2 * ((size + 31) / 32),
                "sustained partial batches bound repeat boundary waits for continuing candidates");
        }
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(8);
        source.Cost = 0;
        std::set<uint32_t> finished;
        for (uint32_t round = 0; round < 16; ++round)
        {
            source.ComparisonCost = round % 2 == 0 ? 16 : 8;
            const auto result = Run(scheduler, source, values, 16);
            check(result.Scheduling.Attempted == 4 &&
                result.Scheduling.CompletedBoundaries == (round % 2 == 0 ? 0u : 4u),
                "whole lost comparisons have no boundary credit");
            finished.insert(source.After.begin(), source.After.end());
        }
        check(finished.size() == values.size(), "alternating lost inventories cannot isolate a cohort");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(128);
        source.ComparisonCost = 4871;
        auto first = Run(scheduler, source, values);
        check(first.Scheduling.CompletedBoundaries == 0 && first.Scheduling.AfterAttempted == 1 &&
            first.Scheduling.MaxCompletedBoundaryWaitMs == 0 && first.Scheduling.MaxPendingBoundaryWaitMs == 5000,
            "overrun does not count as completion or reset age");
        source.ComparisonCost = 4870;
        auto next = Run(scheduler, source, values);
        check(source.After.front() == 101 && next.Scheduling.CompletedBoundaries == 1 &&
            next.Scheduling.MaxCompletedBoundaryWaitMs == 14999 && next.Scheduling.MaxPendingBoundaryWaitMs == 15000,
            "overrun of the first after call cannot monopolize the next batch");
        ++source.Connection;
        const auto fresh = Run(scheduler, source, values);
        check(source.After.front() == 100 && fresh.Scheduling.MaxCompletedBoundaryWaitMs == 4999,
            "connection change resets boundary age and order");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(4);
        source.Failed.insert(100);
        source.OnRead = [&](uint32_t pid, bool after) { if (after && pid == 101) source.Stop = true; };
        const auto cancelled = Run(scheduler, source, values);
        check(cancelled.Scheduling.AfterAttempted == 2 && cancelled.Scheduling.CompletedBoundaries == 1 &&
            cancelled.Records.front().Decision.Reason == std::wstring(L"identity_unavailable") &&
            !cancelled.Records.front().Qualification.Cancelled, "late cancellation preserves earlier read failure");
        source.OnRead = [&](uint32_t pid, bool after) { if (after && pid == 102) ++source.Connection; };
        const auto replaced = Run(scheduler, source, values);
        check(replaced.Scheduling.AfterAttempted == 2 && replaced.Scheduling.CompletedBoundaries == 0 &&
            replaced.Scheduling.MaxCompletedBoundaryWaitMs == 0 && replaced.UnverifiedCount == 4 &&
            !replaced.Records[1].Qualification.BoundaryComplete,
            "replacement during after calls invalidates even a timely prefix");
    }
    // Exercise the production orchestrator, not a model of its selection rule.
    for (uint32_t size : {257u, 1025u})
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(size);
        std::map<uint32_t, uint32_t> visits;
        const uint32_t rounds = (size + 127) / 128;
        for (uint32_t round = 0; round < rounds; ++round)
        {
            const auto result = Run(scheduler, source, values);
            check(result.Scheduling.Attempted == 128 && result.Scheduling.Deferred == size - 128,
                "stable exact attempt denominator");
            check(result.UnverifiedCount == size - 128 && result.SuspiciousCount == 128,
                "stable dispositions retain unvisited scope");
            check(source.Before == source.After, "same-batch fresh boundaries");
            for (auto pid : source.After)
            {
                ++visits[pid];
            }
        }
        check(visits.size() == size, "whole stable cohort receives service");
        for (const auto& visit : visits)
        {
            check(visit.second <= 2, "stable rotation avoids prefix monopoly");
        }
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(1025);
        // Each round admits fresh high-risk candidates and removes the previous
        // arrivals; the original cohort must progress despite that priority load.
        std::set<uint32_t> visited;
        for (uint32_t round = 0; round < 12; ++round)
        {
            values.resize(1025);
            auto arrivals = Candidates(200, 10000 + round * 200);
            values.insert(values.end(), arrivals.begin(), arrivals.end());
            for (uint32_t i = 0; i < 1025; ++i)
            {
                values[i].InSystemProcessInfo = true;
            }
            const auto result = Run(scheduler, source, values);
            uint32_t oldService = 0;
            for (auto pid : source.Before)
            {
                if (pid < 10000)
                {
                    visited.insert(pid);
                    ++oldService;
                }
            }
            check(oldService >= 96, "old cohort reserves three quarters under priority churn");
            check(result.Records.size() == 1225, "churn preserves current candidate denominator");
        }
        check(visited.size() == 1025, "churn cannot starve fixed cohort");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(257);
        for (uint32_t pid = 100; pid < 228; ++pid)
        {
            source.Failed.insert(pid);
        }
        auto first = Run(scheduler, source, values);
        check(first.SuspiciousCount == 0 && first.UnverifiedCount == 257, "failed prefix remains unverified");
        auto second = Run(scheduler, source, values);
        check(second.SuspiciousCount == 128 && source.Before.front() == 228, "failed prefix rotates");
        check(second.Scheduling.MaxServicedWaitMs >= 5000, "pending age survives refresh");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(257);
        source.Cost = 100;
        auto first = Run(scheduler, source, values);
        check(first.Scheduling.Attempted == 15 && first.Scheduling.CompletedBoundaries == 14,
            "before phase preserves comparison and after time");
        check(first.SuspiciousCount == 14 && first.UnverifiedCount == 243,
            "before deadline failure is not fabricated success");
        check(first.Records[14].Decision.Reason == std::wstring(L"qualification_budget"),
            "before phase timeout keeps its budget reason");
        auto second = Run(scheduler, source, values);
        check(second.Scheduling.BatchLimit < 128 && second.Scheduling.Attempted <= second.Scheduling.BatchLimit,
            "batch adapts to measured lifetime cost");
        check(source.Before.front() == 115, "partial before batch advances only attempted candidates");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(257);
        source.OnRead = [&](uint32_t, bool after) { if (!after) source.Stop = true; };
        const auto stopped = Run(scheduler, source, values);
        check(stopped.Scheduling.Attempted == 1 && stopped.Scheduling.Deferred == 256,
            "cancelled exact admission denominator");
        check(stopped.UnverifiedCount == 257 && !source.Compared, "cancel before inventories preserves unknowns");
        check(stopped.Records.front().Decision.Reason == std::wstring(L"qualification_cancelled"),
            "cancel reason distinct from budget");
        source.OnRead = {};
        const auto next = Run(scheduler, source, values);
        check(source.Before.front() == 101 && next.SuspiciousCount == 128, "cancelled attempt rotates on resume");
        ++source.Connection;
        Run(scheduler, source, values);
        check(source.Before.front() == 100, "source replacement resets hints");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(4);
        source.OnCompare = [&]() { ++source.Generation; };
        const auto reused = Run(scheduler, source, values);
        check(reused.UnverifiedCount == 4 && reused.SuspiciousCount == 0, "PID reuse cannot join boundary lifetimes");
        source.OnCompare = {};
        const auto fresh = Run(scheduler, source, values);
        check(fresh.SuspiciousCount == 4, "next batch uses only fresh same-generation samples");
        source.OnCompare = [&]() { ++source.Connection; };
        const auto changed = Run(scheduler, source, values);
        check(changed.SuspiciousCount == 0 && changed.UnverifiedCount == 4 && source.After.empty(),
            "source switch cannot join comparison and samples");
        source.OnCompare = {};
        const auto emptyBudget = Run(scheduler, source, values, 0);
        check(emptyBudget.UnverifiedCount == 4 && source.Before.empty() && source.After.empty(),
            "zero budget clears previously successful samples");
        source.Connection = 0;
        const auto unavailable = Run(scheduler, source, values);
        check(unavailable.Scheduling.Attempted == 0 && unavailable.UnverifiedCount == 4,
            "unavailable source is never attempted");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(2);
        source.OnCompare = [&]() { source.Stop = true; };
        const auto cancelled = Run(scheduler, source, values);
        check(cancelled.UnverifiedCount == 2 && source.After.empty(), "cancel during comparison");
        source.OnCompare = {};
        source.OnRead = [&](uint32_t pid, bool after) { if (after && pid == 101) source.Stop = true; };
        const auto partial = Run(scheduler, source, values);
        check(partial.SuspiciousCount == 1 && partial.UnverifiedCount == 1,
            "cancel preserves already completed positive observation");
        source.OnRead = {};
        source.ComparisonCost = 6000;
        const auto slow = Run(scheduler, source, values);
        check(slow.SuspiciousCount == 0 && slow.UnverifiedCount == 2 && source.After.empty(),
            "single slow API leaves all after samples unverified");
        values.clear();
        const auto empty = Run(scheduler, source, values);
        check(empty.Scheduling.Candidates == 0 && empty.Scheduling.MaxPendingWaitMs == 0,
            "departed candidates release queue state");
    }
    if (checks != nullptr)
    {
        *checks = count;
    }
    return passed;
}

std::wstring BuildHiddenProcessSchedulingFixture(bool partial)
{
    HiddenProcessScheduler scheduler;
    Source source;
    auto values = Candidates(partial ? 8u : 257u);
    if (partial)
    {
        source.Failed.insert(100);
    }
    std::wostringstream json;
    json << L"[";
    const uint32_t rounds = partial ? 8u : 3u;
    for (uint32_t round = 0; round < rounds; ++round)
    {
        if (partial)
        {
            source.Generation += 100000;
            source.ComparisonCost = round == 4 ? 6000 : 4989;
            if (round == 6)
            {
                ++source.Connection;
            }
            if (round == 7)
            {
                source.OnRead = [&](uint32_t pid, bool after) { if (after && pid == 103) ++source.Connection; };
            }
        }
        if (round != 0)
        {
            json << L",";
        }
        const auto result = Run(scheduler, source, values);
        json << BuildHiddenProcessJson(result);
    }
    json << L"]";
    return json.str();
}
