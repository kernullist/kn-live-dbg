#include "HiddenProcessScheduler.h"

#include <algorithm>
#include <cstdio>
#include <functional>
#include <new>
#include <sstream>
#include <utility>

namespace
{
    class HintReader final : public HiddenProcessReader
    {
    public:
        bool Read(uint64_t, uint8_t, uint64_t*) override { return false; }
        bool Stopped() const override { return false; }
        bool Resolve(uint32_t pid, uint64_t* object) override
        {
            ++Calls;
            if (Throw) { throw std::bad_alloc(); }
            if (pid % 3 == 0) { return false; }
            *object = pid;
            return true;
        }
        bool Throw = false;
        uint32_t Calls = 0;
    };

    class Source final : public HiddenProcessQualificationSource
    {
    public:
        uint64_t NowMs() const override { return Now; }
        uint64_t Epoch() const override { return Connection; }
        bool Cancelled() const override { return Stop; }
        bool BudgetExhausted() const override { return Exhausted; }
        bool Exhausted = false;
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
            if (OnSample)
            {
                OnSample(value, after);
            }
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
            if (OnInventory)
            {
                OnInventory(result);
            }
            return result;
        }
        void Begin()
        {
            Before.clear();
            After.clear();
            Compared = false;
            Stop = false;
            Now += Pause;
        }
        uint64_t Now = 100;
        uint64_t Connection = 1;
        uint64_t Generation = 100000;
        uint64_t Cost = 1;
        uint64_t Pause = 5000;
        uint64_t ComparisonCost = 10;
        bool Stop = false;
        bool Compared = false;
        std::set<uint32_t> Failed;
        std::vector<uint32_t> Before;
        std::vector<uint32_t> After;
        std::function<void(uint32_t, bool)> OnRead;
        std::function<void()> OnCompare;
        std::function<void(HiddenProcessLifetime&, bool)> OnSample;
        std::function<void(HiddenProcessComparison&)> OnInventory;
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
        std::vector<HiddenProcessRecord>& values, uint64_t budget = 5000, bool complete = true)
    {
        source.Begin();
        HiddenProcessScanResult result;
        result.InventoryComplete = result.CoverageComplete = complete;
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
    for (int stage = 0; stage < 3; ++stage)
    {
        HiddenProcessScheduler scheduler;
        Source source;
        source.OnRead = [&](uint32_t, bool after)
        {
            if (stage == (after ? 2 : 0)) { source.Exhausted = true; }
        };
        source.OnCompare = [&]() { if (stage == 1) { source.Exhausted = true; } };
        auto values = Candidates(1);
        const auto stopped = Run(scheduler, source, values);
        const auto& q = values.front().Qualification;
        check(source.Exhausted && !q.Cancelled && q.BudgetExceeded && !q.BoundaryComplete &&
            !stopped.Scheduling.CompletedBoundaries && source.Compared == (stage != 0) &&
            source.After.empty() == (stage != 2), "whole scan exhausted during qualification");
        source.Exhausted = false;
        source.OnRead = {};
        source.OnCompare = {};
        values = Candidates(1);
        check(Run(scheduler, source, values).Scheduling.CompletedBoundaries == 1, "fresh scan resumes qualification");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        source.Now = source.Pause = source.Cost = source.ComparisonCost = 0;
        auto values = Candidates(2);
        source.Failed.insert(101);
        Run(scheduler, source, values);
        source.Now = 1000;
        values.clear();
        Run(scheduler, source, values);
        source.Now = 3000;
        values = Candidates(1);
        Run(scheduler, source, values);
        const auto tail = scheduler.FinishSession(3400);
        const auto& g = tail.Gaps;
        check(!g.Error && g.RosterMs == 2400 && g.Initial.Entered == 2 &&
            g.Initial.LeftWaiting.MaxMs == 1000 && g.Initial.LeftObserved.TotalMs == 1000 &&
            g.Later.Entered == 1 && g.Later.First.Count == 1 && g.Later.TailObserved.TotalMs == 400,
            "a returning PID does not inherit coverage across an empty roster");
        scheduler.NoteMiss(HiddenProcessHintScan::NoInventory);
        const auto missed = scheduler.FinishSession(4100);
        check(!missed.Batch && missed.Gaps.NoInventory == 1 && !scheduler.FinishSession(4200).Gaps.HasMisses(),
            "skipped attempts survive once without a qualifying batch");
        HiddenProcessGaps broken = g;
        ++broken.RosterMs;
        broken.CheckBalance();
        check(broken.Error != nullptr, "independent roster time rejects a missing millisecond");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(4);
        Run(scheduler, source, values);
        Run(scheduler, source, values);
        source.Failed.insert(102);
        Run(scheduler, source, values);
        // PID 100 departs. PID 101 is replaced. PID 102 misses two
        // batches and PID 103 keeps accumulating successful visits.
        values = Candidates(3, 101);
        source.OnSample = [](HiddenProcessLifetime& sample, bool)
        {
            if (sample.Pid == 101)
            {
                sample.CreateTime += 100000;
            }
        };
        Run(scheduler, source, values);
        const auto tail = scheduler.FinishSession(source.Now);
        const auto& g = tail.Gaps;
        const auto& initial = g.Initial;
        check(!g.Error && initial.LeftRepeats.Revisited == 1 && initial.LeftRepeats.RepeatSuccesses == 2 &&
            initial.InvalidatedRepeats.Revisited == 1 && initial.InvalidatedRepeats.RepeatSuccesses == 2 &&
            initial.TailRepeats.Revisited == 2 && initial.TailRepeats.RepeatSuccesses == 4 &&
            initial.Revisit.Count == 8 && tail.Open.Count == 1 && g.Later.First.Count == 1 &&
            !g.Later.TailRepeats.Revisited, "retire repeat counts once without lending successes to a replacement");
        auto broken = g;
        ++broken.Initial.TailRepeats.RepeatSuccesses;
        broken.CheckBalance();
        check(broken.Error != nullptr, "reject an extra repeat success");
        broken = g;
        ++broken.Initial.LeftRepeats.Revisited;
        broken.CheckBalance();
        check(broken.Error != nullptr, "two repeats of one departed candidate count once");
        broken = g;
        broken.CloseRevisits(broken.Initial.TailRepeats, UINT64_MAX);
        check(broken.Error != nullptr && broken.Initial.TailRepeats.RepeatSuccesses == 4,
            "repeat totals do not wrap");
    }
    {
        HiddenProcessHints hints;
        HintReader reader;
        hints.Create(12, 10);
        hints.Create(11, 20);
        hints.NoteExit(11);
        hints.Create(11, 22);
        hints.NoteExit(12);
        hints.NoteExit(12);
        uint64_t object = 0;
        check(hints.Resolve(reader, 11, &object, 24) && object == 11 &&
            !hints.Resolve(reader, 12, &object, 25) && object == 11,
            "a lookup returns the original reader status and object");
        check(hints.Resolve(reader, 11, &object, 26) && hints.Resolve(reader, 13, &object, 26) &&
            object == 13 && reader.Calls == 4, "duplicate and watch-only calls still reach the reader");
        const auto scan = hints.Report(HiddenProcessHintScan::Complete, 27);
        check(scan.Publish && scan.Received == 3 && scan.Replaced.WithExit == 1 &&
            scan.Resolved.Count == 1 && !scan.Resolved.WithExit && scan.Unresolved.Count == 1 &&
            scan.Unresolved.WithExit == 1 && !scan.Pending.Count, "one outcome per notification");
        std::vector<uint32_t> offered;
        hints.AppendPids(offered, 28);
        check(offered == std::vector<uint32_t>({11, 12}) &&
            !hints.Report(HiddenProcessHintScan::Complete, 29).Publish,
            "first lookup preserves future discovery and suppresses an unchanged aggregate");
        hints.Create(12, 30);
        reader.Throw = true;
        bool interrupted = false;
        try { hints.Resolve(reader, 12, &object, 31); }
        catch (const std::bad_alloc&) { interrupted = true; }
        const auto failed = hints.Report(HiddenProcessHintScan::Failed, 32);
        check(interrupted && failed.Pending.Count == 1 && !failed.Pending.WithExit && failed.Failed == 1,
            "a throwing lookup leaves a fresh PID hint pending");
        hints.Reset();
        check(!hints.Contains(11) && !hints.Report(HiddenProcessHintScan::Shutdown, 33).Publish,
            "restart drops history and unused hints");
    }
    {
        HiddenProcessScheduler scheduler;
        check(SeedHiddenProcessSessionFixture(scheduler), "seed the final queue");
        const auto tail = scheduler.FinishSession(5000);
        check(tail.Timed && tail.Batch == 2 && tail.Candidates == 3 && !tail.Unattempted &&
            tail.Waiting.Count == 1 && tail.Open.Count == 1 && tail.Successful.Count == 1 &&
            tail.Waiting.MaxMs == 5000 && tail.Open.MaxMs == 5000 && tail.Successful.MaxMs == 5000,
            "shutdown partitions pending, missed and last successful observations");
        check(!scheduler.FinishSession(6000).Batch, "a repeated stop never repeats the final queue");
        check(SeedHiddenProcessSessionFixture(scheduler), "same connection restart forgets all prior successes");
        scheduler.ResetSession();
        check(!scheduler.FinishSession(7000).Batch, "start reset leaves no prior tail");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        source.ComparisonCost = 4839;
        auto values = Candidates(257);
        Run(scheduler, source, values);
        const auto tail = scheduler.FinishSession(source.Now + 250);
        check(tail.Timed && tail.Candidates == 257 && tail.Successful.Count == 32 &&
            tail.Waiting.Count == 225 && tail.Unattempted == 129 && tail.Waiting.MaxMs == 5250 &&
            tail.Successful.MaxMs == 282, "the final partial queue keeps its unattempted subset and read times");
        Source restarted;
        HiddenProcessScheduler clean;
        const auto fresh = Run(clean, restarted, values);
        Source resumed;
        const auto again = Run(scheduler, resumed, values);
        check(resumed.Before == restarted.Before && resumed.After == restarted.After &&
            BuildHiddenProcessJson(again) == BuildHiddenProcessJson(fresh),
            "restart restores budgets, service order, batch ordinal and timing");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(256);
        // An unavailable scan between attempts breaks the comparison estimate.
        // Each remaining batch admits 128, but only 32 after calls fit.
        source.ComparisonCost = 4839;
        std::set<uint32_t> finished;
        for (uint32_t round = 0; round < 8; ++round)
        {
            if (round) { scheduler.NoteMiss(HiddenProcessHintScan::NoInventory); }
            auto result = Run(scheduler, source, values);
            check(!result.Scheduling.ComparisonReserveMs &&
                result.Scheduling.Attempted == 128 && result.Scheduling.CompletedBoundaries == 32 &&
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
        for (const auto& [arrivals, interrupted] : {std::make_pair(0u, false), std::make_pair(64u, false),
            std::make_pair(0u, true), std::make_pair(64u, true)})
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
            // Preserve the original horizon. Under steady churn only 16
            // continuing pairs fit with the 64 arrivals in an 80-pair window.
            // Also observe a second visit for every PID across two horizons.
            const bool rolling = arrivals != 0 && !interrupted;
            const uint32_t proofRounds = rolling ? 2 * rounds : rounds;
            bool valid = true;
            for (uint32_t round = 1; round <= proofRounds; ++round)
            {
                values.resize(stable);
                auto fresh = Candidates(arrivals, 10000 + round * 100);
                values.insert(values.end(), fresh.begin(), fresh.end());
                source.Generation += 100000;
                if (interrupted && round > 1) { scheduler.NoteMiss(HiddenProcessHintScan::NoDevice); }
                const auto result = Run(scheduler, source, values);
                const auto& s = result.Scheduling;
                const bool reduced = !interrupted && round > (rolling ? 1u : 2u);
                const auto added = [](uint32_t pid)
                {
                    return pid >= 10000;
                };
                const uint32_t attempted = round == 1 ? 0u :
                    static_cast<uint32_t>(std::count_if(source.Before.begin(), source.Before.end(), added));
                const uint32_t timely = reduced ? 80u : 32u;
                const uint32_t paired = round == 1 || source.After.size() < timely ? 0u :
                    static_cast<uint32_t>(std::count_if(source.After.begin(), source.After.begin() + timely, added));
                valid = valid && s.Candidates == size && s.Attempted == (reduced ? 80u : 128u) &&
                    s.AfterAttempted == (reduced ? 80u : 33u) && s.CompletedBoundaries == timely &&
                    s.ReservedArrivals == (rolling && reduced ? arrivals : 0u) &&
                    s.ArrivalAttempts == attempted && s.ArrivalPairs == paired && s.ArrivalSuccesses == paired &&
                    paired == (round == 1 || !arrivals ? 0u : interrupted ? 4u : arrivals) &&
                    result.UnverifiedCount + result.SuspiciousCount == size;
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
                if (round == rounds)
                {
                    const auto minimum = *std::min_element(visits.begin(), visits.end());
                    const auto perRound = rolling ? 16u : 32u;
                    const auto possible = (perRound * (rounds - 1)) / stable;
                    check(minimum >= (std::min)(2u, possible) && minimum != 0,
                        "first horizon covers the continuing roster within pair capacity");
                }
            }
            for (uint32_t i = 0; i < stable; ++i)
            {
                fewest = (std::min)(fewest, visits[i]);
                longest = (std::max)(longest, proofRounds - last[i]);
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
        check(first.Scheduling.BeforeOnTime == 14 && source.Before.front() == 114 &&
            second.Records[14].Qualification.BoundaryComplete,
            "a late first-read suffix retains its place and needs two fresh calls");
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
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(2);
        auto first = Run(scheduler, source, values);
        check(first.Scheduling.TimedSuccesses == 2 && !first.Scheduling.SuccessRevisits,
            "only current active qualifications establish a timing reference");
        source.Failed.insert(100);
        auto incomplete = Run(scheduler, source, values);
        check(incomplete.Scheduling.CompletedBoundaries == 2 && incomplete.Scheduling.TimedSuccesses == 1 &&
            incomplete.Scheduling.OpenHistories == 1 && incomplete.Scheduling.SuccessRevisits == 1 &&
            incomplete.Records[0].Visit.State == HiddenProcessVisitState::Open,
            "timely identity failure cannot advance a visit");
        auto deferred = Run(scheduler, source, values, 0);
        check(deferred.Scheduling.TimedSuccesses == 0 && deferred.Scheduling.OpenHistories == 2 &&
            deferred.Records[0].Visit.MissedBatches == 2 && deferred.Records[1].Visit.MissedBatches == 1,
            "a deferred scan preserves prior successes without refreshing them");
        source.Failed.clear();
        auto resumed = Run(scheduler, source, values);
        check(resumed.Scheduling.SuccessRevisits == 2 &&
            resumed.Records[0].Visit.PreviousSuccessMs == first.Records[0].Visit.AfterFinishedMs &&
            resumed.Scheduling.MaxRevisitMs == 15028 && resumed.Scheduling.MaxBetweenWindowsMs == 15015,
            "recovery uses the last success rather than last attempt");
        values[0].DiscoveryCreateTime = 42;
        auto crossed = Run(scheduler, source, values);
        check(crossed.Scheduling.SuccessRevisits == 1 && crossed.Records[0].Visit.PriorInvalidated &&
            crossed.Records[0].Visit.State == HiddenProcessVisitState::First,
            "an intervening discovery generation breaks linkage even when qualification returns to the old key");
        values[0].DiscoveryCreateTime = 0;
        values.pop_back();
        Run(scheduler, source, values);
        values = Candidates(2);
        auto reappeared = Run(scheduler, source, values);
        check(reappeared.Scheduling.SuccessRevisits == 1 &&
            reappeared.Records[1].Visit.State == HiddenProcessVisitState::First,
            "removal discards a departed candidate's timing history");
        ++source.Connection;
        check(Run(scheduler, source, values).Scheduling.SuccessRevisits == 0, "session change isolates timing");
        source.OnRead = [&](uint32_t pid, bool after) { if (after && pid == 101) ++source.Connection; };
        auto changed = Run(scheduler, source, values);
        check(!changed.Scheduling.TimedSuccesses && !changed.Scheduling.OpenHistories &&
            changed.Records[0].Visit.State == HiddenProcessVisitState::NotMeasured,
            "mid-batch source replacement discards the whole window");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        source.Now = 0;
        source.Cost = source.ComparisonCost = source.Pause = 0;
        auto values = Candidates(1);
        Run(scheduler, source, values);
        auto repeated = Run(scheduler, source, values);
        check(repeated.Scheduling.SuccessRevisits == 1 && repeated.Scheduling.MaxRevisitMs == 0,
            "a zero tick and a zero interval are valid");
        source.Now = 1000;
        Run(scheduler, source, values);
        source.Now = 900;
        auto reversed = Run(scheduler, source, values);
        check(reversed.SuspiciousCount == 1 && !reversed.Scheduling.TimedSuccesses &&
            reversed.Records[0].Visit.State == HiddenProcessVisitState::NotMeasured,
            "backwards scan clock cannot join successes or change the disposition");
        check(!Run(scheduler, source, values).Scheduling.SuccessRevisits, "new reference after clock conflict");
        source.OnInventory = [](HiddenProcessComparison& c) { ++c.StartedMs; };
        auto malformed = Run(scheduler, source, values);
        check(!malformed.Scheduling.TimedSuccesses && !malformed.Scheduling.OpenHistories &&
            std::wstring(malformed.Scheduling.RevisitStatus) == L"clock_conflict",
            "inventory clock must fit and be ordered inside this batch");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(6);
        Run(scheduler, source, values);
        source.OnSample = [](HiddenProcessLifetime& sample, bool after)
        {
            switch (sample.Pid)
            {
            case 100: ++sample.Eprocess; break;
            case 101: if (after) ++sample.CreateTime; break;
            case 102: sample.ExitTime = 1; break;
            case 103: sample.StateTransition = true; break;
            case 104: sample.HasStateFlags = false; break;
            case 105: sample.Auxiliary = true; break;
            }
        };
        source.OnInventory = [](HiddenProcessComparison& c)
        {
            for (const uint32_t pid : {103u, 104u, 105u})
            {
                c.Kernel.Entries.emplace(pid, HiddenProcessKernelEntry{
                    0xffff800000000000ull + uint64_t{pid} * 4096, 100000 + pid, true});
                if (pid != 105)
                {
                    c.Spi.insert(pid);
                }
            }
        };
        auto result = Run(scheduler, source, values);
        check(result.Scheduling.TimedSuccesses == 2 && result.Scheduling.SuccessRevisits == 1 &&
            result.ReconciledCount == 2 && result.IgnoredAuxiliaryCount == 1 && result.IgnoredTerminatingCount == 1,
            "reconciliation alone cannot qualify activity and an auxiliary visit can qualify");
        check(result.Records[0].Visit.State == HiddenProcessVisitState::First &&
            result.Records[1].Visit.PriorInvalidated && result.Records[2].Visit.PriorInvalidated &&
            result.Records[3].Visit.PriorInvalidated && result.Records[4].Visit.State == HiddenProcessVisitState::Open &&
            result.Records[5].Visit.State == HiddenProcessVisitState::Revisit,
            "object change, reuse, termination, transition and missing state have separate outcomes");
        source.OnSample = {};
        source.OnInventory = {};
        auto next = Run(scheduler, source, values);
        check(next.Scheduling.SuccessRevisits == 2 && next.Records[4].Visit.MissedBatches == 1,
            "a contradictory intermediate scan prevents stale key resurrection");
        source.OnInventory = [](HiddenProcessComparison& c)
        {
            c.Kernel.Entries.emplace(100, HiddenProcessKernelEntry{123, 1, true});
            c.SpiComplete = false;
        };
        auto partial = Run(scheduler, source, values);
        check(partial.Scheduling.OpenHistories == 5 && !partial.Scheduling.TimedSuccesses &&
            partial.Records[0].Visit.PriorInvalidated,
            "a partial comparison can contradict but cannot confirm a lifetime");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(2);
        Run(scheduler, source, values);
        source.OnRead = [&](uint32_t pid, bool after) { if (after && pid == 101) source.Stop = true; };
        auto partial = Run(scheduler, source, values);
        check(partial.Scheduling.SuccessRevisits == 1 && partial.Scheduling.OpenHistories == 1 &&
            partial.Records[1].Visit.MissedBatches == 1, "cancelled suffix leaves the earlier qualified visit intact");
        source.OnRead = {};
        source.OnCompare = [] { throw std::bad_alloc(); };
        bool threw = false;
        try
        {
            Run(scheduler, source, values);
        }
        catch (const std::bad_alloc&)
        {
            threw = true;
        }
        source.OnCompare = {};
        auto retry = Run(scheduler, source, values);
        check(!retry.Scheduling.Turnover.Compared && retry.Scheduling.Batch == 4,
            "an exception breaks the comparison even when all the PIDs return");
        check(threw && !retry.Scheduling.SuccessRevisits && retry.Scheduling.TimedSuccesses == 2,
            "an interrupted batch cannot contribute old timing state to a retry");
        source.OnInventory = [](HiddenProcessComparison& c)
        {
            c.Kernel.Entries.emplace(101, HiddenProcessKernelEntry{123, 1, true});
        };
        source.Cost = 0;
        source.ComparisonCost = 1;
        auto deferred = Run(scheduler, source, values, 4);
        check(deferred.Scheduling.Attempted == 1 && !deferred.Records[1].Qualification.Attempted &&
            deferred.Records[1].Visit.PriorInvalidated, "a fresh kernel entry can contradict a deferred PID");
        values.clear();
        const auto empty = Run(scheduler, source, values);
        const auto& t = empty.Scheduling.Turnover;
        check(empty.CoverageComplete && empty.Records.empty() && t.Compared && t.Left() == 2 &&
            t.LeftSuccessful == 1 && t.LeftWaiting == 1 && t.LeftUnattempted == 1 && !t.LeftOpen,
            "a retired success cannot lend an attempt to the next first wait");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(2);
        source.Failed = {100};
        Run(scheduler, source, values);
        Run(scheduler, source, values, 0);
        values.clear();
        const auto empty = Run(scheduler, source, values);
        const auto& t = empty.Scheduling.Turnover;
        check(t.Compared && t.LeftWaiting == 1 && !t.LeftUnattempted && t.LeftOpen == 1 &&
            t.MaxFirstToScanMs == 10014 && t.MaxOpenToScanMs == 10000,
            "a deferred batch keeps the first attempt and the last success until removal");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(1025);
        for (auto& record : values)
        {
            record.InSystemProcessInfo = true;
        }
        for (uint32_t pid = 100; pid < 228; ++pid)
        {
            source.Failed.insert(pid);
        }
        auto first = Run(scheduler, source, values);
        check(first.Scheduling.WaitingForFirst == 1025 && first.Scheduling.MaxFirstPendingMs == 266 &&
            !first.Scheduling.TimedSuccesses && !first.Scheduling.RetryEligible,
            "timely unreadable pairs still await first success");
        source.Failed.clear();
        auto second = Run(scheduler, source, values);
        check(!second.Scheduling.RetryEligible && second.Scheduling.TimedSuccesses == 128 &&
            source.Before.front() == 228 && source.Before.back() == 355,
            "failure burst leaves the next cohort intact");
        auto third = Run(scheduler, source, values);
        const auto& s = third.Scheduling;
        check(s.RetryEligible == 128 && s.RetryAttempted == 32 && s.RetryCompleted == 32 &&
            s.TimedSuccesses == 128 && s.WaitingForFirst == 769 && !s.SuccessRevisits &&
            source.Before.at(3) == 100 && source.After.at(3) == 100,
            "deferred first successes can use at most one in four calls ahead of the queue");
        check(s.MaxFirstPendingMs == 10798 && s.MaxFirstWaitMs == 10798 &&
            third.Records[0].Visit.FirstWaitMs == 10674 && !third.Records[0].Visit.NewPriority,
            "first wait includes failed calls and ends at the actual successful read");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(8);
        Run(scheduler, source, values);
        source.Failed.insert(107);
        auto older = Run(scheduler, source, values);
        source.Failed.insert(106);
        Run(scheduler, source, values);
        for (int i = 0; i < 3; ++i)
        {
            Run(scheduler, source, values, 0);
        }
        source.Failed.clear();
        auto result = Run(scheduler, source, values);
        check(result.Scheduling.RetryCompleted == 2 && result.Scheduling.SuccessRevisits == 8 &&
            source.Before.at(3) == 107 && source.After.at(3) == 107 &&
            result.Records[7].Visit.PreviousSuccessMs == older.Records[7].Visit.PreviousSuccessMs,
            "oldest unresolved success wins against a lower PID and more recent failure");
        source.Failed = {106, 107};
        Run(scheduler, source, values);
        Run(scheduler, source, values, 0);
        values[7].DiscoveryCreateTime = 10;
        auto changed = Run(scheduler, source, values, 0);
        check(changed.Scheduling.RetryEligible == 1 && !changed.Records[7].Visit.RetryEligible &&
            changed.Records[7].Visit.PriorInvalidated && changed.Records[7].Visit.FirstWaitMs == 0,
            "a changed discovery lifetime cannot carry retry priority or first wait from a prior success");
        ++source.Connection;
        auto reset = Run(scheduler, source, values, 0);
        check(!reset.Scheduling.RetryEligible && reset.Scheduling.WaitingForFirst == 8 &&
            !reset.Scheduling.MaxFirstPendingMs, "epoch resets first waits and retry priority");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(1);
        source.Now = source.Pause = source.Cost = source.ComparisonCost = 0;
        source.Failed.insert(100);
        bool backoff = true;
        uint64_t waited = 0;
        for (uint32_t interval : {2u, 3u, 5u, 9u, 17u, 33u, 64u, 63u, 64u})
        {
            auto failure = Run(scheduler, source, values);
            backoff = backoff && failure.Scheduling.RetryEligible == (waited ? 1u : 0u) &&
                failure.Scheduling.MaxFirstPendingMs == waited;
            for (uint32_t skipped = 1; skipped < interval; ++skipped)
            {
                ++source.Now;
                auto quiet = Run(scheduler, source, values, 0);
                backoff = backoff && !quiet.Scheduling.RetryEligible && quiet.Scheduling.WaitingForFirst == 1;
            }
            ++source.Now;
            waited += interval;
        }
        auto due = Run(scheduler, source, values, 0);
        source.Failed.clear();
        auto recovered = Run(scheduler, source, values);
        check(backoff && due.Scheduling.RetryEligible == 1 && !due.Scheduling.RetryAttempted &&
            recovered.Scheduling.RetryCompleted == 1 && recovered.Scheduling.MaxFirstWaitMs == waited &&
            !recovered.Scheduling.WaitingForFirst, "bounded retry intervals preserve a first wait starting at tick zero");
        source.Failed.insert(100);
        Run(scheduler, source, values);
        source.Failed.clear();
        auto fifo = Run(scheduler, source, values);
        check(!fifo.Scheduling.RetryEligible && fifo.Scheduling.SuccessRevisits == 1,
            "cooldown never blocks FIFO service");
        source.Failed.insert(100);
        Run(scheduler, source, values);
        source.Now = 1;
        auto rollback = Run(scheduler, source, values);
        auto restarted = Run(scheduler, source, values);
        check(!rollback.Scheduling.WaitingForFirst && !rollback.Scheduling.RetryEligible &&
            !restarted.Scheduling.RetryEligible && restarted.Scheduling.WaitingForFirst == 1 &&
            !restarted.Scheduling.MaxFirstPendingMs, "clock rollback drops waiting time and priority across scans");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(4);
        source.OnSample = [](HiddenProcessLifetime& value, bool)
        {
            if (value.Pid == 100) value.ExitTime = 1;
            if (value.Pid == 101) value.ActiveThreads = 0;
            if (value.Pid == 102) value.StateTransition = true;
            if (value.Pid == 103) value.HasExitTime = false;
        };
        Run(scheduler, source, values);
        Run(scheduler, source, values, 0);
        auto pending = Run(scheduler, source, values, 0);
        check(pending.Scheduling.RetryEligible == 1 && pending.Records[3].Visit.RetryEligible,
            "exit and transition samples yield to missing lifecycle information");
        source.OnInventory = [](HiddenProcessComparison& c) { c.SpiComplete = false; };
        Run(scheduler, source, values);
        Run(scheduler, source, values, 0);
        auto incomplete = Run(scheduler, source, values, 0);
        check(!incomplete.Scheduling.RetryEligible, "an incomplete shared inventory does not promote every PID");
        values.clear();
        Run(scheduler, source, values);
        values = Candidates(4);
        auto returned = Run(scheduler, source, values, 0);
        check(!returned.Scheduling.MaxFirstPendingMs && !returned.Scheduling.RetryEligible,
            "departure drops outstanding first waits and retries");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(16);
        for (auto& v : values)
        {
            v.InSystemProcessInfo = true;
        }
        // Two calls enter the first phase but only one can return in time.
        // Every other comparison is lost. Test both alignments of that loss.
        for (uint32_t phase : {0u, 1u})
        {
            ++source.Connection;
            std::set<uint32_t> completed;
            bool valid = true;
            for (uint32_t round = 0; round < 96; ++round)
            {
                const bool lost = round % 2 == phase;
                source.ComparisonCost = lost ? 8 : 4;
                const auto result = Run(scheduler, source, values, 8);
                const auto& s = result.Scheduling;
                valid = valid && s.Attempted == 2 && s.BeforeOnTime == 1 &&
                    s.CompletedBoundaries == (lost ? 0u : 1u) && result.UnverifiedCount == (lost ? 16u : 15u);
                if (!lost)
                {
                    valid = valid && source.After.size() == 1 && source.After.front() == source.Before.front();
                    completed.insert(source.After.begin(), source.After.end());
                }
            }
            check(valid && completed.size() == 16, "short phases cannot repeatedly isolate a fixed cohort");
        }
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(8);
        source.Cost = 0;
        source.ComparisonCost = 6;
        Run(scheduler, source, values, 12);
        auto quiet = Run(scheduler, source, values, 0);
        auto resumed = Run(scheduler, source, values, 12);
        check(!quiet.Scheduling.Attempted && quiet.Scheduling.AdmissionOffset == 3 &&
            resumed.Scheduling.AdmissionOffset == 3 && resumed.Scheduling.AfterOffset == 3,
            "unattempted selections cannot spend turns");
        source.OnRead = [&](uint32_t, bool after) { if (after) source.Stop = true; };
        auto stopped = Run(scheduler, source, values, 12);
        source.OnRead = {};
        auto next = Run(scheduler, source, values, 12);
        check(stopped.Scheduling.AfterAttempted == 1 && !stopped.Scheduling.CompletedBoundaries &&
            next.Scheduling.AfterOffset == 7 && next.Scheduling.RecoverBoundary,
            "a cancelled first after call yields one turn and earns no completion");
        source.OnRead = [&](uint32_t, bool after) { if (after) ++source.Connection; };
        auto replaced = Run(scheduler, source, values, 12);
        source.OnRead = {};
        auto reset = Run(scheduler, source, values, 12);
        check(!replaced.Scheduling.CompletedBoundaries && !reset.Scheduling.AdmissionOffset &&
            !reset.Scheduling.AfterOffset && !reset.Scheduling.RecoverBoundary && !reset.Scheduling.CompletionSpacing,
            "turns do not cross an interrupted connection");
        values = Candidates(8, 500);
        auto newSet = Run(scheduler, source, values, 12);
        check(!newSet.Scheduling.AdmissionOffset && !newSet.Scheduling.AfterOffset,
            "a wholly replaced cohort starts at the head of the service cycle");
        source.Now = 0;
        source.Pause = 0;
        auto reversed = Run(scheduler, source, values, 12);
        auto restarted = Run(scheduler, source, values, 12);
        check(!reversed.Scheduling.AdmissionOffset && !reversed.Scheduling.AfterOffset &&
            !restarted.Scheduling.AdmissionOffset && !restarted.Scheduling.AfterOffset,
            "a clock conflict cannot supply turns to a later batch");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(8);
        source.ComparisonCost = 2;
        auto late = Run(scheduler, source, values, 4);
        auto next = Run(scheduler, source, values, 4);
        check(!late.Scheduling.BeforeOnTime && !next.Scheduling.BeforeOnTime &&
            next.Scheduling.AdmissionOffset == 1 && source.Before.front() == 101 &&
            !next.Scheduling.AfterOffset && !next.Scheduling.CompletedBoundaries,
            "a stalled first admission yields to another candidate without using a second read");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(257);
        source.ComparisonCost = 4840;
        auto scan = [&](uint64_t budget = 5000) { return Run(scheduler, source, values, budget).Scheduling; };
        const auto first = scan();
        source.ComparisonCost = 4872;
        const auto second = scan();
        source.ComparisonCost = 4840;
        const auto limited = scan();
        check(!first.ComparisonReserveMs && !second.ComparisonReserveMs && first.CompletedBoundaries == 31 &&
            !second.CompletedBoundaries && limited.ComparisonReserveMs == 4840 &&
            limited.BaseLimit == 128 && limited.BatchLimit == 79 && limited.CompletedBoundaries == 79 &&
            limited.FinishedMs - limited.StartedMs == 4998 && limited.Deferred == 178,
            "reserve the cheaper comparison and exclude a pair ending exactly at the deadline");
        source.ComparisonCost = 10;
        check(scan().BatchLimit == 79 && scan().BatchLimit == 128, "immediate recovery after one cheap comparison");
        source.ComparisonCost = 4840;
        scan();
        scan();
        check(!scan(4999).ComparisonReserveMs && !scan().ComparisonReserveMs, "changed budgets require new evidence");
        scan();
        ++source.Connection;
        check(!scan().ComparisonReserveMs, "comparison cost cannot cross connections");
        scan();
        source.Now = 0;
        check(!scan().ComparisonReserveMs && !scan().ComparisonReserveMs, "clock rollback clears the forecast");
        scan();
        scan();
        source.OnRead = [&](uint32_t, bool after) { if (after) { source.Stop = true; } };
        const auto stopped = scan();
        source.OnRead = {};
        check(stopped.BatchLimit == 79 && !stopped.CompletedBoundaries && !scan().ComparisonReserveMs,
            "cancellation cannot train the next forecast");
        scan();
        scheduler.ResetSession();
        check(scan().BatchLimit == 128, "stop forgets slow comparisons");
        scan();
        source.OnCompare = []() { throw std::bad_alloc(); };
        bool threw = false;
        try { scan(); } catch (const std::bad_alloc&) { threw = true; }
        source.OnCompare = {};
        check(threw && !scan().ComparisonReserveMs, "interrupted comparisons cannot train a later batch");
    }
    {
        // Two per-pair reads take six ticks. Do not round a pair up
        // when the comparison leaves an exact multiple of that cost.
        HiddenProcessScheduler scheduler;
        Source source;
        source.Cost = 3;
        source.ComparisonCost = 4520;
        auto values = Candidates(257);
        Run(scheduler, source, values);
        Run(scheduler, source, values);
        source.Generation += 100000;
        const auto batch = Run(scheduler, source, values);
        const auto& s = batch.Scheduling;
        check(s.ReadEstimateMs == 3 && s.BatchLimit == 79 && s.TimedSuccesses == 79 &&
            !s.SuccessRevisits && batch.UnverifiedCount == 178 && batch.SuspiciousCount == 79 &&
            s.FinishedMs - s.StartedMs == 4994, "sizing preserves fresh generations and the unverified denominator");
        source.ComparisonCost = 4999;
        Run(scheduler, source, values);
        Run(scheduler, source, values);
        source.ComparisonCost = 10;
        const auto recovered = Run(scheduler, source, values);
        check(recovered.Scheduling.ComparisonReserveMs == 4999 && recovered.Scheduling.BatchLimit == 128 &&
            recovered.Scheduling.CompletedBoundaries == 128, "an impossible pair cannot suppress recovery");
    }
    {
        // Four full outages between recoveries used to restrict admission to
        // one call and leave PID 115 without a pair in all 240 attempts.
        HiddenProcessScheduler scheduler;
        Source source;
        source.Cost = 0;
        auto values = Candidates(16);
        for (auto& item : values) { item.InSystemProcessInfo = true; }
        std::set<uint32_t> completed;
        uint32_t pairs = 0;
        for (uint32_t i = 0; i < 240; ++i)
        {
            source.ComparisonCost = i % 5 ? 12 : 6;
            const auto batch = Run(scheduler, source, values, 12);
            pairs += batch.Scheduling.CompletedBoundaries;
            completed.insert(source.After.begin(), source.After.end());
        }
        check(pairs == 144 && completed.size() == 16, "full outages must not starve a periodic recovery");
    }
    {
        HiddenProcessScheduler scheduler;
        Source source;
        source.Cost = 0;
        source.ComparisonCost = 4999;
        auto values = Candidates(193);
        Run(scheduler, source, values);
        Run(scheduler, source, values);
        auto fresh = Candidates(64, 12000);
        values.insert(values.end(), fresh.begin(), fresh.end());
        const auto s = Run(scheduler, source, values).Scheduling;
        check(s.ComparisonReserveMs == 4999 && s.BatchLimit == 128 && !s.ReservedArrivals &&
            s.ArrivalCount == 64, "zero predicted pairs leave recovery open without an arrival reservation");
    }
    {
        // The original PID owner disappears during the shared comparison.
        // The acquisition guard refuses the second sample. The next owners
        // must start with two fresh calls even when the PID is unchanged.
        HiddenProcessScheduler scheduler;
        Source source;
        auto values = Candidates(24);
        Run(scheduler, source, values);
        auto added = Candidates(8, 12000);
        values.insert(values.end(), added.begin(), added.end());
        source.OnSample = [](HiddenProcessLifetime& value, bool after)
        {
            if (after && value.Pid >= 12000)
            {
                value = {};
            }
        };
        const auto loss = Run(scheduler, source, values);
        const auto& absent = loss.Scheduling;
        check(absent.ArrivalCount == 8 && !absent.ReservedArrivals && absent.ArrivalPairs == 8 &&
            !absent.ArrivalSuccesses && absent.CompletedBoundaries == 32 && absent.TimedSuccesses == 24 &&
            absent.WaitingForFirst == 8 && loss.UnverifiedCount == 8, "guarded second calls cannot establish success");
        source.OnSample = [](HiddenProcessLifetime& value, bool)
        {
            if (value.Pid >= 12000)
            {
                value.CreateTime += 1000000;
            }
        };
        const auto fresh = Run(scheduler, source, values);
        check(fresh.Records.size() == 32 && !fresh.Scheduling.ArrivalCount && fresh.Scheduling.SuccessRevisits == 24 &&
            fresh.Scheduling.TimedSuccesses == 32 && std::all_of(fresh.Records.begin() + 24, fresh.Records.end(),
            [](const HiddenProcessRecord& record)
            {
                const auto& q = record.Qualification;
                return record.Visit.State == HiddenProcessVisitState::First && !record.Visit.PreviousSuccessMs &&
                    q.Before.CreateTime == 1100000 + record.ProcessId && q.After.CreateTime == q.Before.CreateTime;
            }), "a failed first observation gives no revisit credit to a replacement");
    }
    {
        // Exactly 80 pairs fit at 4,839 ticks. The last 64 slots may
        // protect arrivals only after a comparable, productive batch.
        enum class Scenario
        {
            Ordinary, Mixed, NoBaseline, PreviousIncomplete, CurrentIncomplete, NoInventory,
            NewEpoch, NewBudget, Outage, TooSlow, Excess, Cancel, Replace, Late, Count
        };
        for (unsigned test = 0; test < static_cast<unsigned>(Scenario::Count); ++test)
        {
            const auto mode = static_cast<Scenario>(test);
            HiddenProcessScheduler scheduler;
            Source source;
            source.ComparisonCost = mode == Scenario::Outage ? 5000 :
                mode == Scenario::TooSlow ? 4840 : 4839;
            auto values = Candidates(193);
            for (auto& item : values)
            {
                item.InSystemProcessInfo = true;
            }
            if (mode != Scenario::NoBaseline)
            {
                Run(scheduler, source, values, 5000, mode != Scenario::PreviousIncomplete);
            }
            if (mode == Scenario::NoInventory)
            {
                scheduler.NoteMiss(HiddenProcessHintScan::NoInventory);
            }
            if (mode == Scenario::NewEpoch)
            {
                ++source.Connection;
            }
            const uint32_t countNew = mode == Scenario::Excess ? 65 : 64;
            auto added = Candidates(countNew, 12000);
            if (mode == Scenario::Mixed)
            {
                added.front().InToolhelp = true;
                source.Failed.insert(12001);
            }
            values.insert(values.end(), added.begin(), added.end());
            std::reverse(values.begin(), values.end());
            source.OnRead = [&](uint32_t pid, bool after)
            {
                if (!after && pid == 12000 && mode == Scenario::Cancel)
                {
                    source.Stop = true;
                }
                if (after && pid == 12000 && mode == Scenario::Replace)
                {
                    ++source.Connection;
                }
            };
            if (mode == Scenario::Late)
            {
                source.ComparisonCost = 4840;
            }
            const auto result = Run(scheduler, source, values, mode == Scenario::NewBudget ? 4999 : 5000,
                mode != Scenario::CurrentIncomplete);
            const auto& s = result.Scheduling;
            const bool baseline = mode != Scenario::NoBaseline && mode != Scenario::NewEpoch;
            const bool reserve = mode == Scenario::Ordinary || mode == Scenario::Mixed ||
                mode == Scenario::Cancel || mode == Scenario::Replace || mode == Scenario::Late;
            check(s.ArrivalBaseline == baseline && s.ArrivalCount == (baseline ? countNew : 0u) &&
                s.SingleCostReserve == reserve && s.ReservedArrivals == (reserve ? countNew : 0u),
                "arrival eligibility uses the current source, inventories, prior work, cost and budget");
            uint32_t attempted = 0, paired = 0, successful = 0;
            for (const auto& item : result.Records)
            {
                if (baseline && item.ProcessId >= 12000)
                {
                    attempted += item.Qualification.Attempted;
                    paired += item.Qualification.BoundaryComplete;
                    successful += item.Visit.State == HiddenProcessVisitState::First;
                }
            }
            check(s.ArrivalAttempts == attempted && s.ArrivalPairs == paired && s.ArrivalSuccesses == successful &&
                successful <= paired && paired <= attempted && attempted <= s.ArrivalCount,
                "actual service remains separate from reserved seats and qualified successes");
            if (!reserve)
            {
                check(s.BatchLimit == 128 && !s.ComparisonReserveMs, "fallback leaves ordinary service intact");
                continue;
            }
            check(s.BatchLimit == 80 && s.ComparisonReserveMs == 4839 && source.Before.size() >= 16 &&
                std::all_of(source.Before.begin(), source.Before.begin() + 16, [](uint32_t pid)
                {
                    return pid < 12000;
                }), "preserve ordinary service before the arrival suffix");
            if (mode == Scenario::Cancel || mode == Scenario::Replace)
            {
                check(attempted == (mode == Scenario::Cancel ? 1u : 64u) && !paired && !successful &&
                    result.UnverifiedCount == values.size(), "interrupted arrival work does not become evidence");
            }
            else if (mode == Scenario::Late)
            {
                check(s.CompletedBoundaries == 79 && attempted == 64 && paired == 63 && successful == 63,
                    "a reserved turn finishing at the deadline cannot earn a pair");
            }
            else
            {
                check(attempted == 64 && paired == 64 && successful == (mode == Scenario::Mixed ? 63u : 64u),
                    "mixed priority and unreadable arrivals retain their full denominator");
            }
        }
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

namespace
{
    void WriteServiceRound(std::wostream& json, uint32_t round, const Source& source,
        const HiddenProcessScanResult& result, size_t sample = 0, bool reportBatch = false)
    {
        const auto writePids = [&](const std::vector<uint32_t>& pids)
        {
            json << L"[";
            for (size_t i = 0; i < pids.size(); ++i)
            {
                json << (i ? L"," : L"") << pids[i];
            }
            json << L"]";
        };
        json << (round ? L"," : L"") << L"{\"before\":";
        writePids(source.Before);
        json << L",\"after\":";
        writePids(source.After);
        // Exercise the production summary writer without emitting hundreds
        // of thousands of synthetic process records.
        if (reportBatch)
        {
            json << L",\"batch\":" << BuildHiddenProcessBatchJson(result.Scheduling)
                << L",\"outcomes\":" << BuildHiddenProcessOutcomesJson(result);
        }
        json << L",\"sample\":" << BuildHiddenProcessEventJson(result, result.Records.at(sample)) << L"}";
    }

    // Emit acquisition order separately from reported counts and intervals.
    void WriteVisitSeries(std::wostream& json, uint32_t size, uint32_t arrivals, uint32_t period = 5,
        bool interrupted = false)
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
        json << L"{\"size\":" << size << L",\"arrivals\":" << arrivals << L",\"rounds\":[";
        for (uint32_t round = 0; round < 3 * ((size + 31) / 32); ++round)
        {
            source.Failed = {100};
            if (round % period == 1)
            {
                for (uint32_t pid = 105; pid < 100 + stable; pid += 7)
                {
                    source.Failed.insert(pid);
                }
            }
            values.resize(stable);
            auto fresh = Candidates(arrivals, 10000 + round * 100);
            values.insert(values.end(), fresh.begin(), fresh.end());
            if (interrupted && round) { scheduler.NoteMiss(HiddenProcessHintScan::NoInventory); }
            auto result = Run(scheduler, source, values);
            WriteServiceRound(json, round, source, result);
        }
        json << L"],\"end\":" << BuildHiddenProcessSessionEndJson(scheduler.FinishSession(source.Now + 2500))
            << L"}";
    }
}

std::wstring BuildHiddenProcessVisitFixture()
{
    HiddenProcessScheduler scheduler;
    Source source;
    auto values = Candidates(2);
    std::wostringstream json;
    json << L"{\"examples\":[";
    for (uint32_t i = 0; i < 10; ++i)
    {
        source.Failed.clear();
        if (i == 1 || i == 2)
        {
            source.Failed.insert(100);
        }
        if (i == 4)
        {
            ++source.Generation;
        }
        if (i == 6)
        {
            ++source.Connection;
        }
        if (i == 8)
        {
            source.Now = 0;
        }
        const auto result = Run(scheduler, source, values, i == 5 ? 0 : 5000);
        json << (i ? L"," : L"") << L"{\"batch\":" << BuildHiddenProcessJson(result)
            << L",\"event\":" << BuildHiddenProcessEventJson(result, result.Records.front()) << L"}";
    }
    json << L"],\"series\":[";
    for (uint32_t size : {257u, 1025u})
    {
        if (size != 257)
        {
            json << L",";
        }
        WriteVisitSeries(json, size, 0);
        json << L",";
        WriteVisitSeries(json, size, 64);
    }
    json << L"],\"alternating\":";
    WriteVisitSeries(json, 1025, 64, 2);
    // The same faults with no consecutive comparison evidence must
    // still exercise the original short suffix, including retry overruns.
    json << L",\"interrupted\":[";
    WriteVisitSeries(json, 257, 0, 5, true);
    json << L",";
    WriteVisitSeries(json, 257, 64, 5, true);
    json << L",";
    WriteVisitSeries(json, 1025, 0, 5, true);
    json << L",";
    WriteVisitSeries(json, 1025, 64, 5, true);
    json << L",";
    WriteVisitSeries(json, 1025, 64, 2, true);
    json << L"]";
    json << L"}";
    return json.str();
}

std::wstring BuildHiddenProcessServiceFixture(bool interrupted)
{
    // Small admission limit, short time after comparison, or a late final
    // admission as well. Only the first case uses zero-cost reads.
    std::wostringstream json;
    json << L"[";
    bool first = true;
    for (uint32_t width : {1u, 2u, 3u})
    {
        for (uint32_t mode = 0; mode < 3; ++mode)
        {
            for (uint32_t period : {1u, 2u, 5u})
            {
                HiddenProcessScheduler scheduler;
                Source source;
                source.Cost = mode == 0 ? 0 : 1;
                const uint64_t budget = mode == 1 ? 5000 : 4 * (width + source.Cost);
                const uint32_t arrivals = period == 1 ? 4 : 0;
                const uint32_t rounds = period == 1 ? 64 : period * 48;
                auto values = Candidates(16);
                for (auto& record : values)
                {
                    record.InSystemProcessInfo = true;
                }
                json << (first ? L"" : L",") << L"{\"width\":" << width << L",\"mode\":" << mode
                    << L",\"period\":" << period << L",\"rounds\":[";
                first = false;
                for (uint32_t i = 0; i < rounds; ++i)
                {
                    values.resize(16);
                    auto fresh = Candidates(arrivals, 10000 + 10 * i);
                    values.insert(values.end(), fresh.begin(), fresh.end());
                    source.Failed.clear();
                    if (arrivals)
                    {
                        source.Failed.insert(100);
                        if (i % 2 == 0)
                        {
                            source.Failed.insert({101, 102, 103});
                        }
                    }
                    source.ComparisonCost = mode == 1 ? budget - values.size() - width - 1 : budget / 2;
                    if (i % period != 0)
                    {
                        source.ComparisonCost = budget;
                    }
                    if (interrupted && i) { scheduler.NoteMiss(HiddenProcessHintScan::Failed); }
                    const auto result = Run(scheduler, source, values, budget);
                    WriteServiceRound(json, i, source, result);
                }
                json << L"],\"end\":" << BuildHiddenProcessSessionEndJson(
                    scheduler.FinishSession(source.Now + width * 1000)) << L"}";
            }
        }
    }
    json << L"]";
    return json.str();
}

std::wstring BuildHiddenProcessTurnoverFixture()
{
    HiddenProcessScheduler scheduler;
    Source source;
    source.Pause = 0;
    std::wostringstream json;
    json << L"[";
    const auto emit = [&](uint32_t count, uint32_t first = 100, uint64_t budget = 5000, bool complete = true)
    {
        auto values = Candidates(count, first);
        const auto batch = Run(scheduler, source, values, budget, complete);
        json << (batch.Scheduling.Batch == 1 ? L"" : L",") << BuildHiddenProcessJson(batch);
    };

    source.Failed = {102};
    emit(3);
    source.Failed.insert(100);
    source.OnRead = [&](uint32_t pid, bool after) { if (after && pid == 103) source.Stop = true; };
    emit(4);
    source.OnRead = {};
    source.Failed.clear();
    emit(0);
    emit(0);
    emit(2, 100, 0);
    emit(2, 101, 0, false);
    emit(0);
    emit(3);
    source.Now = 0;
    emit(0);
    emit(2);
    emit(0);
    emit(2);
    ++source.Connection;
    emit(1, 101);
    source.OnCompare = [&]() { ++source.Connection; };
    emit(1, 102);
    source.OnCompare = {};
    emit(1);
    source.OnCompare = [&]() { source.Now = 0; };
    emit(1, 102);
    json << L"]";
    return json.str();
}

std::array<HiddenProcessScanResult, 2> BuildHiddenProcessRecordingFixture(HiddenProcessScheduler& scheduler, bool faults)
{
    Source source;
    source.Now = source.Pause = source.Cost = source.ComparisonCost = 0;
    auto values = Candidates(3);
    if (faults)
    {
        source.Failed.insert(102);
    }
    std::array<HiddenProcessScanResult, 2> results;
    results[0] = Run(scheduler, source, values);
    if (faults)
    {
        source.Failed.insert(100);
    }
    results[1] = Run(scheduler, source, values);
    return results;
}

bool SeedHiddenProcessSessionFixture(HiddenProcessScheduler& scheduler)
{
    const auto batches = BuildHiddenProcessRecordingFixture(scheduler, true);
    const auto& first = batches[0];
    const auto& last = batches[1];
    return first.Scheduling.Batch == 1 && !first.Scheduling.Turnover.Compared &&
        !first.Scheduling.SuccessRevisits && first.Scheduling.TimedSuccesses == 2 &&
        last.Scheduling.OpenHistories == 1 && last.Scheduling.WaitingForFirst == 1 &&
        last.Scheduling.SuccessRevisits == 1;
}

std::wstring BuildHiddenProcessGapFixture()
{
    std::wostringstream json;
    json << L"{\"schema\":\"kn.candidate_gap_test.v1\",\"driver_loaded\":false,\"series\":[";
    bool first = true;
    enum class Workload
    {
        Ordinary, SlowWithFailures, SlowReadable, Returning
    };
    const auto writeSeries = [&](uint32_t size, uint32_t arrivals, Workload mode)
    {
        const bool pressure = mode == Workload::SlowWithFailures || mode == Workload::SlowReadable;
        const bool returning = mode == Workload::Returning;
        HiddenProcessScheduler scheduler;
        Source source;
        source.ComparisonCost = pressure ? 4839 : 10;
        auto values = Candidates(size - arrivals);
        uint32_t generation = 0;
        if (returning)
        {
            // Two cohorts alternate. Reuse half the PID values for new
            // lifetimes and keep the other half alive during their absence.
            const auto created = [&generation](uint32_t pid)
            {
                return 100000ull + pid + (pid >= 10000 && pid % 2 ? 1000000ull * generation : 0);
            };
            source.OnSample = [created](HiddenProcessLifetime& value, bool)
            {
                value.CreateTime = created(value.Pid);
            };
            source.OnInventory = [&values, created](HiddenProcessComparison& views)
            {
                for (const auto& record : values)
                {
                    const auto pid = record.ProcessId;
                    views.Spi.insert(pid);
                    views.Toolhelp.insert(pid);
                    views.Kernel.Entries[pid] = {0xffff800000000000ull + uint64_t{pid} * 4096, created(pid), true};
                }
            };
        }
        for (auto& record : values)
        {
            record.InSystemProcessInfo = true;
        }
        json << (first ? L"" : L",") << L"{\"size\":" << size << L",\"arrivals\":" << arrivals
            << L",\"pressure\":" << (pressure ? L"true" : L"false") << L",\"rounds\":[";
        first = false;
        const auto limit = (mode == Workload::SlowReadable ? 6 : 3) * ((size + 31) / 32);
        for (uint32_t round = 0; round < limit; ++round)
        {
            // The first roster contains just the fixed cohort. All
            // later arrivals last exactly one discovery interval.
            values.resize(size - arrivals);
            if (round && arrivals)
            {
                generation = round;
                auto fresh = Candidates(arrivals, 10000 + (returning ? round % 2 : round) * 100);
                if (returning)
                {
                    for (auto& item : fresh)
                    {
                        item.InToolhelp = item.InSystemProcessInfo = true;
                    }
                }
                values.insert(values.end(), fresh.begin(), fresh.end());
            }
            source.Failed.clear();
            if (mode == Workload::SlowWithFailures)
            {
                source.Failed.insert(100);
                if (round % 5 == 1)
                {
                    for (uint32_t pid = 105; pid < 100 + size - arrivals; pid += 7)
                    {
                        source.Failed.insert(pid);
                    }
                }
            }
            const auto result = Run(scheduler, source, values);
            const auto sample = returning && round ? size - arrivals + (round / 2) % 2 : 0;
            WriteServiceRound(json, round, source, result, sample, true);
        }
        const auto tail = scheduler.FinishSession(source.Now + 2500);
        json << L"],\"end\":" << BuildHiddenProcessSessionEndJson(tail)
            << L",\"gaps\":" << BuildHiddenProcessGapsJson(tail)
            << L",\"revisits\":" << BuildHiddenProcessRevisitsJson(tail) << L"}";
    };
    for (const uint32_t size : {257u, 1025u})
    {
        for (const uint32_t arrivals : {0u, 64u})
        {
            writeSeries(size, arrivals, Workload::Ordinary);
            writeSeries(size, arrivals, Workload::SlowWithFailures);
        }
    }
    json << L"],\"healthy_tight\":[";
    first = true;
    for (const uint32_t size : {257u, 1025u})
    {
        for (const uint32_t arrivals : {0u, 64u})
        {
            writeSeries(size, arrivals, Workload::SlowReadable);
        }
    }

    json << L"],\"returning\":[";
    first = true;
    writeSeries(257, 64, Workload::Returning);
    writeSeries(1025, 8, Workload::Returning);
    writeSeries(1025, 64, Workload::Returning);
    json << L"],\"examples\":[";
    HiddenProcessScheduler scheduler;
    Source source;
    source.Pause = 0;
    first = true;
    std::wostringstream rounds;
    const auto record = [&](const HiddenProcessScanResult& result)
    {
        if (rounds.tellp() > 0)
        {
            rounds << L",";
        }
        rounds << L"{\"batch\":" << BuildHiddenProcessBatchJson(result.Scheduling)
            << L",\"outcomes\":" << BuildHiddenProcessOutcomesJson(result)
            << L",\"arrival\":" << BuildHiddenProcessArrivalJson(result.Scheduling) << L"}";
    };
    const auto emit = [&](const wchar_t* name, uint64_t cutoff)
    {
        const auto tail = scheduler.FinishSession(cutoff);
        json << (first ? L"" : L",") << L"{\"name\":\"" << name << L"\",\"rounds\":[" << rounds.str() << L"],\"end\":"
            << BuildHiddenProcessSessionEndJson(tail) << L",\"gaps\":" << BuildHiddenProcessGapsJson(tail)
            << L",\"revisits\":" << BuildHiddenProcessRevisitsJson(tail) << L"}";
        rounds.str(L"");
        first = false;
    };

    auto values = Candidates(3);
    source.Failed.insert(102);
    record(Run(scheduler, source, values));
    source.Now = 500;
    values = Candidates(3, 101);
    values[0].ProcessId = 100;
    values[0].DiscoveryCreateTime = 200100;
    record(Run(scheduler, source, values, 0));
    source.Now = 900;
    source.Generation = 200000;
    values = Candidates(2);
    values[1].ProcessId = 104;
    record(Run(scheduler, source, values));
    emit(L"changed_and_departed", 1100);
    emit(L"repeated_stop", 1100);
    scheduler.NoteMiss(HiddenProcessHintScan::NoDevice);
    scheduler.NoteMiss(HiddenProcessHintScan::NoInventory);
    emit(L"skipped_only", 1100);
    scheduler.NoteMiss(HiddenProcessHintScan::Failed);
    record(Run(scheduler, source, values, 5000, false));
    record(Run(scheduler, source, values));
    emit(L"partial_then_complete", source.Now);
    record(Run(scheduler, source, values));
    ++source.Connection;
    record(Run(scheduler, source, values));
    emit(L"reconnected", source.Now);
    record(Run(scheduler, source, values));
    source.Now = 0;
    record(Run(scheduler, source, values));
    record(Run(scheduler, source, values));
    emit(L"clock_recovered", source.Now);
    source.OnCompare = [] { throw std::bad_alloc(); };
    try { Run(scheduler, source, values); } catch (const std::bad_alloc&) {}
    source.OnCompare = {};
    record(Run(scheduler, source, values));
    emit(L"interrupted_then_complete", source.Now);
    source.Now = 0;
    record(Run(scheduler, source, values, 0));
    emit(L"overflow", UINT64_MAX);
    values.clear();
    record(Run(scheduler, source, values));
    emit(L"empty", 1);
    values = Candidates(1);
    record(Run(scheduler, source, values, 0));
    emit(L"maximum", UINT64_MAX);
    // Hold every timestamp and aggregate interval fixed. Change only
    // which residence receives the second successful revisit.
    json << L"],\"distribution\":[";
    first = true;
    for (const bool shared : {false, true})
    {
        Source fixture;
        fixture.Now = fixture.Pause = fixture.Cost = fixture.ComparisonCost = 0;
        auto pair = Candidates(2);
        record(Run(scheduler, fixture, pair));
        fixture.Failed.insert(101);
        record(Run(scheduler, fixture, pair));
        if (shared)
        {
            fixture.Failed = {100};
        }
        record(Run(scheduler, fixture, pair));
        emit(shared ? L"distributed" : L"concentrated", 1);
    }
    json << L"],\"decisions\":[";
    first = true;
    const auto writeDecisions = [&](const HiddenProcessScanResult& result)
    {
        json << (first ? L"" : L",") << L"{\"batch\":" << BuildHiddenProcessBatchJson(result.Scheduling)
            << L",\"outcomes\":" << BuildHiddenProcessOutcomesJson(result)
            << L",\"detail\":" << BuildHiddenProcessJson(result) << L"}";
        first = false;
    };
    writeDecisions({});
    Source fixture;
    values = Candidates(14);
    fixture.Failed.insert(108);
    fixture.OnSample = [](HiddenProcessLifetime& sample, bool after)
    {
        const auto pid = sample.Pid;
        if (pid == 101)
        {
            sample.Auxiliary = true;
        }
        if (!after && (pid == 103 || pid == 105))
        {
            sample.ExitTime = 1;
        }
        if (after && (pid == 104 || pid == 105))
        {
            sample.ActiveThreads = 0;
        }
        if (!after && (pid == 106 || pid == 113))
        {
            sample.HasStateFlags = false;
        }
        if (after && (pid == 107 || pid == 111))
        {
            sample.StateTransition = true;
        }
        if (after && pid == 109)
        {
            ++sample.CreateTime;
        }
        if (after && pid == 110)
        {
            sample.HasExitTime = false;
        }
        if (!after && pid == 112)
        {
            sample.HasAuxiliary = false;
        }
    };
    fixture.OnInventory = [](HiddenProcessComparison& views)
    {
        for (const auto pid : {100u, 101u, 106u, 107u, 112u})
        {
            views.Kernel.Entries[pid] = {0xffff800000000000ull + uint64_t{pid} * 4096, 100000 + pid, true};
            if (pid != 101 && pid != 112)
            {
                views.Spi.insert(pid);
            }
        }
    };
    writeDecisions(Run(scheduler, fixture, values));
    writeDecisions(Run(scheduler, fixture, values));
    fixture.OnInventory = [](HiddenProcessComparison& views)
    {
        views.SpiComplete = false;
    };
    writeDecisions(Run(scheduler, fixture, values));
    writeDecisions(Run(scheduler, fixture, values, 0));
    fixture.OnCompare = [&fixture]()
    {
        ++fixture.Connection;
    };
    writeDecisions(Run(scheduler, fixture, values));
    json << L"]}";
    return json.str();
}

std::wstring BuildHiddenProcessSessionFixture()
{
    HiddenProcessScheduler scheduler;
    Source source;
    source.Pause = 0;
    std::wostringstream json;
    json << L"[";
    bool first = true;
    const auto finish = [&](uint64_t cutoff)
    {
        json << (first ? L"" : L",") << BuildHiddenProcessSessionEndJson(scheduler.FinishSession(cutoff));
        first = false;
    };

    finish(0);
    auto values = Candidates(3);
    source.Failed = {102};
    Run(scheduler, source, values);
    source.Failed.insert(100);
    Run(scheduler, source, values);
    finish(1114);
    finish(1114);

    source.Failed.clear();
    Run(scheduler, source, values, 0, false);
    finish(source.Now);
    values.clear();
    Run(scheduler, source, values);
    finish(source.Now);
    values = Candidates(1);
    Run(scheduler, source, values);
    finish(source.Now - 1);
    source.OnCompare = [&]() { ++source.Connection; };
    Run(scheduler, source, values);
    finish(source.Now);
    source.OnCompare = {};
    Run(scheduler, source, values);
    source.OnCompare = [] { throw std::bad_alloc(); };
    try
    {
        Run(scheduler, source, values);
    }
    catch (const std::bad_alloc&)
    {
    }
    finish(source.Now);
    source.OnCompare = {};
    source.Now = 0;
    Run(scheduler, source, values, 0);
    finish(UINT64_MAX);

    // Stagger admissions while no candidate gets service. Hit every
    // inclusive upper bound and the first millisecond of the next bin.
    values.clear();
    for (uint64_t age : {60000u, 59999u, 30000u, 29999u, 5000u, 4999u, 1000u, 999u, 1u, 0u})
    {
        source.Now = 60000 - age;
        values = Candidates(static_cast<uint32_t>(values.size()) + 1);
        Run(scheduler, source, values, 0);
    }
    finish(60000);
    source.Now = 100;
    Run(scheduler, source, values, 0);
    source.Now = 0;
    Run(scheduler, source, values, 0);
    finish(200);
    json << L"]";
    return json.str();
}

std::wstring BuildHiddenProcessHintFixture()
{
    HiddenProcessHints hints;
    HintReader reader;
    std::wostringstream json;
    json << L"[";
    bool first = true;
    std::vector<uint32_t> offered;
    const auto emit = [&](HiddenProcessHintScan scan, uint64_t now)
    {
        const auto result = hints.Report(scan, now);
        json << (first ? L"" : L",") << L"{\"publish\":" << (result.Publish ? L"true" : L"false")
            << L",\"summary\":" << BuildHiddenProcessHintJson(result) << L",\"offered\":[";
        for (size_t i = 0; i < offered.size(); ++i)
        {
            json << (i ? L"," : L"") << offered[i];
        }
        json << L"]}";
        first = false;
        offered.clear();
    };
    hints.Create(4, 0);
    hints.NoteExit(10);
    hints.Create(10, 100);
    hints.Create(12, 102);
    hints.Create(14, 105);
    hints.NoteExit(10);
    hints.NoteExit(10);
    hints.Create(10, 110);
    emit(HiddenProcessHintScan::NoDevice, 111);
    hints.NoteExit(12);
    emit(HiddenProcessHintScan::NoInventory, 120);
    hints.AppendPids(offered, 125);
    uint64_t object = 0;
    hints.Resolve(reader, 10, &object, 130);
    hints.Resolve(reader, 12, &object, 133);
    hints.Resolve(reader, 10, &object, 140);
    emit(HiddenProcessHintScan::Failed, 150);
    hints.NoteExit(10);
    hints.Create(12, 151);
    hints.AppendPids(offered, 155);
    hints.Resolve(reader, 12, &object, 165);
    hints.Resolve(reader, 14, &object, 170);
    emit(HiddenProcessHintScan::Incomplete, 180);
    emit(HiddenProcessHintScan::Complete, 190);
    hints.Create(11, 200);
    hints.NoteExit(11);
    hints.BeginDrain();
    hints.Create(11, 300);
    hints.Create(17, 310);
    hints.NoteExit(17);
    emit(HiddenProcessHintScan::Shutdown, 400);
    emit(HiddenProcessHintScan::Shutdown, 401);

    // At capacity a tie can displace the incoming PID. A serviced entry
    // still participates in the limit without becoming a second departure.
    for (uint32_t pid = 100; pid < 612; ++pid) { hints.Create(pid, 1000); }
    hints.Create(99, 1000);
    hints.NoteExit(101);
    hints.Resolve(reader, 100, &object, 1001);
    hints.Create(612, 1002);
    hints.Create(613, 1003);
    hints.Create(111, 1100);
    hints.NoteExit(110);
    hints.AppendPids(offered, 121000);
    emit(HiddenProcessHintScan::Failed, 121000);
    hints.AppendPids(offered, 121001);
    emit(HiddenProcessHintScan::Failed, 121001);
    for (uint32_t pid : {111u, 612u, 613u})
    {
        hints.Resolve(reader, pid, &object, 121005);
    }
    emit(HiddenProcessHintScan::Shutdown, 121006);

    hints.Create(100, 500);
    hints.AppendPids(offered, 499);
    hints.Resolve(reader, 100, &object, 501);
    emit(HiddenProcessHintScan::Shutdown, 503);
    hints.Create(100, 0);
    hints.Resolve(reader, 100, &object, 0);
    emit(HiddenProcessHintScan::Shutdown, 0);
    json << L"]";
    return json.str();
}
