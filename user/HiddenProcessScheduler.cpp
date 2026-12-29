#include "HiddenProcessScheduler.h"

#include <algorithm>
#include <limits>
#include <numeric>
#include <tuple>

namespace
{
    constexpr uint32_t MaxAdmissions = 128;
    constexpr uint32_t MinContinuing = 16;

    uint64_t Elapsed(uint64_t begin, uint64_t end)
    {
        return end >= begin ? end - begin : 0;
    }

    uint64_t Deadline(uint64_t begin, uint64_t allowance)
    {
        return allowance > UINT64_MAX - begin ? UINT64_MAX : begin + allowance;
    }

    uint64_t RecentCost(uint64_t previous, uint64_t measured)
    {
        // React immediately to slow calls; recover gradually after cheap ones.
        return (std::max)(uint64_t{1}, (std::max)(measured, previous - previous / 4));
    }
}

void HiddenProcessHints::Tick(uint64_t now)
{
    Totals.ClockValid = Totals.ClockValid && now >= Totals.AtMs;
    Totals.AtMs = now;
}

void HiddenProcessHints::Count(HiddenProcessHintGroup& group, const Entry& entry, uint64_t now)
{
    ++group.Count;
    group.WithExit += entry.ExitSeen ? 1 : 0;
    group.MaxMs = (std::max)(group.MaxMs, Elapsed(entry.Latest, now));
}

void HiddenProcessHints::Create(uint32_t pid, uint64_t now)
{
    if (pid <= 4) { return; }
    auto& entry = Recent[pid];
    Tick(now);
    ++Totals.Received;
    if (Draining) { ++Totals.DrainReceived; }
    if (entry.Pending)
    {
        Count(Totals.Replaced, entry, now);
    }
    else
    {
        entry.First = now;
    }
    entry.Latest = now;
    entry.Pending = true;
    entry.ExitSeen = false;
    Changed = true;
    if (Recent.size() > 512)
    {
        // Preserve the previous tie break: the first PID in map order.
        const auto oldest = std::min_element(Recent.begin(), Recent.end(), [](const auto& a, const auto& b)
        {
            return a.second.Latest < b.second.Latest;
        });
        if (oldest->second.Pending) { Count(Totals.Evicted, oldest->second, now); }
        Recent.erase(oldest);
    }
}

void HiddenProcessHints::NoteExit(uint32_t pid)
{
    const auto it = Recent.find(pid);
    if (it != Recent.end() && it->second.Pending) { it->second.ExitSeen = true; }
}

void HiddenProcessHints::AppendPids(std::vector<uint32_t>& pids, uint64_t now)
{
    Tick(now);
    for (auto it = Recent.begin(); it != Recent.end();)
    {
        if (Elapsed(it->second.Latest, now) > 120000)
        {
            if (it->second.Pending)
            {
                Count(Totals.Expired, it->second, now);
                Changed = true;
            }
            it = Recent.erase(it);
            continue;
        }
        pids.push_back(it->first);
        ++it;
    }
}

bool HiddenProcessHints::Resolve(HiddenProcessReader& reader, uint32_t pid, uint64_t* object, uint64_t now)
{
    // Only a returned call consumes the latest notification. Keep the original
    // lookup result and do not charge later scans or a duplicate watch entry.
    const bool resolved = reader.Resolve(pid, object);
    const auto it = Recent.find(pid);
    if (it != Recent.end() && it->second.Pending)
    {
        Tick(now);
        auto& entry = it->second;
        Count(resolved ? Totals.Resolved : Totals.Unresolved, entry, now);
        Totals.MaxFirstToLookupMs = (std::max)(Totals.MaxFirstToLookupMs, Elapsed(entry.First, now));
        entry.Pending = false;
        Changed = true;
    }
    return resolved;
}

HiddenProcessHintSummary HiddenProcessHints::Report(HiddenProcessHintScan scan, uint64_t now)
{
    Tick(now);
    switch (scan)
    {
    case HiddenProcessHintScan::NoDevice: ++Totals.SkippedDevice; break;
    case HiddenProcessHintScan::NoInventory: ++Totals.SkippedInventory; break;
    case HiddenProcessHintScan::Failed: ++Totals.Failed; break;
    case HiddenProcessHintScan::Incomplete: ++Totals.Incomplete; ++Totals.Returned; break;
    case HiddenProcessHintScan::Complete: ++Totals.Returned; break;
    case HiddenProcessHintScan::Shutdown: break;
    }
    auto result = Totals;
    for (const auto& item : Recent)
    {
        if (item.second.Pending) { Count(result.Pending, item.second, now); }
    }
    const bool final = scan == HiddenProcessHintScan::Shutdown;
    result.Phase = final ? L"shutdown" : L"scan";
    result.Publish = result.Received && (Changed || result.Pending.Count || final);
    Changed = false;
    if (final) { Reset(); }
    return result;
}

void HiddenProcessHints::Reset()
{
    Recent.clear();
    Totals = {};
    Draining = Changed = false;
}

std::vector<HiddenProcessRecord*> SelectHiddenProcessCandidates(
    std::map<uint32_t, HiddenProcessRecord>& views, const std::vector<uint32_t>& cidPids,
    const std::vector<uint32_t>& extraPids, HiddenProcessReader& reader, HiddenProcessHints* hints,
    const std::function<uint64_t()>& clockMs, HiddenProcessDiscovery& discovery)
{
    discovery = {};
    for (const uint32_t pid : cidPids)
    {
        auto& view = views[pid];
        view.ProcessId = pid;
        view.InCidTable = true;
    }
    discovery.Offered = extraPids.size();
    discovery.Unvisited = discovery.Offered;
    for (const uint32_t pid : extraPids)
    {
        if (reader.Stopped())
        {
            break;
        }
        --discovery.Unvisited;
        if (pid <= 4)
        {
            ++discovery.Filtered;
            continue;
        }
        uint64_t object = 0;
        const bool resolved = hints ? hints->Resolve(reader, pid, &object, clockMs()) :
            reader.Resolve(pid, &object);
        if (!resolved || !object)
        {
            ++discovery.Unresolved;
            continue;
        }
        ++discovery.Accepted;
        auto& view = views[pid];
        view.ProcessId = pid;
        view.ResolvedHint = true;
        if (!view.Eprocess)
        {
            view.Eprocess = object;
        }
    }

    std::vector<HiddenProcessRecord*> candidates;
    discovery.Observed = views.size();
    for (auto& item : views)
    {
        auto& view = item.second;
        const auto d = view.Discovery();
        const unsigned mask = (d.Kernel ? 1u : 0u) | (d.Spi ? 2u : 0u) | (d.Toolhelp ? 4u : 0u) |
            (d.Cid ? 8u : 0u) | (d.Handles ? 16u : 0u) | (d.ResolvedHint ? 32u : 0u);
        discovery.CidPids += d.Cid ? 1 : 0;
        discovery.HintPids += d.ResolvedHint ? 1 : 0;
        discovery.Both += d.Cid && d.ResolvedHint ? 1 : 0;
        if (view.ProcessId <= 4)
        {
            ++discovery.Reserved;
            ++discovery.ReservedByMask[mask];
            continue;
        }
        ++discovery.EligibleByMask[mask];
        if (IsHiddenProcessCandidate(view.ProcessId, d))
        {
            candidates.push_back(&view);
        }
    }
    discovery.Candidates = static_cast<uint32_t>(candidates.size());
    discovery.Measured = true;
    return candidates;
}

void HiddenProcessTailGroup::Add(uint64_t ageMs)
{
    size_t bucket = 0;
    while (bucket < UpperMs.size() && ageMs > UpperMs[bucket])
    {
        ++bucket;
    }
    ++Buckets[bucket];
    ++Count;
    MaxMs = (std::max)(MaxMs, ageMs);
}

void HiddenProcessGaps::Increment(uint64_t& value)
{
    if (value == UINT64_MAX) { Break(L"overflow"); }
    else { ++value; }
}

void HiddenProcessGaps::CloseRevisits(HiddenProcessRevisits& group, uint64_t repeats)
{
    if (repeats)
    {
        if (repeats > UINT64_MAX - group.RepeatSuccesses)
        {
            Break(L"overflow");
            return;
        }
        Increment(group.Revisited);
        group.RepeatSuccesses += repeats;
    }
}

void HiddenProcessGaps::Add(HiddenProcessGapGroup& group, uint64_t start, uint64_t end)
{
    if (end < start) { Break(L"clock_conflict"); return; }
    const auto elapsed = end - start;
    if (group.TotalMs > UINT64_MAX - elapsed) { Break(L"overflow"); return; }
    Increment(group.Count);
    group.TotalMs += elapsed;
    group.MaxMs = (std::max)(group.MaxMs, elapsed);
}

void HiddenProcessGaps::Advance(uint64_t now, uint64_t size)
{
    // Independent time integral of candidate population. The previous
    // roster applies until the next discovery boundary, including idle time.
    if (now < LastStartMs) { Break(L"clock_conflict"); return; }
    const auto elapsed = now - LastStartMs;
    if (LastSize && elapsed > (UINT64_MAX - RosterMs) / LastSize) { Break(L"overflow"); return; }
    RosterMs += LastSize * elapsed;
    LastStartMs = now;
    LastSize = size;
}

void HiddenProcessGaps::CheckBalance()
{
    uint64_t remaining = RosterMs;
    for (const auto* cohort : {&Initial, &Later})
    {
        const auto& c = *cohort;
        const auto consume = [](uint64_t& available, uint64_t count)
        {
            if (count > available) { return false; }
            available -= count;
            return true;
        };
        auto repeats = c.Revisit.Count;
        const auto reconcile = [&](const HiddenProcessRevisits& group, uint64_t observed)
        {
            return group.Revisited <= observed && group.Revisited <= group.RepeatSuccesses &&
                (group.Revisited || !group.RepeatSuccesses) && consume(repeats, group.RepeatSuccesses);
        };
        if (!reconcile(c.LeftRepeats, c.LeftObserved.Count) ||
            !reconcile(c.InvalidatedRepeats, c.Invalidated.Count) ||
            !reconcile(c.TailRepeats, c.TailObserved.Count) || repeats)
        {
            Break(L"inconsistent");
        }
        auto waiting = c.Entered, observed = c.First.Count;
        if (!consume(waiting, c.First.Count) || c.Unattempted > waiting ||
            !consume(waiting, c.LeftWaiting.Count) || waiting != c.TailWaiting.Count ||
            !consume(observed, c.LeftObserved.Count) || !consume(observed, c.Invalidated.Count) ||
            observed != c.TailObserved.Count)
        {
            Break(L"inconsistent");
        }
        for (const auto* group : {&c.First, &c.Revisit, &c.LeftWaiting, &c.LeftObserved,
            &c.Invalidated, &c.TailWaiting, &c.TailObserved})
        {
            if (!consume(remaining, group->TotalMs)) { Break(L"inconsistent"); }
        }
    }
    if (remaining) { Break(L"inconsistent"); }
}

void HiddenProcessScheduler::NoteMiss(HiddenProcessHintScan scan)
{
    std::lock_guard<std::mutex> lock(Mutex);
    Slow = {};
    ArrivalBudgetMs = 0;
    if (scan == HiddenProcessHintScan::NoDevice) { Gaps.Increment(Gaps.NoDevice); }
    if (scan == HiddenProcessHintScan::NoInventory) { Gaps.Increment(Gaps.NoInventory); }
    if (scan == HiddenProcessHintScan::Failed) { Gaps.Increment(Gaps.Failed); }
}

void HiddenProcessScheduler::CloseGap(const Pending& pending, uint64_t at, bool final)
{
    auto& c = pending.Initial ? Gaps.Initial : Gaps.Later;
    if (pending.WaitingForFirst)
    {
        Gaps.Add(final ? c.TailWaiting : c.LeftWaiting, pending.FirstSinceMs, at);
        if (!pending.FirstAttempted) { Gaps.Increment(c.Unattempted); }
    }
    else
    {
        Gaps.Add(final ? c.TailObserved : c.LeftObserved, pending.Success.FinishedMs, at);
        Gaps.CloseRevisits(final ? c.TailRepeats : c.LeftRepeats, pending.Success.RepeatSuccesses);
    }
}

void HiddenProcessScheduler::ClearSessionLocked()
{
    Entries.clear();
    Order.clear();
    BoundaryOrder.clear();
    ResetService();
    Gaps = {};
    Slow = {};
    Batch = SourceEpoch = PreviousFinishMs = 0;
    PreviousReturned = PreviousClockValid = PreviousInventoryComplete = false;
    LifetimeCostMs = 1;
    InventoryCostMs = 2000;
}

void HiddenProcessScheduler::ResetSession()
{
    std::lock_guard<std::mutex> lock(Mutex);
    ClearSessionLocked();
}

HiddenProcessSessionEnd HiddenProcessScheduler::FinishSession(uint64_t cutoffMs)
{
    std::lock_guard<std::mutex> lock(Mutex);
    HiddenProcessSessionEnd tail;
    tail.Batch = Batch;
    tail.CutoffMs = cutoffMs;
    tail.Returned = PreviousReturned;
    if (PreviousReturned)
    {
        tail.Epoch = SourceEpoch;
        tail.InventoryComplete = PreviousInventoryComplete;
        tail.FinishedMs = PreviousFinishMs;
        tail.Candidates = static_cast<uint32_t>(Entries.size());
        tail.Timed = SourceEpoch && PreviousClockValid && cutoffMs >= PreviousFinishMs;
        tail.Status = !SourceEpoch ? L"source_changed" :
            !tail.Timed ? L"clock_conflict" :
            !PreviousInventoryComplete ? L"incomplete_inventory" : L"measured";
    }
    else if (Batch)
    {
        // An exception can leave a mixture of old and new entries.
        tail.Status = L"interrupted";
    }

    if (Gaps.Returned != Batch) { Gaps.Break(L"interrupted"); }
    if (Batch && !tail.Timed) { Gaps.Break(tail.Status); }
    if (tail.Timed)
    {
        Gaps.Advance(cutoffMs, 0);
        for (const auto& entry : Entries)
        {
            const auto& pending = entry.second;
            CloseGap(pending, cutoffMs, true);
            if (pending.WaitingForFirst)
            {
                tail.Waiting.Add(cutoffMs - pending.FirstSinceMs);
                tail.Unattempted += pending.FirstAttempted ? 0 : 1;
            }
            else
            {
                auto& group = pending.Success.MissedBatches ? tail.Open : tail.Successful;
                group.Add(cutoffMs - pending.Success.FinishedMs);
            }
        }
    }
    if (!Gaps.Error) { Gaps.CheckBalance(); }
    tail.Gaps = Gaps;
    ClearSessionLocked();
    return tail;
}

void HiddenProcessScheduler::ResetService()
{
    ArrivalBudgetMs = 0;
    AdmissionOffset = AfterOffset = RecoveryDelay = 0;
    SinceCompletion = CompletionSpacing = 0;
    HaveCompletion = MissedAfterPhase = false;
}

void HiddenProcessScheduler::AdvanceService(const HiddenProcessScheduling& stats)
{
    // An overrun after a timely prefix leaves its slot available. A stalled
    // first call yields one turn, without earning any completion credit.
    const uint32_t admissions = stats.BeforeOnTime ? stats.BeforeOnTime : (stats.Attempted ? 1u : 0u);
    const uint32_t completed = stats.CompletedBoundaries;
    const uint32_t afterTurns = completed ? completed : (stats.AfterAttempted ? 1u : 0u);
    AfterOffset = (AfterOffset + afterTurns) % 8;
    if (!admissions)
    {
        return;
    }
    const uint32_t held = (std::min)(admissions, RecoveryDelay);
    RecoveryDelay -= held;
    const uint32_t turns = admissions - held;
    const bool usedOptional = AdmissionOffset % 4 + turns >= 4;
    AdmissionOffset = (AdmissionOffset + turns) % 8;
    SinceCompletion += (std::min)(admissions, UINT32_MAX - SinceCompletion);
    if (completed)
    {
        if (HaveCompletion)
        {
            CompletionSpacing = SinceCompletion;
        }
        HaveCompletion = true;
        SinceCompletion = 0;
        MissedAfterPhase = false;
        return;
    }

    MissedAfterPhase = true;
    if (admissions < 4 && usedOptional && CompletionSpacing)
    {
        // A fixed fourth slot can coincide with the same outage forever.
        // Add FIFO turns until the spacing and the observed service period
        // are coprime. For a 32-bit nonzero period a stride <= 29 suffices.
        uint32_t stride = 4;
        while (std::gcd(stride, CompletionSpacing) != 1)
        {
            ++stride;
        }
        RecoveryDelay = stride - 4;
    }
}

std::vector<HiddenProcessRecord*> HiddenProcessScheduler::Select(
    const std::map<uint32_t, HiddenProcessRecord*>& current, uint32_t limit, bool after,
    bool skipArrivals) const
{
    const auto& queue = after ? BoundaryOrder : Order;
    const uint32_t offset = after ? AfterOffset : AdmissionOffset;
    const uint32_t delay = after ? 0 : RecoveryDelay;
    const auto ready = [&](uint32_t pid)
    {
        const auto& record = *current.at(pid);
        if (skipArrivals && record.Visit.Entered)
        {
            return false;
        }
        const auto& q = record.Qualification;
        return !after || (q.Attempted && !q.BudgetExceeded);
    };

    // Only the optional slots can bypass service order. Rank retries by the
    // beginning of their unresolved interval, even after a failed attempt.
    std::vector<std::tuple<uint64_t, uint64_t, uint32_t>> retry;
    std::vector<uint32_t> fresh;
    for (uint32_t pid : queue)
    {
        if (!ready(pid))
        {
            continue;
        }
        const auto& visit = current.at(pid)->Visit;
        if (visit.RetryEligible)
        {
            const auto& pending = Entries.at(pid);
            const auto& history = pending.Success;
            retry.emplace_back(history.Object ? history.FinishedMs : pending.FirstSinceMs,
                pending.BoundarySinceMs, pid);
        }
        if (visit.NewPriority && fresh.size() < limit)
        {
            fresh.push_back(pid);
        }
    }
    const auto ranked = (std::min)(retry.size(), static_cast<size_t>(limit));
    std::partial_sort(retry.begin(), retry.begin() + ranked, retry.end());
    size_t nextRetry = 0;
    size_t nextFresh = 0;
    auto oldest = queue.begin();
    std::vector<HiddenProcessRecord*> selected;
    std::set<uint32_t> used;
    for (uint32_t slot = 0; slot < limit; ++slot)
    {
        while (oldest != queue.end() && (used.count(*oldest) || !ready(*oldest)))
        {
            ++oldest;
        }
        if (oldest == queue.end())
        {
            break;
        }
        uint32_t pid = *oldest;
        const uint32_t turn = slot < delay ? 0 : (offset + slot - delay) % 8;
        if (!after && slot < delay + 4 && turn % 4 == 3 && MissedAfterPhase && !used.count(BoundaryOrder.front()))
        {
            // Recover an entire missed comparison before optional retries.
            pid = BoundaryOrder.front();
        }
        else if (turn % 4 == 3)
        {
            while (nextRetry < ranked && used.count(std::get<2>(retry[nextRetry])))
            {
                ++nextRetry;
            }
            while (nextFresh < fresh.size() && used.count(fresh[nextFresh]))
            {
                ++nextFresh;
            }
            // Share the fourth and eighth slots. Keep at most one in eight
            // after calls reserved for new arrivals under sustained churn.
            const bool freshTurn = turn == 7;
            if (nextRetry < ranked && (!freshTurn || nextFresh == fresh.size()))
            {
                pid = std::get<2>(retry[nextRetry++]);
            }
            else if (nextFresh < fresh.size() && (!after || freshTurn))
            {
                pid = fresh[nextFresh++];
            }
        }
        used.insert(pid);
        selected.push_back(current.at(pid));
    }
    return selected;
}

void HiddenProcessScheduler::MeasureVisit(HiddenProcessRecord& record, const HiddenProcessComparison& comparison,
    Pending& pending, HiddenProcessScheduling& stats)
{
    auto& previous = pending.Success;
    const auto ended = [](const HiddenProcessLifetime& sample)
    {
        return (sample.HasExitTime && sample.ExitTime) ||
            (sample.HasActiveThreads && !sample.ActiveThreads) ||
            (sample.HasStateFlags && sample.StateTransition);
    };
    auto& visit = record.Visit;
    const auto& q = record.Qualification;
    if (previous.Object != 0)
    {
        // Missing evidence leaves the old interval open. Even a partial
        // observation of a different generation or exit breaks the link.
        const auto conflicts = [&](uint64_t object, uint64_t created)
        {
            return (object && object != previous.Object) || (created && created != previous.Created);
        };
        const auto breaksHistory = [&](const HiddenProcessLifetime& sample)
        {
            return conflicts(sample.Eprocess, sample.CreateTime) ||
                (sample.Pid && sample.Pid != record.ProcessId) || ended(sample);
        };
        const auto found = comparison.Kernel.Entries.find(record.ProcessId);
        if (conflicts(record.Eprocess, record.DiscoveryCreateTime) ||
            breaksHistory(q.Before) || breaksHistory(q.After) ||
            (found != comparison.Kernel.Entries.end() && conflicts(found->second.Eprocess,
                found->second.HasCreateTime ? found->second.CreateTime : 0)))
        {
            auto& retired = pending.Initial ? Gaps.Initial : Gaps.Later;
            Gaps.Add(retired.Invalidated, previous.FinishedMs, stats.StartedMs);
            Gaps.CloseRevisits(retired.InvalidatedRepeats, previous.RepeatSuccesses);
            // This batch starts a new PID wait. Never bridge a changed
            // lifetime with a revisit or assign the old wait to the new one.
            pending.Initial = false;
            Gaps.Increment(Gaps.Later.Entered);
            previous = {};
            visit.PriorInvalidated = true;
        }
    }

    // Use the reporting policy on the current batch only. A reconciled
    // membership alone does not guarantee readable exit/rundown flags.
    const auto decision = QualifyHiddenProcess(record.ProcessId, record.Discovery(), q);
    const bool active = q.BoundaryComplete && decision.StableLifetime &&
        q.Before.HasStateFlags && q.After.HasStateFlags && !q.Before.StateTransition && !q.After.StateTransition &&
        (decision.Disposition == HiddenProcessDisposition::CrossViewDiscrepancy ||
            decision.Disposition == HiddenProcessDisposition::Reconciled ||
            decision.Disposition == HiddenProcessDisposition::Auxiliary);
    // The first wait follows continuous candidate presence by PID. A retired
    // success starts a new interval here. Missing evidence cannot bind a PID
    // to a lifetime during that wait.
    if (!previous.Object)
    {
        if (!pending.WaitingForFirst)
        {
            pending.FirstSinceMs = stats.StartedMs;
            pending.WaitingForFirst = true;
            pending.FirstAttempted = false;
        }
        pending.FirstAttempted = pending.FirstAttempted || q.Attempted;
        visit.FirstWaitMs = (active ? visit.AfterFinishedMs : stats.FinishedMs) - pending.FirstSinceMs;
        if (active)
        {
            stats.MaxFirstWaitMs = (std::max)(stats.MaxFirstWaitMs, visit.FirstWaitMs);
            pending.WaitingForFirst = false;
        }
        else
        {
            ++stats.WaitingForFirst;
            stats.MaxFirstPendingMs = (std::max)(stats.MaxFirstPendingMs, visit.FirstWaitMs);
        }
    }

    // Only a completed, otherwise usable comparison can establish a new
    // retry. Leave the next batch free of retries from this one so a
    // completely failed prefix cannot immediately displace the next cohort.
    // Backoff never removes ordinary FIFO opportunities.
    if (active || visit.PriorInvalidated || ended(q.Before) || ended(q.After) ||
        (q.BoundaryComplete && (!q.KernelComplete || !q.SpiComplete || !q.ToolhelpComplete)))
    {
        pending.RetryPeriod = pending.Cooldown = 0;
    }
    else if (q.BoundaryComplete || (visit.RetryEligible && q.AfterAttempted))
    {
        // Double the number of skipped batches. Repeated even intervals
        // can align every retry with an alternating failure. At the cap,
        // alternate adjacent spacings instead of locking to a fixed period.
        if (!pending.RetryPeriod)
        {
            pending.RetryPeriod = 2;
        }
        else
        {
            pending.RetryPeriod = pending.RetryPeriod == 64 ? 63 :
                (std::min)(64u, 2 * pending.RetryPeriod - 1);
        }
        pending.Cooldown = pending.RetryPeriod - 1;
    }
    else if (pending.Cooldown)
    {
        --pending.Cooldown;
    }
    if (previous.Object != 0)
    {
        visit.PreviousSuccessMs = previous.FinishedMs;
        if (!active && previous.MissedBatches < UINT64_MAX)
        {
            ++previous.MissedBatches;
        }
        visit.MissedBatches = previous.MissedBatches;
    }
    if (!active)
    {
        visit.State = HiddenProcessVisitState::WithoutSuccess;
        if (previous.Object != 0)
        {
            visit.State = HiddenProcessVisitState::Open;
            ++stats.OpenHistories;
            stats.MaxOpenAgeMs = (std::max)(stats.MaxOpenAgeMs, stats.FinishedMs - previous.FinishedMs);
        }
        return;
    }
    auto& cohort = pending.Initial ? Gaps.Initial : Gaps.Later;
    if (previous.Object) { Gaps.Add(cohort.Revisit, previous.FinishedMs, visit.AfterFinishedMs); }
    else { Gaps.Add(cohort.First, pending.FirstSinceMs, visit.AfterFinishedMs); }
    ++stats.TimedSuccesses;
    visit.State = HiddenProcessVisitState::First;
    if (previous.Object != 0)
    {
        visit.State = HiddenProcessVisitState::Revisit;
        Gaps.Increment(previous.RepeatSuccesses);
        ++stats.SuccessRevisits;
        stats.MaxRevisitMs = (std::max)(stats.MaxRevisitMs, visit.AfterFinishedMs - previous.FinishedMs);
        stats.MaxBetweenWindowsMs = (std::max)(stats.MaxBetweenWindowsMs,
            visit.BeforeStartedMs - previous.FinishedMs);
    }
    previous.Object = q.After.Eprocess;
    previous.Created = q.After.CreateTime;
    previous.FinishedMs = visit.AfterFinishedMs;
    previous.MissedBatches = 0;
}

void HiddenProcessScheduler::Qualify(HiddenProcessQualificationSource& source,
    const std::vector<HiddenProcessRecord*>& candidates,
    HiddenProcessScanResult& result, uint64_t budgetMs)
{
    std::lock_guard<std::mutex> lock(Mutex);
    // Commit the epoch only after every history has been updated. An
    // allocation or source exception must not leave a partially updated
    // timing reference available to the next call.
    const uint64_t priorEpoch = SourceEpoch;
    SourceEpoch = 0;
    PreviousReturned = false;
    auto& stats = result.Scheduling;
    stats = {};
    if (Gaps.Returned != Batch) { Gaps.Break(L"interrupted"); }
    stats.Batch = ++Batch;
    result.ComparisonStartedMs = result.ComparisonFinishedMs = 0;
    stats.SourceEpoch = source.Epoch();
    stats.StartedMs = source.NowMs();
    if (Batch == 1) { Gaps.StartMs = stats.StartedMs; }
    else if (priorEpoch != stats.SourceEpoch) { Gaps.Break(L"source_changed"); }
    stats.Candidates = static_cast<uint32_t>(candidates.size());
    if (priorEpoch != stats.SourceEpoch || stats.SourceEpoch == 0)
    {
        Entries.clear();
        Order.clear();
        BoundaryOrder.clear();
        PreviousFinishMs = 0;
        LifetimeCostMs = 1;
        InventoryCostMs = 2000;
    }

    bool clockValid = stats.StartedMs >= PreviousFinishMs;
    uint64_t lastTick = stats.StartedMs;
    const auto observeTick = [&](uint64_t value)
    {
        clockValid = clockValid && value >= lastTick;
        lastTick = value;
        return value;
    };
    const auto now = [&]() { return observeTick(source.NowMs()); };
    std::map<uint32_t, HiddenProcessRecord*> current;
    for (auto* candidate : candidates)
    {
        // Never reuse a prior before/after sample, even if a caller reuses output.
        candidate->Qualification = {};
        candidate->Visit = {};
        candidate->Qualification.BudgetExceeded = true;
        current.emplace(candidate->ProcessId, candidate);
    }
    Gaps.Advance(stats.StartedMs, current.size());
    if (current.size() != candidates.size()) { Gaps.Break(L"inconsistent"); }
    // Compute the outgoing partition before pruning. Only publish it once
    // this batch has a valid end. An empty previous inventory is a baseline.
    HiddenProcessTurnover change;
    const bool comparable = priorEpoch && priorEpoch == stats.SourceEpoch &&
        PreviousClockValid && clockValid;
    if (comparable)
    {
        change.Compared = true;
        change.PreviousInventoryComplete = PreviousInventoryComplete;
        change.PreviousFinishMs = PreviousFinishMs;
        change.Previous = static_cast<uint32_t>(Entries.size());
    }
    for (auto it = Entries.begin(); it != Entries.end();)
    {
        if (current.count(it->first) == 0)
        {
            if (comparable)
            {
                const auto& pending = it->second;
                CloseGap(pending, stats.StartedMs, false);
                if (pending.WaitingForFirst)
                {
                    ++change.LeftWaiting;
                    change.LeftUnattempted += pending.FirstAttempted ? 0 : 1;
                    change.MaxFirstToScanMs = (std::max)(change.MaxFirstToScanMs,
                        stats.StartedMs - pending.FirstSinceMs);
                }
                else if (pending.Success.MissedBatches)
                {
                    ++change.LeftOpen;
                    change.MaxOpenToScanMs = (std::max)(change.MaxOpenToScanMs,
                        stats.StartedMs - pending.Success.FinishedMs);
                }
                else
                {
                    ++change.LeftSuccessful;
                }
            }
            Order.erase(it->second.Position);
            BoundaryOrder.erase(it->second.BoundaryPosition);
            it = Entries.erase(it);
        }
        else
        {
            ++it;
        }
    }
    if (!clockValid || Entries.empty())
    {
        ResetService();
    }
    // A PID new to a comparable roster gets at most one reserved turn.
    // Never save a sample or infer that the process was just created.
    stats.ArrivalBaseline = comparable;
    std::vector<HiddenProcessRecord*> arrivals;
    for (const auto& item : current)
    {
        if (Entries.count(item.first) == 0)
        {
            if (comparable)
            {
                ++stats.ArrivalCount;
                item.second->Visit.Entered = true;
                if (stats.ArrivalCount <= MaxAdmissions)
                {
                    arrivals.push_back(item.second);
                }
            }
            const auto& candidate = *item.second;
            const bool priority = !candidate.InSystemProcessInfo && !candidate.InToolhelp;
            Order.push_back(item.first);
            try
            {
                BoundaryOrder.push_back(item.first);
                const auto inserted = Entries.emplace(item.first, Pending{std::prev(Order.end()), std::prev(BoundaryOrder.end()),
                    stats.StartedMs, stats.StartedMs, priority});
                inserted.first->second.Initial = Batch == 1;
                Gaps.Increment(Batch == 1 ? Gaps.Initial.Entered : Gaps.Later.Entered);
            }
            catch (...)
            {
                if (BoundaryOrder.size() == Order.size())
                {
                    BoundaryOrder.pop_back();
                }
                Order.pop_back();
                throw;
            }
        }
    }

    stats.RecoveryDelay = RecoveryDelay;
    stats.CompletionSpacing = CompletionSpacing;
    stats.RecoverBoundary = MissedAfterPhase;
    stats.AdmissionOffset = AdmissionOffset;
    stats.AfterOffset = AfterOffset;

    // Leave room for fresh inventories and all after samples. Recent costs adapt
    // the batch size; a slow individual call can still overrun either deadline.
    budgetMs = (std::min)(budgetMs, uint64_t{5000});
    const uint64_t inventoryReserve = (std::min)(InventoryCostMs, budgetMs / 2);
    const uint64_t boundaryAllowance = (budgetMs - inventoryReserve) / 2;
    stats.BudgetMs = budgetMs;
    stats.ReadEstimateMs = LifetimeCostMs;
    stats.BaseLimit = static_cast<uint32_t>((std::min)(uint64_t{MaxAdmissions},
        (std::max)(uint64_t{1}, boundaryAllowance / LifetimeCostMs)));
    stats.BatchLimit = stats.BaseLimit;
    if (!comparable || Slow.BudgetMs != budgetMs) { Slow = {}; }
    const uint64_t cost = Slow.ReserveMs ? Slow.ReserveMs : Slow.LatestMs;
    uint32_t predicted = stats.BaseLimit;
    if (cost)
    {
        const auto pairs = (budgetMs - cost - 1) / 2 / LifetimeCostMs;
        predicted = static_cast<uint32_t>((std::min)(uint64_t{stats.BaseLimit}, pairs));
    }
    if (Slow.ReserveMs)
    {
        // Two consecutive comparisons took more than half the budget.
        // Leave room for BOTH reads and finish strictly before the deadline.
        // A window too short for even one pair gives no feasible smaller
        // batch. Keep the ordinary rotation for the next recovery opportunity.
        stats.ComparisonReserveMs = Slow.ReserveMs;
        if (predicted)
        {
            stats.BatchLimit = predicted;
        }
    }
    // Only reserve the suffix if the entire arrival cohort fits. Keep an
    // ordinary FIFO/retry prefix of at least 16 and at least one fifth.
    // A single measured slow comparison can protect the first turnover
    // batch. It must still leave room for the prefix and all new pairs.
    if (comparable && PreviousInventoryComplete && result.InventoryComplete &&
        budgetMs && ArrivalBudgetMs == budgetMs && !MissedAfterPhase && !RecoveryDelay &&
        !arrivals.empty() && arrivals.size() == stats.ArrivalCount)
    {
        // A zero forecast preserves ordinary recovery capacity. It cannot
        // justify reserving any of those recovery turns for arrivals.
        const auto keep = (std::max)(MinContinuing, (predicted + 4) / 5);
        if (current.size() > predicted && stats.ArrivalCount + keep <= predicted)
        {
            stats.ReservedArrivals = stats.ArrivalCount;
            if (!Slow.ReserveMs && predicted < stats.BatchLimit)
            {
                stats.BatchLimit = predicted;
                stats.SingleCostReserve = true;
                stats.ComparisonReserveMs = Slow.LatestMs;
            }
        }
    }
    const uint64_t beforeDeadline = Deadline(stats.StartedMs, boundaryAllowance);
    const uint64_t deadline = Deadline(stats.StartedMs, budgetMs);

    for (const auto& item : current)
    {
        auto& record = *item.second;
        const auto& pending = Entries.at(item.first);
        const auto& prior = pending.Success;
        const bool changed = prior.Object && ((record.Eprocess && record.Eprocess != prior.Object) ||
            (record.DiscoveryCreateTime && record.DiscoveryCreateTime != prior.Created));
        record.Visit.NewPriority = pending.NewPriority && !record.InSystemProcessInfo && !record.InToolhelp;
        record.Visit.RetryEligible = clockValid && !changed && pending.RetryPeriod && !pending.Cooldown;
        stats.RetryEligible += record.Visit.RetryEligible ? 1 : 0;
    }
    auto selected = Select(current, stats.BatchLimit - stats.ReservedArrivals, false, stats.ReservedArrivals != 0);
    if (stats.ReservedArrivals)
    {
        selected.insert(selected.end(), arrivals.begin(), arrivals.end());
    }
    stats.Selected = static_cast<uint32_t>(selected.size());

    bool invalidated = stats.SourceEpoch == 0;
    const auto sourceChanged = [&]()
    {
        invalidated = invalidated || source.Epoch() != stats.SourceEpoch;
        return invalidated;
    };
    uint64_t slowestLifetimeMs = 0;
    std::vector<HiddenProcessRecord*> afterOrder;
    for (auto* candidate : selected)
    {
        if (source.Cancelled() || source.BudgetExhausted() || sourceChanged() || now() >= beforeDeadline)
        {
            break;
        }
        auto& pending = Entries.at(candidate->ProcessId);
        const uint64_t begin = now();
        stats.MaxServicedWaitMs = (std::max)(stats.MaxServicedWaitMs, Elapsed(pending.SinceMs, begin));
        pending.SinceMs = begin;
        stats.RetryAttempted += candidate->Visit.RetryEligible ? 1 : 0;
        auto& q = candidate->Qualification;
        q.Attempted = true;
        q.BudgetExceeded = false;
        ++stats.Attempted;
        candidate->Visit.BeforeStartedMs = begin;
        q.Before = source.ReadLifetime(candidate->ProcessId, beforeDeadline);
        q.BudgetExceeded = now() >= beforeDeadline || source.BudgetExhausted();
        stats.BeforeOnTime += q.BudgetExceeded ? 0 : 1;
        // A late suffix must get another opportunity. If the very first
        // call stalls, rotate it so a slow PID cannot block the queue.
        if (!q.BudgetExceeded || stats.Attempted == 1)
        {
            Order.splice(Order.end(), Order, pending.Position);
            pending.NewPriority = false;
        }
        slowestLifetimeMs = (std::max)(slowestLifetimeMs, Elapsed(begin, now()));
    }
    stats.Deferred = stats.Candidates - stats.Attempted;
    if (stats.Attempted && !source.Cancelled() && !source.BudgetExhausted() && !sourceChanged() && now() < deadline)
    {
        // Service after reads independently of the admission order. The only
        // possible late before sample is the final one. It cannot qualify.
        afterOrder = Select(current, stats.Attempted, true);
    }
    uint64_t comparisonMs = 0;
    HiddenProcessComparison comparison;
    if (!afterOrder.empty() && !source.Cancelled() && !source.BudgetExhausted() && !sourceChanged() && now() < deadline)
    {
        const uint64_t begin = now();
        comparison = source.Compare(deadline);
        observeTick(comparison.StartedMs);
        observeTick(comparison.FinishedMs);
        comparisonMs = Elapsed(begin, now());
        InventoryCostMs = RecentCost(InventoryCostMs, comparisonMs);
        result.ComparisonStartedMs = comparison.StartedMs;
        result.ComparisonFinishedMs = comparison.FinishedMs;
        result.Warnings.insert(result.Warnings.end(), comparison.Warnings.begin(), comparison.Warnings.end());
        for (auto* candidate : afterOrder)
        {
            auto& q = candidate->Qualification;
            if (source.Cancelled() || source.BudgetExhausted() || sourceChanged() || now() >= deadline)
            {
                q.BudgetExceeded = q.BudgetExceeded || now() >= deadline || source.BudgetExhausted();
                q.Cancelled = source.Cancelled();
                q.SourceChanged = sourceChanged();
                continue;
            }
            q.KernelComplete = comparison.Kernel.Complete;
            q.SpiComplete = comparison.SpiComplete;
            q.ToolhelpComplete = comparison.ToolhelpComplete;
            const auto found = comparison.Kernel.Entries.find(candidate->ProcessId);
            q.Views.Kernel = found != comparison.Kernel.Entries.end();
            if (q.Views.Kernel)
            {
                q.KernelIdentity = found->second;
            }
            q.Views.Spi = comparison.Spi.count(candidate->ProcessId) != 0;
            q.Views.Toolhelp = comparison.Toolhelp.count(candidate->ProcessId) != 0;
            const uint64_t sampleBegin = now();
            q.AfterAttempted = true;
            ++stats.AfterAttempted;
            q.After = source.ReadLifetime(candidate->ProcessId, deadline);
            const uint64_t end = now();
            candidate->Visit.AfterFinishedMs = end;
            slowestLifetimeMs = (std::max)(slowestLifetimeMs, Elapsed(sampleBegin, end));
            q.BudgetExceeded = end >= deadline || source.BudgetExhausted();
            q.Cancelled = source.Cancelled();
            q.SourceChanged = sourceChanged();
            auto& pending = Entries.at(candidate->ProcessId);
            q.BoundaryComplete = !q.BudgetExceeded && !q.Cancelled && !q.SourceChanged;
            if (q.BoundaryComplete)
            {
                // Count calls that returned on time, including unreadable identities.
                ++stats.CompletedBoundaries;
                stats.MaxCompletedBoundaryWaitMs = (std::max)(stats.MaxCompletedBoundaryWaitMs,
                    Elapsed(pending.BoundarySinceMs, end));
                pending.BoundarySinceMs = end;
            }
            // Keep a cut-off tail ahead of the finished prefix. If even the
            // first call overruns, let others try first next time without
            // giving the stalled PID any completion or resetting its age.
            if (q.BoundaryComplete || stats.AfterAttempted == 1)
            {
                BoundaryOrder.splice(BoundaryOrder.end(), BoundaryOrder, pending.BoundaryPosition);
            }
        }
    }
    LifetimeCostMs = RecentCost(LifetimeCostMs, slowestLifetimeMs);
    const bool batchSourceChanged = sourceChanged();
    if (batchSourceChanged)
    {
        stats.CompletedBoundaries = 0;
        stats.MaxCompletedBoundaryWaitMs = 0;
    }
    for (auto* candidate : candidates)
    {
        auto& q = candidate->Qualification;
        // A connection change invalidates the whole batch. Cancellation only
        // marks unfinished boundaries; already finished observations survive.
        q.SourceChanged = q.SourceChanged || batchSourceChanged;
        q.BoundaryComplete = q.BoundaryComplete && !q.SourceChanged;
        if (!q.BoundaryComplete)
        {
            q.Cancelled = q.Cancelled || source.Cancelled();
            q.BudgetExceeded = q.BudgetExceeded || now() >= deadline || source.BudgetExhausted();
        }
    }
    stats.FinishedMs = now();
    PreviousFinishMs = stats.FinishedMs;
    stats.RevisitStatus = batchSourceChanged ? L"source_changed" : !clockValid ? L"clock_conflict" : L"measured";
    for (auto* candidate : candidates)
    {
        auto& pending = Entries.at(candidate->ProcessId);
        const bool entered = candidate->Visit.Entered;
        if (candidate->Qualification.BoundaryComplete)
        {
            stats.ArrivalPairs += entered ? 1 : 0;
            stats.RetryCompleted += candidate->Visit.RetryEligible ? 1 : 0;
            stats.NewPriorityCompleted += candidate->Visit.NewPriority ? 1 : 0;
        }
        if (entered && candidate->Qualification.Attempted)
        {
            ++stats.ArrivalAttempts;
        }
        if (batchSourceChanged || !clockValid)
        {
            pending.Success = {};
            pending.WaitingForFirst = false;
            pending.RetryPeriod = pending.Cooldown = 0;
            continue;
        }
        MeasureVisit(*candidate, comparison, pending, stats);
        if (entered && candidate->Visit.State == HiddenProcessVisitState::First)
        {
            ++stats.ArrivalSuccesses;
        }
    }
    for (const auto& entry : Entries)
    {
        stats.MaxPendingWaitMs = (std::max)(stats.MaxPendingWaitMs, Elapsed(entry.second.SinceMs, stats.FinishedMs));
        if (!batchSourceChanged)
        {
            stats.MaxPendingBoundaryWaitMs = (std::max)(stats.MaxPendingBoundaryWaitMs,
                Elapsed(entry.second.BoundarySinceMs, stats.FinishedMs));
        }
    }
    if (batchSourceChanged || !clockValid)
    {
        ResetService();
    }
    else
    {
        AdvanceService(stats);
    }
    if (batchSourceChanged || !clockValid)
    {
        change = {};
    }
    change.InventoryComplete = result.InventoryComplete;
    change.Status = batchSourceChanged ? L"source_changed" :
        !clockValid ? L"clock_conflict" :
        !priorEpoch ? L"no_baseline" :
        priorEpoch != stats.SourceEpoch ? L"source_changed" :
        !PreviousClockValid ? L"prior_clock_conflict" :
        !PreviousInventoryComplete || !result.InventoryComplete ? L"incomplete_inventory" : L"compared";
    stats.Turnover = change;
    // A comparison that alone consumed the entire budget is an outage.
    // Treating an outage as a one-slot forecast can starve the same PID
    // on every periodic recovery.
    if (clockValid && !batchSourceChanged && comparisonMs > budgetMs / 2 &&
        comparisonMs < budgetMs && !source.Cancelled() && !source.BudgetExhausted())
    {
        // The ordinary rotation needs two slow samples. A reserved cohort
        // can use the latest measurement. A cheap call clears both.
        Slow = {budgetMs, comparisonMs, (std::min)(Slow.LatestMs, comparisonMs)};
    }
    else { Slow = {}; }
    ArrivalBudgetMs = clockValid && !batchSourceChanged && result.InventoryComplete &&
        comparison.Kernel.Complete && comparison.SpiComplete && comparison.ToolhelpComplete &&
        stats.CompletedBoundaries >= MinContinuing && !source.Cancelled() && !source.BudgetExhausted() ? budgetMs : 0;
    if (batchSourceChanged) { Gaps.Break(L"source_changed"); }
    if (!clockValid) { Gaps.Break(L"clock_conflict"); }
    if (!result.InventoryComplete) { Gaps.Increment(Gaps.Incomplete); }
    Gaps.Increment(Gaps.Returned);
    PreviousReturned = true;
    PreviousClockValid = clockValid;
    PreviousInventoryComplete = result.InventoryComplete;
    if (!batchSourceChanged)
    {
        SourceEpoch = stats.SourceEpoch;
    }
}
