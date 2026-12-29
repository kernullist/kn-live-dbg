#include "HiddenProcessReport.h"
#include "HiddenProcessReads.h"
#include "ObservationSourceJson.h"
#include "McpJson.h"

#include <locale>
#include <sstream>
#include <string_view>
#include <utility>

void AddHiddenProcessDecision(HiddenProcessScanResult& result, HiddenProcessRecord record)
{
    record.Decision = QualifyHiddenProcess(record.ProcessId, record.Discovery(), record.Qualification);
    const auto disposition = record.Decision.Disposition;
    if (disposition == HiddenProcessDisposition::None)
    {
        return;
    }
    record.Suspicious = disposition == HiddenProcessDisposition::CrossViewDiscrepancy;
    record.Unverified = disposition == HiddenProcessDisposition::Unverified;
    record.Auxiliary = disposition == HiddenProcessDisposition::Auxiliary;
    record.Terminating = disposition == HiddenProcessDisposition::Terminating;
    record.Notes = record.Decision.Notes;
    const auto& after = record.Qualification.After;
    record.HasActiveThreads = record.Decision.StableLifetime && after.HasActiveThreads;
    record.HasExitTime = record.Decision.StableLifetime && after.HasExitTime;
    record.ActiveThreads = record.HasActiveThreads ? after.ActiveThreads : 0;
    record.ExitTime = record.HasExitTime ? after.ExitTime : 0;
    result.SuspiciousCount += record.Suspicious ? 1 : 0;
    result.UnverifiedCount += record.Unverified ? 1 : 0;
    result.IgnoredAuxiliaryCount += record.Auxiliary ? 1 : 0;
    result.IgnoredTerminatingCount += record.Terminating ? 1 : 0;
    result.ReconciledCount += disposition == HiddenProcessDisposition::Reconciled ? 1 : 0;
    result.IgnoredCount += !record.Suspicious && !record.Unverified ? 1 : 0;
    if (record.Unverified)
    {
        result.CoverageComplete = false;
    }
    result.Records.push_back(std::move(record));
}

namespace
{
    const wchar_t* VisitName(HiddenProcessVisitState state)
    {
        switch (state)
        {
        case HiddenProcessVisitState::WithoutSuccess: return L"without_success";
        case HiddenProcessVisitState::Open: return L"open_history";
        case HiddenProcessVisitState::First: return L"first_success";
        case HiddenProcessVisitState::Revisit: return L"revisit";
        default: return L"not_measured";
        }
    }

    std::wstring Measured(bool available, uint64_t value)
    {
        return available ? std::to_wstring(value) : L"null";
    }

    std::wstring Interval(bool available, uint64_t begin, uint64_t end)
    {
        return available && begin <= end ? std::to_wstring(end - begin) : L"null";
    }

    void WriteVisit(std::wostream& json, const HiddenProcessRecord& record, uint64_t finish)
    {
        const auto& v = record.Visit;
        const auto& q = record.Qualification;
        const bool measured = v.State != HiddenProcessVisitState::NotMeasured;
        const bool repeated = v.State == HiddenProcessVisitState::Revisit;
        const bool open = v.State == HiddenProcessVisitState::Open;
        json << L"{\"state\":\"" << VisitName(v.State) << L"\""
            << L",\"before_started_ms\":" << Measured(measured && q.Attempted, v.BeforeStartedMs)
            << L",\"after_finished_ms\":" << Measured(measured && q.AfterAttempted, v.AfterFinishedMs)
            << L",\"prior_invalidated\":" << (v.PriorInvalidated ? L"true" : L"false")
            << L",\"retry_eligible\":" << (v.RetryEligible ? L"true" : L"false")
            << L",\"new_priority\":" << (v.NewPriority ? L"true" : L"false")
            << L",\"first_wait_ms\":" << Measured(v.State == HiddenProcessVisitState::First ||
                v.State == HiddenProcessVisitState::WithoutSuccess, v.FirstWaitMs)
            << L",\"previous_success_ms\":" << Measured(open || repeated, v.PreviousSuccessMs)
            << L",\"missed_batches\":" << Measured(open || repeated, v.MissedBatches)
            << L",\"revisit_ms\":" << Interval(repeated, v.PreviousSuccessMs, v.AfterFinishedMs)
            << L",\"between_windows_ms\":" << Interval(repeated, v.PreviousSuccessMs, v.BeforeStartedMs)
            << L",\"open_age_ms\":" << Interval(open, v.PreviousSuccessMs, finish) << L"}";
    }

    void WriteLifetime(std::wostream& json, const HiddenProcessLifetime& value)
    {
        json << L"{\"pid\":" << value.Pid
            << L",\"eprocess\":\"0x" << std::hex << value.Eprocess << std::dec
            << L"\",\"create_time\":\"0x" << std::hex << value.CreateTime << std::dec
            << L"\",\"identity_valid\":" << (value.IdentityValid ? L"true" : L"false")
            << L",\"active_threads\":";
        if (value.IdentityValid && value.HasActiveThreads)
        {
            json << value.ActiveThreads;
        }
        else
        {
            json << L"null";
        }
        json << L",\"exit_time\":";
        if (value.IdentityValid && value.HasExitTime)
        {
            json << L"\"0x" << std::hex << value.ExitTime << std::dec << L"\"";
        }
        else
        {
            json << L"null";
        }
        json << L",\"auxiliary\":";
        if (value.IdentityValid && value.HasAuxiliary)
        {
            json << (value.Auxiliary ? L"true" : L"false");
        }
        else
        {
            json << L"null";
        }
        json << L",\"state_transition\":";
        if (value.IdentityValid && value.HasStateFlags)
        {
            json << (value.StateTransition ? L"true" : L"false");
        }
        else
        {
            json << L"null";
        }
        json << L"}";
    }
}

std::wstring BuildHiddenProcessHintJson(const HiddenProcessHintSummary& s)
{
    std::wostringstream json;
    json.exceptions(std::ios::failbit | std::ios::badbit);
    json << L"{\"scope\":\"ingested_create_hints\",\"phase\":\"" << s.Phase
        << L"\",\"at_ms\":" << s.AtMs << L",\"clock_valid\":" << (s.ClockValid ? L"true" : L"false")
        << L",\"received\":" << s.Received << L",\"drain_received\":" << s.DrainReceived
        << L",\"skipped_device\":" << s.SkippedDevice << L",\"skipped_inventory\":" << s.SkippedInventory
        << L",\"scans_failed\":" << s.Failed << L",\"scans_returned\":" << s.Returned
        << L",\"incomplete_returned\":" << s.Incomplete
        << L",\"max_first_to_lookup_ms\":" << Measured(s.ClockValid && (s.Resolved.Count || s.Unresolved.Count),
            s.MaxFirstToLookupMs);
    const auto group = [&](const wchar_t* key, const HiddenProcessHintGroup& value)
    {
        json << L",\"" << key << L"\":{\"count\":" << value.Count << L",\"with_exit_hint\":" << value.WithExit
            << L",\"max_ms\":" << Measured(s.ClockValid && value.Count, value.MaxMs) << L"}";
    };
    group(L"resolved", s.Resolved);
    group(L"unresolved", s.Unresolved);
    group(L"replaced", s.Replaced);
    group(L"evicted", s.Evicted);
    group(L"expired", s.Expired);
    group(L"pending", s.Pending);
    json << L"}";
    return json.str();
}

static const wchar_t* CandidateGapStatus(const HiddenProcessSessionEnd& tail)
{
    const auto& g = tail.Gaps;
    return g.Error ? g.Error : !tail.Batch ? L"not_run" :
        g.HasMisses() || g.Incomplete ? L"partial" : L"measured";
}

std::wstring BuildHiddenProcessRevisitsJson(const HiddenProcessSessionEnd& tail)
{
    const auto& g = tail.Gaps;
    const bool timed = tail.Timed && !g.Error;
    std::wostringstream json;
    json.exceptions(std::ios::failbit | std::ios::badbit);
    json.imbue(std::locale::classic());
    json << L"{\"schema\":\"kn.candidate_revisits.v1\",\"status\":\"" << CandidateGapStatus(tail) << L"\""
        << L",\"batch\":" << tail.Batch << L",\"cutoff_ms\":" << tail.CutoffMs
        << L",\"source_epoch\":" << Measured(timed, tail.Epoch)
        << L",\"started_ms\":" << Measured(timed, g.StartMs);
    const auto group = [&](const HiddenProcessRevisits& counts)
    {
        json << L"{\"revisited\":" << counts.Revisited << L",\"repeat_successes\":" << counts.RepeatSuccesses << L"}";
    };
    const auto cohort = [&](const wchar_t* name, const HiddenProcessGapCohort& c)
    {
        json << L",\"" << name << L"\":";
        if (!timed)
        {
            json << L"null";
            return;
        }
        json << L"{\"left\":";
        group(c.LeftRepeats);
        json << L",\"invalidated\":";
        group(c.InvalidatedRepeats);
        json << L",\"tail\":";
        group(c.TailRepeats);
        json << L"}";
    };
    cohort(L"initial", g.Initial);
    cohort(L"later", g.Later);
    json << L"}";
    return json.str();
}

std::wstring BuildHiddenProcessGapsJson(const HiddenProcessSessionEnd& tail)
{
    const auto& g = tail.Gaps;
    const bool timed = tail.Timed && !g.Error;
    const auto* status = CandidateGapStatus(tail);
    std::wostringstream json;
    json.exceptions(std::ios::failbit | std::ios::badbit);
    json << L"{\"scope\":\"candidate_residence\",\"status\":\"" << status << L"\""
        << L",\"batch\":" << tail.Batch << L",\"cutoff_ms\":" << tail.CutoffMs
        << L",\"source_epoch\":" << Measured(timed, tail.Epoch)
        << L",\"started_ms\":" << Measured(timed, g.StartMs)
        << L",\"candidate_ms\":" << Measured(timed, g.RosterMs)
        << L",\"returned\":" << g.Returned << L",\"incomplete\":" << g.Incomplete
        << L",\"no_device\":" << g.NoDevice << L",\"no_inventory\":" << g.NoInventory
        << L",\"failed\":" << g.Failed;
    const auto interval = [&](const wchar_t* name, const HiddenProcessGapGroup& group)
    {
        json << L",\"" << name << L"\":{\"count\":" << group.Count << L",\"total_ms\":" << group.TotalMs
            << L",\"max_ms\":" << Measured(group.Count != 0, group.MaxMs) << L"}";
    };
    const auto cohort = [&](const wchar_t* name, const HiddenProcessGapCohort& c)
    {
        json << L",\"" << name << L"\":";
        if (!timed) { json << L"null"; return; }
        json << L"{\"entered\":" << c.Entered << L",\"unattempted\":" << c.Unattempted;
        interval(L"first", c.First);
        interval(L"revisit", c.Revisit);
        interval(L"left_waiting", c.LeftWaiting);
        interval(L"left_observed", c.LeftObserved);
        interval(L"invalidated", c.Invalidated);
        interval(L"tail_waiting", c.TailWaiting);
        interval(L"tail_observed", c.TailObserved);
        json << L"}";
    };
    cohort(L"initial", g.Initial);
    cohort(L"later", g.Later);
    json << L"}";
    return json.str();
}

std::wstring BuildHiddenProcessSessionEndJson(const HiddenProcessSessionEnd& tail)
{
    std::wostringstream json;
    json.exceptions(std::ios::failbit | std::ios::badbit);
    const auto writeBins = [&](const auto& bins)
    {
        json << L"[";
        for (size_t i = 0; i < bins.size(); ++i)
        {
            json << (i ? L"," : L"") << bins[i];
        }
        json << L"]";
    };
    const auto writeGroup = [&](const HiddenProcessTailGroup& group)
    {
        if (!tail.Timed)
        {
            json << L"null";
            return;
        }
        json << L"{\"count\":" << group.Count << L",\"max_ms\":" << Measured(group.Count != 0, group.MaxMs)
            << L",\"bins\":";
        writeBins(group.Buckets);
        json << L"}";
    };
    json << L"{\"scope\":\"last_candidate_queue\",\"status\":\"" << tail.Status << L"\""
        << L",\"batch\":" << tail.Batch << L",\"source_epoch\":" << Measured(tail.Epoch != 0, tail.Epoch)
        << L",\"finished_ms\":" << Measured(tail.Returned, tail.FinishedMs)
        << L",\"cutoff_ms\":" << tail.CutoffMs
        << L",\"inventory_complete\":" << (!tail.Returned ? L"null" :
            tail.InventoryComplete ? L"true" : L"false")
        << L",\"candidates\":" << Measured(tail.Returned, tail.Candidates)
        << L",\"unattempted\":" << Measured(tail.Timed, tail.Unattempted)
        << L",\"bin_upper_ms\":";
    writeBins(HiddenProcessTailGroup::UpperMs);
    json << L",\"waiting_for_first\":";
    writeGroup(tail.Waiting);
    json << L",\"open_histories\":";
    writeGroup(tail.Open);
    json << L",\"last_successful\":";
    writeGroup(tail.Successful);
    json << L"}";
    return json.str();
}

std::wstring BuildHiddenProcessTurnoverJson(const HiddenProcessScheduling& s)
{
    const auto& t = s.Turnover;
    const uint32_t retained = t.Previous - t.Left();
    std::wostringstream json;
    json << L"{\"scope\":\"adjacent_candidate_pids\",\"status\":\"" << t.Status
        << L"\",\"source_epoch\":" << s.SourceEpoch << L",\"batch\":" << s.Batch
        << L",\"started_ms\":" << s.StartedMs
        << L",\"inventory_complete\":" << (t.InventoryComplete ? L"true" : L"false")
        << L",\"previous_inventory_complete\":" << (!t.Compared ? L"null" :
            t.PreviousInventoryComplete ? L"true" : L"false")
        << L",\"previous_finished_ms\":" << Measured(t.Compared, t.PreviousFinishMs)
        << L",\"previous\":" << Measured(t.Compared, t.Previous)
        << L",\"current\":" << s.Candidates
        << L",\"retained\":" << Measured(t.Compared, retained)
        << L",\"added\":" << Measured(t.Compared, s.Candidates - retained)
        << L",\"left\":" << Measured(t.Compared, t.Left())
        << L",\"left_waiting_for_first\":" << Measured(t.Compared, t.LeftWaiting)
        << L",\"left_unattempted\":" << Measured(t.Compared, t.LeftUnattempted)
        << L",\"left_open\":" << Measured(t.Compared, t.LeftOpen)
        << L",\"left_successful\":" << Measured(t.Compared, t.LeftSuccessful)
        << L",\"max_first_to_scan_ms\":" << Measured(t.LeftWaiting != 0, t.MaxFirstToScanMs)
        << L",\"max_open_to_scan_ms\":" << Measured(t.LeftOpen != 0, t.MaxOpenToScanMs) << L"}";
    return json.str();
}

std::wstring BuildHiddenProcessArrivalJson(const HiddenProcessScheduling& s)
{
    std::wostringstream json;
    json << L"{\"scope\":\"candidate_arrivals\",\"batch\":" << s.Batch << L",\"source_epoch\":" << s.SourceEpoch
        << L",\"entered\":" << Measured(s.ArrivalBaseline, s.ArrivalCount)
        << L",\"reserved\":" << s.ReservedArrivals << L",\"attempted\":" << s.ArrivalAttempts
        << L",\"paired\":" << s.ArrivalPairs << L",\"succeeded\":" << s.ArrivalSuccesses
        << L",\"single_cost\":" << (s.SingleCostReserve ? L"true" : L"false") << L"}";
    return json.str();
}

std::wstring BuildHiddenProcessBatchJson(const HiddenProcessScheduling& s)
{
    std::wostringstream json;
    json.exceptions(std::ios::badbit | std::ios::failbit);
    json.imbue(std::locale::classic());
    json << L"{\"schema\":\"kn.candidate_batch.v1\",\"batch\":" << s.Batch
        << L",\"status\":\"" << s.RevisitStatus << L"\"";
    // The session cannot bridge a clock or source change. Do not turn
    // the cleared counters of such a batch into measured zeroes.
    if (std::wstring_view(s.RevisitStatus) == L"measured")
    {
        const auto& change = s.Turnover;
        json << L",\"source_epoch\":" << s.SourceEpoch
            << L",\"started_ms\":" << s.StartedMs << L",\"finished_ms\":" << s.FinishedMs
            << L",\"inventory_complete\":" << std::boolalpha << change.InventoryComplete
            << L",\"candidates\":" << s.Candidates << L",\"batch_limit\":" << s.BatchLimit
            << L",\"attempted\":" << s.Attempted << L",\"deferred\":" << s.Deferred
            << L",\"completed_boundaries\":" << s.CompletedBoundaries
            << L",\"timed_successes\":" << s.TimedSuccesses << L",\"success_revisits\":" << s.SuccessRevisits
            << L",\"waiting_for_first\":" << s.WaitingForFirst << L",\"open_histories\":" << s.OpenHistories
            << L",\"left_waiting\":" << Measured(change.Compared, change.LeftWaiting)
            << L",\"left_unattempted\":" << Measured(change.Compared, change.LeftUnattempted)
            << L",\"left_observed\":" << Measured(change.Compared, change.LeftOpen + change.LeftSuccessful);
    }
    json << L"}";
    return json.str();
}

namespace
{
    std::wstring_view BoundaryOutcome(const HiddenProcessRecord& record)
    {
        const auto& decision = record.Decision;
        const auto& before = record.Qualification.Before;
        const auto& after = record.Qualification.After;
        switch (decision.Disposition)
        {
        case HiddenProcessDisposition::Terminating:
        {
            const bool exited = before.ExitTime || after.ExitTime;
            const bool empty = !before.ActiveThreads || !after.ActiveThreads;
            if (exited && empty)
            {
                return L"exit_and_zero_threads";
            }
            return exited ? L"exit_time" : empty ? L"zero_threads" : L"unclassified";
        }
        case HiddenProcessDisposition::Reconciled:
            // The membership decision precedes the active-state check.
            if (!before.HasStateFlags || !after.HasStateFlags)
            {
                return L"reconciled_flags_unavailable";
            }
            return before.StateTransition || after.StateTransition ? L"reconciled_transition" : L"reconciled";
        case HiddenProcessDisposition::Auxiliary:
            return L"auxiliary";
        case HiddenProcessDisposition::CrossViewDiscrepancy:
            return L"discrepancy";
        case HiddenProcessDisposition::Unverified:
            return decision.Reason ? decision.Reason : L"unclassified";
        default:
            return L"unclassified";
        }
    }
}

std::wstring BuildHiddenProcessOutcomesJson(const HiddenProcessScanResult& result)
{
    const auto& s = result.Scheduling;
    std::wostringstream json;
    json.exceptions(std::ios::badbit | std::ios::failbit);
    json.imbue(std::locale::classic());
    json << L"{\"schema\":\"kn.candidate_outcomes.v1\",\"batch\":" << s.Batch
        << L",\"status\":\"" << s.RevisitStatus << L"\"";
    if (std::wstring_view(s.RevisitStatus) == L"measured")
    {
        // Look up only completed decisions. Never print a free-form
        // reason or use per-record KMON output as the denominator.
        static constexpr std::wstring_view names[] =
        {
            L"reconciled", L"auxiliary", L"discrepancy", L"exit_time", L"zero_threads", L"exit_and_zero_threads",
            L"reconciled_flags_unavailable", L"reconciled_transition", L"incomplete_comparison",
            L"identity_unavailable", L"identity_changed", L"lifecycle_unavailable",
            L"lifecycle_transition", L"auxiliary_unavailable", L"unclassified"
        };
        std::array<uint32_t, std::size(names)> counts{};
        for (const auto& record : result.Records)
        {
            if (!record.Qualification.BoundaryComplete)
            {
                continue;
            }
            const auto reason = BoundaryOutcome(record);
            size_t index = 0;
            while (index + 1 < counts.size() && reason != names[index])
            {
                ++index;
            }
            ++counts[index];
        }
        json << L",\"source_epoch\":" << s.SourceEpoch << L",\"completed\":{";
        for (size_t i = 0; i < counts.size(); ++i)
        {
            json << (i ? L"," : L"") << L"\"" << names[i] << L"\":" << counts[i];
        }
        json << L"}";
    }
    json << L"}";
    return json.str();
}

std::wstring BuildProcessBudgetJson(const HiddenProcessReadLog& log)
{
    const auto& b = log.Budget;
    static constexpr const wchar_t* names[] = {L"scalar", L"lookup", L"supplement", L"system", L"toolhelp", L"handles"};
    static_assert(std::size(names) == static_cast<size_t>(ProcessScanWork::Count));
    const auto duration = [&](uint64_t start, uint64_t end)
    {
        return Measured(b.ClockValid, b.ClockValid ? end - start : 0);
    };
    std::wostringstream json;
    json.exceptions(std::ios::badbit | std::ios::failbit);
    json << L"{\"schema\":\"kn.process_scan_budget.v1\",\"operation_id\":" << mcpjson::Quote(log.Operation)
        << L",\"clock\":\"windows_tick_count_ms\",\"scheduled\":" << (b.Scheduled ? L"true" : L"false")
        << L",\"clock_valid\":" << (b.ClockValid ? L"true" : L"false")
        << L",\"finished\":" << (b.Finished ? L"true" : L"false")
        << L",\"stopped\":" << mcpjson::Quote(b.Reason ? b.Reason : L"")
        << L",\"due_ms\":\"" << b.Due << L"\",\"dispatched_ms\":\"" << b.Dispatched
        << L"\",\"started_ms\":\"" << b.Started << L"\",\"ended_ms\":\"" << b.Last << L"\""
        << L",\"queue_ms\":" << duration(b.Due, b.Dispatched)
        << L",\"preparation_ms\":" << duration(b.Dispatched, b.Started)
        << L",\"execution_ms\":" << duration(b.Started, b.Last)
        << L",\"age_ms\":" << duration(b.Due, b.Last)
        << L",\"parse_ms\":" << Measured(b.ClockValid, b.ParseMs)
        << L",\"max_age_ms\":" << b.MaxAgeMs << L",\"max_parse_ms\":" << b.MaxParseMs
        << L",\"max_calls\":" << b.MaxCalls << L",\"max_bytes\":" << b.MaxBytes
        << L",\"total_calls\":" << b.Total.Calls << L",\"charged_bytes\":" << b.Total.Bytes
        << L",\"cleanup_calls\":" << b.CleanupCalls << L",\"groups\":[";
    for (size_t i = 0; i < b.ByWork.size(); ++i)
    {
        if (i) { json << L","; }
        json << L"{\"kind\":\"" << names[i] << L"\",\"calls\":" << b.ByWork[i].Calls
            << L",\"bytes\":" << b.ByWork[i].Bytes << L"}";
    }
    json << L"]}";
    return json.str();
}

namespace
{
    const wchar_t* CidName(ProcessCidSetup value)
    {
        static constexpr const wchar_t* names[] =
        {
            L"directory_layout",
            L"table_layout",
            L"process_layout",
            L"type_layout",
            L"entry_geometry",
            L"type_metadata",
            L"ready"
        };
        static_assert(std::size(names) == 1 + static_cast<size_t>(ProcessCidSetup::Ready));
        const size_t index = static_cast<size_t>(value);
        return index < std::size(names) ? names[index] : L"unknown";
    }

    const wchar_t* CidName(ProcessCidOutcome value)
    {
        static constexpr const wchar_t* names[] =
        {
            L"anchor_unavailable",
            L"snapshot_unavailable",
            L"snapshot_check_unavailable",
            L"snapshot_changed",
            L"no_slots",
            L"slot_overflow",
            L"pointer_decode",
            L"object_type",
            L"process_identity",
            L"thread_identity",
            L"entry_check_unavailable",
            L"entry_changed",
            L"final_check_unavailable",
            L"final_changed",
            L"membership_incomplete",
            L"complete"
        };
        static_assert(std::size(names) == 1 + static_cast<size_t>(ProcessCidOutcome::Complete));
        const size_t index = static_cast<size_t>(value);
        return index < std::size(names) ? names[index] : L"unknown";
    }

    void WriteCidReads(std::wostringstream& json, const ProcessCidReads& reads)
    {
        json << L"{\"requests\":" << reads.Requests << L",\"requested_bytes\":" << reads.RequestedBytes
            << L",\"failed\":" << reads.Failed << L"}";
    }

    void WriteCidAttempts(std::wostringstream& json, const ProcessCidObservation& observation)
    {
        auto totals = observation.SetupReads;
        json << L"{\"schema\":\"kn.process_cid_attempts.v1\",\"scope\":\"collector_reader\""
            << L",\"setup\":" << mcpjson::Quote(CidName(observation.Setup))
            << L",\"setup_reads\":";
        WriteCidReads(json, totals);
        json << L",\"maximum_attempts\":" << observation.Limit << L",\"attempts\":[";
        for (size_t i = 0; i < observation.Count; ++i)
        {
            if (i)
            {
                json << L",";
            }
            const auto& attempt = observation.Attempts.at(i);
            totals.Requests += attempt.Reads.Requests;
            totals.RequestedBytes += attempt.Reads.RequestedBytes;
            totals.Failed += attempt.Reads.Failed;
            json << L"{\"sequence\":" << i + 1 << L",\"outcome\":" << mcpjson::Quote(CidName(attempt.Outcome))
                << L",\"reads\":";
            WriteCidReads(json, attempt.Reads);
            json << L",\"classification\":";
            if (attempt.Counts)
            {
                const auto& counts = *attempt.Counts;
                json << L"{\"nonempty_visited\":" << counts.NonemptyVisited
                    << L",\"processes\":" << counts.Processes << L",\"threads\":" << counts.Threads
                    << L",\"unclassified\":" << counts.Unclassified
                    << L",\"system_seen\":" << (counts.SystemSeen ? L"true" : L"false") << L"}";
            }
            else
            {
                json << L"null";
            }
            json << L"}";
        }
        json << L"],\"total_reads\":";
        WriteCidReads(json, totals);
        json << L"}";
    }
}

std::wstring BuildHiddenProcessInventoryJson(const HiddenProcessReadLog& log, bool details)
{
    static constexpr const wchar_t* sources[] = {L"system_process_information", L"toolhelp", L"handle_owners", L"cid"};
    static constexpr const wchar_t* steps[] = {L"module", L"procedure", L"query", L"snapshot", L"first", L"next", L"close"};
    const auto flag = [](std::optional<bool> value)
    {
        return value ? (*value ? L"true" : L"false") : L"null";
    };
    std::wostringstream json;
    json.exceptions(std::ios::badbit | std::ios::failbit);
    const auto call = [&](const ProcessInventoryCall& c)
    {
        const bool query = c.Step == ProcessInventoryStep::Query;
        json << L"{\"step\":\"" << steps[static_cast<size_t>(c.Step)] << L"\""
            << L",\"start_ms\":\"" << c.Start << L"\",\"end_ms\":\"" << c.End << L"\""
            << L",\"succeeded\":" << flag(c.Succeeded)
            << L",\"status_domain\":\"" << (query ? L"ntstatus" : L"win32") << L"\""
            << L",\"status\":" << Measured(c.Status.has_value(), c.Status.value_or(0))
            << L",\"capacity_bytes\":" << Measured(query, c.Capacity)
            << L",\"reported_bytes\":" << Measured(query, c.Reported) << L"}";
    };
    json << L"{\"schema\":\"kn.process_inventory_reads.v1\",\"operation_id\":" << mcpjson::Quote(log.Operation)
        << L",\"clock\":\"collector_steady_clock_ms\",\"consistency\":\"live_non_atomic\",\"collectors\":[";
    size_t ordinal = 0;
    for (const auto& row : log.Inventories)
    {
        if (ordinal) { json << L","; }
        const auto count = row.Calls.size();
        const bool closed = count && row.Calls.back().Step == ProcessInventoryStep::Close;
        const size_t dataCalls = count - (closed ? 1 : 0);
        json << L"{\"id\":" << ++ordinal << L",\"source\":\"" << sources[static_cast<size_t>(row.Kind)]
            << L"\",\"phase\":\"" << (row.Phase == ProcessReadPhase::Comparison ? L"comparison" : L"discovery")
            << L"\",\"scope\":\"" << (row.HandleQuery ? L"handle_snapshot" : row.Kind == ProcessInventoryKind::Cid ||
                row.Kind == ProcessInventoryKind::HandleOwners ? L"collector_only" : L"api_calls")
            << L"\",\"start_ms\":\"" << row.Start << L"\",\"end_ms\":\"" << row.End << L"\""
            << L",\"collector_succeeded\":" << flag(row.CollectorSucceeded)
            << L",\"collector_complete\":" << flag(row.CollectorComplete)
            << L",\"complete\":" << flag(row.Complete()) << L",\"observed\":" << row.Observed
            << L",\"published\":" << row.Published << L",\"reason\":" << mcpjson::Quote(row.Reason)
            << L",\"stopped\":" << mcpjson::Quote(row.Stopped)
            << L",\"call_count\":" << count << L",\"last_call\":";
        if (dataCalls) { call(row.Calls[dataCalls - 1]); }
        else { json << L"null"; }
        json << L",\"close\":";
        if (closed) { call(row.Calls.back()); }
        else { json << L"null"; }
        if (row.HandleQuery)
        {
            json << L",\"snapshot_parsed\":" << flag(row.SnapshotParsed)
                << L",\"snapshot_entries\":" << Measured(row.SnapshotParsed.value_or(false), row.SnapshotEntries)
                << L",\"snapshot_reason\":" << mcpjson::Quote(row.SnapshotReason);
            if (row.OwnerProjection)
            {
                const auto& owners = *row.OwnerProjection;
                json << L",\"owner_projection\":{\"source\":\"snapshot_pid\",\"examined\":" << owners.Examined
                    << L",\"trailing_bytes\":" << Measured(owners.TrailingBytes.has_value(), owners.TrailingBytes.value_or(0))
                    << L",\"out_of_range\":" << owners.OutOfRange
                    << L",\"duplicates\":" << Measured(owners.Finished, owners.Duplicates)
                    << L",\"finished\":" << flag(owners.Finished) << L"}";
            }
        }
        if (row.Cid)
        {
            json << L",\"cid_attempts\":";
            WriteCidAttempts(json, *row.Cid);
        }
        json << L",\"calls\":";
        // SPI and handle retries can precede a successful query. They fit
        // in the summary. Long Toolhelp walks keep the final call and close.
        if (!details && !row.HandleQuery && row.Kind != ProcessInventoryKind::SystemInformation) { json << L"null"; }
        else
        {
            json << L"[";
            for (size_t i = 0; i < count; ++i)
            {
                if (i) { json << L","; }
                call(row.Calls[i]);
            }
            json << L"]";
        }
        json << L"}";
    }
    json << L"]}";
    return json.str();
}

static std::wstring BuildReadSeries(const HiddenProcessReadLog& log, const ProcessReadSeries& series,
    bool ranges, bool supplement)
{
    std::wostringstream json;
    json.exceptions(std::ios::badbit | std::ios::failbit);
    const auto flag = [](bool value) { return value ? L"true" : L"false"; };
    const auto& space = log.Source.AddressSpace;
    uint64_t accepted = 0, lookups = 0, invoked = 0;
    for (const auto& entry : series.Outcomes)
    {
        if (entry.first.Accepted) { accepted += entry.second.Count; }
        if (entry.first.Lookup) { lookups += entry.second.Count; }
        if (entry.first.Invoked) { invoked += entry.second.Count; }
    }
    if (supplement)
    {
        const auto& budget = log.Supplement;
        json << L"{\"schema\":\"kn.process_supplement_reads.v1\",\"scope\":\"handle_owners_and_cid\""
            << L",\"call_limit\":" << budget.CallLimit << L",\"byte_limit\":" << budget.ByteLimit
            << L",\"charged_calls\":" << budget.ChargedCalls << L",\"charged_bytes\":" << budget.ChargedBytes
            << L",\"stopped\":" << mcpjson::Quote(budget.Stopped ? budget.Stopped : L"");
    }
    else
    {
        json << L"{\"schema\":\"kn.process_reads.v1\",\"scope\":\"scalar_fields_and_pid_lookups\"";
    }
    json << L",\"operation_id\":" << mcpjson::Quote(log.Operation)
        << L",\"source_id\":" << mcpjson::Quote(log.Source.SourceId)
        << L",\"allow_residency_changes\":" << flag(log.AllowResidency)
        << L",\"consistency\":" << mcpjson::Quote(log.Source.Consistency)
        << L",\"connection_epoch\":\"" << log.Epoch << L"\",\"clock\":\"collector_steady_clock_ms\""
        << L",\"address_space\":{\"domain\":\"virtual\",\"virtual_bits\":" << unsigned(space.VirtualAddressBits)
        << L",\"pointer_bytes\":" << unsigned(space.PointerBytes)
        << L",\"physical_bits\":" << unsigned(space.PhysicalAddressBits)
        << L",\"legacy_assumed\":" << flag(space.LegacyAssumed)
        << L",\"user_maximum\":\"" << space.UserMaximum << L"\",\"kernel_minimum\":\"" << space.KernelMinimum
        << L"\"},\"payload_exported\":false,\"recorded\":" << series.Rows.size()
        << L",\"refused\":" << series.Refused << L",\"invoked\":" << invoked << L",\"accepted\":" << accepted
        << L",\"lookups\":" << lookups << L",\"outcomes\":[";
    uint64_t described = 0;
    size_t groups = 0;
    for (const auto& [out, group] : series.Outcomes)
    {
        // A repeated status is cheap even on a large list. Bound the
        // summary independently of the number of distinct status codes.
        if (!ranges && groups == 24) { break; }
        if (groups++) { json << L","; }
        described += group.Count;
        const wchar_t* kind = out.Lookup ? L"pid_lookup" : L"scalar";
        if (supplement)
        {
            kind = out.Origin == ProcessReadPhase::HandleOwners ? L"handle_owners" :
                out.Origin == ProcessReadPhase::Cid ? L"cid" : L"invalid_collector";
        }
        json << L"{\"id\":" << group.Id << L",\"count\":" << group.Count
            << L",\"kind\":\"" << kind << L"\""
            << L",\"invoked\":" << flag(out.Invoked) << L",\"accepted\":" << flag(out.Accepted)
            << L",\"state\":" << mcpjson::Quote(ObservationReadStateName(out.State))
            << L",\"rejection\":" << mcpjson::Quote(out.Rejection)
            << L",\"status_domain\":" << mcpjson::Quote(out.Domain)
            << L",\"status\":" << Measured(out.Domain != L"unavailable", out.Code)
            << L",\"transferred_bytes\":" << Measured(out.Transferred.has_value(), out.Transferred.value_or(0))
            << L",\"transport_win32\":" << Measured(out.Transport.has_value(), out.Transport.value_or(0))
            << L",\"transport_succeeded\":" << (out.Transport ? flag(out.TransportSucceeded) : L"null")
            << L",\"backend_copy_attempted\":" << (out.CopyAttempted ? flag(*out.CopyAttempted) : L"null")
            << L",\"side_effects_possible\":" << flag(out.SideEffects)
            << L",\"cancellation_observed\":" << flag(out.Cancelled)
            << L",\"operation_deadline_exceeded\":" << flag(out.Late)
            << L",\"identity_revalidated\":" << flag(out.Revalidated)
            << L",\"native_read_kind\":" << Measured(out.Kind != 0, out.Kind)
            << L",\"driver_abi\":" << Measured(out.Abi != 0, out.Abi)
            << L",\"source_epoch\":\"" << out.Epoch << L"\",\"backend_contract\":" << mcpjson::Quote(out.Contract)
            << L",\"validation_reason\":" << mcpjson::Quote(out.Validation);
        if (out.Lookup && out.LookupReturned)
        {
            json << L",\"lookup_returned_bytes\":" << *out.LookupReturned
                << L",\"lookup_reply_size\":" << Measured(out.LookupSize.has_value(), out.LookupSize.value_or(0));
        }
        json << L"}";
    }
    json << L"],\"undescribed\":" << series.Rows.size() - described << L",\"receipts\":";
    if (!ranges) { json << L"null}"; return json.str(); }

    // Only the explicit local JSON file carries ranges. Spans are
    // consecutive from the requested address, in source order.
    json << L"[";
    uint32_t id = 0;
    for (const auto& row : series.Rows)
    {
        static constexpr const wchar_t* phases[] = {L"discovery", L"hint", L"before", L"comparison", L"after", L"handle_owners", L"cid"};
        if (id) { json << L","; }
        json << L"{\"id\":" << ++id << L",\"outcome\":" << row.Outcome
            << L",\"phase\":\"" << phases[static_cast<size_t>(row.Phase)] << L"\",\"pid\":" << Measured(row.Pid != 0, row.Pid)
            << L",\"address\":";
        if (row.Requested) { json << L"\"" << row.Address << L"\""; }
        else { json << L"null"; }
        json << L",\"length\":" << unsigned(row.Requested) << L",\"start_ms\":\"" << row.Started
            << L"\",\"end_ms\":\"" << row.Ended << L"\",\"spans\":[";
        for (size_t i = 0; i < row.Spans.size(); ++i)
        {
            if (i) { json << L","; }
            json << L"{\"length\":" << row.Spans[i].RequestedBytes << L",\"state\":"
                << mcpjson::Quote(ObservationReadStateName(row.Spans[i].State)) << L"}";
        }
        json << L"]}";
    }
    json << L"]}";
    return json.str();
}

std::wstring BuildHiddenProcessReadsJson(const HiddenProcessReadLog& log, bool ranges)
{
    return BuildReadSeries(log, log, ranges, false);
}

std::wstring BuildProcessSupplementJson(const HiddenProcessReadLog& log, bool ranges)
{
    return BuildReadSeries(log, log.Supplement, ranges, true);
}

std::wstring BuildHiddenProcessDiscoveryJson(const HiddenProcessDiscovery& d)
{
    std::wstringstream json;
    json.exceptions(std::ios::badbit | std::ios::failbit);
    json.imbue(std::locale::classic());
    json << L"{\"schema\":\"kn.process_discovery.v1\",\"measured\":" << std::boolalpha << d.Measured;
    if (d.Measured)
    {
        json << L",\"unit\":\"unique_pid\",\"complete\":{\"kernel\":" << d.KernelComplete
            << L",\"spi\":" << d.SpiComplete << L",\"toolhelp\":" << d.ToolhelpComplete
            << L",\"cid_table\":" << d.CidComplete << L",\"handle_owners\":" << d.HandlesComplete << L"}";
        json << L",\"hint_inputs\":{\"offered\":" << d.Offered << L",\"filtered\":" << d.Filtered
            << L",\"accepted\":" << d.Accepted << L",\"unresolved\":" << d.Unresolved
            << L",\"unvisited\":" << d.Unvisited << L"}";
        json << L",\"observed\":" << d.Observed << L",\"reserved\":" << d.Reserved
            << L",\"candidates\":" << d.Candidates << L",\"cid_table\":" << d.CidPids
            << L",\"resolved_hint\":" << d.HintPids << L",\"cid_and_hint\":" << d.Both;
        json << L",\"bits\":[\"kernel\",\"spi\",\"toolhelp\",\"cid_table\",\"handle_owner\",\"resolved_hint\"]";
        const auto writeCounts = [&](const auto& counts)
        {
            json << L"[";
            for (size_t index = 0; index < counts.size(); ++index)
            {
                if (index)
                {
                    json << L",";
                }
                json << counts[index];
            }
            json << L"]";
        };
        json << L",\"eligible_by_mask\":";
        writeCounts(d.EligibleByMask);
        json << L",\"reserved_by_mask\":";
        writeCounts(d.ReservedByMask);
    }
    json << L"}";
    return json.str();
}

std::wstring BuildHiddenProcessJson(const HiddenProcessScanResult& result, bool readRanges)
{
    std::wstringstream json;
    json.exceptions(std::ios::badbit | std::ios::failbit);
    json << L"{\"schema\":\"kn-live-dbg.hidden-process.v1\"";
    json << L",\"policy\":\"lifetime-cross-view-v2\",\"membership_scope\":\"discovery\"";
    json << L",\"consistency\":\"live_non_atomic\",\"api_dependency\":\"shared_process_list\"";
    json << L",\"claim_scope\":\"sampled_cross_view_discrepancy\",\"actor_attributed\":false";
    if (result.ReadLog)
    {
        json << L",\"read_operation_id\":" << mcpjson::Quote(result.ReadLog->Operation);
        if (!result.SingleRecord)
        {
            json << L",\"process_reads\":" << BuildHiddenProcessReadsJson(*result.ReadLog, readRanges);
            if (result.ReadLog->Budget.Enabled)
            {
                json << L",\"process_budget\":" << BuildProcessBudgetJson(*result.ReadLog);
            }
            if (!result.ReadLog->Supplement.Rows.empty())
            {
                json << L",\"supplement_reads\":" << BuildProcessSupplementJson(*result.ReadLog, readRanges);
            }
            if (!result.ReadLog->Inventories.empty())
            {
                json << L",\"inventory_queries\":" << BuildHiddenProcessInventoryJson(*result.ReadLog, readRanges);
            }
        }
    }
    if (!result.SingleRecord)
    {
        json << L",\"discovery\":" << BuildHiddenProcessDiscoveryJson(result.Discovery);
    }
    json << L",\"source_count_scope\":\"" << (result.SingleRecord ? L"record" : L"batch") << L"\"";
    json << L",\"kernel_list\":" << result.KernelListCount;
    json << L",\"spi\":" << result.SystemProcessInfoCount;
    json << L",\"toolhelp\":" << result.ToolhelpCount;
    json << L",\"handle_owners\":" << result.HandleOwnerCount;
    json << L",\"cid_table\":" << result.Discovery.CidPids;
    json << L",\"resolved_hint\":" << result.Discovery.HintPids;
    json << L",\"suspicious\":" << result.SuspiciousCount;
    json << L",\"unverified\":" << result.UnverifiedCount;
    json << L",\"reconciled\":" << result.ReconciledCount;
    json << L",\"ignored\":" << result.IgnoredCount;
    json << L",\"ignored_auxiliary\":" << result.IgnoredAuxiliaryCount;
    json << L",\"ignored_terminating\":" << result.IgnoredTerminatingCount;
    json << L",\"ignored_race\":" << result.IgnoredRaceCount;
    json << L",\"inventory_complete\":" << (result.InventoryComplete ? L"true" : L"false");
    json << L",\"coverage_complete\":" << (result.CoverageComplete ? L"true" : L"false");
    json << L",\"comparison_started_ms\":" << result.ComparisonStartedMs;
    json << L",\"comparison_finished_ms\":" << result.ComparisonFinishedMs;
    const auto& s = result.Scheduling;
    json << L",\"scheduling\":{\"policy\":\"" << (s.ReservedArrivals ? L"fair-fresh-batch-v4" : L"fair-fresh-batch-v3")
        << L"\",\"source_epoch\":" << s.SourceEpoch
        << L",\"started_ms\":" << s.StartedMs << L",\"finished_ms\":" << s.FinishedMs
        << L",\"candidates\":" << s.Candidates << L",\"batch_limit\":" << s.BatchLimit
        << L",\"pair_budget\":";
    if (s.BaseLimit)
    {
        json << L"{\"budget_ms\":" << s.BudgetMs << L",\"read_estimate_ms\":" << s.ReadEstimateMs
            << L",\"base_limit\":" << s.BaseLimit << L",\"slow_comparison_ms\":"
            << Measured(s.ComparisonReserveMs != 0, s.ComparisonReserveMs) << L"}";
    }
    else { json << L"null"; }
    json << L",\"arrival_reservation\":" << BuildHiddenProcessArrivalJson(s);
    json << L",\"selected\":" << s.Selected << L",\"attempted\":" << s.Attempted
        << L",\"deferred\":" << s.Deferred << L",\"completed_boundaries\":" << s.CompletedBoundaries
        << L",\"before_on_time\":" << s.BeforeOnTime
        << L",\"admission_offset\":" << s.AdmissionOffset
        << L",\"after_offset\":" << s.AfterOffset
        << L",\"recovery_delay\":" << s.RecoveryDelay
        << L",\"completion_spacing\":" << s.CompletionSpacing
        << L",\"recover_boundary\":" << (s.RecoverBoundary ? L"true" : L"false")
        << L",\"after_policy\":\"oldest-boundary-v3\",\"after_attempted\":" << s.AfterAttempted
        << L",\"max_completed_boundary_wait_ms\":" << s.MaxCompletedBoundaryWaitMs
        << L",\"max_pending_boundary_wait_ms\":" << s.MaxPendingBoundaryWaitMs
        << L",\"max_serviced_wait_ms\":" << s.MaxServicedWaitMs
        << L",\"max_pending_wait_ms\":" << s.MaxPendingWaitMs
        << L",\"wait_scope\":\"discovered_pid_scheduling_hint\""
        << L",\"scope\":\"" << (result.SingleRecord ? L"parent_batch" : L"reported_batch") << L"\""
        << L",\"turnover\":" << BuildHiddenProcessTurnoverJson(s)
        << L",\"revisit_policy\":\"sampled-active-v1\",\"revisit_status\":\"" << s.RevisitStatus << L"\""
        << L",\"timed_successes\":" << s.TimedSuccesses
        << L",\"success_revisits\":" << s.SuccessRevisits
        << L",\"open_histories\":" << s.OpenHistories
        << L",\"waiting_for_first\":" << s.WaitingForFirst
        << L",\"max_first_pending_ms\":" << Measured(s.WaitingForFirst != 0, s.MaxFirstPendingMs)
        << L",\"max_first_wait_ms\":" << Measured(s.TimedSuccesses > s.SuccessRevisits, s.MaxFirstWaitMs)
        << L",\"retry_eligible\":" << s.RetryEligible
        << L",\"retry_attempted\":" << s.RetryAttempted
        << L",\"retry_completed\":" << s.RetryCompleted
        << L",\"new_priority_completed\":" << s.NewPriorityCompleted
        << L",\"max_revisit_ms\":" << Measured(s.SuccessRevisits != 0, s.MaxRevisitMs)
        << L",\"max_between_windows_ms\":" << Measured(s.SuccessRevisits != 0, s.MaxBetweenWindowsMs)
        << L",\"max_open_age_ms\":" << Measured(s.OpenHistories != 0, s.MaxOpenAgeMs)
        << L",\"success_revisit_measured\":" << (s.SuccessRevisits ? L"true" : L"false") << L"}";
    json << L",\"warnings\":[";
    bool first = true;
    for (const auto& warning : result.Warnings)
    {
        if (!first)
        {
            json << L",";
        }
        first = false;
        json << L"\"" << mcpjson::Escape(warning) << L"\"";
    }
    json << L"],\"records\":[";
    first = true;
    for (const auto& record : result.Records)
    {
        if (!first)
        {
            json << L",";
        }
        first = false;
        const auto& q = record.Qualification;
        const uint64_t publishedObject = record.Decision.StableLifetime ? q.After.Eprocess : record.Eprocess;
        json << L"{\"pid\":" << record.ProcessId;
        json << L",\"eprocess\":\"0x" << std::hex << publishedObject << std::dec << L"\"";
        json << L",\"eprocess_scope\":\"" << (record.Decision.StableLifetime ? L"qualification" : L"discovery") << L"\"";
        json << L",\"discovery_eprocess\":\"0x" << std::hex << record.Eprocess << std::dec << L"\"";
        json << L",\"discovery_create_time\":";
        if (record.DiscoveryCreateTime)
        {
            json << L"\"0x" << std::hex << record.DiscoveryCreateTime << std::dec << L"\"";
        }
        else
        {
            json << L"null";
        }
        json << L",\"qualification_visit\":";
        WriteVisit(json, record, s.FinishedMs);
        json << L",\"image\":\"" << mcpjson::Escape(record.ImageName) << L"\"";
        json << L",\"image_scope\":\"discovery_pid_hint\"";
        json << L",\"kernel\":" << (record.InKernelList ? L"true" : L"false");
        json << L",\"spi\":" << (record.InSystemProcessInfo ? L"true" : L"false");
        json << L",\"toolhelp\":" << (record.InToolhelp ? L"true" : L"false");
        json << L",\"handle_owner\":" << (record.InHandleOwners ? L"true" : L"false");
        json << L",\"cid_table\":" << (record.InCidTable ? L"true" : L"false");
        json << L",\"resolved_hint\":" << (record.ResolvedHint ? L"true" : L"false");
        json << L",\"auxiliary\":" << (record.Auxiliary ? L"true" : L"false");
        json << L",\"terminating\":" << (record.Terminating ? L"true" : L"false");
        json << L",\"has_active_threads\":" << (record.HasActiveThreads ? L"true" : L"false");
        json << L",\"active_threads\":" << record.ActiveThreads;
        json << L",\"has_exit_time\":" << (record.HasExitTime ? L"true" : L"false");
        json << L",\"exit_time\":\"0x" << std::hex << record.ExitTime << std::dec << L"\"";
        json << L",\"suspicious\":" << (record.Suspicious ? L"true" : L"false");
        json << L",\"unverified\":" << (record.Unverified ? L"true" : L"false");
        json << L",\"state\":\"" << HiddenProcessDispositionName(record.Decision.Disposition) << L"\"";
        json << L",\"reason\":\"" << record.Decision.Reason << L"\"";
        json << L",\"qualification\":{\"attempted\":" << (q.Attempted ? L"true" : L"false")
            << L",\"after_attempted\":" << (q.AfterAttempted ? L"true" : L"false")
            << L",\"boundary_complete\":" << (q.BoundaryComplete ? L"true" : L"false")
            << L",\"budget_exceeded\":" << (q.BudgetExceeded ? L"true" : L"false")
            << L",\"cancelled\":" << (q.Cancelled ? L"true" : L"false")
            << L",\"source_changed\":" << (q.SourceChanged ? L"true" : L"false")
            << L",\"stable_lifetime\":" << (record.Decision.StableLifetime ? L"true" : L"false")
            << L",\"lookup_only\":" << (record.Decision.Disposition == HiddenProcessDisposition::CrossViewDiscrepancy &&
                !q.Views.Kernel && !q.Views.Spi && !q.Views.Toolhelp ? L"true" : L"false")
            << L",\"kernel_complete\":" << (q.KernelComplete ? L"true" : L"false")
            << L",\"spi_complete\":" << (q.SpiComplete ? L"true" : L"false")
            << L",\"toolhelp_complete\":" << (q.ToolhelpComplete ? L"true" : L"false")
            << L",\"kernel\":" << (q.Views.Kernel ? L"true" : L"false")
            << L",\"spi\":" << (q.Views.Spi ? L"true" : L"false")
            << L",\"toolhelp\":" << (q.Views.Toolhelp ? L"true" : L"false")
            << L",\"kernel_eprocess\":\"0x" << std::hex << q.KernelIdentity.Eprocess << std::dec
            << L"\",\"kernel_create_time\":\"0x" << std::hex << q.KernelIdentity.CreateTime << std::dec
            << L"\",\"kernel_has_create_time\":" << (q.KernelIdentity.HasCreateTime ? L"true" : L"false")
            << L",\"before\":";
        WriteLifetime(json, q.Before);
        json << L",\"after\":";
        WriteLifetime(json, q.After);
        json << L"},\"notes\":\"" << mcpjson::Escape(record.Notes) << L"\"}";
    }
    json << L"]}";
    return json.str();
}

std::wstring BuildHiddenProcessEventJson(const HiddenProcessScanResult& batch, const HiddenProcessRecord& record)
{
    HiddenProcessScanResult scoped;
    scoped.SingleRecord = true;
    scoped.ReadLog = batch.ReadLog;
    scoped.Scheduling = batch.Scheduling;
    scoped.InventoryComplete = batch.InventoryComplete;
    scoped.CoverageComplete = batch.InventoryComplete;
    scoped.ComparisonStartedMs = batch.ComparisonStartedMs;
    scoped.ComparisonFinishedMs = batch.ComparisonFinishedMs;
    AddHiddenProcessDecision(scoped, record);
    if (!scoped.Records.empty())
    {
        scoped.KernelListCount = record.InKernelList ? 1 : 0;
        scoped.SystemProcessInfoCount = record.InSystemProcessInfo ? 1 : 0;
        scoped.ToolhelpCount = record.InToolhelp ? 1 : 0;
        scoped.HandleOwnerCount = record.InHandleOwners ? 1 : 0;
        scoped.Discovery.CidPids = record.InCidTable ? 1 : 0;
        scoped.Discovery.HintPids = record.ResolvedHint ? 1 : 0;
    }
    return BuildHiddenProcessJson(scoped);
}
