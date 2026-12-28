#include "HiddenProcessReport.h"
#include "McpJson.h"

#include <sstream>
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

std::wstring BuildHiddenProcessGapsJson(const HiddenProcessSessionEnd& tail)
{
    const auto& g = tail.Gaps;
    const bool timed = tail.Timed && !g.Error;
    const auto* status = g.Error ? g.Error : !tail.Batch ? L"not_run" :
        g.HasMisses() || g.Incomplete ? L"partial" : L"measured";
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

std::wstring BuildHiddenProcessJson(const HiddenProcessScanResult& result)
{
    std::wstringstream json;
    json << L"{\"schema\":\"kn-live-dbg.hidden-process.v1\"";
    json << L",\"policy\":\"lifetime-cross-view-v2\",\"membership_scope\":\"discovery\"";
    json << L",\"consistency\":\"live_non_atomic\",\"api_dependency\":\"shared_process_list\"";
    json << L",\"claim_scope\":\"sampled_cross_view_discrepancy\",\"actor_attributed\":false";
    json << L",\"kernel_list\":" << result.KernelListCount;
    json << L",\"spi\":" << result.SystemProcessInfoCount;
    json << L",\"toolhelp\":" << result.ToolhelpCount;
    json << L",\"handle_owners\":" << result.HandleOwnerCount;
    json << L",\"cid_table\":" << result.CidTableCount;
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
    json << L",\"scheduling\":{\"policy\":\"fair-fresh-batch-v3\",\"source_epoch\":" << s.SourceEpoch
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
    scoped.Scheduling = batch.Scheduling;
    scoped.InventoryComplete = batch.InventoryComplete;
    scoped.CoverageComplete = batch.InventoryComplete;
    scoped.ComparisonStartedMs = batch.ComparisonStartedMs;
    scoped.ComparisonFinishedMs = batch.ComparisonFinishedMs;
    AddHiddenProcessDecision(scoped, record);
    return BuildHiddenProcessJson(scoped);
}
