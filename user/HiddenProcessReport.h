#pragma once

#include "HiddenProcessPolicy.h"
#include <array>
#include <vector>
#include <memory>

struct HiddenProcessReadLog;

enum class HiddenProcessVisitState
{
    NotMeasured,
    WithoutSuccess,
    Open,
    First,
    Revisit
};

struct HiddenProcessVisit
{
    HiddenProcessVisitState State = HiddenProcessVisitState::NotMeasured;
    uint64_t BeforeStartedMs = 0;
    uint64_t AfterFinishedMs = 0;
    uint64_t PreviousSuccessMs = 0;
    uint64_t MissedBatches = 0;
    bool PriorInvalidated = false;
    bool RetryEligible = false;
    bool NewPriority = false;
    bool Entered = false;
    uint64_t FirstWaitMs = 0;
};

struct HiddenProcessRecord
{
    uint32_t ProcessId = 0;
    uint64_t Eprocess = 0;
    uint64_t DiscoveryCreateTime = 0;
    std::wstring ImageName;
    bool InKernelList = false;
    bool InSystemProcessInfo = false;
    bool InToolhelp = false;
    bool InHandleOwners = false;
    bool InCidTable = false;
    bool ResolvedHint = false;
    bool Suspicious = false;
    bool Unverified = false;
    bool Auxiliary = false;
    bool Terminating = false;
    bool HasActiveThreads = false;
    bool HasExitTime = false;
    uint32_t ActiveThreads = 0;
    uint64_t ExitTime = 0;
    std::wstring Notes;
    HiddenProcessQualification Qualification;
    HiddenProcessDecision Decision;
    HiddenProcessVisit Visit;

    HiddenProcessMembership Discovery() const
    {
        return {InKernelList, InSystemProcessInfo, InToolhelp, InCidTable, InHandleOwners, ResolvedHint};
    }
};

// Count each observed PID once. A hint can also be in any of the inventories.
struct HiddenProcessDiscovery
{
    bool Measured = false;
    bool KernelComplete = false;
    bool SpiComplete = false;
    bool ToolhelpComplete = false;
    bool HandlesComplete = false;
    bool CidComplete = false;
    uint64_t Offered = 0;
    uint64_t Filtered = 0;
    uint64_t Accepted = 0;
    uint64_t Unresolved = 0;
    uint64_t Unvisited = 0;
    uint64_t Observed = 0;
    uint32_t Reserved = 0;
    uint32_t Candidates = 0;
    uint32_t CidPids = 0;
    uint32_t HintPids = 0;
    uint32_t Both = 0;
    std::array<uint32_t, 64> EligibleByMask{};
    std::array<uint32_t, 64> ReservedByMask{};

    bool InventoriesComplete() const
    {
        return Measured && KernelComplete && SpiComplete && ToolhelpComplete && HandlesComplete &&
            CidComplete && !Unvisited;
    }
};

// Membership in adjacent scheduler calls, keyed by PID only. A candidate
// can leave after reconciliation, loss of inventory coverage, or PID reuse.
struct HiddenProcessTurnover
{
    const wchar_t* Status = L"not_run";
    bool Compared = false;
    bool InventoryComplete = false;
    bool PreviousInventoryComplete = false;
    uint64_t PreviousFinishMs = 0;
    uint32_t Previous = 0;
    uint32_t LeftWaiting = 0;
    uint32_t LeftUnattempted = 0;
    uint32_t LeftOpen = 0;
    uint32_t LeftSuccessful = 0;
    uint64_t MaxFirstToScanMs = 0;
    uint64_t MaxOpenToScanMs = 0;

    uint32_t Left() const { return LeftWaiting + LeftOpen + LeftSuccessful; }
};

// A right-censored queue interval ends at the worker join, without
// an additional observation of the PID or a claim about its lifetime.
struct HiddenProcessTailGroup
{
    static constexpr std::array<uint64_t, 5> UpperMs{0, 999, 4999, 29999, 59999};
    std::array<uint32_t, UpperMs.size() + 1> Buckets{};
    uint32_t Count = 0;
    uint64_t MaxMs = 0;

    void Add(uint64_t ageMs);
};

// Closed intervals across one scheduler session. A residence starts at
// discovery by PID, not at process creation. A contradiction retires a
// successful lifetime at the start of the conflicting batch.
struct HiddenProcessGapGroup
{
    uint64_t Count = 0;
    uint64_t TotalMs = 0;
    uint64_t MaxMs = 0;
};

// Count a residence once even if it received several successful revisits.
struct HiddenProcessRevisits
{
    uint64_t Revisited = 0;
    uint64_t RepeatSuccesses = 0;
};

struct HiddenProcessGapCohort
{
    uint64_t Entered = 0, Unattempted = 0;
    HiddenProcessGapGroup First, Revisit;
    HiddenProcessGapGroup LeftWaiting, LeftObserved, Invalidated;
    HiddenProcessGapGroup TailWaiting, TailObserved;
    HiddenProcessRevisits LeftRepeats, InvalidatedRepeats, TailRepeats;
};

struct HiddenProcessGaps
{
    HiddenProcessGapCohort Initial, Later;
    uint64_t NoDevice = 0, NoInventory = 0, Failed = 0, Incomplete = 0;
    uint64_t Returned = 0, StartMs = 0, RosterMs = 0;
    uint64_t LastStartMs = 0, LastSize = 0;
    const wchar_t* Error = nullptr;

    bool HasMisses() const { return NoDevice || NoInventory || Failed; }
    void Break(const wchar_t* reason) { if (!Error) { Error = reason; } }
    void Increment(uint64_t& value);
    void CloseRevisits(HiddenProcessRevisits& group, uint64_t repeats);
    void Add(HiddenProcessGapGroup& group, uint64_t start, uint64_t end);
    void Advance(uint64_t now, uint64_t size);
    void CheckBalance();
};

struct HiddenProcessSessionEnd
{
    const wchar_t* Status = L"not_run";
    uint64_t Batch = 0;
    uint64_t Epoch = 0;
    uint64_t FinishedMs = 0;
    uint64_t CutoffMs = 0;
    bool Returned = false;
    bool InventoryComplete = false;
    bool Timed = false;
    uint32_t Candidates = 0;
    uint32_t Unattempted = 0;
    HiddenProcessTailGroup Waiting;
    HiddenProcessTailGroup Open;
    HiddenProcessTailGroup Successful;
    HiddenProcessGaps Gaps;
};

struct HiddenProcessHintGroup
{
    uint64_t Count = 0;
    uint64_t WithExit = 0;
    uint64_t MaxMs = 0;
};

// Counts ingested create notifications, including repeated PIDs. An exit
// notification has no authority to identify a generation or cancel a lookup.
struct HiddenProcessHintSummary
{
    const wchar_t* Phase = L"scan";
    bool Publish = false;
    bool ClockValid = true;
    uint64_t AtMs = 0;
    uint64_t Received = 0;
    uint64_t DrainReceived = 0;
    uint64_t SkippedDevice = 0;
    uint64_t SkippedInventory = 0;
    uint64_t Failed = 0;
    uint64_t Returned = 0;
    uint64_t Incomplete = 0;
    uint64_t MaxFirstToLookupMs = 0;
    HiddenProcessHintGroup Resolved;
    HiddenProcessHintGroup Unresolved;
    HiddenProcessHintGroup Replaced;
    HiddenProcessHintGroup Evicted;
    HiddenProcessHintGroup Expired;
    HiddenProcessHintGroup Pending;
};

struct HiddenProcessScheduling
{
    HiddenProcessTurnover Turnover;
    uint64_t Batch = 0;
    uint64_t SourceEpoch = 0;
    uint64_t StartedMs = 0;
    uint64_t FinishedMs = 0;
    uint64_t MaxServicedWaitMs = 0;
    uint64_t MaxPendingWaitMs = 0;
    uint64_t MaxCompletedBoundaryWaitMs = 0;
    uint64_t MaxPendingBoundaryWaitMs = 0;
    uint32_t Candidates = 0;
    uint32_t BatchLimit = 0;
    uint32_t BaseLimit = 0;
    uint64_t BudgetMs = 0;
    uint64_t ReadEstimateMs = 0;
    uint64_t ComparisonReserveMs = 0;
    bool ArrivalBaseline = false;
    uint32_t ArrivalCount = 0;
    uint32_t ReservedArrivals = 0;
    uint32_t ArrivalAttempts = 0;
    uint32_t ArrivalPairs = 0;
    uint32_t ArrivalSuccesses = 0;
    bool SingleCostReserve = false;
    uint32_t Selected = 0;
    uint32_t Attempted = 0;
    uint32_t Deferred = 0;
    uint32_t BeforeOnTime = 0;
    uint32_t AdmissionOffset = 0;
    uint32_t AfterOffset = 0;
    uint32_t RecoveryDelay = 0;
    uint32_t CompletionSpacing = 0;
    bool RecoverBoundary = false;
    uint32_t AfterAttempted = 0;
    uint32_t CompletedBoundaries = 0;
    const wchar_t* RevisitStatus = L"not_run";
    uint32_t TimedSuccesses = 0;
    uint32_t SuccessRevisits = 0;
    uint32_t OpenHistories = 0;
    uint64_t MaxRevisitMs = 0;
    uint64_t MaxBetweenWindowsMs = 0;
    uint64_t MaxOpenAgeMs = 0;
    uint32_t WaitingForFirst = 0;
    uint64_t MaxFirstPendingMs = 0;
    uint64_t MaxFirstWaitMs = 0;
    uint32_t RetryEligible = 0;
    uint32_t RetryAttempted = 0;
    uint32_t RetryCompleted = 0;
    uint32_t NewPriorityCompleted = 0;
};

struct HiddenProcessScanResult
{
    std::vector<HiddenProcessRecord> Records;
    std::vector<std::wstring> Warnings;
    uint32_t KernelListCount = 0;
    uint32_t SystemProcessInfoCount = 0;
    uint32_t ToolhelpCount = 0;
    uint32_t HandleOwnerCount = 0;
    HiddenProcessDiscovery Discovery;
    uint32_t SuspiciousCount = 0;
    uint32_t UnverifiedCount = 0;
    uint32_t ReconciledCount = 0;
    uint32_t IgnoredCount = 0;
    uint32_t IgnoredAuxiliaryCount = 0;
    uint32_t IgnoredTerminatingCount = 0;
    uint32_t IgnoredRaceCount = 0;
    bool InventoryComplete = false;
    bool CoverageComplete = false;
    uint64_t ComparisonStartedMs = 0;
    uint64_t ComparisonFinishedMs = 0;
    HiddenProcessScheduling Scheduling;
    std::shared_ptr<const HiddenProcessReadLog> ReadLog;
    bool SingleRecord = false;
};

void AddHiddenProcessDecision(HiddenProcessScanResult& result, HiddenProcessRecord record);
std::wstring BuildHiddenProcessDiscoveryJson(const HiddenProcessDiscovery& discovery);
std::wstring BuildHiddenProcessHintJson(const HiddenProcessHintSummary& summary);
std::wstring BuildHiddenProcessGapsJson(const HiddenProcessSessionEnd& tail);
std::wstring BuildHiddenProcessRevisitsJson(const HiddenProcessSessionEnd& tail);
std::wstring BuildHiddenProcessSessionEndJson(const HiddenProcessSessionEnd& tail);
std::wstring BuildHiddenProcessTurnoverJson(const HiddenProcessScheduling& scheduling);
std::wstring BuildHiddenProcessArrivalJson(const HiddenProcessScheduling& scheduling);
std::wstring BuildHiddenProcessBatchJson(const HiddenProcessScheduling& scheduling);
std::wstring BuildHiddenProcessOutcomesJson(const HiddenProcessScanResult& result);
std::wstring BuildHiddenProcessReadsFixture();
std::wstring BuildHiddenProcessReadsJson(const HiddenProcessReadLog& log, bool ranges);
std::wstring BuildHiddenProcessJson(const HiddenProcessScanResult& result, bool readRanges = false);
std::wstring BuildHiddenProcessEventJson(const HiddenProcessScanResult& batch, const HiddenProcessRecord& record);
