#pragma once

#include "HiddenProcessReport.h"

#include <functional>
#include <list>
#include <map>
#include <mutex>
#include <set>

struct HiddenProcessComparison
{
    HiddenProcessKernelView Kernel;
    std::set<uint32_t> Spi;
    std::set<uint32_t> Toolhelp;
    bool SpiComplete = false;
    bool ToolhelpComplete = false;
    uint64_t StartedMs = 0;
    uint64_t FinishedMs = 0;
    std::vector<std::wstring> Warnings;
};

// Both native acquisition and the owned controls run the same batch orchestrator.
// Deadlines are cooperative: a source need not interrupt an in-flight API call.
class HiddenProcessQualificationSource
{
public:
    virtual ~HiddenProcessQualificationSource() = default;
    virtual uint64_t NowMs() const = 0;
    virtual uint64_t Epoch() const = 0;
    virtual bool Cancelled() const = 0;
    virtual bool BudgetExhausted() const { return false; }
    virtual HiddenProcessLifetime ReadLifetime(uint32_t pid, uint64_t deadline) = 0;
    virtual HiddenProcessComparison Compare(uint64_t deadline) = 0;
};

enum class HiddenProcessHintScan { NoDevice, NoInventory, Failed, Complete, Incomplete, Shutdown };

// Single writer: the analysis worker, then the shutdown drain after join.
// Never change the set offered to discovery based on a lookup or exit.
class HiddenProcessHints
{
public:
    void Create(uint32_t pid, uint64_t now);
    void NoteExit(uint32_t pid);
    void AppendPids(std::vector<uint32_t>& pids, uint64_t now);
    bool Resolve(HiddenProcessReader& reader, uint32_t pid, uint64_t* object, uint64_t now);
    bool Contains(uint32_t pid) const { return Recent.count(pid) != 0; }
    void BeginDrain() { Draining = true; }
    HiddenProcessHintSummary Report(HiddenProcessHintScan scan, uint64_t now);
    void Reset();

private:
    struct Entry
    {
        uint64_t First = 0;
        uint64_t Latest = 0;
        bool Pending = false;
        bool ExitSeen = false;
    };

    void Tick(uint64_t now);
    static void Count(HiddenProcessHintGroup& group, const Entry& entry, uint64_t now);
    std::map<uint32_t, Entry> Recent;
    HiddenProcessHintSummary Totals;
    bool Draining = false;
    bool Changed = false;
};

std::vector<HiddenProcessRecord*> SelectHiddenProcessCandidates(
    std::map<uint32_t, HiddenProcessRecord>& views, const std::vector<uint32_t>& cidPids,
    const std::vector<uint32_t>& extraPids, HiddenProcessReader& reader, HiddenProcessHints* hints,
    const std::function<uint64_t()>& clockMs, HiddenProcessDiscovery& discovery);

class HiddenProcessScheduler
{
public:
    void Qualify(HiddenProcessQualificationSource& source,
        const std::vector<HiddenProcessRecord*>& candidates,
        HiddenProcessScanResult& result, uint64_t budgetMs = 5000);

    // Finish after the last caller returns. A second finish has no batch.
    HiddenProcessSessionEnd FinishSession(uint64_t cutoffMs);
    void ResetSession();
    void NoteMiss(HiddenProcessHintScan scan);

private:
    // A timing and ordering reference. It cannot supply either boundary or
    // a decision for a future scan. A zero object denotes no prior success.
    struct SuccessHistory
    {
        uint64_t Object = 0;
        uint64_t Created = 0;
        uint64_t FinishedMs = 0;
        uint64_t MissedBatches = 0;
        uint64_t RepeatSuccesses = 0;
    };

    struct Pending
    {
        std::list<uint32_t>::iterator Position;
        std::list<uint32_t>::iterator BoundaryPosition;
        uint64_t SinceMs = 0;
        uint64_t BoundarySinceMs = 0;
        bool NewPriority = false;
        SuccessHistory Success{};
        uint64_t FirstSinceMs = 0;
        uint32_t RetryPeriod = 0;
        uint32_t Cooldown = 0;
        bool WaitingForFirst = false;
        bool FirstAttempted = false;
        bool Initial = false;
    };

    std::vector<HiddenProcessRecord*> Select(const std::map<uint32_t, HiddenProcessRecord*>& current,
        uint32_t limit, bool after, bool skipArrivals = false) const;
    void ClearSessionLocked();
    void ResetService();
    void AdvanceService(const HiddenProcessScheduling& stats);
    HiddenProcessGaps Gaps;
    void CloseGap(const Pending& pending, uint64_t at, bool final);
    void MeasureVisit(HiddenProcessRecord& record, const HiddenProcessComparison& comparison,
        Pending& pending, HiddenProcessScheduling& stats);

    // Queue membership is only a scheduling hint, never a process identity or a
    // lifetime sample. Memory is bounded by the current discovery candidate set.
    std::mutex Mutex;
    uint64_t SourceEpoch = 0;
    uint64_t Batch = 0;
    bool PreviousReturned = false;
    bool PreviousClockValid = false;
    bool PreviousInventoryComplete = false;
    uint64_t PreviousFinishMs = 0;
    std::list<uint32_t> Order;
    std::list<uint32_t> BoundaryOrder;
    bool MissedAfterPhase = false;
    uint32_t AdmissionOffset = 0;
    uint32_t AfterOffset = 0;
    uint32_t RecoveryDelay = 0;
    uint32_t SinceCompletion = 0;
    uint32_t CompletionSpacing = 0;
    bool HaveCompletion = false;
    std::map<uint32_t, Pending> Entries;
    uint64_t LifetimeCostMs = 1;
    uint64_t InventoryCostMs = 2000;
    uint64_t ArrivalBudgetMs = 0;

    // Consecutive slow comparisons, independent of PID service order.
    struct ComparisonHistory
    {
        uint64_t BudgetMs = 0;
        uint64_t LatestMs = 0;
        uint64_t ReserveMs = 0;
    } Slow;
};

bool HiddenProcessSchedulerSelfTest(uint32_t* checks = nullptr);
std::wstring BuildHiddenProcessSchedulingFixture(bool partial = false);
std::wstring BuildHiddenProcessVisitFixture();
std::wstring BuildHiddenProcessServiceFixture(bool interrupted = false);
std::wstring BuildHiddenProcessTurnoverFixture();
std::wstring BuildHiddenProcessSessionFixture();
std::wstring BuildHiddenProcessGapFixture();
std::wstring BuildHiddenProcessHintFixture();
bool SeedHiddenProcessSessionFixture(HiddenProcessScheduler& scheduler);
std::array<HiddenProcessScanResult, 2> BuildHiddenProcessRecordingFixture(HiddenProcessScheduler& scheduler, bool faults);
