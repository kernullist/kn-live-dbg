#pragma once

#include "KmonEvidencePolicy.h"

#include "DeviceClient.h"
#include "KmonHandleTracking.h"
#include "ObservationWindows.h"
#include "CodeTargetResolver.h"
#include "ExecutableImageVerifier.h"
#include "ImageSweepManifest.h"
#include "EvidenceJournal.h"
#include "EvidenceStore.h"
#include "EvidencePrivacy.h"
#include "ImageRetentionPolicy.h"
#include "ImageReadDrops.h"
#include "IrpRetentionPolicy.h"
#include "ObservationReadRouting.h"
#include "ExecutableRegionCatalog.h"
#include "KmonHunting.h"
#include "AnalystSnapshot.h"
#include "EvidenceBundle.h"
#include "EvidenceArrival.h"
#include "EvidenceMapping.h"
#include "KmonWorkQueue.h"
#include "KmonEventRing.h"
#include "KmonCaptureScheduling.h"
#include "KmonReferenceScheduling.h"
#include "KmonImageScheduling.h"
#include "KmonPublicationScheduling.h"
#include "KmonAnalysisIdle.h"
#include "KmonAnalysisScheduling.h"
#include "KmonAnalysisWork.h"
#include "KmonDiscoveryScheduling.h"
#include "KmonUserDeepScheduling.h"
#include "KmonLayoutScheduling.h"
#include "ImageReferencePreparation.h"
#include "GameBuildManifest.h"
#include "SymbolEngine.h"
#include "ThreatIntelSubscriber.h"
#include "TimelineStore.h"
#include "OrphanKernelPageScanner.h"
#include "KmonUserEvidence.h"
#include "CallbackScanner.h"
#include "PendingIrpScanner.h"
#include "KmonTemporalEvidence.h"
#include "DpcTimerScanner.h"
#include "WnfScanner.h"
#include "KmonExecutablePages.h"
#include "ProcessLayoutMonitor.h"
#include "HiddenProcessScheduler.h"

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <vector>

struct KernelCallbackRecord;
struct HandleTableScanResult;
class ObservedProcessHandle;

struct KmonImageScanCursor
{
    struct SliceObservation
    {
        uint32_t Rva = 0;
        uint64_t MaskHash = 0;
        bool Changed = false;
    };

    uint64_t HeaderHash = 0;
    uint64_t NextSlice = 0;
    uint64_t SliceCount = 0;
    uint64_t SlicesAttempted = 0;
    uint64_t Sweeps = 0;
    uint64_t LastObservedMs = 0;
    uint64_t ImageBase = 0;
    uint64_t CreateTime = 0;
    uint32_t ProcessId = 0;
    uint32_t Compared = 0;
    uint32_t ReadFailures = 0;
    uint32_t RelocationBoundaryBytes = 0;
    bool SweepComplete = false;
    std::vector<SliceObservation> Observations;
};

struct KmonOptions
{
    std::vector<uint32_t> WatchPids;
    std::vector<std::wstring> WatchNames;
    std::vector<std::wstring> WatchDrivers;
    uint32_t ThrottlePerSecond = 50;
    uint32_t RingCapacity = 65536;
    std::wstring LogDirectory;
    bool PrivateLogRequired = false;
    std::wstring GameManifestPath;
    // Root for on-disk scanner data (data\byovd\...); under --cloak the
    // process runs from a %TEMP% copy without the data tree, so main.cpp
    // anchors this to the original exe folder like LogDirectory.
    std::wstring DataDirectory;
    uint32_t HiddenScanIntervalMs = 5000;
    uint32_t MapperScanIntervalMs = 8000;
    uint32_t LayoutScanIntervalMs = 5000;
    bool VerboseDrivers = false;
    bool AttachLiveTail = true;
};

struct KmonEvent
{
    ObservationContext Observation;
    uint64_t Sequence = 0;
    uint64_t Timestamp = 0;
    std::wstring Kind;
    uint32_t ProcessId = 0;
    uint32_t TargetProcessId = 0;
    std::wstring Image;
    std::wstring TargetImage;
    std::wstring Driver;
    std::wstring Task;
    std::wstring Summary;
    std::map<std::wstring, std::wstring> Evidence;
};

// Returns full paths of files in <directory> whose leaf name starts with
// <prefix> and ends with <suffix>. Missing directory yields an empty list.
std::vector<std::wstring> KmonFindFilesWithPattern(
    const std::wstring& directory,
    const std::wstring& prefix,
    const std::wstring& suffix);

struct KmonStats
{
    uint64_t EventsKept = 0;
    uint64_t EventsDropped = 0;
    uint64_t EventsLogged = 0;
    uint64_t EventsWatchMatched = 0;
    uint64_t TiIngested = 0;
    uint64_t LiveIngested = 0;
    uint64_t HiddenScans = 0;
    uint64_t MapperScans = 0;
    uint64_t PoolPeScans = 0;
    uint64_t KpageScans = 0;
    uint64_t HookScans = 0;
    uint64_t CpuHookScans = 0;
    uint64_t UserHostilityScans = 0;
    uint64_t MapperWatchArmed = 0;
    uint64_t MapperWatchScans = 0;
    uint64_t MapperWatchRemainMs = 0;
    std::wstring MapperWatchDriver;
    std::wstring MapperWatchId;
    uint64_t LoggingEnabled = 0;
    uint64_t LoggingFailed = 0;
    uint64_t LogBytesWritten = 0;
    uint32_t LogRotations = 0;
    uint64_t StartTickMs = 0;
    uint64_t LastEventTickMs = 0;
    uint64_t HandleOldestScanAgeMs = 0;
    uint64_t HandlePendingRecords = 0;
    uint64_t CollectorLastMs = 0;
    uint64_t CollectorMaxGapMs = 0;
    uint64_t CollectionLost = 0;
    uint64_t TiSessionLost = 0;
    bool TiSessionLossSampled = false;
    uint64_t CaptureQueued = 0;
    uint64_t EvidenceQueued = 0;
    uint64_t EvidenceWritten = 0;
    uint64_t EvidenceFailed = 0;
    uint64_t EvidenceDropped = 0;
    uint64_t EvidenceBytes = 0;
    uint64_t CaptureFailed = 0;
    uint64_t CaptureFirstMaxMs = 0;
    uint64_t CapturePending = 0;
    uint64_t AnalysisPending = 0;
    uint64_t UserScanCursor = 0;
    uint64_t UserOldestScanMs = 0;
    uint64_t AnalysisBudgetExceeded = 0;
    uint64_t AnalysisLastCompleteMs = 0;
    uint64_t ImageRemainingPages = 0;
    uint64_t ImageLastCompleteMs = 0;
    uint64_t CatalogRecords = 0;
    uint64_t CatalogEvicted = 0;
    uint64_t KpageResumeAddress = 0;
    ProcessLayoutStats Layout;
    uint64_t LayoutPending = 0;
    uint64_t LayoutDropped = 0;
    uint64_t LayoutChecked = 0;
    uint64_t LayoutRejected = 0;
};

// P1: post-load identity baseline for a loaded driver image. The image head
// and entry point hashes plus the DRIVER_OBJECT identity fields are captured
// when the load is observed; a later mismatch is driver.tampered. Fail-closed:
// a field that was never captured never produces a verdict, and an image that
// cannot be read only defers the check.
struct KmonDriverIdentitySnapshot
{
    uint64_t Base = 0;
    uint64_t Size = 0;
    uint64_t HeaderHash = 0;
    uint64_t EntryHash = 0;
    uint64_t EntryOffset = 0;
    uint64_t DriverStart = 0;
    uint64_t DriverSize = 0;
    uint64_t DriverSection = 0;
    uint64_t DeviceObject = 0;
    uint64_t DriverObject = 0;
    bool HasImage = false;
    bool HasFields = false;
};

enum KmonTamperMask : uint32_t
{
    KmonTamperNone = 0,
    KmonTamperImage = 1u << 0,
    KmonTamperFields = 1u << 1,
};

uint64_t KmonHashBytes64(const uint8_t* data, size_t size);
bool KmonKernelModuleRangesKnown(const std::vector<KernelModuleInfo>& modules);
bool KmonLoadedImageAllocation(HANDLE process, uint64_t address, const std::vector<KernelModuleInfo>& modules);

// Returns the subset of KmonTamperMask that the live snapshot contradicts.
// Pure so the self-test can drive it with synthetic snapshots.
uint32_t KmonDriverTamperMask(
    const KmonDriverIdentitySnapshot& baseline,
    const KmonDriverIdentitySnapshot& live);

// P1 cross-view: PsLoadedModuleList still reports a driver while another view
// of it (its service key, its image file on disk) does not. Both views must be
// definitive before a verdict; an unavailable view only defers the check.
enum class KmonEvidenceAsymmetryKind
{
    None = 0,
    NoServiceKey,
    NoImageFile,
    NoServiceKeyNoImageFile,
};

// Pure decision function over the two view results, so the self-test can drive
// every combination without a live kernel.
KmonEvidenceAsymmetryKind KmonClassifyEvidenceAsymmetry(
    bool serviceKeyKnown,
    bool serviceKeyExists,
    bool imageFileKnown,
    bool imageFileExists,
    bool imagePathInbox);
const wchar_t* KmonEvidenceAsymmetryReason(KmonEvidenceAsymmetryKind kind);
// \Windows\System32 holds the keyless core images Windows always has loaded.
bool KmonImagePathIsInbox(const std::wstring& win32Path);

// R4: the service-key-only verdict is the noisy one. A non-inbox loader that
// lost its service key alone is ordinary on its own (a driver uninstalled while
// still resident), so it is reported only when another confirmed post-load
// hiding signal names the same image stem. The verdicts that already require
// the image file to be gone are unaffected.
bool KmonEvidenceAsymmetryIsReportable(
    KmonEvidenceAsymmetryKind kind,
    bool corroborated);
// Which independent signal names this stem: a fixed-order, '+'-joined source
// list, empty when nothing corroborates. Callers pass stems, not paths.
std::wstring KmonEvidenceAsymmetryCorroboration(
    const std::wstring& stem,
    const std::set<std::wstring>& divergenceStems,
    const std::set<std::wstring>& chainBreakStems,
    const std::set<std::wstring>& tamperStems);

enum class KmonModuleDiffKind
{
    None = 0,
    Vanished,
    UnnotifiedLoad,
    Remap,
};

class KmonUserModuleDebt;
class KmonOwnedPagePacing;

class KernelMonitor
{
public:
    KernelMonitor();
    ~KernelMonitor();

    KernelMonitor(const KernelMonitor&) = delete;
    KernelMonitor& operator=(const KernelMonitor&) = delete;

    bool Start(
        const KmonOptions& options,
        TiSubscriber* ti,
        TimelineStore* timeline,
        DeviceClient* device,
        SymbolEngine* symbols,
        std::wstring* error);
    // Final shutdown releases borrowed dependencies even when cleanup fails.
    bool Stop(std::wstring* error, bool finalShutdown = false);
    bool IsActive() const;

    // Session artifact inventory for the exit summary: kmon log files for
    // this process id (all rotations) and every capture written this
    // session. Empty when kmon never started.
    std::vector<std::wstring> SessionLogPaths() const;
    std::vector<std::wstring> SessionCapturePaths() const;

    bool AddWatchPid(uint32_t pid);
    bool RemoveWatchPid(uint32_t pid);
    bool AddWatchName(const std::wstring& imageBase);
    bool RemoveWatchName(const std::wstring& imageBase);
    bool AddWatchDriver(const std::wstring& driverBase);
    bool RemoveWatchDriver(const std::wstring& driverBase);

    bool ArmIotrace(uint64_t driverObjectAddress, const std::wstring& driverName, std::wstring* error);
    bool DisarmIotrace(std::wstring* error);
    bool IotraceArmed() const;

    void SetLiveOutput(bool enabled);
    bool IsLiveOutputEnabled() const;

    std::vector<KmonEvent> Recent(size_t maxCount, bool newestFirst) const;
    bool SaveTo(const std::wstring& path, std::wstring* error) const;
    void Clear();

    std::vector<KmonEvent> DrainPrintQueue(size_t maxCount);
    uint64_t ConsumeThrottleSuppressedCount();

    KmonStats SnapshotStats() const;
    KmonOptions CurrentOptions() const;
    std::vector<KmonHuntCase> HuntCases(const AnalystCaseFilter& filter = {}) const;
    std::wstring HuntCasesJson(const AnalystCaseFilter& filter = {}, std::vector<KmonHuntCase>* cases = nullptr,
        const KmonHuntQueryOptions& options = {}, KmonHuntQueryPage* page = nullptr) const;
    std::wstring LayoutsJson(uint32_t pid = 0, bool initial = false) const;
    std::wstring LayoutsText(uint32_t pid = 0, bool initial = false) const;
    bool IsMapperWatchActive() const;
    std::vector<uint32_t> SnapshotWatchPids() const;
    std::wstring SnapshotMapperWatchId() const;
    std::vector<uint64_t> SnapshotResiduePfns() const;

private:
    friend bool KernelMonitorSelfTest();
    friend bool KernelMonitorThreadSelfTest();
    friend bool KernelMonitorLifecycleSelfTest();
    friend bool KernelMonitorInlinePatchSelfTest();
    class CallbackConfirmationAttempt
    {
    public:
        explicit CallbackConfirmationAttempt(KernelMonitor* owner) noexcept : Owner(owner)
        {
        }
        ~CallbackConfirmationAttempt() noexcept;
        void Complete() noexcept
        {
            Completed = true;
        }
        CallbackConfirmationAttempt(const CallbackConfirmationAttempt&) = delete;
        CallbackConfirmationAttempt& operator=(const CallbackConfirmationAttempt&) = delete;

    private:
        KernelMonitor* Owner = nullptr;
        bool Completed = false;
    };
    class InlineConfirmationAttempt
    {
    public:
        explicit InlineConfirmationAttempt(KernelMonitor* owner) noexcept : Owner(owner)
        {
        }
        ~InlineConfirmationAttempt() noexcept;
        void Complete() noexcept
        {
            Completed = true;
        }
        InlineConfirmationAttempt(const InlineConfirmationAttempt&) = delete;
        InlineConfirmationAttempt& operator=(const InlineConfirmationAttempt&) = delete;

    private:
        KernelMonitor* Owner = nullptr;
        bool Completed = false;
    };
    void ResetTemporalDetections();
    void InvalidateCallbackRedirectConfirmations(bool resetCursor = false) noexcept;
    void InvalidateInlinePatchConfirmations() noexcept;
    bool ScanCallbackInlineTargets(const std::vector<KernelCallbackRecord>& records);
    friend bool KmonPipelineSelfTest();
    friend bool KmonImageReadIntegrationSelfTest();
    friend bool KmonImageSchedulingIntegrationSelfTest(std::wstring* diagnostics);
    friend bool KmonPublicationSchedulingIntegrationSelfTest(std::wstring* diagnostics);
    friend bool KmonPublicationLoadSelfTest(std::wstring* diagnostics, const std::wstring& imageMode);
    friend bool KmonPageReportingSelfTest(std::wstring* diagnostics);
    friend bool KmonRecordEventSelfTest(std::wstring* diagnostics);
    friend struct KmonCandidateLogTest;
    friend bool KmonLayoutSchedulingIntegrationSelfTest(std::wstring* diagnostics);
    friend bool KmonAnalysisSchedulingIntegrationSelfTest(std::wstring* diagnostics);
    friend bool KmonAnalysisIdleSelfTest(std::wstring* diagnostics);
    friend bool KmonDiscoverySchedulingIntegrationSelfTest(std::wstring* diagnostics);
    friend bool KmonCallbackEpochSelfTest(DeviceClient& device, unsigned sections, const std::function<bool()>& transition);
    friend bool KmonUserInventoryIntegrationSelfTest(std::wstring* diagnostics);
    friend bool KmonUserDeepIntegrationSelfTest(std::wstring* diagnostics);
    friend bool KmonImagePreparationIntegrationSelfTest(std::wstring* diagnostics);
    friend struct KmonImageTestAccess;
    friend bool KmonIrpPublicationIntegrationSelfTest(const std::wstring&, std::wstring*);
    friend bool KmonCaptureSchedulingIntegrationSelfTest(std::wstring* diagnostics);
    friend bool KmonReferenceSchedulingIntegrationSelfTest(std::wstring* diagnostics);
    friend bool KmonGameObjectPublicationSelfTest(std::wstring& error);
    friend bool KmonVerificationHandleSelfTest(std::wstring& diagnostics);
    friend bool KmonWatchMaintenanceSelfTest(HANDLE exitedProcess, std::wstring& diagnostics);
    friend bool KmonHandleScanObserverSelfTest(HANDLE subjectProcess, std::wstring& diagnostics);
    friend bool KmonProcessLoggingSelfTest(std::wstring& diagnostics);
    void WorkerLoop();
    void ServiceDiscovery();
    KmonDiscoveryDispatch DispatchDiscovery(KmonDiscoveryStep step);
    std::array<KmonDiscoveryConfig, KmonDiscoveryGroups> DiscoveryConfig() const;
    KmonDiscoveryScheduling DiscoveryScheduling;
    void CollectorLoop();
    void CollectLivePage(TimelineStore* timeline, const TimelineStore::LivePosition* through = nullptr);
    std::vector<TiEventRecord> CollectTiPage(TiSubscriber* ti, const TiSequenceSnapshot* fence = nullptr);
    void LayoutLoop();
    void DrainLayoutCandidates(bool finalDrain = false, const wchar_t* before = L"layout_drain", uint64_t budgetMs = UINT64_MAX);
    bool QueueLayoutCandidate(ProcessLayoutCandidate candidate);
    bool QueueLayoutNotice(const ProcessLayoutNotice& notice);
    void ServiceAnalysisPoll(bool idle, const wchar_t* before, uint64_t deadline = UINT64_MAX);
    void ServicePendingAnalysis(const wchar_t* before = L"scanner_boundary", uint64_t deadline = UINT64_MAX,
        KmonAnalysisWork::Poll* poll = nullptr);
    struct IdleReadiness
    {
        uint64_t CheckedUs = 0, Depth = 0, Pops = 0, Crossings = 0;
        uint64_t DeferredMetadata = 0;
        bool File = false, Page = false;
    };
    IdleReadiness CheckAnalysisIdle(const KmonAnalysisIdle::Notice& hint);
    bool PageWaitNotices = true; // Changed only by the owned fixture before starting the writer.
    static constexpr size_t DiagnosticRetryDepth = KmonDiagnosticCapacity / 2;
    // Only the owned fixture lowers this before starting workers. Keep
    // PopBatch writer relief independent of the consumer's fill trigger.
    size_t DiagnosticFillDepth = DiagnosticRetryDepth;
    // Snapshot the pop generation at the insertion, even if a layout
    // batch jumps past the threshold. Never enter AnalysisIdle under the queue lock.
    template<typename Submit>
    bool AdmitDiagnostics(size_t count, Submit submit)
    {
        std::optional<uint64_t> pops;
        uint64_t inserted = 0;
        const bool accepted = submit([&](size_t prior) noexcept
        {
            const bool crossing = prior < DiagnosticFillDepth && count >= DiagnosticFillDepth - prior;
            if (!crossing && DiagnosticAdmissions.empty()) { return; }
            inserted = ObservationPublicationNowUs();
            if (crossing) { pops = DiagnosticCursor.Pops; }
            // The owned pressure test has a single diagnostic per push.
            // The queue lock serializes both producers with every pop.
            if (!DiagnosticAdmissions.empty() && count == 1)
            {
                const auto index = DiagnosticCursor.Pops + prior;
                if (index < DiagnosticAdmissions.size()) { DiagnosticAdmissions[index] = {inserted, prior}; }
            }
        });
        if (accepted && pops && !StopRequested.load()) { AnalysisIdle->NotifyFill(*pops, inserted); }
        return accepted;
    }
    bool QueueDiagnostic(KmonEvent&& event, size_t* before = nullptr);
    // Consumer owned. The sole entry sample after an ordinary return
    // can use the existing idle turn, even if the queue filled after
    // the last stage selection. A limited turn cannot rearm itself.
    bool DiagnosticRetryArmed = false;
    bool TakeDiagnosticRetry(size_t depth)
    {
        const bool armed = DiagnosticRetryArmed;
        DiagnosticRetryArmed = false;
        return armed && depth >= DiagnosticFillDepth && !StopRequested.load() && !WriterStopping.load();
    }
    void WaitForAnalysis(uint32_t delay, bool healthy);
    void WorkerFailure(KmonWorkerBoundary boundary, const char* message);
    std::array<KmonAnalysisPending, KmonAnalysisStages> AnalysisPending(uint64_t now) const;
    void DispatchAnalysisStage(KmonAnalysisStage stage, uint64_t allowance, const wchar_t* before,
        KmonDiagnosticTrace* trace = nullptr, KmonAnalysisWork::Poll* poll = nullptr);
    template<class Clock, class Pending, class Dispatch>
    void ServiceAnalysisBoundary(Clock clock, Pending pending, Dispatch dispatch, uint64_t deadline = UINT64_MAX)
    {
        if (ServicingAnalysis || StopRequested.load()) { return; }
        ServicingAnalysis = true;
        DiagnosticRetryArmed = false;
        struct Reset
        {
            KernelMonitor& Owner;
            ~Reset() { Owner.ServicingAnalysis = false; }
        } reset{*this};
        // One shared cursor and allowance per turn. The caller retains
        // the original per-item debt and the actual source gates.
        AnalysisScheduling.Run(clock, pending, dispatch, [&]() { return StopRequested.load(); }, deadline);
        DiagnosticRetryArmed = deadline == UINT64_MAX && !StopRequested.load() && !WriterStopping.load();
    }
    KmonAnalysisScheduling AnalysisScheduling;
    const std::unique_ptr<KmonAnalysisWork> AnalysisWork = std::make_unique<KmonAnalysisWork>();
    const std::shared_ptr<KmonAnalysisIdle> AnalysisIdle = std::make_shared<KmonAnalysisIdle>();
    void ServiceWatchedReferences();
    bool IsCurrentReferenceWatch(HANDLE process, const ObservationIdentity& identity) const;
    enum class CaptureThrottle : size_t { Normal = 384, HalfForLoadTest = 192, ThirdForLoadTest = 128, MinimumForLoadTest = 16 };
    void CaptureLoop();
    void CaptureLoopWithThrottle(CaptureThrottle throttle, KmonOwnedPagePacing* pacing = nullptr);
    void CaptureWriterLoop();
    void RunCaptureWriter(bool interleave, std::chrono::milliseconds idleRetry = std::chrono::milliseconds(10));
    void RequestWriterStop() { PublicationTimings.StopWriter(WriterStopping); }
    void DrainPipelineEvents(bool finalDrain = false, uint64_t budgetMs = UINT64_MAX, bool includeRegions = true,
        KmonDiagnosticTrace* trace = nullptr, KmonAnalysisWork::Poll* poll = nullptr,
        const TimelineStore::LivePosition* liveFence = nullptr);
    void DrainCapturedRegions(size_t maxCount, uint64_t budgetMs);
    void RequestPipelineStop();
    void ResetPipeline();
    bool QueueCapture(const std::wstring& role, uint64_t address, uint64_t size,
        const ObservationIdentity& identity, uint64_t eventTimestamp, std::wstring* note,
        uint64_t mappingGeneration = 0, uint64_t rootCr3 = 0, const ObservationMapping& mapping = {});
    uint64_t QueueCapturedBytes(const std::wstring& role, uint64_t address,
        const ObservationContext& context, const std::vector<uint8_t>& bytes);

    void IngestThreatIntel(size_t maxCount = 512, uint64_t budgetMs = UINT64_MAX);
    void IngestLiveTimeline(size_t maxCount = 512, uint64_t budgetMs = UINT64_MAX);
    void NoteCredscanRead(const struct TiEventRecord& record);
    void NoteRegionObservation(const KmonRegionObservation& observation, const wchar_t* source);
    void NoteTiRegionEvent(const TiEventRecord& record, DeviceClient* device, SymbolEngine* symbols);
    // Auto-capture turns a mapper/user-mode detection into preserved
    // evidence: both the Berkan kernel arena and its explorer stub pages
    // were detected while resident but lost before a human could dump.
    // Returns a queued capture id; coverage.capture reports persistence and
    // failed ranges asynchronously. Analysis thread context.
    bool CaptureRegion(
        const wchar_t* layer,
        uint64_t address,
        uint64_t sizeBytes,
        uint32_t processId,
        bool userMode,
        DeviceClient* device,
        SymbolEngine* symbols,
        HANDLE processHandle,
        uint64_t maxBytes,
        std::wstring* captureNote,
        uint64_t rootCr3 = 0,
        uint64_t rootCreateTime = 0);
    void ScanHiddenProcesses(const KmonDiscoveryStep* step = nullptr);
    void RecordProcessCoverage(const HiddenProcessScanResult& result, uint64_t timestamp);
    void ReportProcessHints(HiddenProcessHintScan scan);
    void ScanConcealedUserProcess(uint32_t pid, uint64_t eprocess, uint64_t createTime, const std::wstring& image);
    void ScanUserExecutionEvidence(
        const ProcessTriageTarget& target,
        const std::vector<ProcessUserModuleRange>& modules,
        bool modulesComplete,
        const ProcessVadScanResult* vad,
        const std::wstring& image,
        bool captureContexts);
    void ScanMapperRemnants();
    void ScanPoolMappedImages();
    KmonDiscoveryDispatch ScanUnbackedDriverObjects();
    // P0: baseline/diff of the loaded kernel module inventory that
    // NtQuerySystemInformation reports (the PsLoadedModuleList view).
    void ScanModuleInventory();
    void ScanOrphanMappedPages();
    KmonDiscoveryDispatch ScanHookCallbacks();
    bool BeginCallbackPass(uint64_t epoch);
    const wchar_t* ScanHookSurface(KmonCallbackSection section, DeviceClient& device, SymbolEngine& symbols);
    bool CollectCallbackTargets(uint64_t now, std::vector<KernelCallbackRecord>& targets);
    bool FinishHookCallbacks();
    void ScanCallbackLifecycleSurfaces();
    void RememberExecutionCallbacks(const std::wstring& surface, const std::vector<KernelCallbackRecord>& records);
    void CompareEvidenceSurface(const std::wstring& surface, const std::map<std::wstring, std::wstring>& state,
        bool complete, const std::wstring& scope);
    // dxgkrnl/GPU kernel driver writable data sections: per-adapter DDI
    // dispatch tables that no callback/FastIo/IDT scan reaches.
    void ScanGraphicsDispatchTables();
    void ScanGraphicsReferences();
    void ScanPlatformEvidence();
    void ScanHookInput();
    KmonDiscoveryDispatch ScanCpuIntegrityHooks();
    void RunCpuSection(KmonCpuSection section, DeviceClient* device, SymbolEngine* symbols);
    void ScanHookDataPointers();
    KmonDiscoveryDispatch ScanUserModeHostility();
    struct UserInventoryWork;
    std::unique_ptr<UserInventoryWork> UserInventory;
    KmonUserInventoryPosition UserAdmissionPosition;
    std::wstring LastUserInventory;
    std::wstring UserInventoryJson(uint64_t now) const;
    void CancelUserInventory();
    void ResetUserInventory();
    struct UserDeepWork;
    std::unique_ptr<UserDeepWork> UserDeep;
    std::unique_ptr<KmonUserModuleDebt> UserModuleDebt;
    std::wstring UserModuleDebtJson(uint64_t now) const;
    std::wstring LastUserDeep;
    std::wstring UserDeepJson(uint64_t now) const;
    void CancelUserDeep();
    void ResetUserDeep();
    KmonDiscoveryDispatch ServiceUserDeep();
    KmonUserDeepResult InspectUserTarget(UserDeepWork& work, size_t index);
    void ScanKernelThreads();
    // Stage 2: inline patches on hot ntoskrnl/win32k entry points.
    void ScanKernelInlinePatches();
    CodeOwnership ScanExecutableImage(const std::wstring& path, uint64_t base,
        const ObservationIdentity& identity, const ObservationReader& reader, size_t pageBudget,
        const ObservationReadRouting* routing = nullptr, bool discovery = true, uint64_t budgetMs = KmonImageTurnBudgetMs,
        uint64_t budgetStartedMs = UINT64_MAX);
    void ScanKernelExecutableImages();
    void ContinueImageSweeps(uint64_t budgetMs = KmonImageTurnBudgetMs);
    void ScanImagePermissionCandidates(const std::wstring& path, uint64_t base,
        const ObservationIdentity& identity, const ObservationReader& reader);
    void ScanGameObjectManifest(const std::wstring& path, uint64_t base,
        const ObservationIdentity& identity, const ObservationReader& reader);
    void QueueExecutionReference(uint64_t target, uint64_t slot, const std::wstring& role,
        const ObservationIdentity& identity = {}, uint64_t observedAt = 0,
        const std::vector<ObservationAnchor>& anchors = {}, uint64_t expectedPeb = 0, KmonReferenceClock clock = {});
    void ScanExecutionReferences(size_t maxCount = 32, uint64_t budgetMs = 100, bool finalDrain = false);
    void DrainExecutionReferences(DeviceClient* device, SymbolEngine* symbols, size_t maxCount, uint64_t budgetMs, bool finalDrain);
    static bool ResolveObservationProcess(DeviceClient& device, SymbolEngine& symbols,
        const ObservationIdentity& identity, ProcessAddressContext* context);
    void ScanExecutablePageCandidates();
    void QueueExecutableRegionPages(const ExecutableRegionObservation& observation, const std::wstring& role);
    void ScanCommunicationSurfaces();
    void ScanUserExecutionSurfaces(HANDLE process, const ObservationIdentity& identity,
        const std::vector<std::pair<uint64_t, uint32_t>>& modules, bool inventoryComplete);
    void ScanUserCallbackSurfaces(const ObservationIdentity& identity,
        const std::vector<std::pair<uint64_t, uint32_t>>& modules);
    void QueueObservedStack(const TiEventRecord& record, const AddressSpaceDescriptor& space);
    uint64_t ObserveExecutableRegion(ExecutableRegionObservation observation, ObservationMapping* assigned = nullptr);
    void ScanUserRegionCatalog(HANDLE process, const ObservationIdentity& identity,
        const struct ProcessVadScanResult& vad,
        const std::vector<std::pair<uint64_t, uint32_t>>& modules, bool inventoryComplete);

    // Stage 3: mapper-stub / pool-table-hiding residual verdict for one
    // orphan-page region. Returns true when the region produced a signal.
    bool EmitMapperPoolResidual(
        DeviceClient* device,
        SymbolEngine* symbols,
        const std::vector<KernelModuleInfo>& modules,
        const OrphanKernelPageRegion& region,
        bool tableViewKnown);
    void NoteMapperWatchResidue(const std::wstring& layer, uint64_t physicalAddress);
    void NoteWatchTiWriteIfNeeded(const KmonEvent& event);
    bool GetLiveTargets(DeviceClient** device, SymbolEngine** symbols) const;
    AddressSpaceDescriptor ObservationAddressSpace() const;
    struct DiagnosticSubject
    {
        DiagnosticSubject(uint32_t pid) : Pid(pid) {}
        DiagnosticSubject(const ObservationIdentity& identity) : Pid(identity.ProcessId), Observation(&identity) {}
        uint32_t Pid;
        const ObservationIdentity* Observation = nullptr;
    };
    bool EmitUnique(
        const std::wstring& kind,
        const std::wstring& key,
        const std::wstring& driver,
        const std::wstring& layer,
        const std::wstring& summary,
        const std::wstring& notes,
        DiagnosticSubject subject = 0,
        const std::map<std::wstring, std::wstring>& evidence = {});
    bool EmitUniqueBounded(
        size_t limit,
        size_t* emitted,
        size_t* deferred,
        const std::wstring& kind,
        const std::wstring& key,
        const std::wstring& driver,
        const std::wstring& layer,
        const std::wstring& summary,
        const std::wstring& notes);
    void EmitMappedResidue(
        const std::wstring& key,
        const std::wstring& driver,
        const std::wstring& layer,
        const std::wstring& summary,
        const std::wstring& notes);
    std::wstring MakeEmittedKey(const std::wstring& key, uint32_t processId) const;
    void ClearEmittedKey(const std::wstring& key);
    void ClearEmittedKeyForPid(const std::wstring& key, uint32_t processId);
    void NoteDriverLoad(const KmonEvent& event);
    // P0: remember a lifecycle unload so the module diff does not report a
    // legitimate unload as a hiding event.
    void NoteDriverUnload(const KmonEvent& event);
    void ArmMapperWatch(const KmonEvent& event);
    void MaybeEmitShortLived(const KmonEvent& unloadEvent);
    void EnableLoggingForPid(uint32_t pid);
    void NoteLoggingFailure(uint32_t pid, uint64_t created, bool qualified, bool unconfirmed);
    void ReleaseProcessLogging(DeviceClient* device, uint32_t pid, uint64_t created, const wchar_t* priorRejection = nullptr);
    bool NoteWatchActivityTask(uint32_t pid, const std::wstring& task);
    struct HandleWatchState
    {
        KmonHandleHistory Files;
        uint64_t GraphCreated = 0;
        uint64_t GraphAfter = 0;
    };
    struct HandleScanOwner
    {
        ObservationIdentity Identity;
        std::shared_ptr<HandleWatchState> Watch;
        uint64_t BeforeAcquisition = 0;
    };
    HandleScanOwner BeginHandleScan(uint32_t pid);
    bool HandleScanCurrentLocked(const HandleScanOwner& owner) const;
    bool ObserveFileScanOwner(HandleScanOwner& owner, bool after, DeviceClient* device, SymbolEngine* symbols,
        uint64_t& acquisition);
    void FinishWatchedFileSnapshot(HandleScanOwner& owner, const std::vector<NativeHandleEntry>& entries,
        const KmonMemoryReader& read, DeviceClient* device, SymbolEngine* symbols);
    bool PinHandleGraphOwner(HandleScanOwner& owner, ObservedProcessHandle& pin);
    void FinishWatchedHandleGraph(const HandleScanOwner& owner, const ObservedProcessHandle& pin,
        const HandleTableScanResult& result, const std::wstring* failure);
    void ClearHandleScanDiagnostic(const std::wstring& key, const ObservationIdentity& identity);
    void ScanWatchedHandleTables();
    void ScanWatchedHandleCapabilities();
    void DrainIotraceEvents();
    void PromoteNamedWatchPid(uint32_t pid);
    void EnableLoggingForWatchTargets();
    void PruneStalePromotedWatches();
    bool ResolveKernelImageName(uint32_t pid, std::wstring* name);
    void RecordEvent(KmonEvent&& event);
    void RecordEventImpl(KmonEvent& event, std::shared_ptr<KmonEvent> pending, KmonRecordCost* cost);
    // Reserve under RingMutex after append. Wait only after releasing it.
    class LogTurn
    {
    public:
        explicit LogTurn(KernelMonitor& owner) noexcept;
        LogTurn(const LogTurn&) = delete;
        LogTurn& operator=(const LogTurn&) = delete;
        ~LogTurn();
        void Acquire();

    private:
        KernelMonitor& Owner;
        const uint64_t Position;
        std::unique_lock<std::mutex> Lock;
    };
    bool WriteLogLine(const KmonEvent& event, LogTurn& turn, KmonRecordCost* cost = nullptr);
    bool EnqueuePrint(const KmonEvent& event);
    using StoredEvent = std::shared_ptr<const KmonEvent>;
    std::vector<StoredEvent> RingSnapshot(size_t maxCount) const;
    void ClearRing(bool resetSequence);
    bool EnsureLogOpenLocked();
    void CloseLogLocked();
    void RotateLogLocked();
    std::wstring BuildLogFilePath(int rotationIndex) const;

    // Stop calls DisarmIotrace while holding the same lifecycle lock.
    mutable std::recursive_mutex LifecycleMutex;
    mutable std::mutex LoggingControlMutex;
    mutable std::mutex IotraceMutex;
    mutable std::mutex StateMutex;
    KmonOptions Options;
    std::atomic<bool> Active{false};
    std::atomic<bool> StopRequested{false};
    std::thread Worker;
    std::thread Collector;
    std::thread LayoutWorker;
    ProcessLayoutMonitor LayoutMonitor;
    HiddenProcessScheduler HiddenScheduler;
    bool LayoutAllProcesses = true;
    static constexpr size_t LayoutAdmissionLimit = KmonLayoutQueue::Capacity;
    static constexpr size_t LayoutChangeReserve = KmonLayoutQueue::Capacity - KmonLayoutQueue::ClassCapacity;
    KmonLayoutQueue LayoutCandidates;
    std::atomic<uint64_t> LayoutChecked{0};
    std::atomic<uint64_t> LayoutRejected{0};
    std::atomic<uint64_t> LayoutExpired{0};
    std::atomic<uint64_t> LayoutMaxQueueWaitMs{0};
    std::atomic<uint64_t> LayoutMaxSourceWaitMs{0};
    std::atomic<uint64_t> LayoutMaxServiceGapMs{0};
    uint64_t LayoutLastServiceMs = 0;
    std::wstring LayoutMaxServiceGapBefore;
    std::thread CaptureWorker;
    std::thread CaptureWriter;
    std::atomic<bool> CaptureStopping{false};
    std::atomic<uint64_t> CaptureStopDeadlineMs{0};
    std::atomic<bool> WriterStopping{false};
    std::atomic<bool> CaptureWorkerDone{false};
    std::atomic<bool> CaptureWriterDone{false};
    struct CaptureRequest
    {
        uint64_t Id = 0;
        uint64_t Address = 0;
        uint64_t Size = 0;
        uint64_t Offset = 0;
        uint64_t SubmittedMs = 0;
        uint64_t QueuedMs = 0;
        uint64_t EventTimestamp = 0;
        uint64_t MappingGeneration = 0;
        ObservationMapping Mapping;
        uint64_t RootCr3 = 0;
        uint64_t ReadBytes = 0;
        uint64_t FailedBytes = 0;
        uint64_t SkippedBytes = 0;
        uint64_t DiscardableUnreadableBytes = 0;
        std::vector<uint8_t> KernelImageHeader;
        ObservationIdentity Identity;
        std::wstring Role;
        std::wstring Key;
    };
    struct CapturedPage
    {
        uint64_t Id = 0;
        uint64_t Address = 0;
        uint64_t Offset = 0;
        uint64_t RequestedBytes = 0;
        uint64_t FirstDelayMs = 0;
        uint64_t RequestAgeAtReadStartMs = 0;
        uint64_t ReadDurationMs = 0;
        KmonPageIo Io;
        std::wstring PublishedHash;
        uint64_t RootCr3 = 0;
        ObservationContext Context;
        std::wstring Role;
        std::vector<uint8_t> Bytes;
        KmonPublicationStamp Publication;
    };
    struct CapturedEvidence
    {
        uint64_t Id = 0;
        EvidenceBundle Bundle;
        IssuedEvidenceArrival Arrival;
        IssuedEventClocks EventClocks;
        IssuedEvidenceMapping Mapping;
        KmonArtifactIo Io;
        KmonPublicationStamp Publication;
    };
    uint64_t QueueEvidenceBundle(EvidenceBundle bundle, KmonAcquisitionWindow acquisition = {}, IssuedEvidenceArrival arrival = {},
        IssuedEventClocks eventClocks = {}, IssuedEvidenceMapping mapping = {}, KmonArtifactReads reads = {});
    struct CapturedIrp
    {
        std::wstring CollectionId;
        std::shared_ptr<const PendingIrpEvidenceArtifact> Artifact;
        std::shared_ptr<IrpRetentionPolicy::Ticket> Retention;
        KmonPublicationStamp Publication;
    };
    bool QueueIrpCapture(std::shared_ptr<const PendingIrpEvidenceArtifact> artifact, KmonAcquisitionWindow acquisition = {});
    KmonPublicationResult PersistIrpCapture(const CapturedIrp& capture) noexcept;
    KmonPublicationResult CloseIrpCollection() noexcept;
    IrpRetentionQueue<CapturedIrp> CapturedIrps;
    IrpRetentionPolicy IrpRetention;
    std::atomic<uint64_t> IrpCapturesQueued{0}, IrpCapturesWritten{0}, IrpCapturesFailed{0}, IrpCapturesDropped{0};
    std::atomic<uint64_t> IrpCapturesUnavailable{0};
    std::atomic<uint64_t> IrpCaptureBytes{0};
    std::atomic<uint64_t> IrpClaimsWritten{0}, IrpClaimsUnavailable{0};
    std::atomic<uint64_t> IrpCaptureLedgerFailed{0};
    std::atomic<uint64_t> IrpReferenceBytes{0};
    std::atomic<uint64_t> IrpReferencesCreated{0}, IrpReferencesReused{0}, IrpReferencesFailed{0};
    std::atomic<uint64_t> IrpJournalCapturesCommitted{0}, IrpJournalCapturesFailed{0}, IrpJournalLedgerFailed{0};
    std::atomic<bool> IrpJournalLedgerCommitted{false};
    void BindEvidenceOrigin(EvidenceBundle& bundle, const std::wstring& captureId,
        uint64_t nativeEpochBefore, uint64_t nativeEpochAfter) const;
    uint64_t QueueImageReadSet(const ObservationRoutedReadSet& reads, const ObservationIdentity& identity,
        const std::wstring& image, uint64_t imageBase, const ExecutableSweepReference* reference = nullptr,
        const std::wstring& sliceJson = L"", const ExecutableSliceTrace* slice = nullptr,
        const ImageSweepContext* sweep = nullptr, const std::vector<ExecutablePageResult>* pages = nullptr,
        uint64_t retentionEpisode = 0, KmonAcquisitionWindow acquisition = {}, KmonArtifactReads sourceReads = {});
    struct CapturedImageReads
    {
        uint64_t Id = 0;
        std::wstring CollectionId;
        ObservationIdentity Identity;
        std::wstring Payload;
        bool HasReference = false;
        bool HasSliceInputs = false;
        ExecutableSweepReference Reference;
        std::shared_ptr<ImageRetentionPolicy::Ticket> Retention;
        std::wstring Json;
        std::wstring SliceJson;
        std::optional<ImageSweepContext> Sweep;
        KmonArtifactIo Io;
        KmonPublicationStamp Publication;
    };
    struct ReadyImageSweep
    {
        std::optional<ImageSweepManifest> Manifest;
        KmonSweepIo Io;
    };
    KmonPublicationResult PersistImageReadSet(CapturedImageReads& reads, ReadyImageSweep* ready = nullptr) noexcept;
    KmonPublicationResult CloseImageReadCollection() noexcept;
    EvidenceJournalCommit JournalImageFiles(EvidenceJournalTransaction transaction,
        std::function<bool(HANDLE)> admitOutput = {}) noexcept;
    std::unique_ptr<EvidenceJournal> ImageJournal; // Capture writer only; owns publication leases.
    bool ImageJournalPrivate = false; // Existing files checked once when IRP joins the journal.
    std::unique_ptr<EvidenceStoreLease> ImageStoreLease; // Held before the first original file until closure.
    bool EnsureImageStoreLease(std::wstring* error) noexcept;
    std::atomic<uint64_t> ImageStoreAdmissionFailed{0};
    std::atomic<uint64_t> ImageJournalReadsCommitted{0}, ImageJournalReadsFailed{0};
    std::atomic<uint64_t> ImageJournalSweepsCommitted{0}, ImageJournalSweepsFailed{0};
    std::atomic<uint64_t> ImageJournalIndexFailed{0}, ImageJournalCloseFailed{0};
    std::atomic<bool> ImageJournalClosed{false};
    void RecordImageSweepPublication(const CapturedImageReads& reads, bool rawWritten, bool recipeWritten,
        bool referenceWritten, const std::wstring& rawHash, const std::wstring& recipeHash, ReadyImageSweep* ready) noexcept;
    void PersistImageSweepManifest(const ImageSweepManifest& manifest, KmonSweepIo io = {}) noexcept;
    KmonPublicationResult CloseImageSweepManifests() noexcept;
    ImageSweepManifestStore ImageSweepManifests; // Capture writer only.
    std::atomic<uint64_t> ImageSweepManifestsWritten{0}, ImageSweepManifestsFailed{0}, ImageSweepManifestBytes{0};
    std::atomic<uint64_t> ImageSweepManifestPending{0}, ImageSweepManifestAdmissionDenied{0}, ImageSweepManifestEntryDrops{0};
    std::atomic<uint64_t> ImageSweepsStarted{0}, ImageSweepTerminalsObserved{0}, ImageSweepMetadataFailures{0};
    ImageRetentionQueue<CapturedImageReads> CapturedImageReadSets;
    ImageRetentionPolicy ImageRetention;
    ImageReadDropCounters ImageReadDrops;
    std::atomic<uint64_t> ImageReadsQueued{0}, ImageReadsWritten{0}, ImageReadsFailed{0};
    std::atomic<uint64_t> ImageReadsBytes{0}, ImageReadsLedgerFailed{0};
    std::atomic<uint64_t> ImageReferenceBlobsCreated{0}, ImageReferenceBlobsReused{0}, ImageReferenceBlobsFailed{0};
    std::atomic<uint64_t> ImageReferenceBytes{0}, ImageReferencesMissing{0};
    std::atomic<uint64_t> ImageSlicesQueued{0}, ImageSlicesWritten{0}, ImageSlicesFailed{0}, ImageSlicesUnavailable{0}, ImageSliceBytes{0};
    std::atomic<uint64_t> ImageSliceClaimsWritten{0}, ImageSliceClaimsUnavailable{0};
    std::atomic<uint64_t> ImageSweepClaimsWritten{0}, ImageSweepClaimsUnavailable{0};
    KmonPublicationResult PersistEvidenceBundle(CapturedEvidence& evidence) noexcept;
    KmonPublicationResult PersistCapturedPage(CapturedPage& page) noexcept;
    std::array<KmonPublicationPending, KmonPublicationFamilies> PublicationPending(uint64_t now) const;
    bool PublicationDrainComplete() const;
    KmonPublicationTimings PublicationTimings;
    KmonPublicationResult CloseEvidenceCollection() noexcept;
    std::atomic<uint64_t> EvidenceCollectionEpoch{KmonHuntQueryEpochSeed()};
    std::wstring EvidenceCollectorScope = NewEvidenceScope();
    KmonWorkQueue<CapturedEvidence> CapturedEvidenceBundles{64};
    std::atomic<uint64_t> EvidenceQueued{0};
    std::atomic<uint64_t> EvidenceWritten{0};
    std::atomic<uint64_t> EvidenceFailed{0};
    std::atomic<uint64_t> EvidenceDropped{0};
    std::atomic<uint64_t> EvidenceBytes{0};
    std::atomic<size_t> EvidencePublicationReceiptBytes{0};
    std::atomic<size_t> EvidenceArrivalReceiptBytes{0};
    std::atomic<size_t> EvidenceEventTimeReceiptBytes{0};
    std::atomic<size_t> EvidenceMappingReceiptBytes{0};
    std::atomic<size_t> EvidenceAllocationReceiptBytes{0};
    std::atomic<uint64_t> EvidenceLedgerFailed{0};
    KmonWorkQueue<TiEventRecord> CollectedTi{2048};
    KmonWorkQueue<TimelineEvent> CollectedLive{2048};
    KmonWorkQueue<CaptureRequest> PriorityCaptures{256};
    KmonWorkQueue<CaptureRequest> ContinuedCaptures{256};
    KmonCaptureTimings CaptureTimings;
    KmonWorkQueue<CapturedPage> CapturedPages{512};
    // Only the queue owns a pending diagnostic. The consumer moves
    // its owner into the read-only ring after filtering.
    KmonWorkQueue<std::shared_ptr<KmonEvent>> PipelineEvents{KmonDiagnosticCapacity, KmonDiagnosticThrottle};
    KmonDiagnosticCursor DiagnosticCursor;
    // Empty outside the owned pressure trial. Allocate before starting
    // producers and read only after both joins. No growth under the lock.
    struct DiagnosticAdmission { uint64_t InsertedUs = 0; size_t DepthBefore = 0; };
    std::vector<DiagnosticAdmission> DiagnosticAdmissions;
    KmonDiagnosticTail PreviousDiagnosticTail;
    KmonWorkQueue<ExecutableRegionObservation> CapturedRegions{2048};
    struct CandidateCaptureState
    {
        uint64_t LastAttemptMs = 0;
        bool Persisted = false;
    };
    // Capture state is shared with the writer and guarded by CapturesMutex.
    std::map<uint64_t, CandidateCaptureState> CandidateCaptures;
    std::atomic<uint64_t> NextCaptureId{1};
    std::atomic<uint64_t> CollectorLastMs{0};
    std::atomic<uint64_t> CollectorMaxGapMs{0};
    std::atomic<uint64_t> CollectionLost{0};
    // Native ETW returns a ULONG, leaving this value available for an unknown count.
    static constexpr uint64_t UnknownTiSessionLoss = UINT64_MAX;
    std::atomic<uint64_t> TiSessionLost{UnknownTiSessionLoss};
    void AddTiSessionLossEvidence(KmonEvent& event) const;
    std::atomic<bool> TiAvailable{false};
    std::atomic<uint64_t> CaptureQueued{0};
    std::atomic<uint64_t> CaptureFailed{0};
    std::atomic<uint64_t> CaptureReadBytes{0};
    std::atomic<uint64_t> CaptureBackpressureWaits{0};
    std::atomic<uint64_t> CaptureBackpressureRelieved{0};
    std::atomic<uint64_t> CaptureBackpressureTimeouts{0};
    std::atomic<uint64_t> CaptureBackpressureUs{0};
    std::atomic<uint64_t> CaptureReadFailedBytes{0};
    std::atomic<uint64_t> CaptureUnreadableBytes{0};
    std::atomic<uint64_t> CaptureDiscardableUnreadableBytes{0};
    std::atomic<uint64_t> CaptureKernelContinuations{0};
    std::atomic<uint64_t> CaptureRootLayoutResolutions{0};
    std::atomic<uint64_t> CaptureRootIdentityChecks{0};
    std::atomic<uint64_t> CaptureReadFailedRequests{0};
    std::atomic<uint64_t> CaptureFallbackPages{0};
    std::atomic<uint64_t> CaptureTraversed{0};
    uint64_t ShutdownLayoutProcessed = 0;
    uint64_t ShutdownReferencesProcessed = 0;
    uint64_t ShutdownDrainMs = 0;
    uint64_t ShutdownEventsProcessed = 0;
    uint64_t ShutdownEventsUnanalyzed = 0;
    std::atomic<uint64_t> CaptureFirstMaxMs{0};
    std::atomic<uint64_t> UserScanCursor{0};
    std::atomic<uint64_t> UserOldestScanMs{0};
    std::atomic<uint64_t> AnalysisBudgetExceeded{0};
    std::atomic<uint64_t> AnalysisLastCompleteMs{0};
    std::atomic<uint64_t> ImageRemainingPages{0};
    std::atomic<uint64_t> ImageLastCompleteMs{0};
    uint64_t NextPipelineStatusMs = 0;
    uint32_t HighPriorityPidCursor = 0;
    uint32_t WatchedUserPidCursor = 0;
    uint32_t BackgroundPidCursor = 0;
    std::map<std::pair<uint32_t, uint64_t>, uint64_t> UserLastScanMs;
    std::map<std::pair<uint32_t, uint64_t>, uint64_t> UserLayoutLeads;
    uint32_t UrgentUserPidCursor = 0;
    KmonReferenceSchedule WatchedReferenceSchedule;
    std::atomic<uint64_t> UserMemoryAnalysisYields{0};
    std::map<std::pair<uint32_t, uint64_t>, uint64_t> HeapPageCursors;


    struct ImageVerificationWork
    {
        KmonImageObservationDebt Scheduling;
        executable_image::DiskPeMetadata Reference;
        ExecutableSweep Sweep;
        ImageSweepIdentity RecordingSweep;
        uint64_t RecordingSlice = 0;
        uint64_t RetentionEpisode = 0; // Collector work/requalification episode, not an OS mapping generation.
        ObservationIdentity Identity;
        std::wstring Path;
        uint64_t Base = 0;
        uint64_t LastAttemptMs = 0;
        uint64_t LastUsedMs = 0;
        uint64_t LastReferenceCheckMs = 0;
        uint64_t PreparationId = 0, PreparationQueuedMs = 0, ReferenceRetryAfterMs = 0;
        uint64_t LastPreparationId = 0, ContentForMetadata = 0;
        uint64_t PreparationFinishedMs = 0, PreparationSuccessMs = 0, PreparationSuccessEpisode = 0;
        bool PreparationFailed = false, PreparationCancelled = false;
        ImageReferencePreparation::Outcome PreparationOutcome = ImageReferencePreparation::Outcome::Cancelled;
        uint64_t ContentPreparationId = 0, ContentQueuedMs = 0, ContentRetryAfterMs = 0;
        uint64_t LastContentPreparationId = 0, ContentFinishedMs = 0, ContentSuccessMs = 0;
        uint64_t ContentSuccessEpisode = 0, ContentExpired = 0;
        bool ContentCancelled = false;
        ImageReferencePreparation::Outcome ContentOutcome = ImageReferencePreparation::Outcome::Cancelled;
        uint64_t LastSweepMs = 0;
        uint64_t NextSweepDueMs = 0;
        uint64_t SweepSchedulingTurns = 0;
        uint64_t CompletionPriorityTurns = 0;
        uint64_t BulkProgressTurns = 0;
        // Scheduling history only: never restores sweep bytes or a verdict.
        uint64_t PriorTraversalMs = 0;
        bool Loaded = false;
        bool LayoutIdentityReported = false;
        bool ManifestChecked = false;
        bool ManifestMatches = false;
        size_t ObjectCursor = 0;
        std::map<std::pair<uint32_t, uint32_t>, std::wstring> ObjectReports;
        std::map<uint32_t, uint64_t> ReportedHashes;
        uint64_t PermissionCursor = 0;

        bool MatchesRequest(const std::wstring& path, uint64_t base, const ObservationIdentity& identity) const
        {
            return Path == path && Base == base && Identity.SameCanonicalKey(identity) &&
                Identity.Eprocess == identity.Eprocess && Identity.SessionKnown == identity.SessionKnown &&
                (!identity.SessionKnown || Identity.SessionId == identity.SessionId);
        }
    };
    void RecordGameObjectPass(const std::wstring& path, const ObservationIdentity& identity,
        ImageVerificationWork& image, const std::vector<GameObjectObservation>& observations);
    // Borrowed by one synchronous fixture call. Never retained by a work item or worker.
    struct ReferenceAdmissionTiming
    {
        uint64_t OpenBeginUs = 0, OpenEndUs = 0, ComparedUs = 0, ClosedUs = 0, SubmitUs = 0;
        executable_image::DiskIdentityResult Comparison = executable_image::DiskIdentityResult::Unavailable;
        bool Opened = false, Closed = false;
    };
    enum class ImageReferenceUse { Direct, RoutedComparison };
    ImageVerificationWork* FindImageWork(const std::wstring& path, uint64_t base,
        const ObservationIdentity& identity, bool* referenceUnavailable = nullptr,
        ImageVerificationWork** admitted = nullptr, bool discovery = true,
        ReferenceAdmissionTiming* timing = nullptr, ImageReferenceUse use = ImageReferenceUse::Direct);
    std::wstring ImageSchedulingJson(uint64_t now) const;
    struct ImageContentHandoff
    {
        uint64_t Candidates = 0, Queued = 0, Busy = 0, NoSlot = 0;
        uint64_t NotDue = 0, NoBudget = 0, Refused = 0, Faults = 0;
        std::wstring Json() const;
    } ContentHandoff;
    std::optional<ImageReferencePreparation::MetadataApplication> MetadataProbe;
    // One advisory lookup, owned by the analysis worker. Never retain a
    // pointer into ImageWork across eviction, replacement or shutdown.
    struct DeferredImageContent
    {
        std::wstring Key;
        uint64_t Ticket = 0, Episode = 0;
    } DeferredContent;
    uint64_t TakeDeferredContent();
    void StartRequestedContent(ImageVerificationWork& work, ImageReferencePreparation::Result& result,
        uint64_t drainStartUs, uint64_t budgetMs);
    void ApplyImageReferenceResults(uint64_t drainStartUs = UINT64_MAX, uint64_t drainBudget = 0);
    void QueueImageReferenceContent(ImageVerificationWork& work, bool handoff = false);
    std::unique_ptr<ImageReferencePreparation> ImageReferences = std::make_unique<ImageReferencePreparation>(
        ImageReferencePreparation::Kind::Metadata, ImageReferencePreparation::Loader{}, AnalysisIdle);
    std::unique_ptr<ImageReferencePreparation> ImageContents = std::make_unique<ImageReferencePreparation>(
        ImageReferencePreparation::Kind::Content, ImageReferencePreparation::Loader{}, AnalysisIdle);
    KmonImageTimings ImageTimings;
    uint64_t ImageWorkEvicted = 0, ImageDebtPriorityTurns = 0;
    std::array<std::array<uint64_t, 2>, 2> ImageOrdinaryTurns{};
    GameBuildManifest GameManifest;
    bool GameManifestActive = false;
    std::map<std::wstring, ImageVerificationWork> ImageWork;
    static constexpr size_t ImageWorkCapacity = 2048;
    static constexpr size_t ImageWatchReserve = 256;
    size_t ImageWorkAdmissionLimit(uint32_t pid, bool* watched);
    uint64_t ImageAdmissionDeferred = 0;
    uint64_t ImageWatchAdmissionDeferred = 0;
    uint64_t NextImageAdmissionReportMs = 0;
    struct ImageRescanDelay
    {
        BY_HANDLE_FILE_INFORMATION FileIdentity{};
        FILE_BASIC_INFO FileBasicIdentity{};
        FILE_ID_INFO FileId{};
        uint64_t DueMs = 0;
        uint64_t TraversedMs = 0;
        uint64_t ExpiresMs = 0;
    };
    std::map<std::wstring, ImageRescanDelay> ImageRescanDelays;
    uint64_t ImageRescanDelayHits = 0;
    uint64_t ImageRescanHistoryHits = 0;
    void RememberImageRescanDelay(const ImageVerificationWork& work, uint64_t now);
    bool ImageRescanDelayed(const std::wstring& path, uint64_t base,
        const ObservationIdentity& identity, uint64_t now, uint64_t* priorTraversal = nullptr);
    std::array<std::array<std::pair<uint32_t, uint64_t>, 2>, 2> ImageSweepProcessCursors{};
    std::array<uint64_t, 2> ImageSweepGroupTurns{};
    std::array<std::array<uint64_t, 2>, 2> ImageSweepClassTurns{};
    uint64_t ImageBorrowedBackgroundTurns = 0;
    uint64_t ImageCompletionPriorityTurns = 0;
    uint64_t ImageBulkProgressTurns = 0;
    uint64_t NextImageSweepMs = 0;
    uint64_t ImageSweepTurns = 0;
    ImageVerificationWork* SelectImageSweepWork(uint64_t now);
    std::map<std::pair<uint32_t, uint64_t>, size_t> UserImageCursors;
    ExecutableRegionCatalog RegionCatalog{EvidenceCollectorScope};
    std::map<std::pair<uint32_t, uint64_t>, uint64_t> UserRegionCursors;
    std::map<std::pair<uint32_t, uint64_t>, uint64_t> UserPteCursors;
    std::atomic<uint64_t> CatalogRecords{0};
    std::atomic<uint64_t> CatalogEvicted{0};
    std::atomic<uint64_t> KpageResumeAddress{0};
    std::map<std::pair<uint64_t, uint32_t>, uint32_t> GraphicsSlotCursors;
    uint64_t KernelImageCursor = 0;
    uint32_t ChannelScanCursor = 0;
    size_t WfpCalloutCursor = 0;
    mutable std::mutex HuntMutex;
    KmonHuntIndex HuntIndex;
    KmonExecutablePages ExecutablePages;
    uint64_t NextPageCoverageTickMs = 0;
    std::map<std::pair<uint32_t, uint64_t>, uint32_t> UserThreadCursors;
    std::map<std::pair<uint32_t, uint64_t>, std::pair<size_t, uint64_t>> UserCallbackCursors;
    KmonReferenceQueue ExecutionReferences;
    uint64_t ExecutionReferenceDropped = 0;
    uint64_t ExecutionReferenceQueued = 0;
    uint64_t ExecutionReferenceProcessed = 0;
    uint64_t ExecutionReferenceExpired = 0;
    uint64_t ExecutionReferenceMaxWaitMs = 0;
    size_t ExecutionReferencePeak = 0;
    std::map<std::wstring, uint64_t> ExecutionReferenceQueueDropsByRole;
    std::map<std::wstring, size_t> ReferenceScanCursors;
    uint64_t ReferenceCursorEvicted = 0;
    bool ServicingAnalysis = false;

    TiSubscriber* Ti = nullptr;
    TimelineStore* Timeline = nullptr;
    DeviceClient* Device = nullptr;
    SymbolEngine* Symbols = nullptr;

    mutable std::mutex WatchMutex;
    std::unordered_set<uint32_t> WatchPids;
    std::unordered_set<uint32_t> WatchExplicitPids;
    std::vector<std::wstring> WatchNamesLower;
    std::vector<std::wstring> WatchDriversLower;
    std::unordered_set<uint32_t> WatchPromotedPids;
    std::unordered_map<uint32_t, uint64_t> WatchPromotedCreated;
    // Descendants of watched processes (loader -> 2nd stage) that were
    // auto-promoted; child pid -> parent pid. Pruned on liveness, not by
    // watch-name re-enumeration, so differently-named stages stay watched.
    std::unordered_map<uint32_t, uint32_t> WatchChildPids;
    // First-seen TI task names per watched pid backing loader.activity.
    std::unordered_map<uint32_t, std::unordered_set<std::wstring>> WatchActivityTasks;
    // Worker-owned snapshots; WatchMutex protects lifecycle/reset access.
    std::map<uint32_t, std::shared_ptr<HandleWatchState>> HandleWatches;
    uint32_t WatchHandleLastPid = 0;
    uint32_t WatchFileTypeIndex = 0;
    bool WatchFileTypeKnown = false;
    KmonChannelLayout ChannelLayout;
    // Iotrace state (guard with WatchMutex): armed flag for the worker
    // drain loop, target name for evidence, and first-seen (pid, ioctl)
    // pairs so the tail shows the traffic shape without a firehose.
    bool IotraceActive = false;
    std::wstring IotraceDriverName;
    std::set<std::pair<uint32_t, uint64_t>> IotraceSeen;
    bool IotraceSeenCapNoted = false;
    std::unordered_map<uint32_t, uint64_t> LoggingEnabledPids;
    struct LoggingFailure { uint64_t Created = 0; bool Unconfirmed = false; };
    std::unordered_map<uint32_t, LoggingFailure> LoggingFailedPids;
    HiddenProcessHints ProcessHints;
    std::unordered_set<uint32_t> EmittedUnnamedPids;
    std::unordered_set<std::wstring> EmittedMapperKeys;
    struct RecentDriverLoad
    {
        std::wstring Base;
        std::wstring Path;
        std::wstring PathClass;
        uint64_t Timestamp = 0;
    };
    std::deque<RecentDriverLoad> RecentLoads;
    // P0 module inventory baseline. ModuleBaselineValid false means no
    // baseline was captured yet; the first scan after that only records the
    // baseline and never emits.
    struct ModuleInventoryEntry
    {
        std::wstring Name;
        uint64_t Base = 0;
        uint64_t Size = 0;
    };
    std::vector<ModuleInventoryEntry> ModuleBaseline;
    bool ModuleBaselineValid = false;
    uint64_t ModuleBaselineTickMs = 0;
    // P1 cross-view cursor: the service-key/image-file probe rotates over the
    // module list so no single scan tick pays for every module.
    uint64_t EvidenceAsymmetryCursor = 0;
    void ScanDriverEvidenceAsymmetry(
        const std::vector<std::pair<std::wstring, std::wstring>>& modules,
        const std::set<std::wstring>& divergenceStems,
        const std::set<std::wstring>& chainBreakStems,
        const std::set<std::wstring>& tamperStems);
    // Lifecycle unload correlation window for the module diff.
    struct RecentDriverUnload
    {
        std::wstring Base;
        uint64_t Timestamp = 0;
    };
    std::deque<RecentDriverUnload> RecentUnloads;
    // P1 driver tamper baselines, keyed by image stem. Populated when a load
    // event is observed; the DRIVER_OBJECT walk merges in the identity fields
    // on first sight and compares them on every later pass. Worker thread
    // only; guarded by WatchMutex.
    std::map<std::wstring, KmonDriverIdentitySnapshot> DriverTamperBaselines;
    struct DriverConfirmation
    {
        KmonRepeatObservation Image;
        KmonRepeatObservation Fields;
    };
    std::map<std::wstring, DriverConfirmation> DriverTamperStrikes;
    std::map<std::wstring, uint64_t> DriverTamperLastCheckMs;
    std::vector<std::wstring> DriverTamperOrder;
    uint64_t DriverTamperCursor = 0;
    uint64_t DriverTamperChecks = 0;
    void ScanDriverTamper();
    void ScanKernelImageIntegrity();
    bool RecordDriverImageBaseline(
        const std::wstring& stem,
        uint64_t base,
        uint64_t size,
        DeviceClient* device);
    // Two-scan confirmation so a transient enumeration race cannot print a
    // hiding verdict. Key is "<kind>:<basename>".
    // Anomaly memory for the module diff. The accepted baseline advances on
    // every scan, so a persistent anomaly (a module that stays gone) is
    // re-confirmed from here instead of from the per-scan diff, which would
    // report it only once.
    struct PendingModuleAnomaly
    {
        KmonModuleDiffKind Kind = KmonModuleDiffKind::None;
        std::wstring Name;
        uint64_t Base = 0;
        uint64_t Size = 0;
        uint64_t PreviousBase = 0;
        uint32_t Strikes = 0;
    };
    std::map<std::wstring, PendingModuleAnomaly> ModulePending;
    uint64_t ModuleScans = 0;
    // R1/R2: two-scan confirmation for the kernel-context cross-view and the
    // loader link integrity, so a load/unload race inside one scan can neither
    // print a verdict nor corroborate the host-side diff.
    std::map<std::wstring, KmonRepeatObservation> KernelViewPending;
    uint64_t NextKernelViewScanTickMs = 0;
    // P0 follow-up: the driver object type-list sweep costs a chain walk plus
    // one read per unknown candidate, so it runs on its own cadence and only
    // speeds up inside a mapper watch window.
    uint64_t NextTypeListScanTickMs = 0;
    struct MapperWatchFingerprint
    {
        std::unordered_set<std::wstring> Unloaded;
        std::unordered_set<std::wstring> Piddb;
        std::unordered_set<std::wstring> Hash;
        uint32_t PiddbElementCount = 0;
        uint32_t UnloadedSlotCount = 0;
        bool PiddbTruncated = false;
        bool HashTruncated = false;
        bool Complete = false;
    };
    MapperWatchFingerprint MapperWatchLast;
    std::wstring MapperWatchDriver;
    std::wstring MapperWatchId;
    std::unordered_map<std::wstring, uint64_t> MapperWatchEmitTick;
    std::atomic<uint64_t> MapperWatchUntilMs{0};
    std::atomic<uint64_t> MapperWatchOriginMs{0};
    std::atomic<bool> MapperWatchDeepPfnPending{false};
    bool MapperWatchHasResidue = false;
    bool MapperWatchHasOverlaySlot = false;
    std::unordered_set<uint32_t> MapperWatchTiWritePids;
    std::unordered_set<uint64_t> MapperWatchResiduePfns;

    struct CfgDataPtrSite
    {
        uint64_t SlotVa = 0;
        std::wstring ModuleLeaf;
    };
    std::vector<CfgDataPtrSite> CfgDataPtrSites;
    uint64_t CfgDataPtrNtosBase = 0;

    mutable std::mutex RingMutex;
    KmonEventStorage<KmonEvent> Ring;
    uint64_t NextSequence = 1;
    uint64_t NextLogTurn = 0;

    mutable std::mutex PrintMutex;
    std::deque<KmonEvent> PrintQueue;
    std::atomic<bool> LiveOutput{false};
    std::atomic<uint64_t> ThrottleWindowStartMs{0};
    std::atomic<uint32_t> ThrottleWindowCount{0};
    std::atomic<uint64_t> ThrottleSuppressed{0};

    mutable std::mutex LogMutex;
    std::condition_variable LogReady;
    uint64_t ServingLogTurn = 0;
    size_t WaitingLogTurns = 0;
    std::unique_ptr<EvidencePrivacyGuard> LogPrivacy;
    std::wstring LogPrivacyError;
    HANDLE LogHandle = INVALID_HANDLE_VALUE;
    uint64_t LogCurrentBytes = 0;
    std::wstring LogActivePath;
    int LogActiveRotation = 0;
    uint64_t LogRotateBytes = 100ull * 1024ull * 1024ull;
    uint32_t LogRotateCount = 5;
    uint64_t LogLastFlushTickMs = 0;

    // Sustained lsass remote-read tracking (process.credscan). Keyed by the
    // (caller pid << 32 | target pid) pair so a scraper interleaving two
    // targets cannot reset its own window. Worker thread only; reset on
    // Start().
    struct KmonCredscanWindow
    {
        uint64_t Count = 0;
        uint64_t WindowStartTimestamp = 0;
        uint64_t CallerCreateTime = 0;
        uint64_t TargetCreateTime = 0;
        bool Emitted = false;
    };
    std::map<uint64_t, KmonCredscanWindow> CredscanWindows;

    // In-flight identity/address/role dedupe plus a 256 MiB session budget.
    // Guarded by CapturesMutex; reset on Start().
    mutable std::mutex CapturesMutex;
    std::set<std::wstring> CapturedKeys;
    std::vector<std::wstring> CapturedFiles;
    uint64_t CapturedBytes = 0;

    std::atomic<uint64_t> EventsKept{0};
    std::atomic<uint64_t> EventsDropped{0};
    std::atomic<uint64_t> EventsLogged{0};
    std::atomic<uint64_t> EventsWatchMatched{0};
    std::atomic<uint64_t> TiIngested{0};
    std::atomic<uint64_t> LiveIngested{0};
    std::atomic<uint64_t> HiddenScans{0};
    std::atomic<uint64_t> MapperScans{0};
    std::atomic<uint64_t> PoolPeScans{0};
    std::atomic<uint64_t> KpageScans{0};
    std::atomic<uint64_t> HookScans{0};
    std::atomic<uint64_t> CpuHookScans{0};
    std::atomic<uint64_t> UserHostilityScans{0};
    std::atomic<uint64_t> MapperWatchArmedCount{0};
    std::atomic<uint64_t> MapperWatchScans{0};
    std::atomic<uint64_t> LoggingEnabledCount{0};
    std::atomic<uint64_t> LoggingFailedCount{0};
    std::atomic<uint64_t> LogBytesWritten{0};
    std::atomic<uint32_t> LogRotations{0};
    std::atomic<uint64_t> StartTickMs{0};
    std::atomic<uint64_t> LastEventTickMs{0};

    uint64_t TiCursorSequence = 0;
    uint64_t TiTraceGeneration = 0;
    uint64_t TiMissingSequences = 0;
    std::wstring TiHealthState;
    uint64_t LastTiIngestTickMs = 0;
    std::atomic<uint64_t> MaxTiIngestGapMs{0};
    KmonRegionHistory RegionHistory;
    // The collector owns this cursor until join. Only Stop publishes the final counts.
    TimelineStore::LivePosition LiveArm, LiveCursor;
    TimelineStore::DrainWatch LiveTiming;
    uint64_t LiveSourceRead = 0;
    uint64_t LiveSourceMissing = 0;
    struct LiveSourceFlow
    {
        // Collector and analysis update disjoint fields until Stop joins both.
        TimelineStore::LiveCounts Read{}, Queued{};
        TimelineStore::LiveCounts Ingested{}, DrainIngested{}, Hints{}, DrainHints{};
        bool Draining = false;
    } LiveFlow;
    std::wstring LiveSourceJson(const TimelineStore::LivePosition& fence) const;
    uint64_t KpageRegionOffset = 0;
    OrphanKernelPageContinuation KpageContinuation;
    uint64_t PoolPeEntryOffset = 0;
    uint64_t PoolPeAllocationAfter = 0;
    uint64_t PoolPeInteriorRound = 0;
    uint64_t MapperUnloadedAfter = 0;
    uint64_t MapperPiddbAfter = 0;
    uint64_t MapperHashAfter = 0;
    uint64_t DriverTypeListReportAfter = 0;
    DeferredQueueCursor WorkItemCursor;
    DeferredQueueCursor DpcQueueCursor;
    DeferredQueueCursor TimerQueueCursor;
    ::WnfCallbackCursor WnfCallbackCursor;
    PendingIrpCursor IrpCompletionCursor;
    uint64_t ByovdModuleAfter = 0;
    uint64_t NextPlatformEvidenceTickMs = 0;
    uint64_t CfgDataPtrInventoryIdentity = 0;
    uint64_t CfgDataPtrNextBuildTickMs = 0;
    struct CallbackCycle
    {
        KmonReferenceProgress References{0, 64};
        uint64_t Epoch = 0;
        bool Succeeded = false;
        bool Incomplete = false;
        bool Current(uint64_t epoch) const noexcept
        {
            return Epoch != 0 && Epoch == epoch;
        }
    };
    size_t CallbackReferenceCursor = 0;
    CallbackCycle CallbackPass;
    std::map<std::wstring, std::pair<uint64_t, std::vector<KernelCallbackRecord>>> ExecutionCallbackCache;
    std::map<std::wstring, std::map<std::wstring, std::wstring>> EvidenceSurfaceBaselines;
    // (Root, region start) -> (last probed target address, last use tick). WatchMutex.
    std::map<std::pair<uint64_t, uint64_t>, std::pair<uint64_t, uint64_t>> MapperTargetCursors;
    // Exact process generation -> next VirtualQueryEx address. WatchMutex.
    std::map<std::pair<uint32_t, uint64_t>, uint64_t> UserVmWalkCursors;
    // Exact process generation -> last attempted thread ID. WatchMutex.
    std::map<std::pair<uint32_t, uint64_t>, uint32_t> UserThreadStartCursors;
    std::map<std::pair<uint32_t, uint64_t>, uint64_t> UserModuleWalkCursors;
    std::map<std::wstring, KmonImageScanCursor> ImagePageCursors;
    uint64_t KernelImageAddressAfter = 0;
    struct GraphicsDispatchCursor
    {
        uint64_t Base = 0;
        uint64_t HeaderHash = 0;
        uint32_t Size = 0;
        uint32_t NextRva = 0;
    };
    std::map<std::wstring, GraphicsDispatchCursor> GraphicsDispatchCursors;
    struct SuspectProcess
    {
        uint32_t Pid = 0;
        uint64_t Eprocess = 0;
        uint64_t CreateTime = 0;
        uint64_t LastObservedMs = 0;
        std::wstring Image;
    };
    std::map<uint32_t, SuspectProcess> SuspectProcesses;
    KmonUserRuntimeTracker UserRuntimeTracker;
    struct ExecutionCursor
    {
        uint32_t Thread = 0;
        uint32_t KernelThread = 0;
        uint64_t Module = 0;
        KmonUserCallbackContinuation Callbacks;
        uint64_t LastObservedMs = 0;
    };
    std::map<std::pair<uint32_t, uint64_t>, ExecutionCursor> UserEvidenceCursors;
    std::map<std::pair<uint32_t, uint64_t>, KmonFileIdentity> UserFileIdentities;
    uint64_t WatchedHandleCursor = 0;
    uint64_t NextRegionFollowupTickMs = 0;
    bool RegionFollowupPending = false;
    // Stage 1: kernel-thread scan cadence and the two-scan confirmation that
    // keeps a thread-creation race from printing a hidden-thread verdict.
    std::map<std::wstring, KmonRepeatObservation> ThreadHiddenStrikes;
    // Stage 1b: ETHREAD-list DKOM confirmation, keyed by pid because the
    // verdict compares a whole process thread list against its accounting.
    std::map<std::wstring, KmonRepeatObservation> ThreadListDkomStrikes;
    std::atomic<uint64_t> ThreadScans{0};
    // Stage 2: inline-patch scan cadence plus the two-scan confirmation that
    // keeps a page-in or a hotpatch transition from printing a patch verdict.
    // The intervals are class constants because the worker loop and the layer
    // body both read them.
    static constexpr uint32_t kInlinePatchScanIntervalMs = 20000;
    static constexpr uint32_t kInlinePatchWatchScanIntervalMs = 10000;
    std::map<std::wstring, KmonRepeatObservation> InlinePatchStrikes;
    std::map<std::wstring, KmonRepeatObservation> CallbackRedirectStrikes;
    // Last completed batch address; resolved against the next live inventory.
    uint64_t CallbackRedirectCursor = 0;
    std::vector<uint64_t> CallbackRedirectBatch;
};

bool KmonEnsureKernelModuleView(SymbolEngine* symbols);
bool KernelMonitorLifecycleSelfTest();
bool KmonWindowsModulePathLooksInbox(const std::wstring& path);
std::wstring KmonBasenameLower(const std::wstring& path);
// P1: driver name stem -- basename lower case with a trailing ".sys"
// removed, so a TI load event ("\SystemRoot\...\x.sys") and a DRIVER_OBJECT
// name ("\Driver\x") key the same tamper baseline.
std::wstring KmonDriverNameStem(const std::wstring& name);
std::wstring KmonNormalizeDriverPath(const std::wstring& path);
std::wstring KmonClassifyDriverPath(const std::wstring& path);
bool KmonDriverPathIsInbox(const std::wstring& path);
bool KmonDriverPathHasFileDirectory(const std::wstring& path);
bool KmonPathLooksLikeSys(const std::wstring& path);
bool KmonIsWindowsBuiltinLeaf(const std::wstring& leaf);
bool KmonWindowsBuiltinPathLooksInbox(const std::wstring& path);
bool KmonTaskLooksLikeDriverObjectLoad(const std::wstring& task);
bool KmonTaskLooksLikeDriverObjectUnload(const std::wstring& task);
bool KmonTaskLooksLikeDeviceObject(const std::wstring& task);
bool KmonTaskLooksLikeRemoteInject(const std::wstring& task);
bool KmonTaskLooksLikeWindowHook(const std::wstring& task);
bool KmonTaskLooksLikeProcessImpairTask(const std::wstring& task);
std::wstring KmonExtractPayloadDriverName(const std::vector<TiPayloadField>& payload);
// P0: "loaded then hidden" kernel module inventory diff. The inventory view
// is the PsLoadedModuleList image NtQuerySystemInformation reports, and the
// verdict is event symmetry -- a change that no load/unload lifecycle event
// explains -- never a name allowlist, so a driver that keeps its image in the
// loader list while dropping its identity is still reported. Fail-closed:
// with either snapshot empty nothing is concluded.
struct KmonModuleInventoryView
{
    std::wstring Name;   // basename, lower case
    uint64_t Base = 0;
    uint64_t Size = 0;
};

struct KmonModuleDiffRecord
{
    KmonModuleDiffKind Kind = KmonModuleDiffKind::None;
    std::wstring Name;
    uint64_t Base = 0;
    uint64_t Size = 0;
    uint64_t PreviousBase = 0;
    std::wstring Layer;
};

std::vector<KmonModuleDiffRecord> KmonDiffModuleInventory(
    const std::vector<KmonModuleInventoryView>& previous,
    const std::vector<KmonModuleInventoryView>& current,
    const std::set<std::wstring>& recentUnloads,
    const std::set<std::wstring>& recentLoads);
const wchar_t* KmonModuleDiffKindName(KmonModuleDiffKind kind);

// R1: kernel-context view of the module list. The host inventory goes through
// NtQuerySystemInformation, so a filter on that query hides an otherwise
// resident module. This view walks the loader list straight out of kernel
// memory through the device, which the same filter does not cover.
enum class KmonModuleDivergenceDirection
{
    None = 0,
    UserViewMissing,
    KernelViewMissing,
};

// One loader entry as read by the kernel-context walk. Flink/Blink are the
// entry's own InLoadOrderLinks neighbours, kept so link integrity can be
// judged from the snapshot alone rather than from a second scan.
struct KmonKernelModuleView
{
    std::wstring Name;
    uint64_t Entry = 0;
    uint64_t Flink = 0;
    uint64_t Blink = 0;
    uint64_t Base = 0;
    uint64_t Size = 0;
};

struct KmonModuleDivergenceRecord
{
    KmonModuleDivergenceDirection Direction = KmonModuleDivergenceDirection::None;
    std::wstring Name;
    uint64_t Base = 0;
    uint64_t Size = 0;
};

// R2: a loader entry whose neighbours disagree about the link was cut out of
// the list (DKOM unlink). Both neighbours must be inside the same snapshot, so
// a truncated walk can never invent a break.
struct KmonModuleChainBreakRecord
{
    std::wstring Name;
    uint64_t Entry = 0;
    uint64_t Flink = 0;
    uint64_t Blink = 0;
    bool ForwardBreak = false;
    bool BackwardBreak = false;
};

// Pure comparisons over two snapshots, so the self-test can drive every
// combination without a live kernel. Both sides need usable entries;
// otherwise nothing is concluded.
std::vector<KmonModuleDivergenceRecord> KmonCompareModuleViews(
    const std::vector<KmonModuleInventoryView>& userView,
    const std::vector<KmonKernelModuleView>& kernelView);
const wchar_t* KmonModuleDivergenceDirectionName(KmonModuleDivergenceDirection direction);
std::vector<KmonModuleChainBreakRecord> KmonModuleChainBreaks(
    const std::vector<KmonKernelModuleView>& kernelView);
// Does an already-confirmed kernel-view signal name this module or range?
bool KmonModuleCorroborated(
    const std::wstring& name,
    uint64_t base,
    const std::vector<KmonModuleDivergenceRecord>& divergences,
    const std::vector<KmonModuleChainBreakRecord>& chainBreaks);

bool KmonClassifyTiEvent(const TiEventRecord& record, KmonEvent* out);
bool KmonClassifyLiveEvent(const TimelineEvent& event, KmonEvent* out);
bool KmonWatchMatches(const KmonEvent& event, const KmonOptions& options);
bool KmonDriverLoadArmsMapperWatch(const KmonEvent& event);
bool KmonDriverUnloadArmsMapperWatch(const KmonEvent& event);
bool KernelMonitorSelfTest();

// R6: the cross-process half of kmon-artifact-primitives can legitimately be
// skipped (no fixture next to the exe, no process creation, no readable PEB
// ImageBase). The reason is returned through this out-parameter so the console
// self-test can report the skip instead of passing silently; None means the
// half ran to a verdict.
enum class KmonArtifactSkipReason
{
    None = 0,
    FixtureMissing,
    LaunchFailed,
    ProcessOpenFailed,
    ImageBaseUnreadable,
    SledNotObserved,
    ChildDiedBeforeSample,
    WorkingSetUnavailable,
};
const wchar_t* KmonArtifactSkipReasonText(KmonArtifactSkipReason reason);

// R5: how the observer reads the fixture's /overwrite sled. The child's head is
// measured against the shared lab contract (KmonTestTargetContract.h) instead
// of a second hard-coded length, so a fixture that patches a different number
// of bytes fails this check rather than quietly skipping it.
enum class KmonSledObservation
{
    None = 0,
    Satisfied,
    ShortPatched,
};
uint32_t KmonLeadingSledRun(const uint8_t* bytes, size_t length, uint8_t pattern);
KmonSledObservation KmonClassifySledObservation(
    const uint8_t* bytes,
    size_t length,
    uint32_t contractBytes);
bool KernelMonitorArtifactSelfTest(KmonArtifactSkipReason* skipReason = nullptr);
// P2: deterministic regression for the "loaded then hidden" layer. Drives the
// pure module-inventory diff and tamper verdict from synthetic snapshots, so
// driver.vanished / driver.unnotified_load / driver.remap / driver.tampered
// semantics are covered without a live kernel.
bool KernelMonitorHiddenDriverSelfTest();
// Stage 1: kernel-thread hiding. A driver that lands by mapper or by a DKOM
// unlink can still create a system thread, and that thread keeps running after
// the image is gone. The kernel-context view walks _EPROCESS.ThreadListHead
// straight out of kernel memory while the host view is a Toolhelp thread
// snapshot, so the two halves fail independently.
enum class KmonKernelThreadKind
{
    None = 0,
    UnbackedStart,
    HiddenFromHostView,
    UnlinkedFromThreadList,
};

// Pure decision input, so the self-test can drive every combination without a
// live kernel. UnbackedStart needs a known kernel-mode start address that no
// loaded image owns. HiddenFromHostView additionally needs both views to be
// definitive, because a truncated walk or a failed host snapshot cannot prove
// absence. Image is evidence only and never takes part in the verdict.
struct KmonKernelThreadInput
{
    uint32_t ProcessId = 0;
    uint32_t ThreadId = 0;
    uint64_t ThreadObject = 0;
    uint64_t ThreadCreateTime = 0;
    uint64_t StartAddress = 0;
    bool StartAddressKnown = false;
    bool StartInLoadedModule = false;
    bool ModuleViewKnown = false;
    bool StartIsKernelAddress = false;
    bool KernelListComplete = false;
    bool HostViewKnown = false;
    bool HostViewHasThread = false;
    std::wstring Image;
};

// Stage 1b: ETHREAD-list DKOM. A complete walk of _EPROCESS.ThreadListHead can
// still under-report, because the walk only sees what the list links point at.
// _EPROCESS.ActiveThreads is the kernel's own count for the same process, so a
// process whose accounting is larger than its walked list has threads that
// were unlinked from the list while they keep running. The accounting pair
// brackets the walk, so a thread that exits or starts inside the window cannot
// become a verdict. Pure decision input as well, so the self-test drives the
// comparison without a live kernel.
struct KmonKernelThreadListInput
{
    uint32_t ProcessId = 0;
    uint64_t ProcessObject = 0;
    uint64_t ProcessCreateTime = 0;
    uint32_t WalkedThreads = 0;
    uint32_t AccountingBefore = 0;
    uint32_t AccountingAfter = 0;
    bool AccountingKnown = false;
    bool ListComplete = false;
};

KmonKernelThreadKind KmonClassifyKernelThreadList(const KmonKernelThreadListInput& input);
KmonKernelThreadKind KmonClassifyKernelThread(const KmonKernelThreadInput& input);
const wchar_t* KmonKernelThreadKindName(KmonKernelThreadKind kind);
// Stage 1 regression: drives the thread verdict through synthetic inputs.
bool KernelMonitorThreadSelfTest();
bool KernelMonitorUserModeSelfTest();
bool KernelMonitorMappedSectionSelfTest();
// Stage 2: inline patches on hot ntoskrnl/win32k entry points. A mapper or
// BYOVD driver that hides a process, reads a game, or blinds a syscall query
// usually rewrites the first bytes of a hot entry point with a transfer or an
// int3 trap instead of only hooking a callback table. The verdict is the entry
// shape plus the ownership of the transfer target, so an in-image kernel
// hotpatch, a win32k.sys forwarder, and an unreadable prologue all stay
// deferrals instead of false positives.
enum class KmonInlinePatchKind
{
    None = 0,
    UnbackedHeadTransfer,
    TrampolineStub,
    ForeignModuleHeadTransfer,
    Int3Breakpoint,
};

// A pool stub whose continuation is statically known: mov reg,imm64 / jmp reg,
// a near jump, or push imm32 / ret. The rip-slot form needs a read this decoder
// does not do, so it stays a plain unbacked head transfer.
bool KmonDecodeInlinePatchStub(
    const uint8_t* bytes,
    size_t size,
    uint64_t address,
    uint64_t* destination);

// Pure decision input: every field is a solved fact, so the self-test drives
// all combinations without a live kernel.
struct KmonInlinePatchInput
{
    bool PrologueKnown = false;
    bool HeadIsTrap = false;
    bool HeadIsTransfer = false;
    bool TransferTargetKnown = false;
    uint64_t TransferTarget = 0;
    bool OwnerRangeKnown = false;
    uint64_t OwnerBase = 0;
    uint64_t OwnerEnd = 0;
    bool ModuleViewKnown = false;
    bool TargetInLoadedModule = false;
    bool TargetModuleNonInbox = false;
    bool StubKnown = false;
    bool StubIsTransfer = false;
    bool StubDestinationKnown = false;
    uint64_t StubDestination = 0;
};

KmonInlinePatchKind KmonClassifyInlinePatch(const KmonInlinePatchInput& input);
const wchar_t* KmonInlinePatchKindName(KmonInlinePatchKind kind);
// Stage 2 regression: drives the entry decoder and the inline-patch verdict
// through synthetic inputs. It runs inside KernelMonitorSelfTest
// (kmon-classification), which the console surface self-test already
// registers, so the self-test surface stays unchanged.
bool KernelMonitorInlinePatchSelfTest();

// Stage 3: mapper-residual and pool-residual signals. A stub body that
// transfers into code no loaded module owns is either a mapper stub inside an
// allocation the big pool view still reports (mapper.stub), or the body of an
// allocation that view no longer reports at all (pool.hidden) -- the
// observable effect of hiding an allocation from nt!PoolBigPageTable. An
// unavailable big pool view withholds both verdicts for the pass and is
// reported once as scan_failed:mapperpool:table, because that view is the very
// fact the two verdicts are separated by. Every field is a solved fact, so the
// self-test drives the verdict without a live kernel.
struct KmonStubModuleRange
{
    uint64_t Base = 0;
    uint64_t End = 0;
    bool KernelImport = false;
};

struct KmonMapperStubStats
{
    uint32_t Slots = 0;
    uint32_t NearJumps = 0;
    uint32_t InModule = 0;
    uint32_t KernelImport = 0;
    uint32_t Internal = 0;
    uint32_t Unbacked = 0;
    uint64_t FirstUnbacked = 0;
};

// Pure byte-level decode of one sampled region body: an import-slot indirect
// jmp/call (FF 25 / FF 15), mov reg,imm64 followed by jmp/call reg, or a
// near-jump head thunk (E9 rel32). A destination that is not a canonical
// kernel address, a slot outside the sample, a destination inside the sample
// itself, and a near jump that is not the body's first instruction or that
// lands off a page boundary are all ignored, so ordinary data bytes cannot
// invent a stub.
void KmonCountMapperStubs(
    const uint8_t* bytes,
    size_t size,
    uint64_t regionVa,
    const std::vector<KmonStubModuleRange>& modules,
    KmonMapperStubStats* stats);

enum class KmonResidualSignalKind
{
    None = 0,
    PoolHidden,
    MapperStub,
};

struct KmonResidualSignalInput
{
    bool RegionKnown = false;
    bool Executable = false;
    bool SessionSpace = false;
    bool InLoadedModule = false;
    bool TableViewKnown = false;
    bool InBigPoolTable = false;
    bool BodyReadKnown = false;
    // Without a usable module range set an unbacked destination cannot be told
    // apart from a range the caller could not read, so the caller passes this
    // false and both verdicts are withheld.
    bool ModuleViewKnown = false;
    uint32_t MapperStubs = 0;
    uint32_t UnbackedStubs = 0;
};

KmonResidualSignalKind KmonClassifyResidualSignal(const KmonResidualSignalInput& input);
const wchar_t* KmonResidualSignalKindName(KmonResidualSignalKind kind);
// Stage 3 regression: drives the stub decoder and the residual verdict through
// synthetic inputs. It runs inside KernelMonitorSelfTest, which the console
// surface self-test already registers, so the self-test surface is unchanged.
bool KernelMonitorMapperPoolSelfTest();

bool KmonPipelineSelfTest();
bool KmonImageReadIntegrationSelfTest();
bool KmonImageSchedulingIntegrationSelfTest(std::wstring* diagnostics);
bool KmonPublicationSchedulingIntegrationSelfTest(std::wstring* diagnostics);
bool KmonPublicationLoadSelfTest(std::wstring* diagnostics, const std::wstring& imageMode);
bool KmonPageReportingSelfTest(std::wstring* diagnostics);
bool KmonRecordEventSelfTest(std::wstring* diagnostics);
bool KmonCompareEventFormat(const KmonEvent& event, bool currentFirst, uint64_t* referenceUs,
    uint64_t* currentUs, std::string* line);
bool KmonLayoutSchedulingIntegrationSelfTest(std::wstring* diagnostics);
bool KmonAnalysisSchedulingIntegrationSelfTest(std::wstring* diagnostics);
bool KmonAnalysisIdleSelfTest(std::wstring* diagnostics);
bool KmonDiscoverySchedulingIntegrationSelfTest(std::wstring* diagnostics);
bool KmonCallbackEpochSelfTest(DeviceClient& device, unsigned sections, const std::function<bool()>& transition);
bool KmonUserInventoryIntegrationSelfTest(std::wstring* diagnostics);
bool KmonUserDeepIntegrationSelfTest(std::wstring* diagnostics);
bool KmonImagePreparationIntegrationSelfTest(std::wstring* diagnostics);
bool KmonIrpPublicationIntegrationSelfTest(const std::wstring& capturePath, std::wstring* diagnostics);
bool KmonCaptureSchedulingIntegrationSelfTest(std::wstring* diagnostics);
bool KmonReferenceSchedulingIntegrationSelfTest(std::wstring* diagnostics);
bool KmonVerificationHandleSelfTest(std::wstring& diagnostics);
bool KmonWatchMaintenanceSelfTest(HANDLE exitedProcess, std::wstring& diagnostics);
bool KmonHandleScanObserverSelfTest(HANDLE subjectProcess, std::wstring& diagnostics);
bool KmonProcessLoggingSelfTest(std::wstring& diagnostics);
