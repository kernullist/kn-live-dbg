#include "KernelMonitor.h"
#include "TimelineDrainTiming.h"
#include "KmonImageTestSupport.h"
#include "KmonWriterRuntime.h"
#include "KmonOwnedPagePacing.h"
#include "ImageSliceRecipe.h"
#include "ContentHash.h"
#include "McpJson.h"
#include "EvidenceInvestigation.h"
#include "TemporalFactStore.h"
#include "ObservationReadRoutingJson.h"
#include "PendingIrpBinding.h"
#include "PendingIrpEvidence.h"
#include "SchemaArtifact.h"
#include "EvidencePrivacy.h"
#include "BoundedObservationJson.h"
#include "ProcessTriageScanner.h"

#include <algorithm>
#include <chrono>
#include <cwctype>
#include <cstring>
#include <filesystem>
#include <iterator>
#include <memory>
#include <Psapi.h>
#include <cstdio>

namespace
{
    constexpr const wchar_t* LiveGroupNames[] = {
        L"ring_create", L"ring_exit", L"ring_other",
        L"label_create", L"label_exit", L"label_other", L"other_source"
    };
    static_assert(std::size(LiveGroupNames) == TimelineStore::LiveKindCount);

    std::wstring DrainSampleJson(const TimelineStore::DrainSample& sample)
    {
        return L"{\"next\":" + std::to_wstring(sample.Next) +
            L",\"remaining\":" + std::to_wstring(sample.Remaining) +
            L",\"dropped\":" + std::to_wstring(sample.Dropped) +
            L",\"rows\":" + std::to_wstring(sample.Rows) +
            L",\"valid\":" + (sample.Valid ? L"true}" : L"false}");
    }

    std::wstring DriverCountersJson(const TimelineStore::DrainSample& sample)
    {
        if (!sample.Connection) { return L"null"; }
        const auto& c = sample.Counters;
        return L"{\"connection\":" + std::to_wstring(sample.Connection) +
            L",\"generation\":" + std::to_wstring(c.Generation) +
            L",\"thread_shed\":" + std::to_wstring(c.ThreadShed) +
            L",\"overwritten\":" + std::to_wstring(c.Overwritten) +
            L",\"drained\":" + std::to_wstring(c.Drained) + L"}";
    }

    std::wstring DrainDistributionJson(const TimelineDrainTiming::Distribution& d)
    {
        std::wstring result = L"{\"count\":" + std::to_wstring(d.Count) +
            L",\"sum\":" + std::to_wstring(d.Total) +
            L",\"max\":" + (d.Count ? std::to_wstring(d.Max) : L"null") + L",\"bins\":[";
        for (size_t i = 0; i < d.Bins.size(); ++i)
        {
            if (i) { result += L","; }
            result += std::to_wstring(d.Bins[i]);
        }
        return result + L"]}";
    }

    std::wstring DrainTimingJson(const TimelineDrainTiming& t)
    {
        return L"{\"clock\":\"store_steady_us\",\"duration\":" + std::to_wstring(t.Duration) +
            L",\"before_arm\":" + std::to_wstring(t.BeforeArm) +
            L",\"valid\":" + std::to_wstring(t.ValidReplies) +
            L",\"empty\":" + std::to_wstring(t.Empty) +
            L",\"first\":" + (t.ValidReplies ? std::to_wstring(t.First) : L"null") +
            L",\"last\":" + (t.ValidReplies ? std::to_wstring(t.Last) : L"null") +
            L",\"longest_start\":" + std::to_wstring(t.LongestStart) +
            L",\"longest_failures\":" + std::to_wstring(t.LongestFailures) +
            L",\"longest_invalid\":" + std::to_wstring(t.LongestInvalid) +
            L",\"wait\":" + DrainDistributionJson(t.Wait) +
            L",\"read\":" + DrainDistributionJson(t.Read) +
            L",\"failed_read\":" + DrainDistributionJson(t.FailedRead) +
            L",\"publish\":" + DrainDistributionJson(t.Publish) +
            L",\"gaps\":" + DrainDistributionJson(t.Gaps) + L"}";
    }

    std::wstring LiveAdmissionJson(const TimelineStore::LivePosition& arm, const TimelineStore::LivePosition& fence)
    {
        constexpr auto bad = L"{\"scope\":\"timeline_admission\",\"balanced\":false}";
        const auto& a = arm.Admission;
        const auto& b = fence.Admission;
        if (b.Samples < a.Samples || b.Failures < a.Failures || b.Rows < a.Rows ||
            b.CounterSamples < a.CounterSamples || b.CounterBreaks < a.CounterBreaks ||
            b.Abandoned < a.Abandoned || b.Direct < a.Direct || b.Invalid < a.Invalid ||
            b.Regressions < a.Regressions) { return bad; }
        const auto samples = b.Samples - a.Samples, rows = b.Rows - a.Rows;
        const auto abandoned = b.Abandoned - a.Abandoned, direct = b.Direct - a.Direct;
        const auto invalid = b.Invalid - a.Invalid, regressions = b.Regressions - a.Regressions;
        const auto covered = b.CounterSamples - a.CounterSamples, breaks = b.CounterBreaks - a.CounterBreaks;
        if (covered > samples || breaks > samples) { return bad; }
        if (fence.Timing)
        {
            const auto& t = *fence.Timing;
            const auto failed = b.Failures - a.Failures;
            if (!t.Valid || samples > UINT64_MAX - failed || invalid > samples ||
                t.Wait.Count != samples + failed || t.Publish.Count != t.Wait.Count ||
                t.Read.Count != samples || t.FailedRead.Count != failed || t.ValidReplies != samples - invalid ||
                t.Gaps.Count != t.ValidReplies + 1 || t.Gaps.Total != t.Duration) { return bad; }
        }
        if (invalid > samples || regressions > samples - invalid ||
            rows > UINT64_MAX - a.Pending || direct > UINT64_MAX - a.Pending - rows) { return bad; }
        uint64_t left = a.Pending + rows + direct;
        std::wstring duplicates = L"{";
        for (size_t k = 0; k < std::size(LiveGroupNames); ++k)
        {
            if (b.Duplicates[k] < a.Duplicates[k] || fence.Counts[k] < arm.Counts[k]) { return bad; }
            const auto duplicate = b.Duplicates[k] - a.Duplicates[k];
            if (k <= TimelineStore::RingOther)
            {
                const auto assigned = fence.Counts[k] - arm.Counts[k];
                if (duplicate > left || assigned > left - duplicate) { return bad; }
                left -= duplicate + assigned;
            }
            if (k) { duplicates += L","; }
            duplicates += L"\"";
            duplicates += LiveGroupNames[k];
            duplicates += L"\":" + std::to_wstring(duplicate);
        }
        if (abandoned > left || left - abandoned != b.Pending) { return bad; }
        duplicates += L"}";

        // A driver counter is global to a capture, not to a KMON run.
        // Without a prior reading, the first drain is only a baseline.
        const auto& begin = a.Samples ? a.Last : b.First;
        const auto& end = b.Last;
        std::wstring dropped = L"null", gaps = L"null";
        std::wstring shed = L"null", overwritten = L"null", unseen = L"null";
        if (samples && (a.Samples || samples > 1) && begin.Valid && end.Valid && !invalid && !regressions && !breaks)
        {
            const auto omit = a.Samples ? 0 : begin.Rows;
            const auto from = begin.Next - begin.Remaining, to = end.Next - end.Remaining;
            if (omit > rows || to < from || to - from < rows - omit || end.Dropped < begin.Dropped) { return bad; }
            dropped = std::to_wstring(end.Dropped - begin.Dropped);
            gaps = std::to_wstring(to - from - (rows - omit));
            if (covered)
            {
                const auto& first = begin.Counters;
                const auto& last = end.Counters;
                if (covered != samples || !begin.Connection || begin.Connection != end.Connection ||
                    first.Generation != last.Generation || last.Drained < first.Drained ||
                    last.Drained - first.Drained < rows - omit || last.Overwritten < first.Overwritten ||
                    last.ThreadShed < first.ThreadShed) { return bad; }
                const auto other = last.Drained - first.Drained - (rows - omit);
                const auto lost = last.Overwritten - first.Overwritten;
                if (other > to - from - (rows - omit) || lost != to - from - (rows - omit) - other ||
                    lost > end.Dropped - begin.Dropped ||
                    last.ThreadShed - first.ThreadShed != end.Dropped - begin.Dropped - lost) { return bad; }
                shed = std::to_wstring(last.ThreadShed - first.ThreadShed);
                overwritten = std::to_wstring(lost);
                unseen = std::to_wstring(other);
            }
        }
        return L"{\"scope\":\"timeline_admission\",\"balanced\":true,\"samples\":" + std::to_wstring(samples) +
            L",\"failures\":" + std::to_wstring(b.Failures - a.Failures) +
            L",\"rows\":" + std::to_wstring(rows) +
            L",\"pending_begin\":" + std::to_wstring(a.Pending) +
            L",\"pending_end\":" + std::to_wstring(b.Pending) +
            L",\"abandoned\":" + std::to_wstring(abandoned) +
            L",\"direct\":" + std::to_wstring(direct) +
            L",\"duplicates\":" + duplicates +
            L",\"invalid\":" + std::to_wstring(invalid) +
            L",\"regressions\":" + std::to_wstring(regressions) +
            L",\"baseline\":\"" + (!samples ? L"none" : a.Samples ? L"prior" : L"first") +
            L"\",\"begin\":" + (samples ? DrainSampleJson(begin) : L"null") +
            L",\"end\":" + (samples ? DrainSampleJson(end) : L"null") +
            L",\"dropped_change\":" + dropped + L",\"sequence_gaps\":" + gaps +
            L",\"driver\":{\"samples\":" + std::to_wstring(covered) +
            L",\"discontinuities\":" + std::to_wstring(breaks) +
            L",\"begin\":" + (samples ? DriverCountersJson(begin) : L"null") +
            L",\"end\":" + (samples ? DriverCountersJson(end) : L"null") +
            L",\"thread_shed\":" + shed + L",\"overwritten\":" + overwritten +
            L",\"unseen_rows\":" + unseen + L"}" +
            (fence.Timing ? L",\"timing\":" + DrainTimingJson(*fence.Timing) : L"") + L"}";
    }

    // Only requested by a private drain trace. Query both endpoints on
    // this consumer thread and preserve a failed reading as missing.
    std::optional<uint64_t> RecordThreadTicks() noexcept
    {
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!GetThreadTimes(GetCurrentThread(), &created, &exited, &kernel, &user)) { return {}; }
        const auto ticks = [](const FILETIME& t)
        {
            return (static_cast<uint64_t>(t.dwHighDateTime) << 32) | t.dwLowDateTime;
        };
        return ticks(kernel) + ticks(user);
    }

    constexpr size_t EvidenceReceiptBudget = 8 * 1024 * 1024;

    constexpr uint64_t ImageReadPayloadLimit = EvidenceBundleMaxJsonBytes - 256;

    std::wstring ImageReadArchiveJson(const std::wstring& originalPayload, const ExecutableSweepReference* reference,
        const std::wstring& persistence, const std::wstring& failure, bool sliceInputs, uint64_t* rejectedBytes = nullptr)
    {
        auto payload = originalPayload;
        if (payload.empty() || payload.back() != L'}') { return L""; }
        if (reference != nullptr)
        {
            payload.pop_back();
            const auto& artifact = reference->Artifact;
            payload += L",\"reference\":{\"capture\":" + mcpjson::Quote(reference->CaptureStatus) +
                L",\"capture_failure\":" + mcpjson::Quote(reference->Failure) +
                L",\"content_rechecked\":" + (reference->ContentRechecked ? L"true" : L"false") +
                L",\"content_stable\":" + (reference->ContentStable ? L"true" : L"false") +
                L",\"original_path\":" + mcpjson::Quote(artifact == nullptr ? L"" : artifact->OriginalPath) +
                L",\"original_file_identity\":" + mcpjson::Quote(artifact == nullptr ? L"" : artifact->OriginalFileIdentity) +
                L",\"sha256\":" + mcpjson::Quote(artifact == nullptr ? L"" : artifact->Sha256) +
                L",\"bytes\":" + std::to_wstring(artifact == nullptr ? 0 : artifact->Bytes.size()) +
                L",\"persistence\":" + mcpjson::Quote(persistence) + L",\"persistence_failure\":" + mcpjson::Quote(failure) +
                L",\"store\":\"image-references\",\"collector_authenticated\":false,\"approved_reference\":false}}";
        }
        const auto bytes = mcpjson::WideToUtf8(payload);
        ContentHash hash;
        if (bytes.size() > ImageReadPayloadLimit)
        {
            if (rejectedBytes != nullptr)
            {
                *rejectedBytes = bytes.size();
            }
            return L"";
        }
        if (bytes.empty() || !hash.Add(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size()))
        {
            return L"";
        }
        const auto digest = hash.Finish();
        return digest.empty() ? L"" : L"{\"schema\":" + mcpjson::Quote(sliceInputs ? L"kn.image_reads.v3" : reference == nullptr ? L"kn.image_reads.v1" : L"kn.image_reads.v2") +
            L",\"payload_sha256\":" + mcpjson::Quote(digest) + L",\"payload\":" + payload + L"}";
    }

    // Only describe an unreadable whole-page range covered exclusively by a
    // discardable section in the header actually captured from this image.
    // Invalid/overlapping/truncated metadata never grants an exclusion.
    bool DiscardableCapturePage(const std::vector<uint8_t>& header, uint64_t imageSize,
        uint64_t offset, uint32_t count, std::wstring* sectionName)
    {
        if (header.size() < sizeof(IMAGE_DOS_HEADER) || count == 0 || offset >= imageSize || count > imageSize - offset)
        { return false; }
        IMAGE_DOS_HEADER dos{};
        std::memcpy(&dos, header.data(), sizeof(dos));
        if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0 ||
            static_cast<size_t>(dos.e_lfanew) > header.size() - sizeof(IMAGE_DOS_HEADER)) { return false; }
        const size_t ntOffset = static_cast<size_t>(dos.e_lfanew);
        if (header.size() - ntOffset < sizeof(IMAGE_NT_HEADERS64)) { return false; }
        IMAGE_NT_HEADERS64 nt{};
        std::memcpy(&nt, header.data() + ntOffset, sizeof(nt));
        if (nt.Signature != IMAGE_NT_SIGNATURE || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
            nt.FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64) ||
            nt.FileHeader.NumberOfSections == 0 || nt.FileHeader.NumberOfSections > 96 ||
            nt.OptionalHeader.SizeOfImage != imageSize || nt.OptionalHeader.SectionAlignment != 4096 ||
            offset < nt.OptionalHeader.SizeOfHeaders) { return false; }
        const size_t table = ntOffset + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
        if (table > header.size() || nt.FileHeader.NumberOfSections > (header.size() - table) / sizeof(IMAGE_SECTION_HEADER))
        { return false; }
        bool found = false;
        for (size_t i = 0; i < nt.FileHeader.NumberOfSections; ++i)
        {
            IMAGE_SECTION_HEADER section{};
            std::memcpy(&section, header.data() + table + i * sizeof(section), sizeof(section));
            const uint64_t start = section.VirtualAddress;
            const uint64_t length = (std::max<uint64_t>)(section.Misc.VirtualSize, section.SizeOfRawData);
            const uint64_t end = start + ((length + 4095) & ~4095ull);
            if (start % 4096 != 0 || end > imageSize) { return false; }
            if (start < offset + count && end > offset)
            {
                if (found || start > offset || end < offset + count ||
                    (section.Characteristics & IMAGE_SCN_MEM_DISCARDABLE) == 0) { return false; }
                found = true;
                sectionName->clear();
                for (const auto ch : section.Name) { if (ch == 0) { break; } sectionName->push_back(ch); }
            }
        }
        return found;
    }

    void UpdateMaximum(std::atomic<uint64_t>& value, uint64_t candidate)
    {
        uint64_t previous = value.load();
        while (previous < candidate && !value.compare_exchange_weak(previous, candidate))
        {
        }
    }

    std::wstring Lower(std::wstring text)
    {
        std::transform(text.begin(), text.end(), text.begin(), towlower);
        return text;
    }

    bool TiCaptureMatchesIdentity(const TiEventRecord& event, const ObservationIdentity& identity)
    {
        return identity.ProcessId != 0 && event.TargetProcessId == identity.ProcessId &&
            identity.CreateTime != 0 && event.TargetProcessCreateTime == identity.CreateTime &&
            event.Timestamp >= identity.CreateTime;
    }

    uint64_t NumericField(const TiEventRecord& event, const std::initializer_list<const wchar_t*>& names)
    {
        for (const auto& field : event.Payload)
        {
            const auto name = Lower(field.Name);
            for (const auto wanted : names)
            {
                if (name == wanted)
                {
                    wchar_t* end = nullptr;
                    const uint64_t value = wcstoull(field.Value.c_str(), &end, 0);
                    if (end != field.Value.c_str() && *end == L'\0')
                    {
                        return value;
                    }
                }
            }
        }
        return 0;
    }
}

std::wstring ImageReadDropReport::Json() const
{
    static constexpr const wchar_t* names[] =
    {
        L"before_ticket_exception", L"retention_denied", L"estimate_limit", L"slice_inputs_unavailable",
        L"payload_limit", L"archive_failed", L"queue_rejected", L"after_ticket_exception"
    };
    static_assert(std::size(names) == static_cast<size_t>(ImageReadDrop::Count));
    const auto n = [](uint64_t value)
    {
        return mcpjson::Quote(std::to_wstring(value));
    };
    auto json = L"{\"schema\":\"kn.image_read_drops.v1\",\"estimate_limit_bytes\":" + n(EvidenceBundleMaxJsonBytes) +
        L",\"payload_limit_bytes\":" + n(ImageReadPayloadLimit) +
        L",\"max_rejected_estimate_bytes\":" + n(MaxRejectedEstimate) +
        L",\"max_rejected_payload_bytes\":" + n(MaxRejectedPayload);
    for (size_t i = 0; i < Counts.size(); ++i)
    {
        json += L",\"" + std::wstring(names[i]) + L"\":" + n(Counts[i]);
    }
    return json + L"}";
}

void KernelMonitor::RequestPipelineStop()
{
    StopRequested.store(true);
    PipelineEvents.WakeSpaceWaiters();
}

void KernelMonitor::ResetPipeline()
{
    AnalysisScheduling.Reset();
    *AnalysisWork = {};
    DiscoveryScheduling.Reset();
    ResetUserInventory();
    ResetUserDeep();
    ImageReferences->Reset();
    ImageContents->Reset();
    AnalysisIdle->Reset();
    {
        std::lock_guard<std::mutex> lock(CapturesMutex);
        CandidateCaptures.clear();
    }
    CollectedTi.Reset();
    CollectedLive.Reset();
    LiveArm = LiveCursor;
    LiveSourceRead = 0;
    LiveSourceMissing = 0;
    LiveFlow = {};
    PriorityCaptures.Reset();
    ContinuedCaptures.Reset();
    CaptureTimings.Reset();
    PublicationTimings.Reset();
    PublicationTimings.StartCollection(GetTickCount64());
    CapturedPages.Reset();
    CapturedEvidenceBundles.Reset();
    CapturedIrps.Reset();
    IrpCapturesQueued.store(0); IrpCapturesWritten.store(0); IrpCapturesFailed.store(0); IrpCapturesDropped.store(0);
    IrpCaptureBytes.store(0); IrpCaptureLedgerFailed.store(0);
    IrpClaimsWritten.store(0); IrpClaimsUnavailable.store(0);
    IrpCapturesUnavailable.store(0); IrpReferenceBytes.store(0);
    IrpReferencesCreated.store(0); IrpReferencesReused.store(0); IrpReferencesFailed.store(0);
    IrpJournalCapturesCommitted.store(0); IrpJournalCapturesFailed.store(0); IrpJournalLedgerFailed.store(0);
    IrpJournalLedgerCommitted.store(false);
    CapturedImageReadSets.Reset();
    // Producers/writer have stopped; live hunt readers can still inspect the
    // previous session. Serialize the policy-state replacement with that path.
    { std::lock_guard<std::mutex> lock(HuntMutex); ImageRetention = ImageRetentionPolicy{}; IrpRetention = IrpRetentionPolicy{}; }
    ImageReadsQueued.store(0);
    ImageReadsWritten.store(0);
    ImageReadsFailed.store(0);
    ImageReadDrops.Reset();
    ImageReadsBytes.store(0);
    ImageReadsLedgerFailed.store(0);
    ImageJournal.reset(); ImageJournalPrivate = false;
    ImageStoreLease.reset(); ImageStoreAdmissionFailed.store(0);
    ImageJournalReadsCommitted.store(0); ImageJournalReadsFailed.store(0);
    ImageJournalSweepsCommitted.store(0); ImageJournalSweepsFailed.store(0);
    ImageJournalIndexFailed.store(0); ImageJournalCloseFailed.store(0); ImageJournalClosed.store(false);
    ImageReferenceBlobsCreated.store(0);
    ImageReferenceBlobsReused.store(0);
    ImageReferenceBlobsFailed.store(0);
    ImageReferenceBytes.store(0);
    ImageReferencesMissing.store(0);
    ImageSlicesQueued.store(0);
    ImageSlicesWritten.store(0);
    ImageSlicesFailed.store(0);
    ImageSlicesUnavailable.store(0);
    ImageSliceBytes.store(0);
    ImageSliceClaimsWritten.store(0); ImageSliceClaimsUnavailable.store(0);
    ImageSweepClaimsWritten.store(0); ImageSweepClaimsUnavailable.store(0);
    ImageSweepManifests = {};
    ImageSweepManifestsWritten.store(0);
    ImageSweepManifestsFailed.store(0);
    ImageSweepManifestBytes.store(0);
    ImageSweepManifestPending.store(0);
    ImageSweepManifestAdmissionDenied.store(0);
    ImageSweepManifestEntryDrops.store(0);
    ImageSweepsStarted.store(0);
    ImageSweepTerminalsObserved.store(0);
    ImageSweepMetadataFailures.store(0);
    EvidenceCollectionEpoch.store(KmonHuntQueryEpochSeed());
    EvidenceCollectorScope = NewEvidenceScope();
    RegionCatalog = ExecutableRegionCatalog{EvidenceCollectorScope};
    EvidenceQueued.store(0);
    EvidenceWritten.store(0);
    EvidenceFailed.store(0);
    EvidenceDropped.store(0);
    EvidenceBytes.store(0);
    EvidencePublicationReceiptBytes.store(0);
    EvidenceArrivalReceiptBytes.store(0);
    EvidenceEventTimeReceiptBytes.store(0);
    EvidenceMappingReceiptBytes.store(0);
    EvidenceAllocationReceiptBytes.store(0);
    EvidenceLedgerFailed.store(0);
    PipelineEvents.Reset();
    DiagnosticCursor = {};
    DiagnosticAdmissions.clear();
    DiagnosticRetryArmed = false;
    DiagnosticFillDepth = DiagnosticRetryDepth;
    PreviousDiagnosticTail = {};
    CapturedRegions.Reset();
    CaptureStopping.store(false);
    CaptureStopDeadlineMs.store(0);
    WriterStopping.store(false);
    CaptureWorkerDone.store(false);
    CaptureWriterDone.store(false);
    CollectorLastMs.store(0);
    CollectorMaxGapMs.store(0);
    CollectionLost.store(0);
    TiSessionLost.store(UnknownTiSessionLoss);
    TiAvailable.store(false);
    CaptureQueued.store(0);
    CaptureFailed.store(0);
    CaptureReadBytes.store(0);
    CaptureBackpressureWaits.store(0);
    CaptureBackpressureRelieved.store(0);
    CaptureBackpressureTimeouts.store(0);
    CaptureBackpressureUs.store(0);
    CaptureReadFailedBytes.store(0);
    CaptureUnreadableBytes.store(0);
    CaptureDiscardableUnreadableBytes.store(0);
    CaptureKernelContinuations.store(0);
    CaptureRootLayoutResolutions.store(0);
    CaptureRootIdentityChecks.store(0);
    CaptureReadFailedRequests.store(0);
    CaptureFallbackPages.store(0);
    CaptureTraversed.store(0);
    ShutdownLayoutProcessed = 0;
    ShutdownReferencesProcessed = 0;
    ShutdownDrainMs = 0;
    ShutdownEventsProcessed = 0;
    ShutdownEventsUnanalyzed = 0;
    CaptureFirstMaxMs.store(0);
    UserScanCursor.store(0);
    UserOldestScanMs.store(0);
    AnalysisBudgetExceeded.store(0);
    AnalysisLastCompleteMs.store(0);
    ImageRemainingPages.store(0);
    ImageLastCompleteMs.store(0);
    ImageTimings.Reset();
    ContentHandoff = {};
    MetadataProbe.reset();
    DeferredContent = {};
    ImageWorkEvicted = ImageDebtPriorityTurns = 0;
    ImageOrdinaryTurns = {};
    ImageSweepProcessCursors[0] = {};
    ImageSweepProcessCursors[1] = {};
    ImageSweepGroupTurns = {};
    ImageSweepClassTurns = {};
    ImageBorrowedBackgroundTurns = 0;
    ImageCompletionPriorityTurns = 0;
    ImageBulkProgressTurns = 0;
    NextImageSweepMs = 0;
    ImageSweepTurns = 0;
    ImageAdmissionDeferred = 0;
    ImageWatchAdmissionDeferred = 0;
    NextImageAdmissionReportMs = 0;
    ImageRescanDelays.clear();
    ImageRescanDelayHits = 0;
    ImageRescanHistoryHits = 0;
    UserLastScanMs.clear();
    UserLayoutLeads.clear();
    UrgentUserPidCursor = 0;
    WatchedReferenceSchedule = {};
    UserMemoryAnalysisYields.store(0);
    HeapPageCursors.clear();
    HighPriorityPidCursor = 0;
    LayoutExpired.store(0);
    LayoutMaxQueueWaitMs.store(0);
    LayoutMaxSourceWaitMs.store(0);
    LayoutMaxServiceGapMs.store(0);
    LayoutLastServiceMs = 0;
    LayoutMaxServiceGapBefore.clear();
    BackgroundPidCursor = 0;
    NextPipelineStatusMs = 0;
}

std::array<KmonAnalysisPending, KmonAnalysisStages> KernelMonitor::AnalysisPending(uint64_t now) const
{
    bool live = false, watches = false;
    {
        std::lock_guard<std::mutex> lock(StateMutex);
        live = Device != nullptr && Symbols != nullptr && Device->IsOpen();
        watches = !Options.WatchPids.empty() || !Options.WatchNames.empty();
    }
    std::array<KmonAnalysisPending, KmonAnalysisStages> pending{};
    const auto set = [&](KmonAnalysisStage stage, uint64_t count, uint64_t slice = 25,
        bool needsLive = false, bool due = true)
    {
        auto& p = pending[static_cast<size_t>(stage)];
        p.Count = count; p.SliceMs = slice;
        p.Dependency = count == 0 ? KmonAnalysisDependency::Empty :
            !due ? KmonAnalysisDependency::NotDue :
            needsLive && !live ? KmonAnalysisDependency::LiveBindingAbsent : KmonAnalysisDependency::None;
    };
    // Readiness is cheap and advisory. Each dispatched stage still checks its
    // real source/identity fences; module inventory must not run in this snapshot.
    set(KmonAnalysisStage::References, ExecutionReferences.size(),
        KmonReferenceDrainBudget(ExecutionReferences.size(), now, ExecutionReferences.OldestPendingMs()), true);
    set(KmonAnalysisStage::Layout, LayoutCandidates.Size(), 100);
    set(KmonAnalysisStage::Live, CollectedLive.Size());
    set(KmonAnalysisStage::Ti, CollectedTi.Size());
    set(KmonAnalysisStage::Iotrace, IotraceArmed() ? 1 : 0, 25, true);
    set(KmonAnalysisStage::Events, PipelineEvents.Size() + (now >= NextPipelineStatusMs ? 1 : 0));
    set(KmonAnalysisStage::Regions, CapturedRegions.Size());
    set(KmonAnalysisStage::Watched, watches ? 1 : 0, 25, true, WatchedReferenceSchedule.Due(now));
    set(KmonAnalysisStage::Images, ImageWork.size(), KmonImageTurnBudgetMs, true, now >= NextImageSweepMs);
    return pending;
}

void KernelMonitor::ServiceAnalysisPoll(bool idle, const wchar_t* before, uint64_t deadline)
{
    KmonAnalysisWork::Poll poll(ObservationPublicationNowUs(), idle);
    AnalysisIdle->ObservePoll(idle, poll.Entry);
    try { ServicePendingAnalysis(before, deadline, &poll); }
    catch (...)
    {
        AnalysisWork->Finish(poll, KmonAnalysisWork::Outcome::Faulted);
        throw;
    }
    AnalysisWork->Finish(poll, StopRequested.load() ? KmonAnalysisWork::Outcome::Stopped :
        KmonAnalysisWork::Outcome::Returned);
}

void KernelMonitor::ServicePendingAnalysis(const wchar_t* before, uint64_t deadline, KmonAnalysisWork::Poll* poll)
{
    ServiceAnalysisBoundary([]() { return GetTickCount64(); },
        [&]() { return AnalysisPending(GetTickCount64()); },
        [&](KmonAnalysisStage stage, uint64_t allowance) { DispatchAnalysisStage(stage, allowance, before, nullptr, poll); }, deadline);
}

void KernelMonitor::DispatchAnalysisStage(KmonAnalysisStage stage, uint64_t allowance, const wchar_t* before,
    KmonDiagnosticTrace* trace, KmonAnalysisWork::Poll* poll)
{
    if (poll && stage != KmonAnalysisStage::Events && poll->First == KmonAnalysisStage::None)
    { poll->Handler(stage, ObservationPublicationNowUs()); }
    switch (stage)
    {
    case KmonAnalysisStage::References: ScanExecutionReferences(128, allowance); break;
    case KmonAnalysisStage::Layout: DrainLayoutCandidates(false, before, allowance); break;
    case KmonAnalysisStage::Live: IngestLiveTimeline(512, allowance); break;
    case KmonAnalysisStage::Ti: IngestThreatIntel(512, allowance); break;
    case KmonAnalysisStage::Iotrace: DrainIotraceEvents(); break;
    case KmonAnalysisStage::Events: DrainPipelineEvents(false, allowance, false, trace, poll); break;
    case KmonAnalysisStage::Regions: DrainCapturedRegions(512, allowance); break;
    case KmonAnalysisStage::Watched: ServiceWatchedReferences(); break;
    case KmonAnalysisStage::Images: ContinueImageSweeps(allowance); break;
    case KmonAnalysisStage::None: break;
    }
}

void KernelMonitor::CollectorLoop()
{
    while (!StopRequested.load())
    {
        try
        {
            TiSubscriber* ti = nullptr;
            TimelineStore* timeline = nullptr;
            {
                std::lock_guard<std::mutex> lock(StateMutex);
                ti = Ti;
                timeline = Timeline;
            }
            const uint64_t now = GetTickCount64();
            const uint64_t previous = CollectorLastMs.exchange(now);
            if (previous != 0)
            {
                UpdateMaximum(CollectorMaxGapMs, now - previous);
            }
            if (ti != nullptr)
            {
                auto events = CollectTiPage(ti);
                size_t captureBudget = 8;
                for (auto& event : events)
                {
                    const auto task = Lower(event.TaskName);
                    if (captureBudget != 0 && event.TargetProcessId > 4 &&
                        (task.find(L"apc") != std::wstring::npos || task.find(L"write") != std::wstring::npos ||
                            task.find(L"protect") != std::wstring::npos || task.find(L"thread") != std::wstring::npos))
                    {
                        const auto watches = SnapshotWatchPids();
                        if (std::find(watches.begin(), watches.end(), event.TargetProcessId) != watches.end())
                        {
                            const uint64_t address = NumericField(event, {L"apcroutine", L"apcroutineaddress", L"routine",
                                L"baseaddress", L"targetaddress", L"startaddress"});
                            if (address >= 0x10000 && address < 0x0000800000000000ull)
                            {
                                const auto identity = ObserveProcessIdentity(event.TargetProcessId);
                                if (TiCaptureMatchesIdentity(event, identity))
                                {
                                    QueueCapture(L"event_target", address & ~4095ull, 4096, identity, event.Timestamp, nullptr);
                                    --captureBudget;
                                }
                            }
                        }
                    }
                    CollectedTi.Push(std::move(event));
                }
            }
            if (timeline != nullptr)
            {
                CollectLivePage(timeline);
            }
        }
        catch (...)
        {
            CollectionLost.fetch_add(1);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
}

std::wstring KernelMonitor::LiveSourceJson(const TimelineStore::LivePosition& fence) const
{
    // Only called after both owners have joined. Preserve the scalar
    // totals if a stage is inconsistent, without inventing a breakdown.
    constexpr auto invalid = L"{\"scope\":\"timeline_ids\",\"balanced\":false,\"groups\":null}";
    std::wstring json = L"{\"scope\":\"timeline_ids\",\"balanced\":true,\"groups\":{";
    uint64_t assignedTotal = 0, readTotal = 0, missingTotal = 0, ingestedTotal = 0;
    for (size_t k = 0; k < std::size(LiveGroupNames); ++k)
    {
        const auto start = LiveArm.Counts[k], current = LiveCursor.Counts[k], end = fence.Counts[k];
        const auto read = LiveFlow.Read[k], queued = LiveFlow.Queued[k], ingested = LiveFlow.Ingested[k];
        const auto drain = LiveFlow.DrainIngested[k], hints = LiveFlow.Hints[k], late = LiveFlow.DrainHints[k];
        if (current < start || end < current || read > current - start ||
            queued > read || ingested > queued || drain > ingested ||
            late > hints || late > drain || hints - late > ingested - drain ||
            (k == TimelineStore::OtherSource && queued) ||
            (k != TimelineStore::RingCreate && k != TimelineStore::LabelCreate && hints))
        {
            return invalid;
        }
        const auto assigned = end - start, missing = current - start - read;
        assignedTotal += assigned;
        readTotal += read;
        missingTotal += missing;
        ingestedTotal += ingested;
        if (k) { json += L","; }
        json += L"\"";
        json += LiveGroupNames[k];
        json += L"\":{\"assigned\":" + std::to_wstring(assigned) +
            L",\"read\":" + std::to_wstring(read) +
            L",\"missing\":" + std::to_wstring(missing) +
            L",\"deferred\":" + std::to_wstring(end - current) +
            L",\"queued\":" + std::to_wstring(queued) +
            L",\"ingested\":" + std::to_wstring(ingested) +
            L",\"drain_ingested\":" + std::to_wstring(drain) +
            L",\"hints\":" + std::to_wstring(hints) +
            L",\"drain_hints\":" + std::to_wstring(late) + L"}";
    }
    if (assignedTotal != fence.Assigned() - LiveArm.Assigned() || readTotal != LiveSourceRead ||
        missingTotal != LiveSourceMissing || ingestedTotal != LiveIngested.load())
    {
        return invalid;
    }
    json += L"}}";
    return json;
}

void KernelMonitor::CollectLivePage(TimelineStore* timeline, const TimelineStore::LivePosition* through)
{
    if (timeline == nullptr) { return; }
    const size_t room = (std::min<size_t>)(512, CollectedLive.Available());
    if (room == 0 || (through && LiveCursor.At(*through))) { return; }
    // One producer. Do not consume the unread suffix while the queue is
    // full. Page metadata and rows must come from the same generation.
    auto page = timeline->ReadLivePage(LiveCursor, room, through);
    const uint64_t missing = page.Before.Assigned() - LiveCursor.Assigned();
    const uint64_t clears = page.Before.Generation - LiveCursor.Generation;
    LiveSourceMissing += missing;
    if (missing || clears) { CollectionLost.fetch_add(missing + clears); }
    LiveCursor = page.Before;
    for (auto& event : page.Rows)
    {
        // Commit only the row reached. If classification throws, later
        // rows remain eligible for the next collection.
        const auto kind = LiveCursor.Advance(event);
        ++LiveSourceRead;
        ++LiveFlow.Read[kind];
        if (kind == TimelineStore::OtherSource) { continue; }
        KmonEvent classified;
        const bool known = KmonClassifyLiveEvent(event, &classified);
        if (known && (classified.Kind == L"process.create" || classified.Kind == L"process.masquerade"))
        {
            LayoutMonitor.RequestDiscovery();
        }
        if (known && (classified.Kind == L"driver.drop_load" || classified.Kind == L"driver.official_load" ||
            classified.Kind == L"driver.image_only"))
        {
            const auto base = event.Evidence.find(L"image_base");
            if (base != event.Evidence.end())
            {
                wchar_t* end = nullptr;
                const uint64_t address = wcstoull(base->second.c_str(), &end, 0);
                if (end != base->second.c_str() && *end == L'\0' && address >= 0xFFFF800000000000ull)
                {
                    QueueCapture(L"driver_load_source", address, 4096, ObserveProcessIdentity(0), event.TimestampFileTime, nullptr);
                }
            }
        }
        if (CollectedLive.Push(std::move(event))) { ++LiveFlow.Queued[kind]; }
    }
}

bool KernelMonitor::QueueCapture(const std::wstring& role, uint64_t address, uint64_t size,
    const ObservationIdentity& identity, uint64_t eventTimestamp, std::wstring* note,
    uint64_t mappingGeneration, uint64_t rootCr3, const ObservationMapping& mapping)
{
    if (CaptureStopping.load() || address == 0 || size == 0 || address > UINT64_MAX - size ||
        (identity.ProcessId != 0 && identity.CreateTime == 0))
    {
        CaptureFailed.fetch_add(1);
        return false;
    }
    CaptureRequest request;
    request.Id = NextCaptureId.fetch_add(1);
    request.Address = address;
    request.Size = (std::min<uint64_t>)(size, 16 * 1024 * 1024);
    request.SubmittedMs = GetTickCount64();
    request.QueuedMs = request.SubmittedMs;
    request.EventTimestamp = eventTimestamp;
    request.MappingGeneration = mappingGeneration;
    request.Mapping = mapping;
    request.RootCr3 = rootCr3;
    request.Identity = identity;
    request.Role = role;
    request.Key = identity.BootId + L":" + std::to_wstring(identity.ProcessId) + L":" +
        std::to_wstring(identity.CreateTime) + L":" + std::to_wstring(address) + L":" + role + L":" +
        std::to_wstring(mappingGeneration) + L":" + std::to_wstring(rootCr3);
    {
        std::lock_guard<std::mutex> lock(CapturesMutex);
        if (mappingGeneration != 0)
        {
            const auto previous = CandidateCaptures.find(mappingGeneration);
            if (previous != CandidateCaptures.end() && (previous->second.Persisted ||
                request.SubmittedMs - previous->second.LastAttemptMs < 5000))
            {
                return false;
            }
        }
        if (CapturedBytes >= 256ull * 1024 * 1024 || !CapturedKeys.insert(request.Key).second)
        {
            return false;
        }
        if (mappingGeneration != 0)
        {
            if (CandidateCaptures.count(mappingGeneration) == 0 && CandidateCaptures.size() >= 16384)
            {
                const auto oldest = std::min_element(CandidateCaptures.begin(), CandidateCaptures.end(),
                    [](const auto& a, const auto& b)
                    {
                        return a.second.LastAttemptMs < b.second.LastAttemptMs;
                    });
                CandidateCaptures.erase(oldest);
            }
            CandidateCaptures[mappingGeneration].LastAttemptMs = request.SubmittedMs;
        }
    }
    if (!PriorityCaptures.Push(request))
    {
        std::lock_guard<std::mutex> lock(CapturesMutex);
        CapturedKeys.erase(request.Key);
        CaptureFailed.fetch_add(1);
        return false;
    }
    CaptureQueued.fetch_add(1);
    if (note != nullptr)
    {
        *note = L" capture_queued=" + std::to_wstring(request.Id) + L" requested_bytes=" + std::to_wstring(request.Size);
    }
    return true;
}

uint64_t KernelMonitor::QueueCapturedBytes(const std::wstring& role, uint64_t address,
    const ObservationContext& context, const std::vector<uint8_t>& bytes)
{
    KmonPublicationAdmission admission{PublicationTimings, KmonPublicationFamily::Page};
    if (bytes.empty() || bytes.size() > 4096)
    {
        return 0;
    }
    CapturedPage page;
    page.Id = NextCaptureId.fetch_add(1);
    page.Address = address;
    page.RequestedBytes = bytes.size();
    page.Context = context;
    page.Context.Timestamp = context.Timestamp == 0 ? ObservationFileTime() : context.Timestamp;
    page.Context.MonotonicMs = context.MonotonicMs == 0 ? GetTickCount64() : context.MonotonicMs;
    page.Role = role;
    page.Bytes = bytes;
    const uint64_t id = page.Id;
    // These bytes can be historical. Admission cannot establish acquisition time.
    page.Publication = {{}, GetTickCount64(), true};
    page.Io.Queued = ObservationPublicationNowUs();
    if (!CapturedPages.Push(std::move(page)))
    {
        CaptureFailed.fetch_add(1);
        return 0;
    }
    admission.Admitted = true;
    return id;
}

void KernelMonitor::CaptureLoop()
{
    CaptureLoopWithThrottle(CaptureThrottle::Normal);
}

void KernelMonitor::CaptureLoopWithThrottle(CaptureThrottle throttle, KmonOwnedPagePacing* pacing)
{
    const size_t pageLimit = static_cast<size_t>(throttle);
    CaptureWorkerDone.store(false);
    KmonCapturePicker picker;
    const auto timestamps = [](const CaptureRequest& work)
    {
        return std::make_pair(work.QueuedMs, work.SubmittedMs);
    };
    CaptureRequest immediate;
    bool haveImmediate = false;
    size_t quantumPages = 0;
    OrphanRootIdentityLayout rootLayout;
    SymbolEngine* rootLayoutSymbols = nullptr;
    bool rootLayoutKnown = false;
    const auto finished = [this](const CaptureRequest& work, const std::wstring& reason)
    {
        const bool traversed = work.Offset == work.Size;
        if (traversed) { CaptureTraversed.fetch_add(1); }
        const bool gaps = !traversed || work.FailedBytes != 0 || work.SkippedBytes != 0;
        if (gaps) { CaptureFailed.fetch_add(1); }
        if (work.FailedBytes != 0) { CaptureReadFailedRequests.fetch_add(1); }
        KmonEvent event;
        event.Kind = L"coverage.capture_result";
        event.ProcessId = work.Identity.ProcessId;
        event.Observation.Identity = work.Identity;
        event.Observation.Source = L"priority_capture";
        auto& coverage = event.Observation.Coverage;
        coverage.Attempted = true;
        coverage.InventoryAvailable = true;
        coverage.TraversalComplete = traversed;
        coverage.RequestedBytes = work.Size;
        coverage.ComparedBytes = work.ReadBytes;
        coverage.FailedBytes = work.FailedBytes;
        coverage.SkippedBytes = work.SkippedBytes + work.Size - work.Offset;
        coverage.ResumeAddress = traversed ? 0 : work.Address + work.Offset;
        coverage.Reason = traversed ? (gaps ? L"capture_read_complete_with_gaps" : L"capture_read_complete") : reason;
        event.Summary = coverage.Reason;
        event.Evidence[L"capture_id"] = std::to_wstring(work.Id);
        event.Evidence[L"capture_role"] = work.Role;
        event.Evidence[L"address"] = std::to_wstring(work.Address);
        event.Evidence[L"read_completion"] = traversed ? L"true" : L"false";
        event.Evidence[L"read_completion_delay_ms"] = std::to_wstring(GetTickCount64() - work.SubmittedMs);
        event.Evidence[L"unvisited_bytes"] = std::to_wstring(work.Size - work.Offset);
        event.Evidence[L"known_unreadable_bytes"] = std::to_wstring(work.SkippedBytes);
        event.Evidence[L"discardable_unreadable_bytes"] = std::to_wstring(work.DiscardableUnreadableBytes);
        event.Evidence[L"persistence_scope"] = L"per_chunk; consult coverage.capture";
        QueueDiagnostic(std::move(event));
        std::lock_guard<std::mutex> lock(CapturesMutex);
        CapturedKeys.erase(work.Key);
    };
    while (!CaptureStopping.load() || haveImmediate || PriorityCaptures.Size() != 0 || ContinuedCaptures.Size() != 0)
    {
        const bool shutdownExpired = CaptureStopping.load() && CaptureStopDeadlineMs.load() != 0 &&
            GetTickCount64() >= CaptureStopDeadlineMs.load();
        // A readable image may contain thousands of pages. Let persistence
        // catch up instead of turning successful reads into queue losses.
        if (!shutdownExpired)
        {
            using Space = decltype(CapturedPages)::TimedSpace;
            uint64_t start = 0;
            const auto space = CapturedPages.WaitBelowFor(pageLimit + (haveImmediate ? 4 : 0), std::chrono::milliseconds(2),
                [&]() noexcept { start = ObservationPublicationNowUs(); });
            if (space != Space::AlreadyBelow)
            {
                CaptureBackpressureUs.fetch_add(ObservationPublicationNowUs() - start);
                if (space == Space::BelowAfterWait) { CaptureBackpressureRelieved.fetch_add(1); }
                else { CaptureBackpressureTimeouts.fetch_add(1); }
                CaptureBackpressureWaits.fetch_add(1);
                // Space can be taken by retained pages. Recheck queue depth
                // and the shutdown deadline before touching another request.
                continue;
            }
        }
        CaptureRequest work;
        bool present = false;
        if (haveImmediate)
        {
            work = std::move(immediate);
            haveImmediate = false;
            present = true;
            ++quantumPages;
        }
        else
        {
            quantumPages = 1;
        }
        if (!present)
        {
            const auto now = GetTickCount64();
            const auto kind = picker.Pick(PriorityCaptures.Timing(now, timestamps), ContinuedCaptures.Timing(now, timestamps));
            if (kind == KmonCaptureClass::Continued)
            {
                present = ContinuedCaptures.Pop(&work);
            }
            else if (kind == KmonCaptureClass::First)
            {
                present = PriorityCaptures.Pop(&work);
            }
            if (present)
            {
                picker.Dispatched(kind);
                CaptureTimings.Dispatch(kind, work.QueuedMs, GetTickCount64(), CaptureStopping.load());
            }
        }
        if (!present)
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            continue;
        }
        bool success = false;
        const bool firstAttempt = work.Offset == 0;
        bool attempted = false;
        bool shutdownAttempt = false;
        uint64_t attemptStarted = 0;
        bool fatal = false;
        bool unreadable = false;
        bool discardableUnreadable = false;
        std::wstring discardableSection;
        std::wstring reason = L"memory_read_failed";
        std::wstring detail;
        const uint32_t count = static_cast<uint32_t>((std::min<uint64_t>)(work.Size - work.Offset,
            4096 - ((work.Address + work.Offset) & 4095)));
        try
        {
            DeviceClient* device = nullptr;
            SymbolEngine* symbols = nullptr;
            {
                std::lock_guard<std::mutex> lock(StateMutex);
                device = Device;
                symbols = Symbols;
            }
            bool byteBudget = false;
            {
                std::lock_guard<std::mutex> lock(CapturesMutex);
                byteBudget = CapturedBytes < 256ull * 1024 * 1024;
            }
            if (!byteBudget || shutdownExpired)
            {
                finished(work, byteBudget ? L"shutdown_capture_budget" : L"session_capture_byte_budget");
                continue;
            }
            // Only the owned comparison supplies this gate. No capture,
            // queue or state lock may be held while waiting for the consumer.
            if (pacing && !pacing->Admit(CaptureReadBytes.load() / 4096))
            {
                finished(work, L"owned_pacing_cancelled");
                continue;
            }
            CapturedPage page;
            page.Id = work.Id;
            page.Offset = work.Offset;
            page.Address = work.Address + work.Offset;
            page.RequestedBytes = work.Size;
            page.Role = work.Role;
            page.RootCr3 = work.RootCr3;
            page.Context.Identity = work.Identity;
            page.Context.MappingGeneration = work.MappingGeneration;
            page.Context.Mapping = work.Mapping;
            page.Context.Source = L"priority_capture";
            page.Context.Timestamp = ObservationFileTime();
            page.Context.MonotonicMs = GetTickCount64();
            attempted = true;
            attemptStarted = page.Context.MonotonicMs;
            shutdownAttempt = CaptureStopping.load();
            page.Io.CaptureShutdown = shutdownAttempt || StopRequested.load();
            page.RequestAgeAtReadStartMs = page.Context.MonotonicMs - work.SubmittedMs;
            page.Context.Coverage.Attempted = true;
            bool processRegionQueryAttempted = false;
            if (work.RootCr3 != 0)
            {
                const OrphanKernelPageRoot root = {work.RootCr3, work.Identity.ProcessId, work.Identity.CreateTime};
                uint64_t beforeProcess = 0;
                uint64_t afterProcess = 0;
                if (rootLayoutSymbols != symbols)
                {
                    rootLayoutSymbols = symbols;
                    rootLayoutKnown = false;
                }
                if (root.ProcessId != 0 && symbols != nullptr && !rootLayoutKnown)
                {
                    CaptureRootLayoutResolutions.fetch_add(1);
                    rootLayoutKnown = ResolveOrphanRootIdentityLayout(*symbols, &rootLayout, &detail);
                }
                const auto readIdentity = [&](uint64_t* process)
                {
                    if (!rootLayoutKnown) { return false; }
                    CaptureRootIdentityChecks.fetch_add(1);
                    return ReadOrphanRootIdentity(*device, rootLayout, root, process, &detail);
                };
                const bool known = device != nullptr && (root.ProcessId == 0 ||
                    readIdentity(&beforeProcess));
                PhysicalTranslationInfo capturedMapping = {};
                // The reader already brackets its physical read with the full
                // page-table identity check. Return that evidence instead of
                // issuing two redundant translations around the same read.
                success = known && page.Io.Observe(L"root_reader", [&]
                { return ReadOrphanRootMemory(*device, work.RootCr3, page.Address, count, &page.Bytes, &detail, false, &capturedMapping); }) &&
                    page.Bytes.size() == count &&
                    (root.ProcessId == 0 || (readIdentity(&afterProcess) &&
                        beforeProcess == afterProcess));
                if (success)
                {
                    page.Context.Source = L"address_space_root_capture";
                    page.Context.PfnKnown = true;
                    page.Context.Pfn = capturedMapping.PhysicalAddress >> 12;
                }
                else if (!known)
                {
                    reason = L"address_space_identity_unavailable";
                    fatal = true;
                }
            }
            else if (work.Identity.ProcessId == 0)
            {
                PhysicalTranslationInfo before = {};
                PhysicalTranslationInfo after = {};
                const bool translated = device != nullptr && device->TranslateVirtual(0, page.Address, 1, &before, nullptr);
                success = device != nullptr && page.Address >= 0xFFFF800000000000ull &&
                    page.Io.Observe(L"kernel_reader", [&]
                    { return device->ReadMemory(page.Address, count, &page.Bytes, &detail); }) && page.Bytes.size() == count;
                if (success && work.Offset == 0 && work.Role == L"driver_image")
                {
                    work.KernelImageHeader = page.Bytes;
                }
                if (!success && !translated && device != nullptr &&
                    DiscardableCapturePage(work.KernelImageHeader, work.Size, work.Offset, count, &discardableSection))
                {
                    std::vector<uint8_t> currentHeader;
                    if (device->ReadMemory(work.Address, static_cast<uint32_t>(work.KernelImageHeader.size()), &currentHeader, nullptr) &&
                        currentHeader == work.KernelImageHeader && !device->TranslateVirtual(0, page.Address, 1, &after, nullptr))
                    {
                        unreadable = true;
                        discardableUnreadable = true;
                        reason = L"unreadable_discardable_section";
                    }
                }
                if (success && translated)
                {
                    success = device->TranslateVirtual(0, page.Address, 1, &after, nullptr) &&
                        before.PhysicalAddress == after.PhysicalAddress;
                    if (!success)
                    {
                        reason = L"mapping_changed_during_capture";
                        fatal = true;
                    }
                    else
                    {
                        page.Context.PfnKnown = true;
                        page.Context.Pfn = before.PhysicalAddress >> 12;
                        page.Context.Coverage.InventoryAvailable =
                            ((before.Pml5e | before.Pml4e | before.Pdpte | before.Pde | before.Pte) >> 63) == 0;
                    }
                }
            }
            else
            {
                ObservedProcessHandle owner(ControllerProcessHandles(), ProcessHandleSite::PageCapture,
                    work.Identity.ProcessId, work.Identity.CreateTime);
                DWORD readOpenError = ERROR_SUCCESS;
                const HANDLE process = owner.OpenForVmReadOrLimitedQuery(&readOpenError);
                if (readOpenError) { detail = L"OpenProcess=" + std::to_wstring(readOpenError); }
                MEMORY_BASIC_INFORMATION region{};
                const bool identityChanged = process && (owner.ConflictsWithRequestedIdentity() ||
                    !work.Identity.SameInstance(ObserveProcessIdentity(work.Identity.ProcessId, process)));
                processRegionQueryAttempted = process && !identityChanged;
                const bool regionKnown = processRegionQueryAttempted &&
                    VirtualQueryEx(process, reinterpret_cast<LPCVOID>(page.Address), &region, sizeof(region)) == sizeof(region);
                const bool inaccessible = regionKnown && (region.State != MEM_COMMIT ||
                    (region.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0);
                if (identityChanged)
                {
                    reason = L"process_identity_changed";
                    fatal = true;
                }
                else if (inaccessible)
                {
                    // Reading guard pages changes target state. Never fall
                    // back through the driver to bypass a known protection.
                    unreadable = true;
                    reason = region.State != MEM_COMMIT ? L"page_not_committed" : L"page_protection_excluded";
                    detail = L"state=" + std::to_wstring(region.State) + L" protect=" + std::to_wstring(region.Protect);
                }
                else if (process != nullptr)
                {
                    if (regionKnown)
                    {
                        page.Context.AllocationBase = reinterpret_cast<uint64_t>(region.AllocationBase);
                        page.Context.Coverage.InventoryAvailable = region.State == MEM_COMMIT &&
                            (region.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
                    }
                    page.Bytes.resize(count);
                    SIZE_T read = 0;
                    DWORD readError = ERROR_SUCCESS;
                    success = page.Io.Observe(L"ReadProcessMemory", [&]
                    {
                        const bool exact = ReadProcessMemory(process, reinterpret_cast<LPCVOID>(page.Address),
                            page.Bytes.data(), count, &read) && read == count;
                        if (!exact) { readError = GetLastError(); }
                        return exact;
                    });
                    if (!success) { detail += L" ReadProcessMemory=" + std::to_wstring(readError); }
                }
                if (!success && !fatal && !inaccessible && device != nullptr && symbols != nullptr)
                {
                    ProcessAddressContext context{};
                    if (work.Identity.Eprocess == 0 &&
                        !ResolveObservationProcess(*device, *symbols, work.Identity, &context))
                    {
                        reason = L"process_identity_unavailable";
                        fatal = true;
                    }
                    else
                    {
                        if (work.Identity.Eprocess == 0) { work.Identity.Eprocess = context.Eprocess; }
                        std::wstring driverError;
                        success = page.Io.Observe(L"process_virtual_reader", [&]
                        {
                            return device->ReadProcessVirtual(work.Identity.ProcessId, work.Identity.Eprocess,
                                work.Identity.CreateTime, page.Address, count, &page.Bytes, &driverError);
                        }) && page.Bytes.size() == count;
                        detail += L" driver=" + driverError;
                        if (success) { CaptureFallbackPages.fetch_add(1); }
                    }
                }
                if (success && process != nullptr)
                {
                    DWORD exitCode = 0;
                    MEMORY_BASIC_INFORMATION after{};
                    success = work.Identity.SameInstance(ObserveProcessIdentity(work.Identity.ProcessId, process)) &&
                        GetExitCodeProcess(process, &exitCode) && exitCode == STILL_ACTIVE &&
                        (!regionKnown || (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(page.Address), &after, sizeof(after)) == sizeof(after) &&
                            after.AllocationBase == region.AllocationBase && after.BaseAddress == region.BaseAddress &&
                            after.RegionSize == region.RegionSize && after.State == region.State &&
                            after.Type == region.Type && after.Protect == region.Protect));
                    if (!success) { reason = L"mapping_or_process_changed_during_capture"; fatal = true; }
                }
            }
            const uint64_t now = GetTickCount64();
            page.ReadDurationMs = now - page.Context.MonotonicMs;
            page.FirstDelayMs = now - work.SubmittedMs;
            if (work.EventTimestamp != 0 && ObservationFileTime() >= work.EventTimestamp)
            {
                page.FirstDelayMs = (std::max)(page.FirstDelayMs, (ObservationFileTime() - work.EventTimestamp) / 10000);
            }
            if (success)
            {
                if (work.Offset == 0)
                {
                    UpdateMaximum(CaptureFirstMaxMs, page.FirstDelayMs);
                }
                page.Context.Coverage.RequestedBytes = count;
                page.Context.Coverage.ComparedBytes = count;
                page.Context.Coverage.Reason = L"bytes_captured_not_integrity_verified";
                page.Context.Identity = work.Identity;
                page.Publication = {{page.Context.MonotonicMs, now, true}, GetTickCount64(), true};
                page.Io.Queued = ObservationPublicationNowUs();
                success = CapturedPages.Push(std::move(page));
                PublicationTimings.Admission(KmonPublicationFamily::Page, success);
                if (success)
                {
                    CaptureReadBytes.fetch_add(count);
                    work.ReadBytes += count;
                    work.Offset += count;
                }
                else { reason = L"persistence_queue_full"; fatal = true; }
            }
            if (!success)
            {
                KmonEvent event;
                event.Kind = L"coverage.capture";
                event.ProcessId = work.Identity.ProcessId;
                event.Observation.Identity = work.Identity;
                event.Observation.Source = L"priority_capture";
                event.Summary = reason;
                event.Observation.Coverage.Attempted = true;
                event.Observation.Coverage.RequestedBytes = count;
                if (unreadable)
                {
                    event.Observation.Coverage.SkippedBytes = count;
                    event.Observation.Coverage.Skipped.push_back({page.Address, count});
                }
                else
                {
                    event.Observation.Coverage.FailedBytes = count;
                    event.Observation.Coverage.Failed.push_back({page.Address, count});
                }
                event.Observation.Coverage.Reason = reason;
                event.Evidence[L"capture_id"] = std::to_wstring(work.Id);
                event.Evidence[L"capture_role"] = work.Role;
                if (!work.RootCr3 && work.Identity.ProcessId)
                {
                    event.Evidence[L"process_region_query_attempted"] = processRegionQueryAttempted ? L"true" : L"false";
                }
                event.Evidence[L"address"] = std::to_wstring(page.Address);
                event.Evidence[L"read_error"] = detail;
                event.Evidence[L"discardable_section"] = discardableSection;
                event.Evidence[L"continuing"] = fatal ? L"false" : L"true";
                event.Evidence[L"failed_offset"] = std::to_wstring(work.Offset);
                event.Evidence[L"first_byte_delay_ms"] = std::to_wstring(now - work.SubmittedMs);
                event.Evidence[L"request_age_at_read_start_ms"] = std::to_wstring(page.RequestAgeAtReadStartMs);
                event.Evidence[L"page_read_duration_ms"] = std::to_wstring(page.ReadDurationMs);
                QueueDiagnostic(std::move(event));
            }
        }
        catch (...)
        {
            success = false;
            fatal = true;
            reason = L"capture_exception";
        }
        if (attempted)
        {
            CaptureTimings.Attempt(work.SubmittedMs, attemptStarted, GetTickCount64(), firstAttempt, success, shutdownAttempt);
        }
        if (!success)
        {
            if (unreadable)
            {
                work.SkippedBytes += count;
                CaptureUnreadableBytes.fetch_add(count);
                if (discardableUnreadable)
                {
                    work.DiscardableUnreadableBytes += count;
                    CaptureDiscardableUnreadableBytes.fetch_add(count);
                }
            }
            else
            {
                work.FailedBytes += count;
                CaptureReadFailedBytes.fetch_add(count);
            }
            work.Offset += count;
        }
        if (!fatal && work.Offset < work.Size)
        {
            // Kernel windows are often only 16 KiB and can disappear while
            // waiting behind every other request between individual pages.
            // Keep a four-page quantum; elapsed wall time can include VM
            // preemption and must not split a 16 KiB window back into the queue.
            // Retain per-page identity, mapping and failure accounting, and
            // check shutdown before every page. Larger requests rotate again.
            if (work.Address >= 0xFFFF800000000000ull && quantumPages < 4 && !shutdownExpired)
            {
                immediate = std::move(work);
                haveImmediate = true;
                CaptureKernelContinuations.fetch_add(1);
                continue;
            }
            work.QueuedMs = GetTickCount64();
            if (ContinuedCaptures.Push(work))
            {
                continue;
            }
            reason = L"continuation_queue_full";
        }
        finished(work, reason);
    }
    CaptureWorkerDone.store(true);
}

void KernelMonitor::BindEvidenceOrigin(EvidenceBundle& bundle, const std::wstring& captureId,
    uint64_t nativeEpochBefore, uint64_t nativeEpochAfter) const
{
    bundle.Origin = {};
    const auto& boot = ObservationBootId();
    if (nativeEpochBefore != nativeEpochAfter || boot != bundle.Receipt.Reference.Context.Identity.BootId ||
        !EvidenceOrigin::Id(boot) || !EvidenceOrigin::Id(EvidenceCollectorScope) || !EvidenceOrigin::Id(captureId) ||
        (bundle.Acquisition != L"local_user_reader" && nativeEpochBefore == 0)) { return; }
    bundle.Origin = {EvidenceCollectorScope, captureId, boot, nativeEpochBefore};
}

uint64_t KernelMonitor::QueueEvidenceBundle(EvidenceBundle bundle, KmonAcquisitionWindow acquisition, IssuedEvidenceArrival arrival,
    IssuedEventClocks eventClocks, IssuedEvidenceMapping mapping, KmonArtifactReads reads)
{
    KmonPublicationAdmission admission{PublicationTimings, KmonPublicationFamily::Evidence};
    CapturedEvidence evidence;
    evidence.Id = NextCaptureId.fetch_add(1);
    bundle.CollectionId = std::to_wstring(EvidenceCollectionEpoch.load());
    // Requeued historical data cannot acquire a new local binding by admission.
    if (bundle.Origin.CollectorScope != EvidenceCollectorScope) { bundle.Origin = {}; }
    evidence.Bundle = std::move(bundle);
    evidence.Arrival = std::move(arrival);
    evidence.EventClocks = std::move(eventClocks);
    evidence.Mapping = std::move(mapping);
    const uint64_t id = evidence.Id;
    evidence.Io.Reads = reads;
    evidence.Io.Gaps = evidence.Bundle.CaptureTruncated;
    for (const auto& span : evidence.Bundle.Spans)
    { evidence.Io.Expect(span.State == L"valid" && span.Bytes.size() == span.RequestedBytes, span.Bytes.size()); }
    evidence.Publication = {acquisition, GetTickCount64(), true};
    evidence.Io.Queued = ObservationPublicationNowUs();
    if (!CapturedEvidenceBundles.Push(std::move(evidence))) { EvidenceDropped.fetch_add(1); return 0; }
    admission.Admitted = true;
    EvidenceQueued.fetch_add(1);
    return id;
}

uint64_t KernelMonitor::QueueImageReadSet(const ObservationRoutedReadSet& reads, const ObservationIdentity& identity,
    const std::wstring& image, uint64_t imageBase, const ExecutableSweepReference* reference, const std::wstring& sliceJson,
    const ExecutableSliceTrace* slice, const ImageSweepContext* sweep, const std::vector<ExecutablePageResult>* pages,
    uint64_t retentionEpisode, KmonAcquisitionWindow acquisition, KmonArtifactReads sourceReads)
{
    KmonPublicationAdmission admission{PublicationTimings, KmonPublicationFamily::Image};
    const auto reject = [this](ImageReadDrop reason, uint64_t bytes = 0) noexcept -> uint64_t
    {
        ImageReadDrops.Record(reason, bytes);
        return 0;
    };
    auto exception = ImageReadDrop::BeforeTicketException;
    try
    {
        ImageRetentionRequest retention;
        retention.Gap = reads.UnrecordedParserCalls != 0 || reads.Attempts.UnrecordedAttempts != 0 ||
            reads.Attempts.Cancelled || reads.Attempts.DeadlineExceeded ||
            std::any_of(reads.ParserReads.begin(), reads.ParserReads.end(), [](const ObservationParserRead& call) { return !call.Accepted; }) ||
            (reference != nullptr && (reference->Artifact == nullptr || !reference->ContentStable || !reference->ContentRechecked)) ||
            (slice != nullptr && sliceJson.empty());
        if (pages != nullptr)
        {
            std::set<std::wstring> sourceIds;
            for (const auto& receipt : reads.Attempts.Reads) { sourceIds.insert(receipt.Source.SourceId); }
            std::wstring sources = L"[";
            for (const auto& id : sourceIds) { if (sources.size() > 1) { sources += L","; } sources += mcpjson::Quote(id); }
            sources += L"]";
            retention.Gap |= pages->empty();
            for (const auto& page : *pages)
            {
                retention.Gap |= page.Ownership != CodeOwnership::OwnedModified && page.Ownership != CodeOwnership::OwnedVerified;
                if (page.Ownership != CodeOwnership::OwnedModified) { continue; }
                if (retentionEpisode == 0 || !identity.HasCanonicalKey() || reference == nullptr || reference->Artifact == nullptr ||
                    page.Expected.empty() || page.Observed.empty()) { retention.UnkeyedDifference = true; continue; }
                // Exact comparison inputs, identity assertions and route labels. This
                // key only selects a session budget; it is not a temporal fact join.
                const auto expectedHash = ContentHash::Bytes(page.Expected), observedHash = ContentHash::Bytes(page.Observed);
                if (expectedHash.empty() || observedHash.empty()) { retention.UnkeyedDifference = true; continue; }
                const auto tuple = L"[\"kn.image_retention_key.v1\"," + std::to_wstring(retentionEpisode) + L"," + mcpjson::Quote(identity.BootId) + L"," +
                    std::to_wstring(identity.ProcessId) + L"," + std::to_wstring(identity.CreateTime) + L"," +
                    std::to_wstring(identity.Eprocess) + L"," + std::to_wstring(identity.SessionKnown) + L"," + std::to_wstring(identity.SessionId) + L"," +
                    mcpjson::Quote(reads.Attempts.TargetId) + L"," + mcpjson::Quote(reads.Attempts.AddressSpaceId) + L"," + sources + L"," +
                    mcpjson::Quote(image) + L"," + std::to_wstring(imageBase) + L"," + std::to_wstring(page.Rva) + L"," +
                    std::to_wstring(page.RelocationBase) + L"," + std::to_wstring(page.SecondaryImageView) + L"," +
                    mcpjson::Quote(reference->Artifact->Sha256) + L"," + mcpjson::Quote(expectedHash) + L"," +
                    mcpjson::Quote(observedHash) + L"]";
                const auto encoded = mcpjson::WideToUtf8(tuple);
                ContentHash hash;
                const auto key = hash.Add(reinterpret_cast<const uint8_t*>(encoded.data()), encoded.size()) ? hash.Finish() : L"";
                if (key.empty()) { retention.UnkeyedDifference = true; }
                else { retention.DifferenceKeys.push_back(key); }
            }
        }
        const auto ticket = ImageRetention.Acquire(std::move(retention),
            reference != nullptr && reference->Artifact != nullptr ? reference->Artifact->Bytes.size() : 0);
        if (!ticket)
        {
            return reject(ImageReadDrop::RetentionDenied);
        }
        exception = ImageReadDrop::AfterTicketException;
        uint64_t estimate = reads.Attempts.Reads.size() * 1400ull;
        for (const auto& receipt : reads.Attempts.Reads)
        {
            for (const auto& span : receipt.Result.Spans) { estimate += span.Bytes.size() * 2ull; }
        }
        if (estimate > EvidenceBundleMaxJsonBytes)
        {
            return reject(ImageReadDrop::EstimateLimit, estimate);
        }
        const auto n = [](uint64_t value) { return mcpjson::Quote(std::to_wstring(value)); };
        auto payload = L"{\"image\":" + mcpjson::Quote(image) + L",\"image_base\":" + n(imageBase) +
            L",\"boot_id\":" + mcpjson::Quote(identity.BootId) + L",\"pid\":" + n(identity.ProcessId) +
            L",\"creation_time\":" + n(identity.CreateTime) + L",\"reads\":" + ObservationRoutedReadSetJson(reads) +
            L",\"retention_episode\":" + n(retentionEpisode) + L",\"retention\":" + ticket->Json() + L"}";
        if (slice != nullptr)
        {
            const auto inputs = ImageSliceInputsJson(*slice);
            if (inputs.empty())
            {
                return reject(ImageReadDrop::SliceInputsUnavailable);
            }
            payload.pop_back();
            payload += L",\"slice_inputs\":" + inputs + L"}";
        }
        CapturedImageReads item;
        item.Retention = ticket;
        item.Id = NextCaptureId.fetch_add(1);
        if (sweep != nullptr) { item.Sweep = *sweep; item.Sweep->Slice.ReadSetId = item.Id; }
        item.CollectionId = std::to_wstring(EvidenceCollectionEpoch.load());
        item.Identity = identity;
        item.Payload = payload;
        item.HasReference = reference != nullptr;
        item.HasSliceInputs = slice != nullptr;
        if (reference != nullptr) { item.Reference = *reference; }
        uint64_t rejectedBytes = 0;
        item.Json = ImageReadArchiveJson(payload, reference, L"pending", L"", item.HasSliceInputs, &rejectedBytes);
        if (item.Json.empty())
        {
            return reject(rejectedBytes ? ImageReadDrop::PayloadLimit : ImageReadDrop::ArchiveFailed, rejectedBytes);
        }
        if (mcpjson::WideToUtf8(sliceJson).size() <= EvidenceBundleMaxJsonBytes) { item.SliceJson = sliceJson; }
        const bool hasSlice = !item.SliceJson.empty();
        const auto id = item.Id;
        item.Io.Image = true;
        item.Io.Reads = sourceReads;
        item.Io.Gaps = reads.UnrecordedParserCalls != 0 || reads.Attempts.UnrecordedAttempts != 0 ||
            reads.Attempts.Cancelled || reads.Attempts.DeadlineExceeded;
        for (const auto& call : reads.ParserReads) { item.Io.Expect(call.Accepted, call.Length); }
        item.Publication = {acquisition, GetTickCount64(), true};
        item.Io.Queued = ObservationPublicationNowUs();
        if (!CapturedImageReadSets.Push(std::move(item)))
        {
            return reject(ImageReadDrop::QueueRejected);
        }
        admission.Admitted = true;
        ImageReadsQueued.fetch_add(1);
        if (hasSlice) { ImageSlicesQueued.fetch_add(1); }
        else { ImageSlicesUnavailable.fetch_add(1); }
        return id;
    }
    catch (...)
    {
        return reject(exception);
    }
}

KmonPublicationResult KernelMonitor::PersistImageReadSet(CapturedImageReads& reads, ReadyImageSweep* readySweep) noexcept
{
    KmonPublicationResult result;
    bool written = false;
    bool sliceWritten = false;
    bool sliceClaimWritten = false;
    bool referenceWritten = false;
    std::wstring rawHash, recipeHash;
    EvidenceJournalTransaction publication;
    const auto lane = reads.Retention ? reads.Retention->Class : ImageRetentionClass::Routine;
    try
    {
        publication.Kind = L"image_reads"; publication.Id = std::to_wstring(reads.Id);
        std::wstring directory;
        { std::lock_guard<std::mutex> lock(StateMutex); directory = Options.LogDirectory; }
        const auto folder = std::filesystem::path(directory.empty() ? L"." : directory) / L"image-reads";
        std::error_code ec;
        std::wstring storeFailure;
        const bool admitted = EnsureImageStoreLease(&storeFailure);
        if (admitted) { std::filesystem::create_directories(folder, ec); }
        const auto path = folder / (L"reads-" + reads.CollectionId + L"-" + std::to_wstring(reads.Id) + L".knreads");
        auto slicePath = path;
        slicePath.replace_extension(L".knslice");
        const auto bytes = mcpjson::WideToUtf8(reads.Json).size();
        std::wstring failure = !admitted ? storeFailure : ec ? L"read_set_directory_unavailable" : L"invalid_read_set_or_retention_class_budget";
        if (storeFailure == L"store_directory_creation_failed" || storeFailure == L"store_directory_missing_or_reparse")
            { failure = L"read_set_directory_unavailable"; }
        std::wstring referencePersistence = L"not_attempted", referenceFailure;
        std::wstring sliceFailure = L"reference_or_read_set_not_ready";
        std::wstring claimFailure = L"slice_not_published";
        std::unique_ptr<ReferenceArtifact> referenceLease;
        if (admitted && !ec && reads.Retention && !reads.Json.empty() && bytes <= EvidenceBundleMaxJsonBytes &&
            bytes <= ImageRetention.Remaining(lane, ImageRetentionStream::Reads))
        {
            if (reads.HasReference)
            {
                const auto& artifact = reads.Reference.Artifact;
                if (artifact == nullptr)
                {
                    referencePersistence = L"not_captured";
                    ImageReferencesMissing.fetch_add(1);
                }
                else
                {
                    bool created = false;
                    const auto root = std::filesystem::path(directory.empty() ? L"." : directory) / L"image-references";
                    const bool ready = PublishReferenceBlob(root.wstring(), *artifact, ImageRetention.Remaining(lane, ImageRetentionStream::Reference),
                        &referenceLease, &created, &referenceFailure);
                    if (created)
                    {
                        ImageRetention.Consume(lane, ImageRetentionStream::Reference, artifact->Bytes.size());
                        ImageReferenceBytes.fetch_add(artifact->Bytes.size()); ImageReferenceBlobsCreated.fetch_add(1);
                    }
                    if (ready && !created) { ImageReferenceBlobsReused.fetch_add(1); }
                    if (!ready) { ImageReferenceBlobsFailed.fetch_add(1); }
                    referencePersistence = ready ? L"committed" : L"failed";
                    referenceWritten = ready;
                    if (ready) { reads.Io.ReferenceReady = ObservationPublicationNowUs(); reads.Io.ReferenceReused = !created; }
                    if (ready) { publication.Members.push_back({L"image-references/" + artifact->Sha256 + L".knblob",
                        artifact->Sha256, L"raw.bytes", artifact->Bytes.size()}); }
                }
            }
            const auto json = reads.HasReference ? ImageReadArchiveJson(reads.Payload, &reads.Reference, referencePersistence, referenceFailure, reads.HasSliceInputs) : reads.Json;
            const auto finalBytes = mcpjson::WideToUtf8(json).size();
            if (!json.empty() && finalBytes <= EvidenceBundleMaxJsonBytes && finalBytes <= ImageRetention.Remaining(lane, ImageRetentionStream::Reads))
            {
                ObservationFilePublication file;
                reads.Io.SaveStart = ObservationPublicationNowUs();
                written = SaveObservationJson(path.wstring(), json, &failure, {}, &file);
                reads.Io.SaveEnd = ObservationPublicationNowUs();
                reads.Io.Renamed = file.RenamedUs;
                reads.Io.Hash = std::move(file.BytesSha256);
                if (written) { result.FilePublished = true; result.FileMs = GetTickCount64(); }
                if (written)
                {
                    ImageRetention.Consume(lane, ImageRetentionStream::Reads, finalBytes);
                    ImageReadsBytes.fetch_add(finalBytes); mcpjson::GetString(json, L"payload_sha256", &rawHash);
                    publication.Members.push_back(EvidenceJournalJsonMember(L"image-reads/" + path.filename().wstring(), json));
                    reads.Io.PrimaryMember = true;
                }
            }
            if (!reads.SliceJson.empty() && referenceLease != nullptr)
            {
                const auto recipeBudget = ImageRetention.Remaining(lane, ImageRetentionStream::Recipe);
                // Do not replay retained inputs when even the original root cannot be published.
                const auto claim = mcpjson::WideToUtf8(reads.SliceJson).size() <= recipeBudget ?
                    CaptureImageSliceClaimPublicationJson(reads.SliceJson, referenceLease->Path(), &claimFailure) : L"";
                bool claimReady = !claim.empty();
                auto sliceJson = claimReady ? claim : reads.SliceJson;
                if (claimReady && mcpjson::WideToUtf8(sliceJson).size() > ImageRetention.Remaining(lane, ImageRetentionStream::Recipe))
                {
                    sliceJson = reads.SliceJson; claimReady = false; claimFailure = L"claim_retention_class_byte_budget";
                }
                const auto sliceBytes = mcpjson::WideToUtf8(sliceJson).size();
                sliceFailure = L"slice_retention_class_byte_budget";
                if (sliceBytes <= EvidenceBundleMaxJsonBytes && sliceBytes <= ImageRetention.Remaining(lane, ImageRetentionStream::Recipe))
                {
                    sliceWritten = SaveObservationJson(slicePath.wstring(), sliceJson, &sliceFailure);
                    if (sliceWritten) { reads.Io.SliceReady = ObservationPublicationNowUs(); }
                    sliceClaimWritten = sliceWritten && claimReady;
                    if (sliceWritten)
                    {
                        ImageRetention.Consume(lane, ImageRetentionStream::Recipe, sliceBytes);
                        ImageSliceBytes.fetch_add(sliceBytes); mcpjson::GetString(reads.SliceJson, L"recipe_sha256", &recipeHash);
                        publication.Members.push_back(EvidenceJournalJsonMember(L"image-reads/" + slicePath.filename().wstring(), sliceJson));
                    }
                }
            }
        }
        KmonEvent event;
        event.Kind = L"coverage.image_reads";
        event.ProcessId = reads.Identity.ProcessId;
        event.Observation.Identity = reads.Identity;
        event.Summary = written ? L"original image read file published" : L"image read publication failed";
        event.Evidence[L"read_set_id"] = std::to_wstring(reads.Id);
        event.Evidence[L"retention_class"] = ImageRetentionName(lane);
        event.Evidence[L"collection_id"] = reads.CollectionId;
        event.Evidence[L"image_sweep_id"] = reads.Sweep ? reads.Sweep->Sweep.SweepId : L"";
        event.Evidence[L"image_sweep_slice"] = reads.Sweep ? std::to_wstring(reads.Sweep->Slice.Ordinal) : L"0";
        event.Evidence[L"read_set_path"] = written ? path.wstring() : L"";
        event.Evidence[L"persistence"] = written ? L"committed" : L"failed";
        event.Evidence[L"failure"] = written ? L"" : failure;
        event.Evidence[L"store_admission_failure"] = admitted ? L"" : storeFailure;
        event.Evidence[L"verification_recipe_preserved"] = sliceWritten ? L"true" : L"false";
        event.Evidence[L"original_claim_recorded"] = sliceClaimWritten ? L"true" : L"false";
        event.Evidence[L"original_claim_failure"] = sliceClaimWritten ? L"" : !sliceWritten ? L"slice_not_published" : claimFailure;
        event.Evidence[L"slice_recipe_path"] = sliceWritten ? slicePath.wstring() : L"";
        event.Evidence[L"slice_recipe_failure"] = sliceWritten ? L"" : (reads.SliceJson.empty() ? L"original_inputs_not_recipe_eligible" : sliceFailure);
        event.Evidence[L"reference_persistence"] = referencePersistence;
        event.Evidence[L"reference_failure"] = referenceFailure;
        event.Evidence[L"reference_dynamic_relocation"] = executable_image::DynamicRelocationName(reads.Reference.DynamicRelocation);
        QueueDiagnostic(std::move(event));
    }
    catch (...) {}
    if (written) { ImageReadsWritten.fetch_add(1); }
    else { ImageReadsFailed.fetch_add(1); }
    if (!reads.SliceJson.empty())
    {
        if (sliceWritten) { ImageSlicesWritten.fetch_add(1); }
        else { ImageSlicesFailed.fetch_add(1); }
        if (sliceClaimWritten) { ImageSliceClaimsWritten.fetch_add(1); }
        else { ImageSliceClaimsUnavailable.fetch_add(1); }
    }
    reads.Io.JournalStart = ObservationPublicationNowUs();
    const auto commit = JournalImageFiles(std::move(publication));
    reads.Io.JournalEnd = ObservationPublicationNowUs();
    reads.Io.Accepted = commit.AcceptedUs;
    reads.Io.Steps = commit.Steps;
    reads.Io.Reused = commit.AlreadyCommitted;
    reads.Io.Indexed = commit.Indexed;
    if (commit.Committed) { reads.Io.Sequence = commit.Sequence; }
    if (commit.Committed) { result.JournalCommitted = true; result.JournalMs = GetTickCount64(); }
    if (commit.Committed) { ImageJournalReadsCommitted.fetch_add(1); }
    else { ImageJournalReadsFailed.fetch_add(1); }
    result.Complete = commit.Committed && written && reads.Io.PrimaryMember &&
        (!reads.HasReference || referenceWritten) && (!reads.HasSliceInputs || sliceWritten) &&
        (reads.Retention && (!reads.Retention->HasDifference() || (referenceWritten && sliceWritten)));
    if (reads.Retention) { reads.Retention->Finish(result.Complete); }
    RecordImageSweepPublication(reads, written, sliceWritten, referenceWritten, rawHash, recipeHash, readySweep);
    return result;
}

bool KernelMonitor::EnsureImageStoreLease(std::wstring* error) noexcept
{
    if (ImageStoreLease != nullptr) { return true; }
    try
    {
        std::wstring directory;
        { std::lock_guard<std::mutex> lock(StateMutex); directory = Options.LogDirectory; }
        auto lease = std::make_unique<EvidenceStoreLease>();
        if (lease->Acquire(directory.empty() ? L"." : directory, false, error, true))
        {
            ImageStoreLease = std::move(lease);
            return true;
        }
    }
    catch (...) { if (error) { *error = L"store_admission_exception"; } }
    ImageStoreAdmissionFailed.fetch_add(1);
    return false;
}

EvidenceJournalCommit KernelMonitor::JournalImageFiles(EvidenceJournalTransaction transaction,
    std::function<bool(HANDLE)> admitOutput) noexcept
{
    EvidenceJournalCommit result;
    try
    {
        if (transaction.Members.empty()) { result.Issue = L"no_published_members"; return result; }
        if (!EnsureImageStoreLease(&result.Issue)) { return result; }
        if (ImageJournal == nullptr)
        {
            std::wstring directory;
            { std::lock_guard<std::mutex> lock(StateMutex); directory = Options.LogDirectory; }
            auto journal = std::make_unique<EvidenceJournal>();
            if (!journal->Open(directory.empty() ? L"." : directory, std::to_wstring(EvidenceCollectionEpoch.load()), &result.Issue,
                EvidenceJournalPolicy::ImageAndIrpClaimsV4, admitOutput))
                { return result; }
            ImageJournal = std::move(journal);
            ImageJournalPrivate = bool(admitOutput);
        }
        else if (admitOutput && !ImageJournalPrivate)
        {
            if (!ImageJournal->RestrictOutputs(std::move(admitOutput)))
                { result.Issue = L"journal_private_file_admission_failed"; return result; }
            ImageJournalPrivate = true;
        }
        result = ImageJournal->Commit(std::move(transaction));
        if (result.Committed && !result.Indexed) { ImageJournalIndexFailed.fetch_add(1); }
    }
    catch (...) { result.Issue = L"journal_publication_exception"; }
    return result;
}

void KernelMonitor::PersistImageSweepManifest(const ImageSweepManifest& manifest, KmonSweepIo io) noexcept
{
    bool written = false;
    bool claimWritten = false;
    EvidenceJournalCommit commit;
    if (!io.Ready)
    {
        io.Ready = ObservationPublicationNowUs();
        io.ReadyShutdown = io.AtClose || WriterStopping.load() || StopRequested.load();
        PublicationTimings.ReadySweep(*io.Ready);
    }
    io.Shutdown = io.AtClose || WriterStopping.load() || StopRequested.load();
    io.Started = ObservationPublicationNowUs();
    auto* trace = KmonWriterRuntime::Begin(KmonWriterRuntime::Phase::Manifest);
    PublicationTimings.BeginSweep(*io.Started);
    const auto finish = [&]
    {
        KmonWriterRuntime::End(trace);
        io.Finished = ObservationPublicationNowUs();
        io.Written = written;
        io.ClaimWritten = claimWritten;
        io.Accepted = commit.AcceptedUs;
        io.Steps = commit.Steps;
        io.Committed = commit.Committed;
        io.Indexed = commit.Indexed;
        io.Reused = commit.AlreadyCommitted;
        if (commit.Committed) { io.Sequence = commit.Sequence; }
    };
    try
    {
        std::wstring directory;
        { std::lock_guard<std::mutex> lock(StateMutex); directory = Options.LogDirectory; }
        const auto folder = std::filesystem::path(directory.empty() ? L"." : directory) / L"image-sweeps";
        const auto path = folder / (L"sweep-" + manifest.Sweep.SweepId + L".knsweep");
        const auto legacyJson = ImageSweepManifestJson(manifest);
        auto json = legacyJson;
        std::wstring failure = L"invalid_manifest_or_session_byte_budget";
        std::error_code ec;
        std::wstring storeFailure;
        const bool admitted = EnsureImageStoreLease(&storeFailure);
        if (!admitted) { failure = storeFailure; }
        if (admitted) { std::filesystem::create_directories(folder, ec); }
        const auto used = ImageSweepManifestBytes.load();
        std::wstring claimFailure = L"manifest_not_published";
        bool claimReady = false;
        if (admitted && !ec && !legacyJson.empty() && used <= 128ull * 1024 * 1024 &&
            mcpjson::WideToUtf8(legacyJson).size() <= 128ull * 1024 * 1024 - used)
        {
            io.ClaimStart = ObservationPublicationNowUs();
            const auto claim = CaptureImageSweepClaimPublicationJson(legacyJson,
                std::filesystem::path(directory.empty() ? L"." : directory).wstring(), &claimFailure);
            io.ClaimEnd = ObservationPublicationNowUs();
            if (!claim.empty())
            {
                if (used <= 128ull * 1024 * 1024 && mcpjson::WideToUtf8(claim).size() <= 128ull * 1024 * 1024 - used)
                    { json = claim; claimReady = true; }
                else { claimFailure = L"claim_session_byte_budget"; }
            }
        }
        const auto bytes = mcpjson::WideToUtf8(json).size();
        if (admitted && !ec && !json.empty() && used <= 128ull * 1024 * 1024 && bytes <= 128ull * 1024 * 1024 - used)
        {
            ObservationFilePublication file;
            io.SaveStart = ObservationPublicationNowUs();
            written = SaveObservationJson(path.wstring(), json, &failure, {}, &file);
            io.SaveEnd = ObservationPublicationNowUs();
            io.Renamed = file.RenamedUs;
            claimWritten = written && claimReady;
            if (written)
            {
                ImageSweepManifestBytes.fetch_add(bytes);
                EvidenceJournalTransaction transaction;
                transaction.Kind = L"image_sweep";
                transaction.Id = manifest.Sweep.SweepId.substr(manifest.Sweep.CollectionId.size() + 1);
                transaction.Members.push_back(EvidenceJournalJsonMember(L"image-sweeps/" + path.filename().wstring(), json));
                std::set<std::wstring> dependencies;
                for (const auto& slice : manifest.Slices)
                {
                    const auto prefix = L"image-reads/reads-" + manifest.Sweep.CollectionId + L"-" + std::to_wstring(slice.ReadSetId);
                    if (slice.RawWritten) { dependencies.insert(prefix + L".knreads"); }
                    if (slice.RecipeWritten) { dependencies.insert(prefix + L".knslice"); }
                    if (slice.ReferenceWritten) { dependencies.insert(L"image-references/" + slice.ReferenceSha256 + L".knblob"); }
                }
                transaction.Requires.assign(dependencies.begin(), dependencies.end());
                io.JournalStart = ObservationPublicationNowUs();
                commit = JournalImageFiles(std::move(transaction));
                io.JournalEnd = ObservationPublicationNowUs();
            }
        }
        finish();
        KmonEvent event;
        event.Kind = L"coverage.image_sweep_manifest";
        event.Evidence[L"store_admission_failure"] = admitted ? L"" : storeFailure;
        event.ProcessId = manifest.Sweep.Identity.ProcessId;
        event.Observation.Identity = manifest.Sweep.Identity;
        event.Summary = commit.Committed ? L"temporal image sweep journal committed" :
            written ? L"image sweep file published without collection commit" : L"image sweep manifest publication failed";
        event.Evidence[L"image_sweep_id"] = manifest.Sweep.SweepId;
        event.Evidence[L"manifest_path"] = written ? path.wstring() : L"";
        event.Evidence[L"original_claim_recorded"] = claimWritten ? L"true" : L"false";
        event.Evidence[L"original_claim_failure"] = claimWritten ? L"" : !written ? L"manifest_not_published" : claimFailure;
        event.Evidence[L"persistence"] = written ? L"committed" : L"failed";
        event.Evidence[L"failure"] = written ? L"" : failure;
        event.Evidence[L"collection_commit"] = commit.Committed ? L"committed" : L"failed";
        event.Evidence[L"collection_commit_failure"] = commit.Issue;
        event.Evidence[L"terminal_observed"] = manifest.TerminalObserved ? L"true" : L"false";
        event.Evidence[L"missing_entries"] = std::to_wstring(manifest.ObservedSlices - manifest.Slices.size());
        event.Evidence[L"sweep_io_json"] = io.Json(manifest.Sweep.CollectionId, manifest.Sweep.SweepId);
        if (!QueueDiagnostic(std::move(event))) { CollectionLost.fetch_add(1); }
    }
    catch (...) { CollectionLost.fetch_add(1); }
    if (!io.Finished) { finish(); }
    if (written) { ImageSweepManifestsWritten.fetch_add(1); }
    else { ImageSweepManifestsFailed.fetch_add(1); }
    if (claimWritten) { ImageSweepClaimsWritten.fetch_add(1); }
    else { ImageSweepClaimsUnavailable.fetch_add(1); }
    if (commit.Committed) { ImageJournalSweepsCommitted.fetch_add(1); }
    else { ImageJournalSweepsFailed.fetch_add(1); }
    ImageSweepManifestPending.store(ImageSweepManifests.Pending());
    PublicationTimings.FinishSweep(io);
}

void KernelMonitor::RecordImageSweepPublication(const CapturedImageReads& reads, bool rawWritten, bool recipeWritten,
    bool referenceWritten, const std::wstring& rawHash, const std::wstring& recipeHash, ReadyImageSweep* ready) noexcept
{
    if (!reads.Sweep) { return; }
    try
    {
        auto context = *reads.Sweep;
        context.Slice.RawWritten = rawWritten; context.Slice.RawPayloadSha256 = rawHash;
        context.Slice.RecipeWritten = recipeWritten; context.Slice.RecipeSha256 = recipeHash;
        context.Slice.ReferenceWritten = referenceWritten;
        auto finished = ImageSweepManifests.Observe(context);
        ImageSweepManifestPending.store(ImageSweepManifests.Pending() + (finished ? 1 : 0));
        ImageSweepManifestAdmissionDenied.store(ImageSweepManifests.AdmissionDeniedSlices());
        ImageSweepManifestEntryDrops.store(ImageSweepManifests.EntryDrops());
        if (finished)
        {
            KmonSweepIo io;
            io.Trigger = reads.Id;
            io.Ready = ObservationPublicationNowUs();
            io.ReadyShutdown = WriterStopping.load() || StopRequested.load();
            PublicationTimings.ReadySweep(*io.Ready);
            if (ready)
            {
                ready->Manifest = std::move(finished);
                ready->Io = io;
            }
            else { PersistImageSweepManifest(*finished, io); }
        }
    }
    catch (...) { ImageSweepMetadataFailures.fetch_add(1); }
}

KmonPublicationResult KernelMonitor::CloseImageSweepManifests() noexcept
{
    KmonPublicationResult result;
    const auto failures = ImageJournalSweepsFailed.load() + ImageSweepManifestsFailed.load() + ImageSweepMetadataFailures.load();
    try
    {
        while (auto incomplete = ImageSweepManifests.TakeIncomplete())
        {
            KmonSweepIo io;
            io.AtClose = true;
            PersistImageSweepManifest(*incomplete, io);
        }
        ImageSweepManifestPending.store(0);
    }
    catch (...) { ImageSweepMetadataFailures.fetch_add(1); }
    result.Complete = ImageSweepManifestPending.load() == 0 &&
        failures == ImageJournalSweepsFailed.load() + ImageSweepManifestsFailed.load() + ImageSweepMetadataFailures.load();
    return result;
}

KmonPublicationResult KernelMonitor::CloseImageReadCollection() noexcept
{
    KmonPublicationResult result;
    try
    {
        std::wstring directory;
        { std::lock_guard<std::mutex> lock(StateMutex); directory = Options.LogDirectory; }
        const auto folder = std::filesystem::path(directory.empty() ? L"." : directory) / L"image-reads";
        std::error_code ec;
        const bool admitted = EnsureImageStoreLease(nullptr);
        if (admitted) { std::filesystem::create_directories(folder, ec); }
        const auto id = std::to_wstring(EvidenceCollectionEpoch.load());
        const auto readDrops = ImageReadDrops.Snapshot();
        const auto json = L"{\"schema\":\"kn.image_read_session.v1\",\"collection_id\":" + mcpjson::Quote(id) +
            L",\"queued\":" + std::to_wstring(ImageReadsQueued.load()) + L",\"written\":" + std::to_wstring(ImageReadsWritten.load()) +
            L",\"failed\":" + std::to_wstring(ImageReadsFailed.load()) + L",\"dropped\":" + std::to_wstring(readDrops.Total()) +
            L",\"drop_stages\":" + readDrops.Json() +
            L",\"pending\":" + std::to_wstring(CapturedImageReadSets.Size()) + L",\"bytes\":" + std::to_wstring(ImageReadsBytes.load()) +
            L",\"reference_blobs_created\":" + std::to_wstring(ImageReferenceBlobsCreated.load()) +
            L",\"reference_blobs_reused\":" + std::to_wstring(ImageReferenceBlobsReused.load()) +
            L",\"reference_blobs_failed\":" + std::to_wstring(ImageReferenceBlobsFailed.load()) +
            L",\"reference_bytes\":" + std::to_wstring(ImageReferenceBytes.load()) +
            L",\"retention\":" + ImageRetention.Json() +
            L",\"reference_reserved_bytes\":" + std::to_wstring(ImageRetention.ReferenceHeld()) +
            L",\"reference_captures_missing\":" + std::to_wstring(ImageReferencesMissing.load()) +
            L",\"slice_recipes_queued\":" + std::to_wstring(ImageSlicesQueued.load()) +
            L",\"slice_recipes_written\":" + std::to_wstring(ImageSlicesWritten.load()) +
            L",\"slice_recipes_failed\":" + std::to_wstring(ImageSlicesFailed.load()) +
            L",\"slice_recipes_unavailable\":" + std::to_wstring(ImageSlicesUnavailable.load()) +
            L",\"slice_recipe_bytes\":" + std::to_wstring(ImageSliceBytes.load()) +
            L",\"slice_claims_written\":" + std::to_wstring(ImageSliceClaimsWritten.load()) +
            L",\"slice_claims_unavailable\":" + std::to_wstring(ImageSliceClaimsUnavailable.load()) +
            L",\"sweep_claims_written\":" + std::to_wstring(ImageSweepClaimsWritten.load()) +
            L",\"sweep_claims_unavailable\":" + std::to_wstring(ImageSweepClaimsUnavailable.load()) +
            L",\"sweep_manifests_written\":" + std::to_wstring(ImageSweepManifestsWritten.load()) +
            L",\"sweep_manifests_failed\":" + std::to_wstring(ImageSweepManifestsFailed.load()) +
            L",\"sweep_manifest_bytes\":" + std::to_wstring(ImageSweepManifestBytes.load()) +
            L",\"sweep_manifest_pending\":" + std::to_wstring(ImageSweepManifestPending.load()) +
            L",\"sweep_manifest_admission_denied_slices\":" + std::to_wstring(ImageSweepManifestAdmissionDenied.load()) +
            L",\"sweep_manifest_entry_drops\":" + std::to_wstring(ImageSweepManifestEntryDrops.load()) +
            L",\"sweeps_started\":" + std::to_wstring(ImageSweepsStarted.load()) +
            L",\"sweep_terminals_observed\":" + std::to_wstring(ImageSweepTerminalsObserved.load()) +
            L",\"sweep_metadata_failures\":" + std::to_wstring(ImageSweepMetadataFailures.load()) +
            L",\"journal_read_batches_committed\":" + std::to_wstring(ImageJournalReadsCommitted.load()) +
            L",\"journal_read_batches_failed\":" + std::to_wstring(ImageJournalReadsFailed.load()) +
            L",\"journal_sweeps_committed\":" + std::to_wstring(ImageJournalSweepsCommitted.load()) +
            L",\"journal_sweeps_failed\":" + std::to_wstring(ImageJournalSweepsFailed.load()) +
            L",\"journal_index_failures_before_closure\":" + std::to_wstring(ImageJournalIndexFailed.load()) +
            L",\"store_admission_failures\":" + std::to_wstring(ImageStoreAdmissionFailed.load()) + L"}";
        const auto name = L"session-" + id + L".knreadledger";
        ObservationFilePublication ledger;
        if (admitted && !ec && SaveObservationJson((folder / name).wstring(), json, nullptr, {}, &ledger))
        {
            result.LedgerRenameUs = ledger.RenamedUs;
            result.FilePublished = true; result.FileMs = GetTickCount64();
            EvidenceJournalTransaction closure;
            closure.Kind = L"closure"; closure.Id = L"0";
            closure.Members.push_back(EvidenceJournalJsonMember(L"image-reads/" + name, json));
            const bool irpActive = IrpCapturesQueued.load() != 0 || IrpCapturesDropped.load() != 0 || IrpCapturesUnavailable.load() != 0;
            if (irpActive) { closure.Requires.push_back(L"irp-session-" + id + L".knirpledger"); }
            EvidenceJournalCommit commit;
            if (!irpActive || IrpJournalLedgerCommitted.load()) { commit = JournalImageFiles(std::move(closure)); }
            result.ClosureAcceptedUs = commit.AcceptedUs;
            ImageJournalClosed.store(commit.Committed);
            if (commit.Committed) { result.JournalCommitted = result.Complete = true; result.JournalMs = GetTickCount64(); }
            if (!commit.Committed) { ImageJournalCloseFailed.fetch_add(1); }
            ImageJournal.reset(); ImageJournalPrivate = false;
            ImageStoreLease.reset();
            return result;
        }
    }
    catch (...) {}
    ImageReadsLedgerFailed.fetch_add(1);
    ImageJournalCloseFailed.fetch_add(1);
    ImageJournal.reset(); ImageJournalPrivate = false;
    ImageStoreLease.reset();
    return result;
}

bool KernelMonitor::QueueIrpCapture(std::shared_ptr<const PendingIrpEvidenceArtifact> artifact, KmonAcquisitionWindow acquisition)
{
    KmonPublicationAdmission admission{PublicationTimings, KmonPublicationFamily::Irp};
    if (!artifact) { IrpCapturesUnavailable.fetch_add(1); IrpRetention.RecordUnavailable(); return false; }
    bool acquired = false;
    try
    {
        if (artifact->Bytes.empty() || artifact->Bytes.size() > PendingIrpEvidenceMaximumBytes || artifact->Sha256.size() != 64 ||
            artifact->Sha256.find_first_not_of(L"0123456789abcdef") != std::wstring::npos ||
            (artifact->Reference && (artifact->Reference->Bytes.empty() || artifact->Reference->Bytes.size() > ReferenceArtifactMaxBytes)))
        { IrpCapturesDropped.fetch_add(1); IrpRetention.RecordUnavailable(true); return false; }
        const uint64_t bytes = artifact->Bytes.size() + (artifact->Reference ? artifact->Reference->Bytes.size() : 0);
        auto ticket = IrpRetention.Acquire(artifact->Retention, bytes);
        acquired = true; // Acquire includes its own attempt/denial accounting.
        if (!ticket || !CapturedIrps.Push({std::to_wstring(EvidenceCollectionEpoch.load()), std::move(artifact), std::move(ticket),
            {acquisition, GetTickCount64(), true}}))
        { IrpCapturesDropped.fetch_add(1); return false; }
        admission.Admitted = true;
        IrpCapturesQueued.fetch_add(1);
        return true;
    }
    catch (...) { if (!acquired) { IrpRetention.RecordUnavailable(true); } IrpCapturesDropped.fetch_add(1); return false; }
}

KmonPublicationResult KernelMonitor::PersistIrpCapture(const CapturedIrp& capture) noexcept
{
    KmonPublicationResult result;
    bool written = false;
    bool claimWritten = false;
    bool referenceSaved = false, referenceCreated = false;
    EvidenceJournalCommit commit;
    const auto lane = capture.Retention ? capture.Retention->Class() : IrpRetentionClass::ObservationGap;
    try
    {
        std::wstring directory, failure = L"irp_capture_session_byte_budget";
        std::wstring physicalDigest, claimFailure = L"capture_not_published";
        PendingIrpClaimPublication publication;
        { std::lock_guard<std::mutex> lock(StateMutex); directory = Options.LogDirectory; }
        const auto privacy = std::make_shared<EvidencePrivacyGuard>();
        EvidencePrivacyReport report;
        EvidenceStoreLease lease;
        std::wstring path, referenceStatus = capture.Artifact && capture.Artifact->Reference ? L"not_attempted" : L"not_captured", referenceFailure;
        auto referenceLease = std::make_unique<SchemaArtifact>();
        // A new raw-data producer requires an already initialized private root.
        // Publish directly in that pinned root; do not trust a pre-existing child directory.
        if (directory.empty() || !privacy->Open(directory, false, &report)) { failure = L"private_store_required:" + report.Issue; }
        else if (lease.Acquire(directory, false, &failure) && capture.Artifact && capture.Retention &&
            capture.Artifact->Bytes.size() <= IrpRetention.Remaining(lane, IrpRetentionStream::Capture))
        {
            const auto digest = ContentHash::Bytes(capture.Artifact->Bytes);
            if (!digest.empty() && digest == capture.Artifact->Sha256)
            {
                if (capture.Artifact->Reference)
                {
                    const auto& reference = *capture.Artifact->Reference;
                    const auto referenceDigest = ContentHash::Bytes(reference.Bytes);
                    bool saved = false, created = false;
                    referenceStatus = L"failed";
                    referenceFailure = L"reference_digest_mismatch";
                    if (!referenceDigest.empty() && referenceDigest == reference.Sha256)
                    {
                        referenceFailure = L"reference_lease_or_privacy_mismatch";
                        const auto referencePath = (std::filesystem::path(directory) / (L"irp-reference-" + referenceDigest + L".knblob")).wstring();
                        if (!referenceLease->Open(referencePath, ReferenceArtifactMaxBytes))
                        {
                            referenceFailure = L"irp_reference_session_byte_budget";
                            if (reference.Bytes.size() <= IrpRetention.Remaining(lane, IrpRetentionStream::Reference))
                            {
                                created = PublishReferenceArtifact(referencePath, reference.Bytes, &referenceFailure,
                                    [&](HANDLE file) { return privacy->CheckFile(file); });
                                // Count durable bytes even if a subsequent verification fails.
                                if (created)
                                {
                                    IrpReferenceBytes.fetch_add(reference.Bytes.size());
                                    IrpRetention.Consume(lane, IrpRetentionStream::Reference, reference.Bytes.size());
                                }
                            }
                            if (created)
                            {
                                referenceLease = std::make_unique<SchemaArtifact>();
                                saved = referenceLease->Open(referencePath, ReferenceArtifactMaxBytes) && privacy->CheckFile(referenceLease->Handle()) &&
                                    referenceLease->Sha256 == referenceDigest && referenceLease->Bytes() == reference.Bytes.size();
                            }
                        }
                        else { saved = privacy->CheckFile(referenceLease->Handle()) && referenceLease->Sha256 == referenceDigest && referenceLease->Bytes() == reference.Bytes.size(); }
                        if (saved) { referenceStatus = created ? L"created" : L"reused"; referenceFailure.clear(); }
                        else if (referenceFailure.empty()) { referenceFailure = L"reference_lease_or_privacy_mismatch"; }
                    }
                    referenceSaved = saved; referenceCreated = created;
                }
                if (!capture.Artifact->Reference || referenceSaved)
                {
                    publication = BuildPendingIrpClaimPublication(capture.Artifact->Bytes, directory,
                        static_cast<size_t>((std::min)(IrpRetention.Remaining(lane, IrpRetentionStream::Capture),
                            uint64_t(PendingIrpEvidenceMaximumBytes))));
                    claimFailure = publication.Issue;
                }
                else { claimFailure = L"retained_reference_not_published"; }
                if (!publication.Bytes.empty())
                {
                    physicalDigest = ContentHash::Bytes(publication.Bytes);
                    if (physicalDigest.empty()) { publication = {}; claimFailure = L"claim_file_digest_unavailable"; }
                }
                const auto& published = publication.Bytes.empty() ? capture.Artifact->Bytes : publication.Bytes;
                if (publication.Bytes.empty()) { physicalDigest = digest; }
                path = (std::filesystem::path(directory) / (L"irp-" + capture.CollectionId + L"-" + physicalDigest + L".knirp")).wstring();
                written = PublishReferenceArtifact(path, published, &failure,
                    [&](HANDLE file) { return privacy->CheckFile(file); });
                if (written) { result.FilePublished = true; result.FileMs = GetTickCount64(); }
                claimWritten = written && !publication.Bytes.empty();
                if (written)
                {
                    IrpCaptureBytes.fetch_add(published.size());
                    IrpRetention.Consume(lane, IrpRetentionStream::Capture, published.size());
                    EvidenceJournalTransaction transaction;
                    transaction.Kind = L"irp_capture"; transaction.Id = physicalDigest;
                    transaction.Members.push_back({std::filesystem::path(path).filename().wstring(), physicalDigest,
                        publication.Bytes.empty() ? L"kn.irp_capture.v2" : PendingIrpClaimPublicationSchema, published.size()});
                    if (referenceSaved)
                    {
                        const auto& reference = *capture.Artifact->Reference;
                        transaction.Members.push_back({L"irp-reference-" + reference.Sha256 + L".knblob",
                            reference.Sha256, L"raw.bytes", reference.Bytes.size()});
                    }
                    commit = JournalImageFiles(std::move(transaction), [privacy](HANDLE file) { return privacy->CheckFile(file); });
                    if (commit.Committed) { result.JournalCommitted = true; result.JournalMs = GetTickCount64(); }
                }
            }
            else { failure = L"irp_capture_digest_mismatch"; }
        }
        KmonEvent event;
        event.Kind = L"coverage.irp_capture";
        event.Summary = commit.Committed ? L"IRP capture journal committed" :
            written ? L"IRP capture published without collection commit" : L"IRP capture publication failed";
        event.Evidence[L"collection_id"] = capture.CollectionId;
        event.Evidence[L"capture_sha256"] = capture.Artifact ? capture.Artifact->Sha256 : L"";
        event.Evidence[L"physical_capture_sha256"] = written ? physicalDigest : L"";
        event.Evidence[L"original_claim_persistence"] = written && !publication.Bytes.empty() ? L"committed" : L"unavailable";
        event.Evidence[L"original_claim_failure"] = written ? claimFailure : failure;
        event.Evidence[L"claim_publication_sha256"] = written ? publication.Sha256 : L"";
        event.Evidence[L"recorded_claim_sha256"] = written ? publication.ReportSha256 : L"";
        event.Evidence[L"capture_path"] = written ? path : L"";
        event.Evidence[L"persistence"] = written ? L"committed" : L"failed";
        event.Evidence[L"failure"] = written ? L"" : failure;
        event.Evidence[L"journal_membership"] = commit.Committed ? L"committed" : L"not_committed";
        event.Evidence[L"journal_failure"] = commit.Issue;
        event.Evidence[L"journal_indexed"] = commit.Indexed ? L"true" : L"false";
        event.Evidence[L"retention"] = capture.Retention ? capture.Retention->Json() : L"{}";
        event.Evidence[L"reference_persistence"] = referenceStatus;
        event.Evidence[L"reference_failure"] = referenceFailure;
        if (!QueueDiagnostic(std::move(event))) { CollectionLost.fetch_add(1); }
    }
    catch (...) {}
    if (claimWritten) { IrpClaimsWritten.fetch_add(1); }
    else { IrpClaimsUnavailable.fetch_add(1); }
    if (written) { IrpCapturesWritten.fetch_add(1); }
    else { IrpCapturesFailed.fetch_add(1); }
    if (commit.Committed) { IrpJournalCapturesCommitted.fetch_add(1); }
    else { IrpJournalCapturesFailed.fetch_add(1); }
    if (capture.Artifact && capture.Artifact->Reference)
    {
        if (!referenceSaved) { IrpReferencesFailed.fetch_add(1); }
        else if (referenceCreated) { IrpReferencesCreated.fetch_add(1); }
        else { IrpReferencesReused.fetch_add(1); }
    }
    result.Complete = written && commit.Committed && capture.Retention && (!capture.Retention->HasState() || referenceSaved);
    if (capture.Retention) { capture.Retention->Finish(result.Complete); }
    return result;
}

KmonPublicationResult KernelMonitor::CloseIrpCollection() noexcept
{
    KmonPublicationResult result;
    if (IrpCapturesQueued.load() == 0 && IrpCapturesDropped.load() == 0 && IrpCapturesUnavailable.load() == 0) { return result; }
    try
    {
        std::wstring directory, failure;
        { std::lock_guard<std::mutex> lock(StateMutex); directory = Options.LogDirectory; }
        const auto privacy = std::make_shared<EvidencePrivacyGuard>();
        EvidencePrivacyReport report;
        EvidenceStoreLease lease;
        if (!directory.empty() && privacy->Open(directory, false, &report) && lease.Acquire(directory, false, &failure))
        {
            const auto id = std::to_wstring(EvidenceCollectionEpoch.load());
            const auto n = [](uint64_t value) { return mcpjson::Quote(std::to_wstring(value)); };
            const auto json = L"{\"schema\":\"kn.irp_capture_session.v1\",\"collection_id\":" + mcpjson::Quote(id) +
                L",\"queued\":" + n(IrpCapturesQueued.load()) + L",\"written\":" + n(IrpCapturesWritten.load()) +
                L",\"failed\":" + n(IrpCapturesFailed.load()) + L",\"dropped\":" + n(IrpCapturesDropped.load()) +
                L",\"unavailable\":" + n(IrpCapturesUnavailable.load()) + L",\"retention\":" + IrpRetention.Json() +
                L",\"bytes\":" + n(IrpCaptureBytes.load()) + L",\"pending\":" + n(CapturedIrps.Size()) +
                L",\"claims_written\":" + n(IrpClaimsWritten.load()) + L",\"claims_unavailable\":" + n(IrpClaimsUnavailable.load()) +
                L",\"reserved_bytes\":" + n(IrpRetention.MemoryHeld()) + L",\"reference_bytes_created\":" + n(IrpReferenceBytes.load()) +
                L",\"references_created\":" + n(IrpReferencesCreated.load()) + L",\"references_reused\":" + n(IrpReferencesReused.load()) +
                L",\"references_failed\":" + n(IrpReferencesFailed.load()) +
                L",\"journal_captures_committed\":" + n(IrpJournalCapturesCommitted.load()) +
                L",\"journal_captures_failed\":" + n(IrpJournalCapturesFailed.load()) +
                L",\"journal_membership\":false,\"membership_basis\":\"external_verified_journal\"}";
            const auto bytes = mcpjson::WideToUtf8(json);
            const auto name = L"irp-session-" + id + L".knirpledger";
            if (PublishReferenceArtifact((std::filesystem::path(directory) / name).wstring(),
                std::vector<uint8_t>(bytes.begin(), bytes.end()), &failure,
                [&](HANDLE file) { return privacy->CheckFile(file); }))
            {
                result.FilePublished = true; result.FileMs = GetTickCount64();
                EvidenceJournalTransaction transaction;
                transaction.Kind = L"irp_ledger"; transaction.Id = L"0";
                transaction.Members.push_back(EvidenceJournalJsonMember(name, json));
                const auto commit = JournalImageFiles(std::move(transaction), [privacy](HANDLE file) { return privacy->CheckFile(file); });
                IrpJournalLedgerCommitted.store(commit.Committed);
                if (commit.Committed) { result.JournalCommitted = result.Complete = true; result.JournalMs = GetTickCount64(); }
                if (!commit.Committed) { IrpJournalLedgerFailed.fetch_add(1); }
                return result;
            }
        }
    }
    catch (...) {}
    IrpCaptureLedgerFailed.fetch_add(1);
    IrpJournalLedgerFailed.fetch_add(1);
    return result;
}

KmonPublicationResult KernelMonitor::PersistEvidenceBundle(CapturedEvidence& evidence) noexcept
{
    KmonPublicationResult result;
    bool written = false;
    try
    {
        std::wstring directory;
        { std::lock_guard<std::mutex> lock(StateMutex); directory = Options.LogDirectory; }
        if (directory.empty()) { directory = L"."; }
        const auto folder = std::filesystem::path(directory) / L"cases";
        std::error_code error;
        std::filesystem::create_directories(folder, error);
        const auto path = folder / (L"case-" + evidence.Bundle.CollectionId + L"-" + std::to_wstring(evidence.Id) + L".kncase");
        const auto json = EvidenceBundleJson(evidence.Bundle);
        const auto bytes = mcpjson::WideToUtf8(json).size();
        std::wstring failure = L"invalid_bundle_or_session_byte_budget";
        const wchar_t* receiptStatus = L"original_not_published";
        const wchar_t* arrivalStatus = L"original_not_published";
        const wchar_t* clockStatus = L"original_not_published";
        const wchar_t* mappingStatus = L"original_not_published";
        AllocationPublication allocation;
        allocation.Status = L"original_not_published";
        EtwDeliveryPublication delivery{L"original_not_published"};
        if (!error && !json.empty() && bytes <= 128ull * 1024 * 1024 - EvidenceBytes.load())
        {
            ObservationFilePublication publication;
            evidence.Io.SaveStart = ObservationPublicationNowUs();
            written = SaveEvidenceBundle(path.wstring(), evidence.Bundle, &failure, &publication);
            evidence.Io.SaveEnd = ObservationPublicationNowUs();
            evidence.Io.Renamed = publication.RenamedUs;
            if (written)
            {
                result.FilePublished = result.Complete = true;
                result.FileMs = GetTickCount64();
                EvidenceBytes.fetch_add(bytes);
                // Only the collection writer spends this separate budget. The closure
                // ledger continues to count the bytes of published originals.
                const size_t used = EvidencePublicationReceiptBytes.load();
                size_t saved = 0;
                try
                {
                    const auto receipts = std::filesystem::path(directory) / L"case-publication-times";
                    receiptStatus = SaveEvidencePublication(receipts.wstring(), path.wstring(), publication,
                        EvidenceReceiptBudget - (std::min)(used, EvidenceReceiptBudget), saved);
                }
                catch (...) { receiptStatus = L"receipt_write_failed"; }
                EvidencePublicationReceiptBytes.fetch_add(saved);
                size_t arrivalBytes = 0;
                try
                {
                    const auto receipts = std::filesystem::path(directory) / L"case-arrival-times";
                    const auto spent = (std::min)(EvidenceArrivalReceiptBytes.load(), EvidenceReceiptBudget);
                    arrivalStatus = SaveEvidenceArrival(receipts.wstring(), path.wstring(), publication.BytesSha256,
                        evidence.Bundle.Receipt, evidence.Arrival, EvidenceReceiptBudget - spent, arrivalBytes);
                }
                catch (...) { arrivalStatus = L"receipt_write_failed"; }
                EvidenceArrivalReceiptBytes.fetch_add(arrivalBytes);
                size_t clockBytes = 0;
                delivery.Status = L"event_clock_unavailable";
                try
                {
                    const auto receipts = std::filesystem::path(directory) / L"case-event-times";
                    const auto spent = (std::min)(EvidenceEventTimeReceiptBytes.load(), EvidenceReceiptBudget);
                    clockStatus = SaveEvidenceEventTime(receipts.wstring(), path.wstring(), publication.BytesSha256,
                        evidence.Bundle.Receipt, evidence.EventClocks, EvidenceReceiptBudget - spent, clockBytes, &delivery);
                }
                catch (...) { clockStatus = L"receipt_write_failed"; }
                EvidenceEventTimeReceiptBytes.fetch_add(clockBytes + delivery.Bytes);
                size_t mappingBytes = 0;
                allocation.Status = L"mapping_receipt_unavailable";
                allocation.Budget = EvidenceReceiptBudget - (std::min)(EvidenceAllocationReceiptBytes.load(), EvidenceReceiptBudget);
                try
                {
                    const auto receipts = std::filesystem::path(directory) / L"case-mapping-generations";
                    const auto spent = (std::min)(EvidenceMappingReceiptBytes.load(), EvidenceReceiptBudget);
                    mappingStatus = SaveEvidenceMapping(receipts.wstring(), path.wstring(), publication.BytesSha256,
                        evidence.Bundle, evidence.Mapping, EvidenceReceiptBudget - spent, mappingBytes, &allocation);
                }
                catch (...) { mappingStatus = L"receipt_write_failed"; }
                EvidenceMappingReceiptBytes.fetch_add(mappingBytes);
                EvidenceAllocationReceiptBytes.fetch_add(allocation.Bytes);
                evidence.Io.Hash = std::move(publication.BytesSha256);
            }
        }
        KmonEvent event;
        event.Kind = L"coverage.evidence_bundle";
        event.ProcessId = evidence.Bundle.Receipt.Reference.Context.Identity.ProcessId;
        event.Observation = evidence.Bundle.Receipt.Reference.Context;
        event.Summary = written ? L"immutable evidence bundle committed" : L"evidence bundle publication failed";
        event.Evidence[L"evidence_id"] = std::to_wstring(evidence.Id);
        event.Evidence[L"collection_id"] = evidence.Bundle.CollectionId;
        event.Evidence[L"evidence_path"] = written ? path.wstring() : L"";
        event.Evidence[L"persistence"] = written ? L"committed" : L"failed";
        event.Evidence[L"publication_receipt"] = receiptStatus;
        event.Evidence[L"arrival_receipt"] = arrivalStatus;
        event.Evidence[L"event_clock_receipt"] = clockStatus;
        event.Evidence[L"etw_delivery_receipt"] = delivery.Status;
        event.Evidence[L"mapping_receipt"] = mappingStatus;
        event.Evidence[L"allocation_receipt"] = allocation.Status;
        event.Evidence[L"failure"] = written ? L"" : failure;
        QueueDiagnostic(std::move(event));
    }
    catch (...) {}
    if (written) { EvidenceWritten.fetch_add(1); }
    else { EvidenceFailed.fetch_add(1); }
    return result;
}

KmonPublicationResult KernelMonitor::CloseEvidenceCollection() noexcept
{
    KmonPublicationResult result;
    try
    {
        std::wstring directory;
        { std::lock_guard<std::mutex> lock(StateMutex); directory = Options.LogDirectory; }
        if (directory.empty()) { directory = L"."; }
        const auto folder = std::filesystem::path(directory) / L"cases";
        std::error_code error;
        std::filesystem::create_directories(folder, error);
        const auto collectionId = std::to_wstring(EvidenceCollectionEpoch.load());
        const auto json = EvidenceSessionJson({collectionId, EvidenceQueued.load(), EvidenceWritten.load(),
            EvidenceFailed.load(), EvidenceDropped.load(), EvidenceBytes.load()});
        std::wstring failure;
        ObservationFilePublication ledger;
        if (!error && !json.empty() && SaveObservationJson((folder / (L"session-" + collectionId + L".knledger")).wstring(),
            json, &failure, {}, &ledger))
        {
            result.LedgerRenameUs = ledger.RenamedUs;
            result.FilePublished = result.Complete = true; result.FileMs = GetTickCount64();
            return result;
        }
    }
    catch (...) {}
    EvidenceLedgerFailed.fetch_add(1);
    return result;
}

KmonPublicationResult KernelMonitor::PersistCapturedPage(CapturedPage& page) noexcept
{
    KmonPublicationResult result;
    try
    {
        std::wstring directory;
        {
            std::lock_guard<std::mutex> lock(StateMutex);
            directory = Options.LogDirectory;
        }
        if (directory.empty())
        {
            wchar_t executable[32768] = {};
            GetModuleFileNameW(nullptr, executable, 32768);
            directory = std::filesystem::path(executable).parent_path().wstring();
        }
        directory += L"\\captures";
        // Check the leaf on each dispatch. Rebuilding every path component
        // is unnecessary once the directory exists. Keep the original setup
        // path for missing, inaccessible or redirected directories.
        const DWORD attributes = GetFileAttributesW(directory.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY) ||
            (attributes & FILE_ATTRIBUTE_REPARSE_POINT))
        {
            std::error_code ignored;
            std::filesystem::create_directories(directory, ignored);
        }
        const std::wstring path = directory + L"\\capture-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
            std::to_wstring(StartTickMs.load()) + L"-" + std::to_wstring(page.Id) + L"-" + std::to_wstring(page.Offset) + L".bin";
        bool allowed = false;
        {
            std::lock_guard<std::mutex> lock(CapturesMutex);
            allowed = CapturedBytes + page.Bytes.size() <= 256ull * 1024 * 1024;
            if (allowed)
            {
                CapturedBytes += page.Bytes.size();
            }
        }
        bool written = false;
        page.Io.Outcome = allowed ? KmonPageWriteOutcome::Create : KmonPageWriteOutcome::Budget;
        if (allowed)
        {
            HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (file != INVALID_HANDLE_VALUE)
            {
                written = page.Io.Store([&]
                {
                    DWORD count = 0;
                    return WriteFile(file, page.Bytes.data(), static_cast<DWORD>(page.Bytes.size()), &count, nullptr) &&
                        count == page.Bytes.size();
                }, [&]
                {
                    auto* trace = KmonWriterRuntime::Begin(KmonWriterRuntime::Phase::Flush);
                    const bool flushed = FlushFileBuffers(file) != FALSE;
                    KmonWriterRuntime::End(trace);
                    return flushed;
                }, [&] { return CloseHandle(file) != FALSE; });
                if (written) { result.FilePublished = result.Complete = true; result.FileMs = GetTickCount64(); }
                if (!written)
                {
                    DeleteFileW(path.c_str());
                }
            }
        }
        if (allowed && !written)
        {
            std::lock_guard<std::mutex> lock(CapturesMutex);
            CapturedBytes -= page.Bytes.size();
        }
        if (auto* gate = KmonOwnedPagePacing::ForWriter())
        {
            gate->PageClosed(written, page.Io.FlushStart.value_or(0), page.Io.FlushEnd.value_or(0),
                page.Id, page.Offset);
        }
        auto& report = page.Io.Reporting;
        report.HashStart = ObservationPublicationNowUs();
        page.PublishedHash = ContentHash::Bytes(page.Bytes);
        report.HashEnd = ObservationPublicationNowUs();
        const auto& hash = page.PublishedHash;
        if (page.Role == L"modified_code" || (page.Context.Coverage.InventoryAvailable &&
            (page.Role == L"kernel_exec_candidate" || page.Role == L"user_exec_candidate")))
        {
            ExecutableRegionObservation region;
            region.Context = page.Context;
            region.Context.Source = L"captured_bytes";
            region.Context.DependencyGroup = L"memory_capture";
            region.Range = {page.Address, page.Bytes.size()};
            region.Executable = true;
            region.ContentSha256 = hash;
            region.ContentBytes = page.Bytes.size();
            CapturedRegions.Push(std::move(region));
        }
        report.EventStart = ObservationPublicationNowUs();
        KmonEvent event;
        event.Kind = L"coverage.capture";
        event.ProcessId = page.Context.Identity.ProcessId;
        event.Observation = page.Context;
        event.Summary = written ? L"captured bytes persisted" : L"capture persistence failed or session byte budget exhausted";
        event.Evidence[L"capture_id"] = std::to_wstring(page.Id);
        event.Evidence[L"capture_role"] = page.Role;
        if (page.Context.Mapping.Valid() && page.Context.Source == L"priority_capture")
        {
            event.Evidence[L"mapping_generation_basis"] = L"capture_request";
        }
        event.Evidence[L"capture_path"] = written ? path : L"";
        event.Evidence[L"capture_sha256"] = hash;
        event.Evidence[L"capture_collection_id"] = std::to_wstring(EvidenceCollectionEpoch.load());
        event.Evidence[L"capture_bytes"] = std::to_wstring(page.Bytes.size());
        event.Evidence[L"requested_bytes"] = std::to_wstring(page.RequestedBytes);
        event.Evidence[L"address"] = std::to_wstring(page.Address);
        event.Evidence[L"chunk_offset"] = std::to_wstring(page.Offset);
        event.Evidence[L"root_cr3"] = std::to_wstring(page.RootCr3);
        event.Evidence[L"first_byte_delay_ms"] = std::to_wstring(page.FirstDelayMs);
        event.Evidence[L"request_age_at_read_start_ms"] = std::to_wstring(page.RequestAgeAtReadStartMs);
        event.Evidence[L"page_read_duration_ms"] = std::to_wstring(page.ReadDurationMs);
        event.Evidence[L"mapping_consistency"] = page.Context.PfnKnown ? L"pfn_checked_before_and_after" : L"unverified";
        event.Evidence[L"persistence"] = written ? L"complete" : L"failed";
        report.Ready = ObservationPublicationNowUs();
        report.StopObserved = StopRequested.load();
        if (!report.StopObserved)
        {
            PipelineEvents.ObserveDepth([&](size_t depth) noexcept
            {
                if (depth >= KmonDiagnosticThrottle)
                {
                    report.WaitStart = ObservationPublicationNowUs();
                    report.WaitPeak = depth;
                    report.Consumer.Start(DiagnosticCursor, depth);
                }
            });
        }
        if (report.WaitStart)
        {
            PublicationTimings.SetPageWait(report.WaitStart);
            try
            {
                if (PageWaitNotices && !StopRequested.load())
                { AnalysisIdle->NotifyPageWait(report.Consumer.InitialCrossings); }

                // A pop or stop can precede registration. Count one request
                // even on immediate return, but only time an actual wait.
                report.Waits = 1;
                std::optional<uint64_t> blocked;
                PipelineEvents.WaitForSpace(StopRequested, [&](size_t depth) noexcept
                {
                    report.WaitPeak = (std::max)(report.WaitPeak, depth);
                    if (!blocked) { blocked = ObservationPublicationNowUs(); }
                }, [&](size_t depth, bool stopped) noexcept
                {
                    const auto now = ObservationPublicationNowUs();
                    if (blocked) { report.WaitUs = now - *blocked; }
                    report.StopObserved = stopped;
                    if (!stopped) { report.Consumer.Resume(DiagnosticCursor, depth, now); }
                });
            }
            catch (...)
            {
                PublicationTimings.SetPageWait({});
                throw;
            }
            PublicationTimings.SetPageWait({});
        }
        report.PushStart = ObservationPublicationNowUs();
        report.Accepted = QueueDiagnostic(std::move(event), &report.Depth);
        report.PushEnd = ObservationPublicationNowUs();
        if (written)
        {
            std::lock_guard<std::mutex> lock(CapturesMutex);
            const auto candidate = CandidateCaptures.find(page.Context.MappingGeneration);
            if (candidate != CandidateCaptures.end() && page.Offset == 0)
            {
                candidate->second.Persisted = true;
            }
            if (CapturedFiles.size() < 65536)
            {
                CapturedFiles.push_back(path);
            }
        }
        else
        {
            CaptureFailed.fetch_add(1);
        }
    }
    catch (...)
    {
        CaptureFailed.fetch_add(1);
    }
    return result;
}

std::array<KmonPublicationPending, KmonPublicationFamilies> KernelMonitor::PublicationPending(uint64_t now) const
{
    std::array<KmonPublicationPending, KmonPublicationFamilies> pending{};
    CapturedImageReadSets.Inspect([&](const auto& item) { pending[0].Add(item.Publication, now); });
    CapturedEvidenceBundles.Inspect([&](const auto& item) { pending[1].Add(item.Publication, now); });
    CapturedIrps.Inspect([&](const auto& item) { pending[2].Add(item.Publication, now); });
    CapturedPages.Inspect([&](const auto& item) { pending[3].Add(item.Publication, now); });
    return pending;
}

bool KernelMonitor::PublicationDrainComplete() const
{
    // Observe producer shutdown BEFORE checking the queues. The dispatch
    // snapshot may predate the last producer's enqueue and join.
    if (!WriterStopping.load() || PublicationTimings.SweepPending()) { return false; }
    const auto pending = PublicationPending(GetTickCount64());
    return std::all_of(pending.begin(), pending.end(), [](const auto& item) { return item.Count == 0; });
}

void KernelMonitor::CaptureWriterLoop()
{
    RunCaptureWriter(true);
}

void KernelMonitor::RunCaptureWriter(bool interleave, std::chrono::milliseconds idleRetry)
{
    CaptureWriterDone.store(false);
    KmonPublicationPicker picker;
    const auto pendingForPick = [&] {
        return picker.PendingForPick(GetTickCount64(), CapturedImageReadSets, CapturedEvidenceBundles, CapturedIrps, CapturedPages);
    };
    for (;;)
    {
        const auto token = PublicationTimings.WriterToken();
        const auto selected = picker.Pick(pendingForPick());
        if (selected == KmonPublicationFamily::None)
        {
            if (PublicationDrainComplete()) { break; }
            PublicationTimings.WaitForWriterChange(token, idleRetry);
            continue;
        }
        const auto persist = [&](KmonPublicationFamily family, auto& item, auto publish, auto id, const ObservationIdentity& identity,
            CapturedPage* page = nullptr, KmonArtifactIo* artifact = nullptr)
        {
            const auto started = GetTickCount64();
            const bool shutdown = WriterStopping.load() || StopRequested.load();
            PublicationTimings.Begin(family, item.Publication, started, shutdown, picker.DebtLoans());
            if (page) { page->Io.Dispatched = ObservationPublicationNowUs(); }
            if (artifact) { artifact->Dispatched = ObservationPublicationNowUs(); }
            auto* trace = artifact ? KmonWriterRuntime::Begin(family == KmonPublicationFamily::Image
                ? KmonWriterRuntime::Phase::Image : KmonWriterRuntime::Phase::Bundle) : nullptr;
            const auto result = publish();
            KmonWriterRuntime::End(trace);
            if (page) { page->Io.Returned = ObservationPublicationNowUs(); }
            if (artifact)
            {
                artifact->Returned = ObservationPublicationNowUs();
                artifact->WriterShutdown = shutdown;
                artifact->Published = result.FilePublished;
                artifact->Committed = result.JournalCommitted;
                artifact->Complete = result.Complete;
            }
            const auto ended = GetTickCount64();
            PublicationTimings.Finish(family, item.Publication, started, ended, shutdown, result, page ? &page->Io : nullptr, artifact);
            std::optional<bool> receipt;
            try
            {
                const auto n = [](uint64_t value) { return mcpjson::Quote(std::to_wstring(value)); };
                const auto& stamp = item.Publication;
                const auto& acquisition = stamp.Acquisition;
                const auto jobId = id();
                KmonEvent event;
                event.Kind = L"coverage.publication"; event.ProcessId = identity.ProcessId;
                event.Observation.Identity = identity;
                event.Summary = result.Complete ? L"required publication completed" :
                    result.FilePublished || result.JournalCommitted ? L"publication incomplete with preserved files or journal" : L"publication failed";
                event.Evidence[L"publication_timing_json"] = L"{\"schema\":\"kn.publication_timing.v1\",\"family\":" +
                    mcpjson::Quote(KmonPublicationFamilyName(static_cast<size_t>(family))) + L",\"id\":" + mcpjson::Quote(jobId) +
                    L",\"clock_domain\":\"GetTickCount64_ms\",\"queued_ms\":" + (stamp.QueuedKnown ? n(stamp.Queued) : L"null") +
                    L",\"acquisition_start_ms\":" + (acquisition.Known ? n(acquisition.Started) : L"null") +
                    L",\"acquisition_end_ms\":" + (acquisition.Known ? n(acquisition.Finished) : L"null") +
                    L",\"service_start_ms\":" + n(started) + L",\"service_end_ms\":" + n(ended) +
                    L",\"file_ms\":" + (result.FilePublished ? n(result.FileMs) : L"null") +
                    L",\"journal_ms\":" + (result.JournalCommitted ? n(result.JournalMs) : L"null") +
                    L",\"complete\":" + (result.Complete ? L"true" : L"false") + L",\"shutdown\":" + (shutdown ? L"true" : L"false") + L"}";
                if (artifact)
                {
                    event.Evidence[L"artifact_io_json"] = artifact->Json(EvidenceCollectionEpoch.load(), jobId);
                }
                if (page)
                {
                    event.Evidence[L"page_io_json"] = page->Io.Json(EvidenceCollectionEpoch.load(), jobId,
                        page->Bytes.size(), page->PublishedHash, shutdown, result.Complete);
                }
                receipt = QueueDiagnostic(std::move(event));
                if (!*receipt) { CollectionLost.fetch_add(1); }
            }
            catch (...) { CollectionLost.fetch_add(1); }
            if (page) { PublicationTimings.PageReceipt(shutdown || page->Io.CaptureShutdown, receipt); }
        };
        const auto independent = [&](KmonPublicationFamily kind, KmonSweepIo* sweep)
        {
            if (kind == KmonPublicationFamily::Evidence)
            {
                CapturedEvidence item;
                if (!CapturedEvidenceBundles.Pop(&item)) { return; }
                persist(kind, item, [&] { return PersistEvidenceBundle(item); }, [&] { return std::to_wstring(item.Id); },
                    item.Bundle.Receipt.Reference.Context.Identity, nullptr, &item.Io);
                if (sweep)
                {
                    sweep->OtherId = item.Id;
                    sweep->OtherStart = item.Io.Dispatched;
                    sweep->OtherEnd = item.Io.Returned;
                }
            }
            else if (kind == KmonPublicationFamily::Page)
            {
                CapturedPage item;
                if (!CapturedPages.Pop(&item)) { return; }
                persist(kind, item, [&] { return PersistCapturedPage(item); },
                    [&] { return std::to_wstring(item.Id) + L":" + std::to_wstring(item.Offset); }, item.Context.Identity, &item);
                if (sweep)
                {
                    sweep->Page = true;
                    sweep->OtherId = item.Id;
                    sweep->OtherOffset = item.Offset;
                    sweep->OtherStart = item.Io.Dispatched;
                    sweep->OtherEnd = item.Io.Returned;
                }
            }
        };
        if (selected == KmonPublicationFamily::Image)
        {
            ReadyImageSweep ready;
            {
                CapturedImageReads item;
                if (!CapturedImageReadSets.Pop(&item)) { continue; }
                persist(selected, item, [&] { return PersistImageReadSet(item, &ready); },
                    [&] { return std::to_wstring(item.Id); }, item.Identity, nullptr, &item.Io);
            }
            if (ready.Manifest)
            {
                // No wait for new arrivals. Never give another journal user
                // this slot. Drain this exact manifest even if stop arrives
                // during the intervening job or the original file failed.
                if (interleave && !ready.Io.ReadyShutdown)
                {
                    const auto pending = pendingForPick();
                    const auto next = picker.BeforeSweep(pending, WriterStopping.load() || StopRequested.load(),
                        PipelineEvents.Size() >= KmonDiagnosticThrottle);
                    if (next != KmonPublicationFamily::None) { independent(next, &ready.Io); }
                }
                PersistImageSweepManifest(*ready.Manifest, ready.Io);
            }
        }
        else if (selected == KmonPublicationFamily::Irp)
        {
            CapturedIrp item;
            if (CapturedIrps.Pop(&item)) { persist(selected, item, [&] { return PersistIrpCapture(item); },
                [&] { return item.Artifact ? item.Artifact->Sha256 : L""; }, {}); }
        }
        else { independent(selected, nullptr); }
    }
    const auto close = [&](KmonCollectionClosePhase phase, auto method, bool required = true)
    {
        PublicationTimings.BeginClose(phase, GetTickCount64(), required);
        const auto result = (this->*method)();
        PublicationTimings.FinishClose(phase, GetTickCount64(), result);
    };
    close(KmonCollectionClosePhase::SweepFlush, &KernelMonitor::CloseImageSweepManifests);
    close(KmonCollectionClosePhase::EvidenceLedger, &KernelMonitor::CloseEvidenceCollection);
    close(KmonCollectionClosePhase::IrpLedger, &KernelMonitor::CloseIrpCollection,
        IrpCapturesQueued.load() != 0 || IrpCapturesDropped.load() != 0 || IrpCapturesUnavailable.load() != 0);
    close(KmonCollectionClosePhase::ImageJournal, &KernelMonitor::CloseImageReadCollection);
    PublicationTimings.FinishCollection(GetTickCount64(),
        {ImageJournalSweepsFailed.load() + ImageSweepManifestsFailed.load(),
            ImageSweepMetadataFailures.load() + ImageSweepManifestAdmissionDenied.load() + ImageSweepManifestEntryDrops.load(),
            IrpCapturesUnavailable.load(), ImageReferenceBlobsCreated.load() + ImageReferenceBlobsReused.load() +
            ImageSlicesWritten.load() + ImageSweepManifestsWritten.load() + IrpReferencesCreated.load() + IrpReferencesReused.load()});
    CaptureWriterDone.store(true);
}

void KernelMonitor::DrainCapturedRegions(size_t maxCount, uint64_t budgetMs)
{
    const auto begin = GetTickCount64();
    ExecutableRegionObservation observation;
    for (size_t count = 0; count < maxCount && GetTickCount64() - begin < budgetMs && CapturedRegions.Pop(&observation); ++count)
    {
        ObserveExecutableRegion(std::move(observation));
    }
}

bool KernelMonitor::QueueDiagnostic(KmonEvent&& event, size_t* before)
{
    size_t depth = 0;
    auto owner = std::make_shared<KmonEvent>(std::move(event));
    const bool accepted = AdmitDiagnostics(1, [&](auto observe)
    {
        return PipelineEvents.PushObserved(std::move(owner), depth, observe);
    });
    if (before) { *before = depth; }
    return accepted;
}

void KernelMonitor::DrainPipelineEvents(bool finalDrain, uint64_t budgetMs, bool includeRegions,
    KmonDiagnosticTrace* trace, KmonAnalysisWork::Poll* poll, const TimelineStore::LivePosition* liveFence)
{
    const auto entered = ObservationPublicationNowUs();
    if (poll) { poll->Handler(KmonAnalysisStage::Events, entered); }
    KmonDiagnosticBatch batch;
    batch.Entry = entered;
    if (trace) { batch.Trace.reserve(KmonDiagnosticCapacity); }
    batch.Start = ObservationPublicationNowUs();
    batch.Final = finalDrain;
    batch.Shutdown = finalDrain || StopRequested.load() || WriterStopping.load();
    batch.BudgetMs = budgetMs;
    if (batch.Shutdown) { ApplyImageReferenceResults(); }
    else { ApplyImageReferenceResults(batch.Start, budgetMs); }
    if (includeRegions) { DrainCapturedRegions(finalDrain ? 2048 : 512, budgetMs); }
    batch.Prepared = ObservationPublicationNowUs();
    // Give the consumer a short head start before a writer can refill the
    // next slot. Stop has its own wake and shutdown drains signal immediately.
    constexpr uint64_t wakeDelayUs = 1000;
    decltype(PipelineEvents)::PopBatch pops(PipelineEvents, DiagnosticRetryDepth, batch.Shutdown ? 0 : wakeDelayUs);
    while (batch.Count < KmonDiagnosticCapacity)
    {
        const auto checkUs = ObservationPublicationNowUs();
        if (!batch.AllowPop(checkUs)) { break; }
        std::shared_ptr<KmonEvent> pending;
        KmonDiagnosticRemoval removal;
        removal.CheckUs = checkUs;
        using Notice = KmonDiagnosticRemoval::Handoff::Notice;
        auto& wake = removal.Wake;
        const bool carried = pops.WakePending();
        const auto afterUnlock = [&](bool crossing, bool outstanding) noexcept -> uint64_t
        {
            if (!trace && !outstanding) { return 0; }
            wake.Unlocked = ObservationPublicationNowUs();
            wake.DeferredCrossing = crossing;
            return wake.Unlocked;
        };
        using PopLock = decltype(PipelineEvents)::PopLock;
        const auto observeLock = [&](PopLock point) noexcept
        {
            if (!trace) { return; }
            auto& stamp = point == PopLock::Request ? removal.PopLock.Requested : removal.PopLock.Acquired;
            stamp = ObservationPublicationNowUs();
        };
        if (!pops.PopObserved(&pending, [&](size_t before) noexcept
        {
            removal.Before = before;
            removal.Removed = ObservationPublicationNowUs();
            DiagnosticCursor.Removed(before, removal.Removed);
            removal.Ordinal = DiagnosticCursor.Pops;
            return removal.Removed;
        }, afterUnlock, observeLock))
        {
            // PopBatch also flushes on an unsuccessful pop.
            if (trace) { batch.EmptyLock = removal.PopLock; }
            batch.ExitNotice = carried;
            batch.ExitCheckUs = checkUs;
            batch.Reason = KmonDiagnosticBatch::Exit::Empty;
            break;
        }
        if (trace)
        {
            wake.PopReturn = ObservationPublicationNowUs();
            if ((carried || wake.DeferredCrossing) && !pops.WakePending()) { wake.Sent = Notice::Pop; }
            if (trace->RecordObserver) { trace->RecordObserver->Read(removal.Ordinal, false); }
            auto& sample = removal.Cost.Cpu.emplace();
            sample.StartUs = ObservationPublicationNowUs();
            sample.Before = RecordThreadTicks();
        }
        // Time in the optional probes can also consume the head start.
        // Keep the notification outside the recorded call.
        wake.EntryCheck = ObservationPublicationNowUs();
        if (pops.CheckTime(wake.EntryCheck))
        {
            wake.Sent = Notice::Entry;
            removal.Begin = ObservationPublicationNowUs();
        }
        else { removal.Begin = wake.EntryCheck; }
        if (poll && !batch.Count) { poll->Record = removal.Begin; }
        auto& event = *pending;
        RecordEventImpl(event, std::move(pending), &removal.Cost);
        removal.End = ObservationPublicationNowUs();
        if (trace)
        {
            removal.Cost.Cpu->After = RecordThreadTicks();
            removal.Cost.Cpu->FinishUs = ObservationPublicationNowUs();
            if (trace->RecordObserver) { trace->RecordObserver->Read(removal.Ordinal, true); }
        }
        if (trace || pops.WakePending())
        {
            wake.CompletionCheck = ObservationPublicationNowUs();
            if (pops.CheckTime(wake.CompletionCheck))
            {
                wake.Sent = Notice::Completion;
                wake.CompletionReturn = ObservationPublicationNowUs();
            }
            else { wake.CompletionReturn = wake.CompletionCheck; }
        }
        removal.Cost.End[KmonRecordCost::Return] = removal.End;
        batch.Add(removal, trace != nullptr);
    }
    batch.ExitNotice |= pops.WakePending();
    pops.Flush();
    if (batch.Count == KmonDiagnosticCapacity) { batch.Reason = KmonDiagnosticBatch::Exit::Limit; }
    batch.End = ObservationPublicationNowUs();
    KmonDiagnosticTail tail;
    tail.Begin = batch.End;
    tail.Final = finalDrain;
    PublicationTimings.RecordDrain(batch, &PreviousDiagnosticTail);
    if (trace) { trace->Batches.push_back(std::move(batch)); }
    const uint64_t now = GetTickCount64();
    tail.CheckedMs = now;
    tail.DueMs = NextPipelineStatusMs;
    tail.Mark(KmonDiagnosticTail::Accounting);
    if (tail.Emits())
    {
        KmonEvent event;
        event.Kind = L"coverage.pipeline";
        event.Summary = L"collector, capture and analysis coverage";
        event.Observation.Source = L"scheduler";
        event.Observation.Coverage.Attempted = true;
        event.Observation.Coverage.LostEvents = CollectionLost.load() + CollectedTi.Loss() + CollectedLive.Loss();
        event.Observation.Coverage.Reason = TiAvailable.load() ? L"ti_active_coverage_not_guaranteed" : L"ti_unavailable";
        event.Evidence[L"interval_end_ms"] = std::to_wstring(now);
        event.Evidence[L"collector_last_ms"] = std::to_wstring(CollectorLastMs.load());
        event.Evidence[L"collector_max_gap_ms"] = std::to_wstring(CollectorMaxGapMs.load());
        AddTiSessionLossEvidence(event);
        event.Evidence[L"source_continuity_lost"] = std::to_wstring(CollectionLost.load());
        // Only Stop has joined the collector and worker and frozen the source.
        // These are all timeline IDs, before filtering on kernel-live.
        if (finalDrain && liveFence)
        {
            event.Evidence[L"live_source_assigned"] = std::to_wstring(liveFence->Assigned() - LiveArm.Assigned());
            event.Evidence[L"live_source_read"] = std::to_wstring(LiveSourceRead);
            event.Evidence[L"live_source_missing"] = std::to_wstring(LiveSourceMissing);
            event.Evidence[L"live_source_deferred"] = std::to_wstring(liveFence->Assigned() - LiveCursor.Assigned());
            event.Evidence[L"live_source_clears"] = std::to_wstring(liveFence->Generation - LiveArm.Generation);
            event.Evidence[L"live_source_groups_json"] = LiveSourceJson(*liveFence);
            event.Evidence[L"live_source_admission_json"] = LiveAdmissionJson(LiveArm, *liveFence);
        }
        event.Evidence[L"ti_analysis_dropped"] = std::to_wstring(CollectedTi.Loss());
        event.Evidence[L"live_analysis_dropped"] = std::to_wstring(CollectedLive.Loss());
        event.Evidence[L"ti_analysis_peak"] = std::to_wstring(CollectedTi.Peak());
        event.Evidence[L"live_analysis_peak"] = std::to_wstring(CollectedLive.Peak());
        event.Evidence[L"analysis_pending"] = std::to_wstring(CollectedTi.Size() + CollectedLive.Size());
        event.Evidence[L"analysis_scheduling_json"] = AnalysisScheduling.Json(now);
        event.Evidence[L"analysis_work_json"] = AnalysisWork->Json();
        std::wstring waitLag, waitPeak, resume;
        event.Evidence[L"analysis_idle_json"] = AnalysisIdle->Json(&waitLag, &waitPeak, &resume);
        event.Evidence[L"analysis_resume_json"] = std::move(resume);
        event.Evidence[L"analysis_wait_peak_json"] = std::move(waitPeak);
        event.Evidence[L"analysis_wait_lag_json"] = std::move(waitLag);
        event.Evidence[L"discovery_scheduling_json"] = DiscoveryScheduling.Json(now);
        event.Evidence[L"user_inventory_json"] = UserInventoryJson(now);
        event.Evidence[L"user_deep_scheduling_json"] = UserDeepJson(now);
        event.Evidence[L"user_module_debt_json"] = UserModuleDebtJson(now);
        event.Evidence[L"capture_pending"] = std::to_wstring(PriorityCaptures.Size() + ContinuedCaptures.Size());
        event.Evidence[L"capture_queue_dropped"] = std::to_wstring(PriorityCaptures.Loss() + ContinuedCaptures.Loss());
        const auto captureNow = GetTickCount64();
        const auto captureTimestamps = [](const CaptureRequest& work)
        {
            return std::make_pair(work.QueuedMs, work.SubmittedMs);
        };
        event.Evidence[L"capture_scheduling_json"] = KmonCaptureTimingJson(CaptureTimings.Snapshot(),
            PriorityCaptures.Timing(captureNow, captureTimestamps), ContinuedCaptures.Timing(captureNow, captureTimestamps));
        event.Evidence[L"persistence_queue_peak"] = std::to_wstring(CapturedPages.Peak());
        event.Evidence[L"capture_backpressure_waits"] = std::to_wstring(CaptureBackpressureWaits.load());
        event.Evidence[L"capture_backpressure_relieved"] = std::to_wstring(CaptureBackpressureRelieved.load());
        event.Evidence[L"capture_backpressure_timeouts"] = std::to_wstring(CaptureBackpressureTimeouts.load());
        event.Evidence[L"capture_backpressure_us"] = std::to_wstring(CaptureBackpressureUs.load());
        event.Evidence[L"persistence_queue_dropped"] = std::to_wstring(CapturedPages.Loss());
        event.Evidence[L"diagnostic_queue_dropped"] = std::to_wstring(PipelineEvents.Loss());
        event.Evidence[L"diagnostic_queue_peak"] = std::to_wstring(PipelineEvents.Peak());
        event.Evidence[L"catalog_queue_dropped"] = std::to_wstring(CapturedRegions.Loss());
        const auto layout = LayoutMonitor.Stats();
        event.Evidence[L"layout_tracked"] = std::to_wstring(layout.Tracked);
        event.Evidence[L"layout_completed"] = std::to_wstring(layout.Completed);
        event.Evidence[L"layout_failed"] = std::to_wstring(layout.Failed);
        event.Evidence[L"layout_stored_rows"] = std::to_wstring(layout.StoredRows);
        event.Evidence[L"layout_stored_names"] = std::to_wstring(layout.StoredNames);
        event.Evidence[L"layout_stored_name_characters"] = std::to_wstring(layout.StoredNameCharacters);
        event.Evidence[L"layout_notices_pending"] = std::to_wstring(layout.NoticesPending);
        event.Evidence[L"layout_notices_deferred"] = std::to_wstring(layout.NoticesDeferred);
        event.Evidence[L"layout_pending"] = std::to_wstring(LayoutCandidates.Size());
        event.Evidence[L"layout_collection_scheduling_json"] = LayoutMonitor.SchedulingJson(now);
        event.Evidence[L"layout_verification_scheduling_json"] = LayoutCandidates.Json(now);
        event.Evidence[L"layout_dropped"] = std::to_wstring(LayoutCandidates.Loss());
        event.Evidence[L"layout_peak"] = std::to_wstring(LayoutCandidates.Peak());
        event.Evidence[L"layout_admission_limit"] = std::to_wstring(LayoutAdmissionLimit);
        event.Evidence[L"layout_change_reserved_slots"] = std::to_wstring(LayoutChangeReserve);
        event.Evidence[L"layout_periodic_reserved_slots"] = std::to_wstring(LayoutChangeReserve);
        event.Evidence[L"layout_subject_limit"] = std::to_wstring(KmonLayoutQueue::SubjectCapacity);
        event.Evidence[L"layout_subject_class_limit"] = std::to_wstring(KmonLayoutQueue::SubjectClassCapacity);
        event.Evidence[L"layout_coalesced"] = std::to_wstring(LayoutCandidates.Replacements());
        event.Evidence[L"layout_source_pending"] = std::to_wstring(layout.VerificationChangesPending);
        event.Evidence[L"layout_deferred"] = std::to_wstring(layout.VerificationDeferred);
        event.Evidence[L"layout_submitted"] = std::to_wstring(layout.VerificationSubmitted);
        event.Evidence[L"layout_changes_abandoned"] = std::to_wstring(layout.VerificationChangesAbandoned);
        event.Evidence[L"layout_checked"] = std::to_wstring(LayoutChecked.load());
        event.Evidence[L"layout_rejected"] = std::to_wstring(LayoutRejected.load());
        event.Evidence[L"layout_expired"] = std::to_wstring(LayoutExpired.load());
        event.Evidence[L"layout_max_queue_wait_ms"] = std::to_wstring(LayoutMaxQueueWaitMs.load());
        event.Evidence[L"layout_max_source_wait_ms"] = std::to_wstring(LayoutMaxSourceWaitMs.load());
        event.Evidence[L"layout_max_service_gap_ms"] = std::to_wstring(LayoutMaxServiceGapMs.load());
        event.Evidence[L"layout_max_service_gap_before"] = LayoutMaxServiceGapBefore;
        event.Evidence[L"layout_oldest_ms"] = std::to_wstring(layout.OldestAgeMs);
        event.Evidence[L"catalog_stale_observations"] = std::to_wstring(RegionCatalog.StaleObservations);
        event.Evidence[L"catalog_rejected"] = std::to_wstring(RegionCatalog.Rejected);
        event.Evidence[L"catalog_links_evicted"] = std::to_wstring(RegionCatalog.LinksEvicted);
        event.Evidence[L"execution_references_dropped"] = std::to_wstring(ExecutionReferenceDropped);
        event.Evidence[L"execution_references_pending"] = std::to_wstring(ExecutionReferences.size());
        event.Evidence[L"execution_references_queued"] = std::to_wstring(ExecutionReferenceQueued);
        event.Evidence[L"execution_references_processed"] = std::to_wstring(ExecutionReferenceProcessed);
        event.Evidence[L"execution_references_expired"] = std::to_wstring(ExecutionReferenceExpired);
        event.Evidence[L"execution_references_max_queue_wait_ms"] = std::to_wstring(ExecutionReferenceMaxWaitMs);
        event.Evidence[L"execution_references_peak"] = std::to_wstring(ExecutionReferencePeak);
        event.Evidence[L"reference_scheduling_json"] = ExecutionReferences.Json(GetTickCount64());
        event.Evidence[L"image_reference_preparation_json"] = ImageReferences->Json(now);
        event.Evidence[L"image_content_preparation_json"] = ImageContents->Json(now);
        event.Evidence[L"image_content_handoff_json"] = ContentHandoff.Json();
        event.Evidence[L"reference_scan_cursors"] = std::to_wstring(ReferenceScanCursors.size());
        event.Evidence[L"reference_cursor_evicted"] = std::to_wstring(ReferenceCursorEvicted);
        event.Evidence[L"reference_scan_policy"] = L"rotating static sources: IAT/table 16, kernel tables 64; not complete path coverage";
        for (const auto& dropped : ExecutionReferenceQueueDropsByRole)
        {
            event.Evidence[L"reference_queue_dropped_" + dropped.first] = std::to_wstring(dropped.second);
        }
        event.Evidence[L"final_drain"] = finalDrain ? L"true" : L"false";
        event.Evidence[L"first_capture_max_ms"] = std::to_wstring(CaptureFirstMaxMs.load());
        event.Evidence[L"capture_failures"] = std::to_wstring(CaptureFailed.load());
        event.Evidence[L"evidence_bundles_queued"] = std::to_wstring(EvidenceQueued.load());
        event.Evidence[L"evidence_bundles_written"] = std::to_wstring(EvidenceWritten.load());
        event.Evidence[L"evidence_bundles_failed"] = std::to_wstring(EvidenceFailed.load());
        event.Evidence[L"evidence_bundles_dropped"] = std::to_wstring(EvidenceDropped.load());
        event.Evidence[L"evidence_bundles_pending"] = std::to_wstring(CapturedEvidenceBundles.Size());
        event.Evidence[L"evidence_bundle_bytes"] = std::to_wstring(EvidenceBytes.load());
        event.Evidence[L"evidence_ledger_failed"] = std::to_wstring(EvidenceLedgerFailed.load());
        event.Evidence[L"irp_captures_queued"] = std::to_wstring(IrpCapturesQueued.load());
        event.Evidence[L"irp_captures_written"] = std::to_wstring(IrpCapturesWritten.load());
        event.Evidence[L"irp_captures_failed"] = std::to_wstring(IrpCapturesFailed.load());
        event.Evidence[L"irp_captures_dropped"] = std::to_wstring(IrpCapturesDropped.load());
        event.Evidence[L"irp_captures_unavailable"] = std::to_wstring(IrpCapturesUnavailable.load());
        event.Evidence[L"irp_retention"] = IrpRetention.Json();
        event.Evidence[L"irp_captures_pending"] = std::to_wstring(CapturedIrps.Size());
        event.Evidence[L"irp_capture_bytes"] = std::to_wstring(IrpCaptureBytes.load());
        event.Evidence[L"irp_claims_written"] = std::to_wstring(IrpClaimsWritten.load());
        event.Evidence[L"irp_claims_unavailable"] = std::to_wstring(IrpClaimsUnavailable.load());
        event.Evidence[L"irp_capture_ledger_failed"] = std::to_wstring(IrpCaptureLedgerFailed.load());
        event.Evidence[L"irp_capture_reserved_bytes"] = std::to_wstring(IrpRetention.MemoryHeld());
        event.Evidence[L"irp_reference_bytes_created"] = std::to_wstring(IrpReferenceBytes.load());
        event.Evidence[L"irp_references_created"] = std::to_wstring(IrpReferencesCreated.load());
        event.Evidence[L"irp_references_reused"] = std::to_wstring(IrpReferencesReused.load());
        event.Evidence[L"irp_references_failed"] = std::to_wstring(IrpReferencesFailed.load());
        event.Evidence[L"irp_journal_captures_committed"] = std::to_wstring(IrpJournalCapturesCommitted.load());
        event.Evidence[L"irp_journal_captures_failed"] = std::to_wstring(IrpJournalCapturesFailed.load());
        event.Evidence[L"irp_journal_ledger_committed"] = IrpJournalLedgerCommitted.load() ? L"true" : L"false";
        event.Evidence[L"irp_journal_ledger_failed"] = std::to_wstring(IrpJournalLedgerFailed.load());
        event.Evidence[L"image_read_sets_queued"] = std::to_wstring(ImageReadsQueued.load());
        event.Evidence[L"image_read_sets_written"] = std::to_wstring(ImageReadsWritten.load());
        event.Evidence[L"image_read_sets_failed"] = std::to_wstring(ImageReadsFailed.load());
        const auto readDrops = ImageReadDrops.Snapshot();
        event.Evidence[L"image_read_sets_dropped"] = std::to_wstring(readDrops.Total());
        event.Evidence[L"image_read_drop_stages_json"] = readDrops.Json();
        event.Evidence[L"image_read_sets_pending"] = std::to_wstring(CapturedImageReadSets.Size());
        event.Evidence[L"image_read_set_bytes"] = std::to_wstring(ImageReadsBytes.load());
        event.Evidence[L"image_read_ledger_failed"] = std::to_wstring(ImageReadsLedgerFailed.load());
        event.Evidence[L"image_reference_blobs_created"] = std::to_wstring(ImageReferenceBlobsCreated.load());
        event.Evidence[L"image_reference_blobs_reused"] = std::to_wstring(ImageReferenceBlobsReused.load());
        event.Evidence[L"image_reference_blobs_failed"] = std::to_wstring(ImageReferenceBlobsFailed.load());
        event.Evidence[L"image_reference_bytes"] = std::to_wstring(ImageReferenceBytes.load());
        event.Evidence[L"image_retention"] = ImageRetention.Json();
        event.Evidence[L"image_reference_reserved_bytes"] = std::to_wstring(ImageRetention.ReferenceHeld());
        event.Evidence[L"image_reference_captures_missing"] = std::to_wstring(ImageReferencesMissing.load());
        event.Evidence[L"image_slice_recipes_queued"] = std::to_wstring(ImageSlicesQueued.load());
        event.Evidence[L"image_slice_recipes_written"] = std::to_wstring(ImageSlicesWritten.load());
        event.Evidence[L"image_slice_recipes_failed"] = std::to_wstring(ImageSlicesFailed.load());
        event.Evidence[L"image_slice_recipes_unavailable"] = std::to_wstring(ImageSlicesUnavailable.load());
        event.Evidence[L"image_slice_recipe_bytes"] = std::to_wstring(ImageSliceBytes.load());
        event.Evidence[L"image_sweep_manifests_written"] = std::to_wstring(ImageSweepManifestsWritten.load());
        event.Evidence[L"image_sweep_manifests_failed"] = std::to_wstring(ImageSweepManifestsFailed.load());
        event.Evidence[L"image_sweep_manifest_pending"] = std::to_wstring(ImageSweepManifestPending.load());
        event.Evidence[L"image_sweep_manifest_admission_denied_slices"] = std::to_wstring(ImageSweepManifestAdmissionDenied.load());
        event.Evidence[L"image_sweep_manifest_entry_drops"] = std::to_wstring(ImageSweepManifestEntryDrops.load());
        event.Evidence[L"image_sweeps_started"] = std::to_wstring(ImageSweepsStarted.load());
        event.Evidence[L"image_sweep_terminals_observed"] = std::to_wstring(ImageSweepTerminalsObserved.load());
        event.Evidence[L"image_sweep_metadata_failures"] = std::to_wstring(ImageSweepMetadataFailures.load());
        event.Evidence[L"image_journal_read_batches_committed"] = std::to_wstring(ImageJournalReadsCommitted.load());
        event.Evidence[L"image_journal_read_batches_failed"] = std::to_wstring(ImageJournalReadsFailed.load());
        event.Evidence[L"image_journal_sweeps_committed"] = std::to_wstring(ImageJournalSweepsCommitted.load());
        event.Evidence[L"image_journal_sweeps_failed"] = std::to_wstring(ImageJournalSweepsFailed.load());
        event.Evidence[L"image_journal_index_failed"] = std::to_wstring(ImageJournalIndexFailed.load());
        event.Evidence[L"image_journal_close_failed"] = std::to_wstring(ImageJournalCloseFailed.load());
        event.Evidence[L"image_journal_closed"] = ImageJournalClosed.load() ? L"true" : L"false";
        event.Evidence[L"image_store_admission_failed"] = std::to_wstring(ImageStoreAdmissionFailed.load());
        event.Evidence[L"capture_read_bytes"] = std::to_wstring(CaptureReadBytes.load());
        event.Evidence[L"capture_read_failed_bytes"] = std::to_wstring(CaptureReadFailedBytes.load());
        event.Evidence[L"capture_discardable_unreadable_bytes"] = std::to_wstring(CaptureDiscardableUnreadableBytes.load());
        event.Evidence[L"capture_kernel_contiguous_pages"] = std::to_wstring(CaptureKernelContinuations.load());
        event.Evidence[L"capture_root_layout_resolutions"] = std::to_wstring(CaptureRootLayoutResolutions.load());
        event.Evidence[L"capture_root_identity_checks"] = std::to_wstring(CaptureRootIdentityChecks.load());
        event.Evidence[L"user_memory_analysis_yields"] = std::to_wstring(UserMemoryAnalysisYields.load());
        event.Evidence[L"capture_known_unreadable_bytes"] = std::to_wstring(CaptureUnreadableBytes.load());
        event.Evidence[L"capture_read_failed_requests"] = std::to_wstring(CaptureReadFailedRequests.load());
        event.Evidence[L"capture_fallback_pages"] = std::to_wstring(CaptureFallbackPages.load());
        event.Evidence[L"capture_requests_traversed"] = std::to_wstring(CaptureTraversed.load());
        event.Evidence[L"capture_requests_queued"] = std::to_wstring(CaptureQueued.load());
        event.Evidence[L"shutdown_layout_processed"] = std::to_wstring(ShutdownLayoutProcessed);
        event.Evidence[L"shutdown_references_processed"] = std::to_wstring(ShutdownReferencesProcessed);
        event.Evidence[L"shutdown_drain_ms"] = std::to_wstring(ShutdownDrainMs);
        event.Evidence[L"shutdown_events_processed"] = std::to_wstring(ShutdownEventsProcessed);
        event.Evidence[L"shutdown_events_unanalyzed"] = std::to_wstring(ShutdownEventsUnanalyzed);
        event.Evidence[L"image_work_items"] = std::to_wstring(ImageWork.size());
        event.Evidence[L"image_scheduling_json"] = ImageSchedulingJson(now);
        const auto pendingPublication = PublicationPending(now);
        const auto collection = EvidenceCollectionEpoch.load();
        const auto snapshot = PublicationTimings.StatusSnapshot(tail);
        event.Evidence[L"publication_scheduling_json"] = snapshot->Json(pendingPublication, now);
        event.Evidence[L"page_publication_json"] = snapshot->PageJson(collection);
        event.Evidence[L"page_delay_peak_json"] = snapshot->PageDelayJson(collection);
        event.Evidence[L"diagnostic_drain_json"] = snapshot->DrainJson(collection);
        event.Evidence[L"artifact_publication_json"] = snapshot->ArtifactJson(collection);
        event.Evidence[L"sweep_publication_json"] = snapshot->SweepJson(collection);
        event.Evidence[L"collection_timing_json"] = snapshot->CollectionJson(std::to_wstring(collection), now);
        tail.Mark(KmonDiagnosticTail::StatusJson);
        event.Evidence[L"image_work_capacity"] = std::to_wstring(ImageWorkCapacity);
        event.Evidence[L"image_watch_reserved_slots"] = std::to_wstring(ImageWatchReserve);
        event.Evidence[L"image_admission_deferred_attempts"] = std::to_wstring(ImageAdmissionDeferred);
        event.Evidence[L"image_watch_admission_deferred_attempts"] = std::to_wstring(ImageWatchAdmissionDeferred);
        event.Evidence[L"image_rescan_delay_entries"] = std::to_wstring(ImageRescanDelays.size());
        event.Evidence[L"image_rescan_delay_hits"] = std::to_wstring(ImageRescanDelayHits);
        event.Evidence[L"image_rescan_history_hits"] = std::to_wstring(ImageRescanHistoryHits);
        event.Evidence[L"image_first_watched_turns"] = std::to_wstring(ImageSweepClassTurns[0][0]);
        event.Evidence[L"image_repeat_watched_turns"] = std::to_wstring(ImageSweepClassTurns[0][1]);
        event.Evidence[L"image_first_background_turns"] = std::to_wstring(ImageSweepClassTurns[1][0]);
        event.Evidence[L"image_repeat_background_turns"] = std::to_wstring(ImageSweepClassTurns[1][1]);
        event.Evidence[L"image_borrowed_background_turns"] = std::to_wstring(ImageBorrowedBackgroundTurns);
        event.Evidence[L"image_completion_priority_turns"] = std::to_wstring(ImageCompletionPriorityTurns);
        event.Evidence[L"image_bulk_progress_turns"] = std::to_wstring(ImageBulkProgressTurns);
        uint64_t imageScheduled = 0, imageTraversed = 0, imageRemaining = 0;
        for (const auto& item : ImageWork)
        {
            const auto& work = item.second;
            imageScheduled += work.Sweep.Coverage.Attempted ? 1 : 0;
            imageTraversed += work.Sweep.LastCompleteMs != 0 ? 1 : 0;
            imageRemaining += work.Sweep.Ranges.size() - work.Sweep.NextRange;
            if (finalDrain)
            {
                KmonEvent progress;
                progress.Kind = L"coverage.image_progress";
                progress.ProcessId = work.Identity.ProcessId;
                progress.Image = work.Path;
                progress.Summary = L"final image sweep cursor; traversal does not imply all bytes verified";
                progress.Observation.Identity = work.Identity;
                progress.Observation.Source = L"executable_page_sweep";
                progress.Observation.Coverage = work.Sweep.Coverage;
                progress.Evidence[L"image_base"] = std::to_wstring(work.Base);
                progress.Evidence[L"reference_loaded"] = work.Loaded ? L"true" : L"false";
                progress.Evidence[L"total_pages"] = std::to_wstring(work.Sweep.Ranges.size());
                progress.Evidence[L"cursor"] = std::to_wstring(work.Sweep.NextRange);
                progress.Evidence[L"cycle"] = std::to_wstring(work.Sweep.Cycle);
                progress.Evidence[L"remaining_pages"] = std::to_wstring(work.Sweep.Ranges.size() - work.Sweep.NextRange);
                progress.Evidence[L"last_completion_ms"] = std::to_wstring(work.Sweep.LastCompleteMs);
                progress.Evidence[L"last_sweep_ms"] = std::to_wstring(work.LastSweepMs);
                progress.Evidence[L"observation_debt_json"] = work.Scheduling.Json(now);
                progress.Evidence[L"prior_traversal_ms"] = std::to_wstring(work.PriorTraversalMs);
                progress.Evidence[L"scheduling_turns"] = std::to_wstring(work.SweepSchedulingTurns);
                progress.Evidence[L"completion_priority_turns"] = std::to_wstring(work.CompletionPriorityTurns);
                progress.Evidence[L"bulk_progress_turns"] = std::to_wstring(work.BulkProgressTurns);
                progress.Evidence[L"completed_cycles"] = std::to_wstring(work.Sweep.CompletedCycles);
                progress.Evidence[L"last_cycle_requested_bytes"] = std::to_wstring(work.Sweep.LastCompleteCoverage.RequestedBytes);
                progress.Evidence[L"last_cycle_compared_bytes"] = std::to_wstring(work.Sweep.LastCompleteCoverage.ComparedBytes);
                progress.Evidence[L"last_cycle_failed_bytes"] = std::to_wstring(work.Sweep.LastCompleteCoverage.FailedBytes);
                progress.Evidence[L"last_cycle_skipped_bytes"] = std::to_wstring(work.Sweep.LastCompleteCoverage.SkippedBytes);
                progress.Evidence[L"function_override_compared_bytes"] = std::to_wstring(work.Sweep.Rel32ValidatedBytes);
                progress.Evidence[L"relocation_base"] = std::to_wstring(work.Sweep.RelocationBase);
                progress.Evidence[L"relocation_basis"] = work.Sweep.RelocationBase == 0 ? L"unverified" :
                    (work.Sweep.SecondaryImageView ? L"independent_sec_image_no_execute" : L"mapping_base");
                progress.Evidence[L"last_cycle_function_override_compared_bytes"] = std::to_wstring(work.Sweep.LastCompleteRel32ValidatedBytes);
                RecordEvent(std::move(progress));
            }
        }
        ImageRemainingPages.store(imageRemaining);
        event.Evidence[L"image_scheduled_items"] = std::to_wstring(imageScheduled);
        event.Evidence[L"image_traversed_items"] = std::to_wstring(imageTraversed);
        event.Evidence[L"image_remaining_pages"] = std::to_wstring(ImageRemainingPages.load());
        event.Evidence[L"image_last_complete_ms"] = std::to_wstring(ImageLastCompleteMs.load());
        event.Evidence[L"analysis_budget_exceeded"] = std::to_wstring(AnalysisBudgetExceeded.load());
        tail.Mark(KmonDiagnosticTail::StatusFinish);
        RecordEvent(std::move(event));
        NextPipelineStatusMs = now + 5000;
    }
    if (tail.Emits()) { tail.Mark(KmonDiagnosticTail::StatusRecord); }
    PreviousDiagnosticTail = tail;
    if (trace) { trace->Batches.back().Tail = tail; }
}

bool KmonCaptureSchedulingIntegrationSelfTest(std::wstring* diagnostics)
{
    auto memory = static_cast<uint8_t*>(VirtualAlloc(nullptr, 8 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    const auto release = [](void* address)
    {
        if (address != nullptr)
        {
            VirtualFree(address, 0, MEM_RELEASE);
        }
    };
    const std::unique_ptr<void, decltype(release)> owner(memory, release);
    bool ok = false;
    KmonCaptureTimingStats normal, shutdown;
    do
    {
        if (memory == nullptr)
        {
            break;
        }
        std::memset(memory, 0x31, 8 * 4096);
        DWORD oldProtection = 0;
        if (!VirtualProtect(memory + 4096, 4096, PAGE_NOACCESS, &oldProtection) ||
            !VirtualProtect(memory + 2 * 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &oldProtection))
        {
            break;
        }
        const auto identity = ObserveProcessIdentity(GetCurrentProcessId(), GetCurrentProcess());
        KernelMonitor monitor;
        if (!monitor.QueueCapture(L"owned_scheduler_large", reinterpret_cast<uint64_t>(memory), 6 * 4096,
                identity, 0, nullptr) ||
            !monitor.QueueCapture(L"owned_scheduler_small", reinterpret_cast<uint64_t>(memory + 7 * 4096), 4096,
                identity, 0, nullptr))
        {
            break;
        }
        monitor.CaptureWorker = std::thread(&KernelMonitor::CaptureLoop, &monitor);
        const auto started = GetTickCount64();
        while (monitor.CaptureTraversed.load() != 2 && GetTickCount64() - started < 3000)
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        monitor.CaptureStopping.store(true);
        monitor.CaptureWorker.join();
        normal = monitor.CaptureTimings.Snapshot();
        MEMORY_BASIC_INFORMATION guarded{};
        ok = monitor.CaptureTraversed.load() == 2 && monitor.CaptureReadBytes.load() == 5 * 4096 &&
            monitor.CaptureUnreadableBytes.load() == 2 * 4096 && monitor.CaptureReadFailedBytes.load() == 0 &&
            monitor.CapturedPages.Size() == 5 && normal.FirstQueueWait.Samples == 2 &&
            normal.ContinuedQueueWait.Samples == 5 && normal.FirstAttemptAge.Samples == 2 &&
            normal.PageService.Samples == 7 && normal.FailedAttempts == 2 && normal.InvalidClocks == 0 &&
            normal.ShutdownDispatches == 0 && normal.ShutdownAttempts == 0 &&
            VirtualQuery(memory + 2 * 4096, &guarded, sizeof(guarded)) == sizeof(guarded) &&
            (guarded.Protect & PAGE_GUARD) != 0;
        KernelMonitor draining;
        if (!draining.QueueCapture(L"owned_scheduler_shutdown", reinterpret_cast<uint64_t>(memory), 4096, identity, 0, nullptr))
        {
            ok = false;
            break;
        }
        draining.CaptureStopping.store(true);
        draining.CaptureLoop();
        shutdown = draining.CaptureTimings.Snapshot();
        ok = ok && shutdown.ShutdownDispatches == 1 && shutdown.ShutdownAttempts == 1 &&
            shutdown.FirstQueueWait.Samples == 0 && shutdown.PageService.Samples == 0 && draining.CapturedPages.Size() == 1;
        // Exercise kernel scheduling with an explicitly absent device. No kernel
        // read can succeed, but the existing four-page quantum must survive.
        KernelMonitor unavailable;
        const auto kernelIdentity = ObserveProcessIdentity(0);
        if (!unavailable.QueueCapture(L"owned_unavailable_kernel_large", 0xFFFF900000001000ull,
                9 * 4096, kernelIdentity, 0, nullptr) ||
            !unavailable.QueueCapture(L"owned_unavailable_kernel_small", 0xFFFF900000020000ull,
                4096, kernelIdentity, 0, nullptr))
        {
            ok = false;
            break;
        }
        unavailable.CaptureStopping.store(true);
        unavailable.CaptureLoop();
        const auto kernelStats = unavailable.CaptureTimings.Snapshot();
        ok = ok && unavailable.CaptureTraversed.load() == 2 && unavailable.CaptureKernelContinuations.load() == 6 &&
            unavailable.CaptureReadFailedBytes.load() == 10 * 4096 && unavailable.CapturedPages.Size() == 0 &&
            kernelStats.ShutdownAttempts == 10 && kernelStats.ShutdownDispatches == 4 && kernelStats.PageService.Samples == 0;
    } while (false);
    if (diagnostics != nullptr)
    {
        *diagnostics = L"{\"schema\":\"kn.capture_scheduler_test.v1\",\"passed\":" + std::wstring(ok ? L"true" : L"false") +
            L",\"corpus\":\"owned_process_and_absent_device\",\"driver_loaded\":false,\"normal\":" + KmonCaptureTimingJson(normal, {}, {}) +
            L",\"shutdown\":" + KmonCaptureTimingJson(shutdown, {}, {}) + L"}";
    }
    return ok;
}

bool KmonIrpPublicationIntegrationSelfTest(const std::wstring& capturePath, std::wstring* diagnostics)
{
    unsigned checks = 0, failures = 0;
    const auto check = [&](bool value)
    {
        ++checks;
        if (!value) { ++failures; std::fprintf(stderr, "[kmon.irp_publication] failed_check=%u\n", checks); }
        return value;
    };
    wchar_t temporary[MAX_PATH]{}, unique[MAX_PATH]{};
    std::filesystem::path root;
    bool created = false, cleaned = false;
    try
    {
        auto artifact = std::make_shared<PendingIrpEvidenceArtifact>();
        auto reference = std::make_shared<RetainedReferenceArtifact>();
        {
            SchemaArtifact input, image;
            std::wstring schemaName;
            std::vector<std::wstring> schemas;
            bounded_observation_json::IndexedObject object;
            TypeSchemaPackage schema;
            if (!input.Open(capturePath, PendingIrpEvidenceMaximumBytes) ||
                !executable_image::ReadFileBytesAt(input.Handle(), 0, static_cast<uint32_t>(input.Bytes()), &artifact->Bytes) ||
                !object.Parse(mcpjson::Utf8ToWide(std::string(artifact->Bytes.begin(), artifact->Bytes.end()))) ||
                !object.Raw(L"schema", &schemaName) || schemaName != L"\"kn.irp_capture.v2\"" ||
                !object.Rows(L"schemas", 3, &schemas) || schemas.size() != 3 || !ParseTypeSchema(schemas[0], &schema, nullptr) ||
                !ReplayPendingIrpCapture(capturePath).SummaryMatched) { throw std::runtime_error("invalid owned capture"); }
            const auto sourceReference = std::filesystem::path(capturePath).parent_path() / (L"irp-reference-" + schema.ImageSha256 + L".knblob");
            if (!image.Open(sourceReference.wstring(), ReferenceArtifactMaxBytes) || image.Sha256 != schema.ImageSha256 ||
                !executable_image::ReadFileBytesAt(image.Handle(), 0, static_cast<uint32_t>(image.Bytes()), &reference->Bytes) ||
                !input.Unchanged() || !image.Unchanged()) { throw std::runtime_error("owned reference unavailable"); }
            artifact->Sha256 = input.Sha256; reference->Sha256 = image.Sha256;
        }
        artifact->Reference = reference;
        artifact->Retention = {{artifact->Sha256}, false, false}; // Owned test priority key, not a request identity.
        if (!GetTempPathW(MAX_PATH, temporary) || !GetTempFileNameW(temporary, L"kni", 0, unique) ||
            !DeleteFileW(unique) || !CreateDirectoryW(unique, nullptr)) { throw std::runtime_error("owned root unavailable"); }
        root = std::filesystem::absolute(unique); created = true;
        for (unsigned mode = 0; mode < 3; ++mode)
        {
            const auto folder = root / std::to_wstring(mode);
            if (!check(InitializeEvidencePrivateStore(folder.wstring(), false).Initialized)) { continue; }
            const auto owner = std::make_unique<KernelMonitor>();
            auto& monitor = *owner;
            monitor.Options.LogDirectory = folder.wstring();
            const auto id = std::to_wstring(monitor.EvidenceCollectionEpoch.load());
            const auto lane = IrpRetentionClass::FirstState;
            if (mode == 1)
            {
                const auto remaining = monitor.IrpRetention.Remaining(lane, IrpRetentionStream::Capture);
                if (!check(remaining >= artifact->Bytes.size())) { continue; }
                monitor.IrpRetention.Consume(lane, IrpRetentionStream::Capture, remaining - artifact->Bytes.size());
            }
            if (mode == 2)
            {
                monitor.IrpRetention.Consume(lane, IrpRetentionStream::Reference,
                    monitor.IrpRetention.Remaining(lane, IrpRetentionStream::Reference));
            }
            if (!check(monitor.QueueIrpCapture(artifact))) { continue; }
            monitor.RequestWriterStop(); monitor.CaptureWriterLoop();
            check(monitor.CapturedIrps.Size() == 0 && monitor.IrpRetention.MemoryHeld() == 0 &&
                monitor.IrpCapturesWritten.load() == 1 && monitor.IrpCapturesFailed.load() == 0 &&
                monitor.IrpClaimsWritten.load() == (mode == 0 ? 1u : 0u) && monitor.IrpClaimsUnavailable.load() == (mode == 0 ? 0u : 1u));
            std::filesystem::path saved;
            size_t roots = 0;
            for (const auto& entry : std::filesystem::directory_iterator(folder))
            { if (entry.path().extension() == L".knirp") { saved = entry.path(); ++roots; } }
            if (!check(roots == 1)) { continue; }
            const auto replay = ReplayPendingIrpCapture(saved.wstring());
            const auto physical = ContentHash::File(saved.wstring());
            check(replay.SummaryMatched && replay.OriginalCaptureSha256 == artifact->Sha256 && replay.CaptureSha256 == physical &&
                replay.OriginalClaimStatus == (mode == 0 ? L"reproduced" : L"not_recorded") &&
                saved.filename() == L"irp-" + id + L"-" + physical + L".knirp");
            check(monitor.IrpCaptureBytes.load() == std::filesystem::file_size(saved) &&
                (mode == 0 ? physical != artifact->Sha256 : physical == artifact->Sha256));
            check(monitor.IrpReferencesFailed.load() == (mode == 2 ? 1u : 0u) &&
                monitor.IrpReferencesCreated.load() == (mode == 2 ? 0u : 1u));
            check(replay.ReferenceStatus == (mode == 2 ? L"missing_or_unreadable" : L"verified") &&
                (mode != 2 || !replay.QualifiedObservation));
            const auto recovered = RecoverEvidenceJournal((folder / L"collections" / id).wstring());
            check(recovered.Closed && recovered.CommittedSegments == 3 && monitor.IrpJournalCapturesCommitted.load() == 1 &&
                monitor.IrpJournalLedgerCommitted.load() && monitor.ImageJournalClosed.load());
            std::wstring ledger;
            check(ReadAnalystSnapshot((folder / (L"irp-session-" + id + L".knirpledger")).wstring(), &ledger, nullptr) &&
                ledger.find(L"\"claims_written\":\"" + std::wstring(mode == 0 ? L"1" : L"0") + L"\"") != std::wstring::npos &&
                ledger.find(L"\"claims_unavailable\":\"" + std::wstring(mode == 0 ? L"0" : L"1") + L"\"") != std::wstring::npos);
            const auto inventory = InspectEvidenceStore(folder.wstring(), true);
            check(inventory.Budget.Observed && inventory.Collections.size() == 1 &&
                inventory.Collections.front().Retention.Priority == CollectionPriority::First &&
                inventory.Collections.front().Retention.ExclusiveRoutineBytes == 0 && InspectEvidencePrivacy(folder.wstring(), true).AuditComplete);
        }
    }
    catch (const std::exception&) { check(false); }
    std::error_code locationError;
    if (created && root.filename().wstring().rfind(L"kni", 0) == 0 &&
        std::filesystem::equivalent(root.parent_path(), std::filesystem::path(temporary), locationError) && !locationError)
    {
        std::error_code error;
        // Only the absolute temporary directory exclusively created above.
        std::filesystem::remove_all(root, error);
        cleaned = !error && !std::filesystem::exists(root);
    }
    check(cleaned);
    const bool passed = failures == 0;
    if (diagnostics)
    {
        *diagnostics = L"{\"schema\":\"kn.irp_publication_test.v1\",\"passed\":" + std::wstring(passed ? L"true" : L"false") +
            L",\"checks\":" + std::to_wstring(checks) + L",\"failed\":" + std::to_wstring(failures) +
            L",\"driver_loaded\":false,\"owned_files_cleaned\":" + std::wstring(cleaned ? L"true" : L"false") + L"}";
    }
    return passed;
}

bool KmonCallbackEpochSelfTest(DeviceClient& device, unsigned sections, const std::function<bool()>& transition)
{
    if (!transition || sections > static_cast<unsigned>(KmonCallbackSection::Finalize))
    {
        return false;
    }
    // Supply an earlier binding for closed-device tests. The live lab uses
    // real epochs. No symbol engine is installed, so no surface can run.
    const auto opened = device.ObservationEpoch();
    const auto prior = opened ? opened : 9;
    const auto owner = std::make_unique<KernelMonitor>();
    auto& monitor = *owner;
    monitor.Device = &device;
    monitor.CallbackReferenceCursor = 17;
    monitor.BeginCallbackPass(prior);
    auto& pass = monitor.CallbackPass;
    pass.Succeeded = pass.Incomplete = true;
    monitor.CallbackRedirectCursor = 321;
    monitor.CallbackRedirectStrikes[L"pending"] = {L"pending", GetTickCount64(), 1};
    monitor.CallbackRedirectBatch.push_back(321);
    auto& keys = monitor.EmittedMapperKeys;
    keys.insert(L"callback_redirect:fixture");
    keys.insert(L"unrelated");
    auto& cache = monitor.ExecutionCallbackCache;
    cache[L"registered:object"] = {GetTickCount64(), {KernelCallbackRecord{}}};
    auto& baselines = monitor.EvidenceSurfaceBaselines;
    baselines[L"notify_mask"] = {};
    baselines[L"callback:object"] = {};
    baselines[L"other"] = {};

    auto& scheduler = monitor.DiscoveryScheduling;
    uint64_t now = 0;
    const auto clock = [&]()
    {
        return now;
    };
    const auto neverStop = []()
    {
        return false;
    };
    const auto idle = []()
    {
    };
    std::array<KmonDiscoveryConfig, KmonDiscoveryGroups> config{};
    config[static_cast<size_t>(KmonDiscoveryGroup::Hidden)] = {true, 5000};
    bool unexpected = false;
    scheduler.Run(clock, [&]()
        {
            return config;
        },
        [&](KmonDiscoveryStep)
        {
            unexpected = true;
            return KmonDiscoveryDispatch::Cancelled;
        }, idle, neverStop);
    unsigned completed = 0;
    if (sections)
    {
        const auto result = scheduler.RunCallbackSections([](bool first)
            {
                return first;
            },
            [&](KmonCallbackSection section)
            {
                if (static_cast<unsigned>(section) != completed)
                {
                    return false;
                }
                if (++completed == sections)
                {
                    now = 1000;
                }
                return true;
            }, idle, neverStop, clock);
        if (result != KmonDiscoveryDispatch::Continued || completed != sections)
        {
            return false;
        }
    }
    if (unexpected || !transition())
    {
        return false;
    }
    const auto current = device.ObservationEpoch();
    const bool changed = prior != current;
    const bool resumed = sections != 0;
    const auto result = monitor.ScanHookCallbacks();
    monitor.Device = nullptr;
    const bool rejected = changed && resumed;
    if (result != KmonDiscoveryDispatch::Returned || monitor.HookScans.load() ||
        device.ObservationEpoch() != current || pass.Epoch != (rejected ? 0 : current) ||
        keys.count(L"scan_failed:callbacks:device") != !current ||
        keys.count(L"scan_failed:callbacks:source") != (changed && current != 0) ||
        keys.count(L"scan_failed:callbacks:inventory") != (current && !rejected) ||
        !monitor.CallbackRedirectStrikes.empty() || !monitor.CallbackRedirectBatch.empty() ||
        keys.count(L"callback_redirect:fixture") || !keys.count(L"unrelated") || !baselines.count(L"other") ||
        baselines.count(L"notify_mask") != !changed || baselines.count(L"callback:object") != !changed ||
        cache.count(L"registered:object") != !changed || monitor.CallbackReferenceCursor != (changed ? 0 : 17) ||
        monitor.CallbackRedirectCursor != (changed ? 0 : 321))
    {
        return false;
    }
    if (changed && (pass.Succeeded || pass.Incomplete || !pass.References.Select(true)))
    {
        return false;
    }
    bool restarted = false;
    const auto next = scheduler.RunCallbackSections([&](bool first)
        {
            restarted = first;
            monitor.BeginCallbackPass(current);
            return false;
        },
        [&](KmonCallbackSection)
        {
            unexpected = true;
            return false;
        }, idle, neverStop, clock);
    return next == KmonDiscoveryDispatch::Returned && restarted && !unexpected &&
        pass.Epoch == current && !pass.Succeeded && !pass.Incomplete && pass.References.Select(true) == changed;
}

bool KmonDiscoverySchedulingIntegrationSelfTest(std::wstring* diagnostics)
{
    unsigned checks = 0, failures = 0;
    const auto check = [&](bool ok, const char* why)
    { ++checks; if (!ok) { ++failures; std::fprintf(stderr, "[discovery.integration] FAIL %s\n", why); } return ok; };
    DeviceClient absent;
    SymbolEngine symbols;
    const auto owner = std::make_unique<KernelMonitor>();
    auto& monitor = *owner;
    monitor.Device = &absent; monitor.Symbols = &symbols;
    monitor.Options.HiddenScanIntervalMs = 100;
    monitor.Options.MapperScanIntervalMs = 100;
    auto config = monitor.DiscoveryConfig();
    check(std::none_of(config.begin(), config.end(), [](const KmonDiscoveryConfig& c) { return c.Enabled; }),
        "unopened binding leaves every native discovery group unavailable");
    check(config[1].IntervalMs == 5000 && config[2].IntervalMs == 8000 && config[8].IntervalMs == 500 && config[9].IntervalMs == 0,
        "existing periodic fallback and image/page cadences retained");
    const auto due = GetTickCount64() + 2000;
    monitor.RegionFollowupPending = true; monitor.NextRegionFollowupTickMs = due;
    monitor.ServiceDiscovery();
    check(!monitor.RegionFollowupPending && monitor.DiscoveryScheduling.HasRequest(KmonDiscoveryGroup::User),
        "actual worker transfers follow-up ownership before clearing producer flag");
    const auto pending = monitor.DiscoveryScheduling.Json(GetTickCount64());
    check(pending.find(L"\"request_due_ms\":\"" + std::to_wstring(due) + L"\"") != std::wstring::npos,
        "follow-up cooldown is retained as an explicit local due clock");
    KmonEvent event; event.Driver = L"owned_discovery_scheduler_control.sys";
    monitor.ArmMapperWatch(event);
    check(monitor.DiscoveryScheduling.HasRequest(KmonDiscoveryGroup::Mapper) &&
        monitor.DiscoveryScheduling.HasRequest(KmonDiscoveryGroup::KernelPages) && monitor.MapperWatchArmedCount.load() == 1,
        "actual mapper trigger retains both discovery requests");
    config = monitor.DiscoveryConfig();
    check(config[2].IntervalMs == 400 && config[3].IntervalMs == 1500 && config[6].IntervalMs == 10000,
        "active mapper cadence remains independent of readiness");
    monitor.AnalysisLastCompleteMs.store(0);
    std::thread worker([&]() { monitor.WorkerLoop(); });
    struct Join
    {
        std::atomic<bool>& Stop; std::thread& Worker;
        ~Join() { Stop.store(true); if (Worker.joinable()) { Worker.join(); } }
    } join{monitor.StopRequested, worker};
    const auto deadline = GetTickCount64() + 10000;
    while (monitor.AnalysisLastCompleteMs.load() == 0 && GetTickCount64() < deadline) { std::this_thread::yield(); }
    check(monitor.AnalysisLastCompleteMs.load() != 0, "observe actual completed worker turn before stop");
    monitor.StopRequested.store(true); worker.join();
    const auto stopped = monitor.DiscoveryScheduling.Json(GetTickCount64());
    check(!absent.IsOpen() && monitor.MapperWatchScans.load() == 0 && monitor.UserHostilityScans.load() == 0,
        "source gate prevents native discovery scans while analysis still runs");
    check(monitor.DiscoveryScheduling.HasRequest(KmonDiscoveryGroup::User) &&
        monitor.DiscoveryScheduling.HasRequest(KmonDiscoveryGroup::Mapper), "worker stop preserves unserved request debt");
    std::wstring pipeline;
    for (const auto& record : monitor.Recent(0, false))
    {
        const auto found = record.Evidence.find(L"discovery_scheduling_json");
        if (record.Kind == L"coverage.pipeline" && found != record.Evidence.end()) { pipeline = found->second; }
    }
    check(!pipeline.empty() && mcpjson::ValidateDocument(pipeline), "actual analysis coverage includes discovery diagnostics");
    const auto frozen = monitor.DiscoveryScheduling.Json(0);
    monitor.ServiceDiscovery();
    check(frozen == monitor.DiscoveryScheduling.Json(0), "stopped service cannot consume pending discovery");
    const auto originalFollowup = monitor.NextRegionFollowupTickMs;
    check(monitor.DispatchDiscovery({KmonDiscoveryGroup::User, KmonDiscoveryPhase::UserPrune, true}) == KmonDiscoveryDispatch::Cancelled &&
        monitor.NextRegionFollowupTickMs == originalFollowup, "stop racing selection cancels before actual scanner setup");
    monitor.ReferenceScanCursors[L"kernel:driver_dispatch"] = 7;
    monitor.NextTypeListScanTickMs = 123;
    monitor.DriverTypeListReportAfter = 456;
    const auto beforeStop = monitor.Recent(0, false).size();
    check(monitor.ScanUnbackedDriverObjects() == KmonDiscoveryDispatch::Cancelled &&
        monitor.ReferenceScanCursors.at(L"kernel:driver_dispatch") == 7 &&
        monitor.NextTypeListScanTickMs == 123 && monitor.DriverTypeListReportAfter == 456 &&
        monitor.Recent(0, false).size() == beforeStop,
        "stopped driver pass leaves the cursor, cadence and prior evidence intact");
    for (unsigned depth = 0; depth <= static_cast<unsigned>(KmonCallbackSection::Finalize); ++depth)
    {
        check(KmonCallbackEpochSelfTest(absent, depth, []()
            {
                return true;
            }), "closed device discards callback history on entry and at every continuation");
    }
    auto& pass = monitor.CallbackPass;
    check(!pass.Current(0) && !pass.Current(9), "missing observation epoch cannot bind a callback pass");
    pass.Epoch = 9;
    monitor.CallbackReferenceCursor = 17;
    check(pass.Current(9) && !pass.Current(0) && !pass.Current(10), "callback resume requires the same epoch");
    check(monitor.ScanHookCallbacks() == KmonDiscoveryDispatch::Cancelled &&
        monitor.CallbackReferenceCursor == 17 && monitor.HookScans.load() == 0 && pass.Current(9) &&
        monitor.Recent(0, false).size() == beforeStop, "cancelled callback entry cannot commit a prefix");
    auto& cache = monitor.ExecutionCallbackCache;
    KernelCallbackRecord entry;
    entry.Kind = L"fixture";
    cache[L"registered:object"] = {1000, {entry}};
    cache[L"registered:process"] = {999, {entry}};
    cache[L"registered:thread"] = {61001, {entry}};
    cache[L"registered:registry"] = {500, {}};
    cache[L"other"] = {61000, {entry}};
    std::vector<KernelCallbackRecord> targets;
    check(!monitor.CollectCallbackTargets(61000, targets) && targets.size() == 2 && cache.size() == 2 &&
        cache.count(L"registered:object") && cache.count(L"other"),
        "expiry and clock reversal remove stale callback records without restamping the pass");
    targets.clear();
    check(monitor.CollectCallbackTargets(61000, targets) && targets.size() == 2,
        "the 60 second boundary is inclusive");
    auto& baselines = monitor.EvidenceSurfaceBaselines;
    baselines[L"notify_mask"] = {};
    baselines[L"callback:ob"] = {};
    baselines[L"callback:registry"] = {};
    baselines[L"other"] = {};
    pass.Succeeded = pass.Incomplete = true;
    check(!monitor.BeginCallbackPass(9) && !pass.Succeeded && !pass.Incomplete && cache.size() == 2 &&
        baselines.size() == 4 && monitor.CallbackReferenceCursor == 17,
        "a new pass on the same epoch retains only completed comparison history");
    check(monitor.BeginCallbackPass(10) && pass.Current(10) && cache.empty() && baselines.size() == 1 &&
        baselines.count(L"other") && monitor.CallbackReferenceCursor == 0,
        "a replacement epoch cannot use old callback targets, comparison state or reference positions");
    monitor.CallbackReferenceCursor = 1;
    cache[L"registered:thread"] = {61000, {entry}};
    pass.Incomplete = true;
    monitor.ResetTemporalDetections();
    check(pass.Epoch == 0 && !pass.Succeeded && !pass.Incomplete && cache.empty() &&
        monitor.CallbackReferenceCursor == 0, "restart clears the pending callback pass and target history");
    check(!monitor.DiscoveryScheduling.HasRequest(KmonDiscoveryGroup::User) &&
        !monitor.DiscoveryScheduling.HasRequest(KmonDiscoveryGroup::Mapper), "session restart removes prior discovery requests");
    monitor.Device = nullptr; monitor.Symbols = nullptr;
    std::wstring inventory;
    check(KmonUserInventoryIntegrationSelfTest(&inventory), "native inventory continuation, identity and cleanup controls");
    std::wstring deep;
    check(KmonUserDeepIntegrationSelfTest(&deep), "native deep-target generation rejection, continuation and cleanup");
    if (diagnostics)
    {
        *diagnostics = L"{\"schema\":\"kn.discovery_scheduler_test.v1\",\"driver_loaded\":false,\"worker_native_phases_dispatched\":false,"
            L"\"corpus\":\"actual_worker_with_absent_binding_and_owned_requests\",\"passed\":" +
            std::wstring(failures == 0 ? L"true" : L"false") + L",\"checks\":" + std::to_wstring(checks) +
            L",\"pending\":" + pending + L",\"stopped\":" + stopped + L",\"pipeline\":" +
            (pipeline.empty() ? L"null" : pipeline) + L",\"user_inventory\":" + inventory + L",\"user_deep\":" + deep + L"}";
    }
    std::fprintf(stderr, "[discovery.integration] checks=%u failed=%u\n", checks, failures);
    return failures == 0;
}

bool KmonAnalysisSchedulingIntegrationSelfTest(std::wstring* diagnostics)
{
    unsigned checks = 0, failures = 0;
    const auto check = [&](bool ok, const char* name)
    { ++checks; if (!ok) { ++failures; std::fprintf(stderr, "[analysis.integration] FAIL %s\n", name); } return ok; };
    const auto owner = std::make_unique<KernelMonitor>();
    auto& monitor = *owner;
    auto* memory = static_cast<uint8_t*>(VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD));
    const auto release = [](uint8_t* p) { if (p) { VirtualFree(p, 0, MEM_RELEASE); } };
    const std::unique_ptr<uint8_t, decltype(release)> allocation(memory, release);
    if (!check(memory != nullptr, "owned mapping allocated")) { return false; }
    const auto identity = ObserveProcessIdentity(GetCurrentProcessId(), GetCurrentProcess());
    MEMORY_BASIC_INFORMATION mapping{};
    check(VirtualQuery(memory, &mapping, sizeof(mapping)) == sizeof(mapping), "owned mapping queried");
    ProcessLayoutCandidate candidate;
    candidate.Identity = identity; candidate.Role = L"layout_periodic";
    candidate.Region = {reinterpret_cast<uint64_t>(memory), 4096, reinterpret_cast<uint64_t>(mapping.AllocationBase),
        mapping.State, mapping.Protect, mapping.AllocationProtect, mapping.Type};
    candidate.ObservedAt = ObservationFileTime(); candidate.ObservedMs = GetTickCount64();
    check(monitor.QueueLayoutCandidate(candidate), "owned layout admitted");
    monitor.QueueExecutionReference(reinterpret_cast<uint64_t>(memory), 0, L"owned_binding_gate", identity);
    monitor.ImageWork.try_emplace(L"synthetic:binding_gate");
    monitor.Options.WatchPids = {identity.ProcessId};
    for (unsigned i = 0; i < 1600; ++i)
    {
        TimelineEvent event; event.Source = L"owned_non_live_control";
        monitor.CollectedLive.Push(std::move(event));
        monitor.CollectedTi.Push({});
    }
    for (unsigned i = 0; i < 32; ++i)
    {
        KmonEvent event; event.Kind = L"coverage.owned_scheduler_control";
        monitor.QueueDiagnostic(std::move(event));
    }
    for (unsigned i = 0; i < 8; ++i)
    {
        ExecutableRegionObservation observation;
        observation.Context.Identity = identity; observation.Context.Source = L"owned_scheduler_control";
        observation.Range = {reinterpret_cast<uint64_t>(memory), 4096};
        monitor.CapturedRegions.Push(std::move(observation));
    }
    monitor.NextPipelineStatusMs = UINT64_MAX;
    monitor.IngestLiveTimeline(512, 0); monitor.IngestThreatIntel(512, 0);
    monitor.DrainCapturedRegions(512, 0); monitor.DrainPipelineEvents(false, 0, false);
    monitor.DrainLayoutCandidates(false, L"zero_allowance_control", 0);
    check(monitor.CollectedLive.Size() == 1600 && monitor.CollectedTi.Size() == 1600 &&
        monitor.CapturedRegions.Size() == 8 && monitor.PipelineEvents.Size() == 32 && monitor.LayoutCandidates.Size() == 1,
        "zero allowance preserves each admitted queue");
    monitor.IngestLiveTimeline(7); monitor.IngestThreatIntel(7); monitor.DrainCapturedRegions(3, UINT64_MAX);
    check(monitor.CollectedLive.Size() == 1593 && monitor.CollectedTi.Size() == 1593 && monitor.CapturedRegions.Size() == 5 &&
        monitor.TiIngested.load() == 7, "item limit preserves unpopped ingestion and region work");
    const auto available = monitor.AnalysisPending(GetTickCount64());
    check(available[0].Dependency == KmonAnalysisDependency::LiveBindingAbsent &&
        available[7].Dependency == KmonAnalysisDependency::LiveBindingAbsent &&
        available[8].Dependency == KmonAnalysisDependency::LiveBindingAbsent, "source-bound stages expose unavailable dependency");
    check(available[1].Ready() && available[2].Ready() && available[3].Ready() && available[5].Ready() && available[6].Ready(),
        "independent stages remain ready under event pressure");
    monitor.NextPipelineStatusMs = 0;
    const auto deadline = GetTickCount64() + 10000;
    do
    {
        monitor.ServiceAnalysisPoll(false, L"owned_scheduler_boundary");
    } while ((monitor.CollectedLive.Size() || monitor.CollectedTi.Size() || monitor.LayoutCandidates.Size() ||
        monitor.PipelineEvents.Size() || monitor.CapturedRegions.Size()) && GetTickCount64() < deadline);
    const auto normal = monitor.AnalysisScheduling.Json(GetTickCount64());
    check(monitor.CollectedLive.Size() == 0 && monitor.CollectedTi.Size() == 0 && monitor.CapturedRegions.Size() == 0 &&
        monitor.PipelineEvents.Size() == 0 && monitor.LayoutCandidates.Size() == 0, "actual analysis boundaries drain ready queues");
    check(monitor.TiIngested.load() == 1600 && monitor.CollectedTi.Loss() == 0 && monitor.CollectedLive.Loss() == 0 &&
        monitor.CapturedRegions.Loss() == 0 && monitor.PipelineEvents.Loss() == 0, "ingestion and bounded interruption lose no admitted work");
    check(monitor.LayoutCandidates.Snapshot().Qualified == 1 && monitor.ExecutionReferences.size() == 1 &&
        monitor.ExecutionReferenceProcessed == 0 && monitor.ImageWork.size() == 1, "native mapping qualifies while source-bound work stays pending");
    check(VirtualQuery(memory, &mapping, sizeof(mapping)) == sizeof(mapping) && (mapping.Protect & PAGE_GUARD) != 0 &&
        monitor.PriorityCaptures.Size() == 0, "metadata service preserves guard without claiming byte capture");
    std::wstring pipeline;
    for (const auto& event : monitor.Recent(0, false))
    {
        const auto item = event.Evidence.find(L"analysis_scheduling_json");
        if (event.Kind == L"coverage.pipeline" && item != event.Evidence.end()) { pipeline = item->second; }
    }
    monitor.ServiceAnalysisPoll(true, L"owned_expired_idle", 0);
    const auto& work = *monitor.AnalysisWork;
    check(!pipeline.empty() && mcpjson::ValidateDocument(pipeline) && mcpjson::ValidateDocument(work.Json()) &&
        work.Ordinary.Recorded && work.Idle.NoDispatch == 1 && !work.Ordinary.Invalid,
        "coverage pipeline, actual record entry and expired idle turn");
    monitor.StopRequested.store(true);
    monitor.CollectedLive.Push({});
    const auto frozen = monitor.AnalysisScheduling.Json(0);
    const auto observed = work.Count;
    monitor.ServicePendingAnalysis(L"stopped_control");
    monitor.ServiceAnalysisPoll(false, L"stopped_poll");
    check(monitor.CollectedLive.Size() == 1 && monitor.AnalysisScheduling.Json(0) == frozen &&
        work.Count == observed + 1 && work.Ordinary.Stopped == 1, "stop excludes dispatch and scanner calls add no polls");
    monitor.IngestLiveTimeline(); // Existing explicit shutdown drain still works.
    check(monitor.CollectedLive.Size() == 0, "explicit shutdown ingestion remains available");
    monitor.ImageWork.clear(); monitor.Options.WatchPids.clear();
    monitor.ResetPipeline();
    check(work.Count == 0 && monitor.AnalysisScheduling.Json(0).find(L"\"turns\":\"0\"") != std::wstring::npos, "session reset clears scheduler history");
    if (diagnostics)
    {
        *diagnostics = L"{\"schema\":\"kn.analysis_scheduler_test.v1\",\"driver_loaded\":false,\"native_byte_reads\":false,"
            L"\"corpus\":\"owned_mapping_and_analysis_queues_with_unavailable_live_binding\",\"passed\":" +
            std::wstring(failures == 0 ? L"true" : L"false") + L",\"checks\":" + std::to_wstring(checks) +
            L",\"normal\":" + normal + L",\"pipeline\":" + (pipeline.empty() ? L"null" : pipeline) + L"}";
    }
    std::fprintf(stderr, "[analysis.integration] checks=%u failed=%u\n", checks, failures);
    return failures == 0;
}

// Use a child of this invocation's fixture. A shared TEMP directory can
// contain matching rotations from another run, including our exact filenames.
static bool SessionLogGlobSelfTest(const std::wstring& root)
{
    const auto directory = root + L"\\session-glob";
    if (!CreateDirectoryW(directory.c_str(), nullptr)) { return false; }
    const auto first = directory + L"\\kmon-events.4242.0.jsonl";
    const auto second = directory + L"\\kmon-events.4242.1.jsonl";
    for (const auto& path : { first, second, directory + L"\\kmon-events.7777.0.jsonl",
        directory + L"\\unrelated.jsonl", directory + L"\\kmon-events.4242.0.txt" })
    {
        const HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE || !CloseHandle(file)) { return false; }
    }
    auto found = KmonFindFilesWithPattern(directory, L"kmon-events.4242.", L".jsonl");
    std::sort(found.begin(), found.end());
    return found.size() == 2 && found[0] == first && found[1] == second;
}

// Only elapsed intervals leave this fixture. A missing boundary is distinct
// from two events in the same microsecond. Never attribute a prior ticket.
static void ReportReferenceWait(const char* lookup, const char* outcome,
    const ImageReferencePreparation& engine, const KmonImageTestAccess::ReferenceWait& wait,
    uint64_t setup, uint64_t begin, uint64_t end)
{
    auto t = engine.InspectDeliveryForTest(wait.Id);
    const auto sampled = ObservationPublicationNowUs();
    if (!wait.Id || t.Id != wait.Id || t.Episode != wait.Episode) { t = {}; }
    const auto elapsed = [](uint64_t a, uint64_t b) -> long long
    {
        return a && b >= a ? static_cast<long long>(b - a) : -1;
    };
    const char* state = t.TakenUs ? "taken" : t.ReadyUs ? "ready" :
        t.StartedUs ? "started" : t.QueuedUs ? "queued" : "unknown";
    const auto& a = wait.Admission;
    const auto resetBegin = a.Opened ? a.ClosedUs : a.OpenEndUs;
    std::fprintf(stderr, "[kmon.pipeline] reference=%s outcome=%s state=%s setup_us=%lld lookup_us=%lld "
        "wait_us=%lld before_queue_us=%lld queue_us=%lld worker_us=%lld publish_us=%lld "
        "ready_to_take_us=%lld after_take_us=%lld sample_lag_us=%lld recheck=%s "
        "prepare_us=%lld open_us=%lld identity_us=%lld close_us=%lld reset_us=%lld submit_us=%lld to_wait_us=%lld\n",
        lookup, outcome, state, elapsed(setup, begin), elapsed(begin, end), elapsed(wait.BeginUs, end),
        elapsed(begin, t.QueuedUs), elapsed(t.QueuedUs, t.StartedUs), elapsed(t.StartedUs, t.FinishedUs),
        elapsed(t.FinishedUs, t.ReadyUs), elapsed(t.ReadyUs, t.TakenUs), elapsed(t.TakenUs, end),
        elapsed(end, sampled), wait.Recheck(), elapsed(begin, a.OpenBeginUs ? a.OpenBeginUs : a.SubmitUs),
        elapsed(a.OpenBeginUs, a.OpenEndUs), elapsed(a.OpenEndUs, a.ComparedUs), elapsed(a.ComparedUs, a.ClosedUs),
        elapsed(resetBegin, a.SubmitUs), elapsed(a.SubmitUs, t.QueuedUs), elapsed(t.QueuedUs, wait.BeginUs));
}

bool KmonPipelineSelfTest()
{
    {
        const auto monitor = std::make_unique<KernelMonitor>();
        ExecutableRegionObservation row;
        row.Context.Identity = ObserveProcessIdentity(GetCurrentProcessId(), GetCurrentProcess());
        row.Context.Source = L"page_sample";
        row.Context.MonotonicMs = 1;
        row.Context.Timestamp = 10;
        row.Context.AllocationBase = 0x10000;
        row.Context.PfnKnown = true;
        row.Range = {0x12000, 4096};
        row.Executable = true;
        const auto first = monitor->ObserveExecutableRegion(row);
        const auto scope = monitor->RegionCatalog.Scope();
        if (first == 0 || !ObservationMapping::CatalogId(scope)) { return false; }

        ProcessVadScanResult vad;
        vad.Target.HasCreateTime = true;
        vad.Target.CreateTime = row.Context.Identity.CreateTime;
        auto& region = vad.Records.emplace_back();
        region.StartAddress = row.Range.Address;
        region.Size = row.Range.Size;
        region.Executable = true;
        region.ControlArea = 81;
        monitor->ScanUserRegionCatalog(nullptr, row.Context.Identity, vad, {}, false);
        const auto middle = monitor->Recent(1, true);
        if (middle.size() != 1 || middle[0].Kind != L"coverage.region" || middle[0].Observation.MappingGeneration != first ||
            middle[0].Evidence.at(L"allocation_base") != L"unknown" || middle[0].Evidence.at(L"pfn") != L"unknown" ||
            middle[0].Evidence.count(L"previous_generation") != 0) { return false; }

        row.Context.MonotonicMs = middle[0].Observation.MonotonicMs + 1;
        row.Context.Timestamp = middle[0].Observation.Timestamp + 1;
        row.Context.AllocationBase = 0x11000;
        row.Context.Pfn = 17;
        row.BackingObject = 82;
        const auto next = monitor->ObserveExecutableRegion(row);
        const auto events = monitor->Recent(1, true);
        if (!next || next == first || events.size() != 1 || events[0].Kind != L"coverage.region" ||
            events[0].Observation.MappingGeneration != next) { return false; }
        const auto& evidence = events[0].Evidence;
        if (evidence.at(L"previous_generation") != std::to_wstring(first) ||
            evidence.at(L"previous_pfn") != L"0" || evidence.at(L"previous_pfn_source") != L"page_sample" ||
            evidence.at(L"previous_pfn_observed_at") != L"10" || evidence.at(L"previous_allocation_base") != L"65536" ||
            evidence.at(L"previous_backing_object") != L"81" || evidence.at(L"previous_backing_object_source") != L"kernel_vad" ||
            evidence.at(L"previous_backing_object_observed_tick_ms") != std::to_wstring(middle[0].Observation.MonotonicMs) ||
            evidence.at(L"pfn") != L"17" || evidence.at(L"allocation_base") != L"69632" ||
            evidence.at(L"backing_object") != L"82") { return false; }
        ++row.Context.MonotonicMs;
        ++row.Context.Timestamp;
        row.Context.PfnKnown = false;
        row.Context.AllocationBase = 0;
        row.BackingObject = 0;
        if (monitor->ObserveExecutableRegion(row) != next) { return false; }
        const auto sparse = monitor->Recent(1, true);
        if (sparse.size() != 1 || sparse[0].Kind != L"coverage.region" || sparse[0].Observation.MappingGeneration != next ||
            sparse[0].Evidence.at(L"pfn") != L"unknown" || sparse[0].Evidence.at(L"allocation_base") != L"unknown" ||
            sparse[0].Evidence.at(L"backing_object") != L"0" || sparse[0].Evidence.count(L"previous_generation")) { return false; }
        if (sparse[0].Evidence.at(L"mapping_catalog_scope") != scope || sparse[0].Evidence.at(L"mapping_range_size") != L"4096")
            { return false; }
        monitor->ResetPipeline();
        ObservationMapping assignment;
        if (monitor->ObserveExecutableRegion(row, &assignment) != first || !assignment.AssignedPage(row.Range.Address) ||
            assignment.Catalog == scope || assignment.Catalog != monitor->EvidenceCollectorScope) { return false; }
    }
    if (!KmonImageReadIntegrationSelfTest()) { return false; }
    if (!KmonImageSchedulingIntegrationSelfTest(nullptr)) { return false; }
    if (!KmonImagePreparationIntegrationSelfTest(nullptr)) { return false; }
    if (!KmonPublicationSchedulingIntegrationSelfTest(nullptr)) { return false; }
    if (!KmonLayoutSchedulingIntegrationSelfTest(nullptr)) { return false; }
    if (!KmonAnalysisSchedulingIntegrationSelfTest(nullptr)) { return false; }
    if (!KmonDiscoverySchedulingIntegrationSelfTest(nullptr)) { return false; }
    {
        const auto monitorOwner = std::make_unique<KernelMonitor>();
        auto& monitor = *monitorOwner;
        const auto process = GetCurrentProcess();
        const auto identity = ObserveProcessIdentity(GetCurrentProcessId(), process);
        if (!identity.HasCanonicalKey()) { return false; }
        const auto pid = identity.ProcessId;
        monitor.WatchPids.insert(pid);
        monitor.WatchPromotedPids.insert(pid);
        monitor.WatchChildPids[pid] = 42;
        monitor.WatchPromotedCreated[pid] = identity.CreateTime - 1;
        // Model a recycled PID before the deep scanner prunes promoted watches.
        // The retained new process is valid but does not inherit the old child watch.
        KmonReferenceSchedule schedule;
        if (schedule.Select({pid}, 0, 0) != pid || monitor.IsCurrentReferenceWatch(process, identity)) { return false; }
        monitor.WatchPromotedCreated[pid] = identity.CreateTime;
        if (!monitor.IsCurrentReferenceWatch(process, identity)) { return false; }
        monitor.WatchPromotedCreated.erase(pid);
        if (monitor.IsCurrentReferenceWatch(process, identity)) { return false; }
        monitor.WatchChildPids.clear();
        monitor.WatchPromotedCreated[pid] = identity.CreateTime;
        if (monitor.IsCurrentReferenceWatch(process, identity)) { return false; }
        monitor.WatchNamesLower = {L"not-the-owned-process.invalid"};
        if (monitor.IsCurrentReferenceWatch(process, identity)) { return false; }
        wchar_t path[32768] = {};
        if (!GetModuleFileNameW(nullptr, path, static_cast<DWORD>(std::size(path)))) { return false; }
        monitor.WatchNamesLower = {KmonBasenameLower(path)};
        monitor.WatchPromotedCreated[pid] = identity.CreateTime - 1;
        if (!monitor.IsCurrentReferenceWatch(process, identity)) { return false; }
        monitor.WatchNamesLower = {L"*.sys"};
        if (monitor.IsCurrentReferenceWatch(process, identity)) { return false; }
        monitor.WatchNamesLower = {L"*.exe"};
        if (!monitor.IsCurrentReferenceWatch(process, identity)) { return false; }
        monitor.WatchNamesLower = {L"*"};
        if (!monitor.IsCurrentReferenceWatch(process, identity)) { return false; }
        monitor.WatchNamesLower.clear();
        monitor.WatchExplicitPids.insert(pid);
        if (!monitor.IsCurrentReferenceWatch(process, identity)) { return false; }
        auto changed = identity;
        ++changed.CreateTime;
        if (monitor.IsCurrentReferenceWatch(process, changed) || monitor.IsCurrentReferenceWatch(nullptr, identity)) { return false; }
        monitor.WatchExplicitPids.clear();
        if (monitor.IsCurrentReferenceWatch(process, identity)) { return false; }
    }
    {
        std::vector<uint8_t> header(4096);
        IMAGE_DOS_HEADER dos{}; dos.e_magic = IMAGE_DOS_SIGNATURE; dos.e_lfanew = 128;
        IMAGE_NT_HEADERS64 nt{};
        nt.Signature = IMAGE_NT_SIGNATURE;
        nt.FileHeader.NumberOfSections = 2;
        nt.FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
        nt.OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
        nt.OptionalHeader.SizeOfImage = 16384;
        nt.OptionalHeader.SizeOfHeaders = 4096;
        nt.OptionalHeader.SectionAlignment = 4096;
        IMAGE_SECTION_HEADER sections[2]{};
        sections[0].VirtualAddress = 4096; sections[0].Misc.VirtualSize = 4096;
        sections[0].Characteristics = IMAGE_SCN_MEM_EXECUTE;
        sections[1].VirtualAddress = 8192; sections[1].Misc.VirtualSize = 4097;
        sections[1].Characteristics = IMAGE_SCN_MEM_DISCARDABLE;
        std::memcpy(sections[1].Name, "INIT", 4);
        const auto write = [&]()
        {
            std::memcpy(header.data(), &dos, sizeof(dos));
            std::memcpy(header.data() + 128, &nt, sizeof(nt));
            std::memcpy(header.data() + 128 + sizeof(nt), sections, sizeof(sections));
        };
        write();
        std::wstring name;
        if (!DiscardableCapturePage(header, 16384, 8192, 4096, &name) || name != L"INIT" ||
            !DiscardableCapturePage(header, 16384, 12288, 4096, &name) ||
            DiscardableCapturePage(header, 16384, 4096, 4096, &name) ||
            DiscardableCapturePage(header, 16384, 0, 4096, &name) ||
            DiscardableCapturePage(header, 16384, 8191, 4096, &name) ||
            DiscardableCapturePage(header, 16384, 16384, 1, &name) ||
            DiscardableCapturePage(header, 12288, 8192, 4096, &name) ||
            DiscardableCapturePage(std::vector<uint8_t>(header.begin(), header.begin() + 256), 16384, 8192, 4096, &name))
        { return false; }
        sections[0].Misc.VirtualSize = 8192; write();
        if (DiscardableCapturePage(header, 16384, 8192, 4096, &name)) { return false; }
        sections[0].Misc.VirtualSize = 4096;
        sections[1].Characteristics = 0; write();
        if (DiscardableCapturePage(header, 16384, 8192, 4096, &name)) { return false; }
        sections[1].Characteristics = IMAGE_SCN_MEM_DISCARDABLE;
        sections[1].Misc.VirtualSize = UINT32_MAX; write();
        if (DiscardableCapturePage(header, 16384, 8192, 4096, &name)) { return false; }
    }
    bool ok = false;
    wchar_t temporary[MAX_PATH] = {};
    wchar_t unique[MAX_PATH] = {};
    const DWORD tempLength = GetTempPathW(MAX_PATH, temporary);
    if (tempLength == 0 || tempLength >= MAX_PATH || GetTempFileNameW(temporary, L"knp", 0, unique) == 0)
    {
        return false;
    }
    if (!DeleteFileW(unique) || !CreateDirectoryW(unique, nullptr))
    {
        return false;
    }
    auto monitorOwner = std::make_unique<KernelMonitor>();
    auto& monitor = *monitorOwner;
    monitor.Options.LogDirectory = unique;
    monitor.StartTickMs.store(GetTickCount64());
    void* allocation = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    const std::wstring referencePath = std::wstring(unique) + L"\\reference.exe";
    const char* phase = "allocation";
    bool fixtureException = false;
    try
    {
        do
        {
            if (allocation == nullptr)
            {
                break;
            }
            phase = "session_log_glob";
            if (!SessionLogGlobSelfTest(unique)) { break; }
            phase = "publication";
            {
                // Exercise the actual writer and final ledger independently
                // of a loaded driver. Plaintext is explicit for this owned test.
                const auto privateRoot = std::wstring(unique) + L"\\irp-private";
                const auto initialized = InitializeEvidencePrivateStore(privateRoot, false);
                auto artifact = std::make_shared<PendingIrpEvidenceArtifact>();
                const std::string fixture = "{\"schema\":\"kn.irp_capture.v2\",\"owned_writer_fixture\":true}";
                artifact->Bytes.assign(fixture.begin(), fixture.end());
                artifact->Sha256 = ContentHash::Bytes(artifact->Bytes);
                artifact->Retention = {{std::wstring(64, L'a')}, false, false};
                auto reference = std::make_shared<RetainedReferenceArtifact>();
                reference->Bytes = {0x4d, 0x5a, 1, 2};
                reference->Sha256 = ContentHash::Bytes(reference->Bytes);
                artifact->Reference = reference;
                const auto irpOwner = std::make_unique<KernelMonitor>();
                auto& irp = *irpOwner;
                irp.Options.LogDirectory = privateRoot;
                const auto id = std::to_wstring(irp.EvidenceCollectionEpoch.load());
                const bool queued = irp.QueueIrpCapture(artifact) && irp.QueueIrpCapture(artifact);
                irp.RequestWriterStop();
                irp.CaptureWriterLoop();
                const auto path = std::filesystem::path(privateRoot) / (L"irp-" + id + L"-" + artifact->Sha256 + L".knirp");
                const auto ledger = std::filesystem::path(privateRoot) / (L"irp-session-" + id + L".knirpledger");
                const auto recovered = RecoverEvidenceJournal((std::filesystem::path(privateRoot) / L"collections" / id).wstring());
                const auto inventory = InspectEvidenceStore(privateRoot);
                const bool publication = initialized.Initialized && queued && irp.CapturedIrps.Size() == 0 &&
                    irp.IrpCapturesWritten.load() == 1 && irp.IrpCapturesFailed.load() == 1 &&
                    irp.IrpCaptureBytes.load() == artifact->Bytes.size() && irp.IrpCaptureLedgerFailed.load() == 0 &&
                    irp.IrpClaimsWritten.load() == 0 && irp.IrpClaimsUnavailable.load() == 2 &&
                    irp.IrpRetention.MemoryHeld() == 0 && irp.IrpReferencesCreated.load() == 1 && irp.IrpReferencesReused.load() == 1 &&
                    irp.IrpReferenceBytes.load() == reference->Bytes.size() && irp.IrpReferencesFailed.load() == 0 &&
                    ContentHash::File((std::filesystem::path(privateRoot) / (L"irp-reference-" + reference->Sha256 + L".knblob")).wstring()) == reference->Sha256 &&
                    ContentHash::File(path.wstring()) == artifact->Sha256 && std::filesystem::exists(ledger) &&
                    irp.IrpJournalCapturesCommitted.load() == 1 && irp.IrpJournalCapturesFailed.load() == 1 &&
                    irp.IrpJournalLedgerCommitted.load() && irp.IrpJournalLedgerFailed.load() == 0 && irp.ImageJournalClosed.load() &&
                    recovered.Closed && recovered.CommittedSegments == 3 && recovered.UniquePaths == 4 &&
                    inventory.Status == L"verified" && inventory.Artifacts.size() == 4 && inventory.UnattributedFiles == 0 &&
                    InspectEvidencePrivacy(privateRoot, true).AuditComplete;
                const auto joinedRoot = std::wstring(unique) + L"\\irp-image-first";
                const auto joinedOwner = std::make_unique<KernelMonitor>();
                auto& joined = *joinedOwner;
                joined.Options.LogDirectory = joinedRoot;
                bool joinedOk = InitializeEvidencePrivateStore(joinedRoot, false).Initialized;
                const auto joinedId = std::to_wstring(joined.EvidenceCollectionEpoch.load());
                std::filesystem::create_directories(std::filesystem::path(joinedRoot) / L"image-reads");
                const auto readName = L"image-reads/reads-" + joinedId + L"-1.knreads";
                const auto readJson = ImageReadArchiveJson(L"{\"owned_writer_fixture\":true}", nullptr, L"not_attempted", L"", false);
                EvidenceJournalTransaction imageTransaction;
                imageTransaction.Kind = L"image_reads"; imageTransaction.Id = L"1";
                imageTransaction.Members.push_back(EvidenceJournalJsonMember(readName, readJson));
                joinedOk = joinedOk && SaveObservationJson((std::filesystem::path(joinedRoot) / readName).wstring(), readJson, nullptr) &&
                    joined.JournalImageFiles(imageTransaction).Committed && !joined.ImageJournalPrivate;
                auto second = std::make_shared<PendingIrpEvidenceArtifact>(*artifact);
                const std::string secondFixture = "{\"schema\":\"kn.irp_capture.v2\",\"owned_writer_fixture\":2}";
                second->Bytes.assign(secondFixture.begin(), secondFixture.end()); second->Sha256 = ContentHash::Bytes(second->Bytes);
                second->Retention.StateKeys = {std::wstring(64, L'b')};
                joinedOk = joinedOk && joined.QueueIrpCapture(artifact) && joined.QueueIrpCapture(second);
                joined.RequestWriterStop(); joined.CaptureWriterLoop();
                const auto joinedRecovery = RecoverEvidenceJournal((std::filesystem::path(joinedRoot) / L"collections" / joinedId).wstring());
                joinedOk = joinedOk && joined.IrpJournalCapturesCommitted.load() == 2 && joined.IrpJournalLedgerCommitted.load() &&
                    joinedRecovery.Closed && joinedRecovery.CommittedSegments == 5 && joinedRecovery.UniquePaths == 6 &&
                    InspectEvidenceStore(joinedRoot).Status == L"verified" && InspectEvidencePrivacy(joinedRoot, true).AuditComplete;

                const auto interruptedRoot = std::wstring(unique) + L"\\irp-ledger-collision";
                const auto interruptedOwner = std::make_unique<KernelMonitor>();
                auto& interrupted = *interruptedOwner;
                interrupted.Options.LogDirectory = interruptedRoot;
                bool collisionOk = InitializeEvidencePrivateStore(interruptedRoot, false).Initialized;
                const auto interruptedId = std::to_wstring(interrupted.EvidenceCollectionEpoch.load());
                const auto collisionPath = std::filesystem::path(interruptedRoot) / (L"irp-session-" + interruptedId + L".knirpledger");
                const std::wstring collisionJson = L"{\"schema\":\"kn.irp_capture_session.v1\",\"owned_collision\":true}";
                collisionOk = collisionOk && SaveObservationJson(collisionPath.wstring(), collisionJson, nullptr) && interrupted.QueueIrpCapture(artifact);
                const auto collisionHash = ContentHash::File(collisionPath.wstring());
                interrupted.RequestWriterStop(); interrupted.CaptureWriterLoop();
                const auto incomplete = RecoverEvidenceJournal((std::filesystem::path(interruptedRoot) / L"collections" / interruptedId).wstring());
                collisionOk = collisionOk && interrupted.IrpJournalCapturesCommitted.load() == 1 && interrupted.IrpCaptureLedgerFailed.load() == 1 &&
                    interrupted.IrpJournalLedgerFailed.load() == 1 && !interrupted.ImageJournalClosed.load() && !incomplete.Closed &&
                    incomplete.CommittedSegments == 1 && !InspectEvidenceStore(interruptedRoot).MembershipComplete &&
                    ContentHash::File(collisionPath.wstring()) == collisionHash;
                const auto pressureOwner = std::make_unique<KernelMonitor>();
                auto& pressure = *pressureOwner;
                auto gap = std::make_shared<PendingIrpEvidenceArtifact>(*artifact);
                gap->Retention = {};
                const bool fill = pressure.QueueIrpCapture(artifact) && pressure.QueueIrpCapture(artifact) &&
                    !pressure.QueueIrpCapture(artifact) && pressure.QueueIrpCapture(second) && pressure.QueueIrpCapture(gap);
                const bool bounded = fill && pressure.CapturedIrps.Size() == 4 && pressure.IrpCapturesQueued.load() == 4 &&
                    pressure.IrpCapturesDropped.load() == 1 && pressure.IrpRetention.MemoryHeld() ==
                    3 * artifact->Bytes.size() + second->Bytes.size() + 4 * reference->Bytes.size();
                const auto weightedOwner = std::make_unique<KernelMonitor>();
                auto large = std::make_shared<PendingIrpEvidenceArtifact>(*artifact);
                auto largeReference = std::make_shared<RetainedReferenceArtifact>();
                largeReference->Bytes.resize(ReferenceArtifactMaxBytes);
                large->Reference = largeReference;
                auto largeFirst = std::make_shared<PendingIrpEvidenceArtifact>(*large);
                largeFirst->Retention.StateKeys = {std::wstring(64, L'b')};
                auto largeGap = std::make_shared<PendingIrpEvidenceArtifact>(*large);
                largeGap->Retention = {};
                const bool weighted = weightedOwner->QueueIrpCapture(large) && !weightedOwner->QueueIrpCapture(largeFirst) &&
                    weightedOwner->QueueIrpCapture(largeGap) && weightedOwner->QueueIrpCapture(large) &&
                    weightedOwner->CapturedIrps.Size() == 3 && weightedOwner->IrpRetention.MemoryHeld() == 3 * (large->Bytes.size() + ReferenceArtifactMaxBytes);
                const auto deniedOwner = std::make_unique<KernelMonitor>();
                auto& denied = *deniedOwner;
                denied.Options.LogDirectory = unique; // Existing directory without private policy.
                denied.QueueIrpCapture(artifact);
                denied.RequestWriterStop();
                denied.CaptureWriterLoop();
                const bool privateOnly = denied.IrpCapturesWritten.load() == 0 && denied.IrpCapturesFailed.load() == 1 &&
                    denied.IrpCaptureBytes.load() == 0 && denied.CapturedIrps.Size() == 0 && denied.IrpCaptureLedgerFailed.load() == 1 &&
                    denied.IrpRetention.MemoryHeld() == 0 && denied.IrpReferencesFailed.load() == 1 &&
                    !denied.IrpJournalLedgerCommitted.load() && denied.IrpJournalLedgerFailed.load() == 1 && !denied.ImageJournalClosed.load();
                const auto missingRoot = std::wstring(unique) + L"\\irp-missing-capture";
                const auto missingOwner = std::make_unique<KernelMonitor>();
                auto& missing = *missingOwner;
                missing.Options.LogDirectory = missingRoot;
                bool missingOk = InitializeEvidencePrivateStore(missingRoot, false).Initialized && !missing.QueueIrpCapture({});
                missing.RequestWriterStop(); missing.CaptureWriterLoop();
                const auto missingId = std::to_wstring(missing.EvidenceCollectionEpoch.load());
                std::wstring missingJson;
                missingOk = missingOk && missing.IrpCapturesUnavailable.load() == 1 && missing.IrpCapturesQueued.load() == 0 &&
                    missing.IrpJournalLedgerCommitted.load() && missing.ImageJournalClosed.load() &&
                    ReadAnalystSnapshot((std::filesystem::path(missingRoot) / (L"irp-session-" + missingId + L".knirpledger")).wstring(), &missingJson, nullptr) &&
                    missingJson.find(L"\"unavailable\":\"1\"") != std::wstring::npos && missing.IrpRetention.MemoryHeld() == 0;
                const auto quotaRoot = std::wstring(unique) + L"\\irp-priority-quota";
                const auto quotaOwner = std::make_unique<KernelMonitor>();
                auto& quota = *quotaOwner;
                quota.Options.LogDirectory = quotaRoot;
                auto limits = IrpRetentionPolicy::DefaultLimits();
                limits[0].FileBytes = {1024, reference->Bytes.size()};
                limits[1].FileBytes = {secondFixture.size(), reference->Bytes.size()};
                limits[2].FileBytes = {secondFixture.size(), reference->Bytes.size()};
                quota.IrpRetention = IrpRetentionPolicy(limits);
                const auto quotaId = std::to_wstring(quota.EvidenceCollectionEpoch.load());
                auto anotherReference = std::make_shared<RetainedReferenceArtifact>(*reference);
                anotherReference->Bytes.back() = 3;
                anotherReference->Sha256 = ContentHash::Bytes(anotherReference->Bytes);
                const auto persist = [&](unsigned ordinal, IrpRetentionRequest hint,
                    std::shared_ptr<const RetainedReferenceArtifact> retained, IrpRetentionClass expected, bool published)
                {
                    auto input = std::make_shared<PendingIrpEvidenceArtifact>();
                    const auto bytes = "{\"schema\":\"kn.irp_capture.v2\",\"owned_writer_fixture\":" + std::to_string(ordinal) + "}";
                    input->Bytes.assign(bytes.begin(), bytes.end()); input->Sha256 = ContentHash::Bytes(input->Bytes);
                    input->Retention = std::move(hint); input->Reference = std::move(retained);
                    if (!quota.QueueIrpCapture(input)) { return false; }
                    KernelMonitor::CapturedIrp work;
                    if (!quota.CapturedIrps.Pop(&work) || work.Retention->Class() != expected) { return false; }
                    const auto before = quota.IrpCapturesWritten.load();
                    quota.PersistIrpCapture(work);
                    const auto output = std::filesystem::path(quotaRoot) / (L"irp-" + quotaId + L"-" + input->Sha256 + L".knirp");
                    return quota.IrpCapturesWritten.load() == before + (published ? 1 : 0) &&
                        (published ? ContentHash::File(output.wstring()) == input->Sha256 : !std::filesystem::exists(output));
                };
                using IrpClass = IrpRetentionClass;
                // Exhaust the repeat partition, then retain a new state and gap.
                // A missing reference must keep the new state's first priority.
                // The gap partition supplies that reference; first-state retry
                // can reuse it even when its own reference budget is exhausted.
                bool quotaOk = InitializeEvidencePrivateStore(quotaRoot, false).Initialized &&
                    persist(1, artifact->Retention, reference, IrpClass::FirstState, true) &&
                    persist(2, artifact->Retention, reference, IrpClass::Routine, true) &&
                    persist(3, artifact->Retention, reference, IrpClass::Routine, false) &&
                    persist(4, second->Retention, anotherReference, IrpClass::FirstState, true) &&
                    quota.IrpReferencesFailed.load() == 2 &&
                    persist(5, {}, anotherReference, IrpClass::ObservationGap, true) &&
                    persist(6, second->Retention, anotherReference, IrpClass::FirstState, true) &&
                    persist(7, second->Retention, anotherReference, IrpClass::Routine, false);
                quota.RequestWriterStop(); quota.CaptureWriterLoop();
                std::wstring quotaJson;
                const auto quotaRecovery = RecoverEvidenceJournal((std::filesystem::path(quotaRoot) / L"collections" / quotaId).wstring());
                quotaOk = quotaOk && quota.IrpCapturesQueued.load() == 7 && quota.IrpCapturesWritten.load() == 5 && quota.IrpCapturesFailed.load() == 2 &&
                    quota.IrpCaptureBytes.load() == 5 * secondFixture.size() && quota.IrpReferenceBytes.load() == 2 * reference->Bytes.size() &&
                    quota.IrpReferencesCreated.load() == 2 && quota.IrpReferencesReused.load() == 2 && quota.IrpReferencesFailed.load() == 3 &&
                    quota.IrpJournalCapturesCommitted.load() == 5 && quota.IrpJournalCapturesFailed.load() == 2 &&
                    quota.IrpRetention.Remaining(IrpClass::Routine, IrpRetentionStream::Capture) == 0 &&
                    quota.IrpRetention.Remaining(IrpClass::ObservationGap, IrpRetentionStream::Capture) == 0 &&
                    quota.IrpRetention.Remaining(IrpClass::FirstState, IrpRetentionStream::Capture) == 1024 - 3 * secondFixture.size() &&
                    quota.IrpRetention.Remaining(IrpClass::FirstState, IrpRetentionStream::Reference) == 0 &&
                    quota.IrpRetention.MemoryHeld() == 0 && quota.IrpJournalLedgerCommitted.load() && quota.ImageJournalClosed.load() &&
                    quotaRecovery.Closed && quotaRecovery.CommittedSegments == 7 && quotaRecovery.UniquePaths == 9 &&
                    ReadAnalystSnapshot((std::filesystem::path(quotaRoot) / (L"irp-session-" + quotaId + L".knirpledger")).wstring(), &quotaJson, nullptr) &&
                    quotaJson.find(L"\"retention\":" + quota.IrpRetention.Json()) != std::wstring::npos;
                if (!publication || !joinedOk || !collisionOk || !bounded || !weighted || !privateOnly || !missingOk || !quotaOk)
                { std::fprintf(stderr, "FAIL IRP publication/journal/ledger/pressure/drain/missing/quotas: %u %u %u %u %u %u %u %u\n",
                    publication, joinedOk, collisionOk, bounded, weighted, privateOnly, missingOk, quotaOk); break; }
            }
            phase = "page_setup";
            std::vector<uint8_t> expected(4096, 0x53);
            for (size_t i = 128; i < expected.size(); ++i) { expected[i] = static_cast<uint8_t>(i); }
            std::memcpy(allocation, expected.data(), expected.size());
            DWORD previous = 0;
            if (!VirtualProtect(allocation, 4096, PAGE_EXECUTE_READ, &previous))
            {
                break;
            }
            phase = "layout_admission";
            monitor.CaptureWorker = std::thread(&KernelMonitor::CaptureLoop, &monitor);
            const auto identity = ObserveProcessIdentity(GetCurrentProcessId());
            {
                // A periodic burst cannot consume the changed-range reserve.
                // Refusal retains source work; neither admission class may drop
                // entries or renew a retained observation's original timestamp.
                bool admission = true;
                ProcessLayoutCandidate queued;
                queued.Identity = identity;
                queued.Identity.BootId = L"synthetic:layout-admission";
                queued.Identity.CreateTime = 1;
                queued.Identity.Eprocess = 0;
                queued.Region.Size = 4096;
                queued.Role = L"layout_periodic";
                const auto originalObserved = GetTickCount64() - 1;
                queued.ObservedMs = originalObserved;
                for (size_t index = 0; index < 128; ++index)
                {
                    queued.Identity.ProcessId = 0x10000 + static_cast<uint32_t>(index / 8);
                    queued.Region.Base = 0x10000 + index * 4096;
                    admission &= monitor.QueueLayoutCandidate(queued);
                }
                queued.Region.Base = 0x100000;
                admission &= !monitor.QueueLayoutCandidate(queued);
                queued.Role = L"layout_change";
                for (size_t index = 0; index < 32; ++index)
                {
                    queued.Identity.ProcessId = 0x10000 + static_cast<uint32_t>(index / 8);
                    queued.Region.Base = 0x100000 + index * 4096;
                    admission &= monitor.QueueLayoutCandidate(queued);
                }
                queued.Region.Base = 0x200000;
                admission &= !monitor.QueueLayoutCandidate(queued);
                queued.Role = L"layout_periodic";
                queued.Identity.ProcessId = 0x10000;
                queued.Region.Base = 0x10000;
                queued.ObservedMs = originalObserved + 1; // A genuinely newer producer observation.
                admission &= monitor.QueueLayoutCandidate(queued);
                std::vector<ProcessLayoutCandidate> retainedCandidates;
                ProcessLayoutCandidate retainedCandidate;
                while (monitor.LayoutCandidates.Pop(&retainedCandidate)) { retainedCandidates.push_back(retainedCandidate); }
                admission &= retainedCandidates.size() == 160 && monitor.LayoutCandidates.Loss() == 0 &&
                    monitor.LayoutCandidates.Replacements() == 1;
                size_t periodicCount = 0, changedCount = 0, rediscovered = 0;
                for (const auto& retained : retainedCandidates)
                {
                    admission &= retained.ObservedMs == originalObserved;
                    periodicCount += retained.Role == L"layout_periodic";
                    changedCount += retained.Role == L"layout_change";
                    rediscovered += retained.Region.Base == 0x10000 && retained.LastObservedMs == originalObserved + 1 && retained.Rediscoveries == 1;
                }
                admission &= periodicCount == 128 && changedCount == 32 && rediscovered == 1;
                monitor.LayoutCandidates.Reset();
                if (!admission) { break; }
            }
            phase = "image_reference";
            const uint64_t selfBase = reinterpret_cast<uint64_t>(GetModuleHandleW(nullptr));
            wchar_t selfPath[32768]{};
            GetModuleFileNameW(nullptr, selfPath, 32768);
            bool referenceUnavailable = true;
            auto imageWork = KmonImageTestAccess::Find(monitor, selfPath, selfBase, identity, &referenceUnavailable);
            if (imageWork == nullptr || referenceUnavailable || imageWork->Sweep.Ranges.size() < 2) { break; }
            imageWork->Sweep.NextRange = 1;
            const std::wstring aliasPath = L"\\\\?\\" + std::wstring(selfPath);
            if (KmonImageTestAccess::Find(monitor, aliasPath, selfBase, identity) != imageWork ||
                imageWork->Sweep.NextRange != 1 || monitor.ImageWork.size() != 1) { break; }
            auto reusedIdentity = identity;
            ++reusedIdentity.CreateTime;
            if (KmonImageTestAccess::Find(monitor, aliasPath, selfBase, reusedIdentity) == imageWork) { break; }
            wchar_t differentReference[32768]{};
            GetModuleFileNameW(GetModuleHandleW(L"ntdll.dll"), differentReference, 32768);
            if (KmonImageTestAccess::Find(monitor, differentReference, selfBase, identity) == imageWork ||
                monitor.ImageWork.size() != 3) { break; }
            monitor.ImageWork.clear();
            const auto missingReference = std::wstring(unique) + L"\\missing-reference.exe";
            if (KmonImageTestAccess::Find(monitor, missingReference, selfBase, identity, &referenceUnavailable) != nullptr ||
                !referenceUnavailable || monitor.ImageWork.size() != 1) { break; }
            referenceUnavailable = false;
            if (KmonImageTestAccess::Find(monitor, missingReference, selfBase, identity, &referenceUnavailable) != nullptr ||
                !referenceUnavailable) { break; }
            if (KmonImageTestAccess::Find(monitor, missingReference, 0, identity, &referenceUnavailable) != nullptr ||
                referenceUnavailable) { break; }
            monitor.ImageWork.clear();
            phase = "image_rescan";
            // Eviction must retain the normal 30-second rescan deadline, not
            // turn a completed image into permanently competing "initial" work.
            auto completed = KmonImageTestAccess::Find(monitor, selfPath, selfBase, identity);
            if (completed == nullptr) { break; }
            completed->Sweep.Coverage.TraversalComplete = true;
            completed->Sweep.LastCompleteMs = GetTickCount64();
            completed->NextSweepDueMs = GetTickCount64() + 30000;
            monitor.RememberImageRescanDelay(*completed, GetTickCount64());
            if (monitor.ImageRescanDelays.size() != 1) { break; }
            monitor.ImageWork.clear();
            referenceUnavailable = true;
            if (KmonImageTestAccess::Find(monitor, aliasPath, selfBase, identity, &referenceUnavailable) != nullptr || referenceUnavailable ||
                !monitor.ImageWork.empty() || monitor.ImageRescanDelayHits != 1) { break; }
            // Process reuse, allocation reuse with a different file, and a
            // changed full file ID must not inherit the previous deadline.
            if (monitor.ImageRescanDelayed(selfPath, selfBase, reusedIdentity, GetTickCount64()) ||
                monitor.ImageRescanDelayed(selfPath, selfBase + 4096, identity, GetTickCount64()) ||
                monitor.ImageRescanDelayed(differentReference, selfBase, identity, GetTickCount64()) ||
                !monitor.ImageRescanDelays.empty()) { break; }
            completed = KmonImageTestAccess::Find(monitor, selfPath, selfBase, identity);
            if (completed == nullptr) { break; }
            completed->Sweep.Coverage.TraversalComplete = true;
            completed->Sweep.LastCompleteMs = GetTickCount64();
            completed->NextSweepDueMs = GetTickCount64() + 30000;
            monitor.RememberImageRescanDelay(*completed, GetTickCount64());
            monitor.ImageRescanDelays.begin()->second.FileId.FileId.Identifier[15] ^= 1;
            if (monitor.ImageRescanDelayed(selfPath, selfBase, identity, GetTickCount64()) ||
                !monitor.ImageRescanDelays.empty()) { break; }
            monitor.RememberImageRescanDelay(*completed, GetTickCount64());
            monitor.ImageRescanDelays.begin()->second.DueMs = GetTickCount64() - 1;
            monitor.ImageWork.clear();
            completed = KmonImageTestAccess::Find(monitor, aliasPath, selfBase, identity);
            // An evicted repeat keeps only its scheduling class. It still has
            // to read every byte again, and cannot claim a completed cycle.
            if (completed == nullptr || completed->PriorTraversalMs == 0 ||
                completed->Sweep.LastCompleteMs != 0 || completed->Sweep.Coverage.TraversalComplete ||
                completed->Sweep.Coverage.ComparedBytes != 0 || monitor.ImageRescanHistoryHits != 1) { break; }
            const uint64_t historyNow = GetTickCount64();
            auto& history = monitor.ImageRescanDelays.begin()->second;
            const auto due = history.DueMs, traversed = history.TraversedMs;
            history.ExpiresMs = historyNow + 1;
            uint64_t rememberedTraversal = 0;
            if (monitor.ImageRescanDelayed(aliasPath, selfBase, identity, historyNow, &rememberedTraversal) ||
                rememberedTraversal != traversed || history.ExpiresMs != historyNow + 300000 ||
                history.DueMs != due || history.TraversedMs != traversed) { break; }
            // Activity can outlive the original expiry without postponing a
            // rescan or turning historical traversal into current verification.
            if (monitor.ImageRescanDelayed(aliasPath, selfBase, identity, historyNow + 2, &rememberedTraversal) ||
                rememberedTraversal != traversed || history.DueMs != due ||
                completed->Sweep.Coverage.ComparedBytes != 0 || completed->Sweep.CompletedCycles != 0) { break; }
            const ObservationReader unreadableRepeat = [](uint64_t, size_t, std::vector<uint8_t>*) { return false; };
            if (KmonImageTestAccess::Scan(monitor, aliasPath, selfBase, identity, unreadableRepeat, 1) != CodeOwnership::OwnedUnverified ||
                completed->Sweep.Coverage.ComparedBytes != 0 || completed->Sweep.CompletedCycles != 0) { break; }
            monitor.ImageRescanDelays.begin()->second.ExpiresMs = GetTickCount64() - 1;
            uint64_t expiredTraversal = 1;
            if (monitor.ImageRescanDelayed(selfPath, selfBase, identity, GetTickCount64(), &expiredTraversal) ||
                expiredTraversal != 0 ||
                !monitor.ImageRescanDelays.empty()) { break; }
            completed->Sweep.Coverage.TraversalComplete = true;
            completed->Sweep.LastCompleteMs = GetTickCount64();
            completed->NextSweepDueMs = GetTickCount64() + 30000;
            for (size_t i = 0; i < 4096; ++i)
            {
                KernelMonitor::ImageRescanDelay delay;
                delay.DueMs = GetTickCount64() + 30000;
                delay.ExpiresMs = GetTickCount64() + 300000;
                monitor.ImageRescanDelays.emplace(std::to_wstring(i), delay);
            }
            monitor.RememberImageRescanDelay(*completed, GetTickCount64());
            if (monitor.ImageRescanDelays.size() != 4096) { break; }
            monitor.ImageRescanDelays.clear();
            monitor.ImageWork.clear();
            phase = "image_admission";
            // A late discovered watched mapping must still enter a cache
            // filled with unfinished background traversals. No tail is evicted.
            bool admissionWatched = false;
            if (monitor.ImageWorkAdmissionLimit(0, &admissionWatched) != KernelMonitor::ImageWorkCapacity ||
                admissionWatched) { break; }
            monitor.WatchNamesLower.push_back(L"pending-watch.exe");
            if (monitor.ImageWorkAdmissionLimit(0, &admissionWatched) !=
                KernelMonitor::ImageWorkCapacity - KernelMonitor::ImageWatchReserve) { break; }
            monitor.WatchNamesLower.clear();
            monitor.WatchPids.insert(identity.ProcessId);
            for (size_t i = 0; i < KernelMonitor::ImageWorkCapacity - KernelMonitor::ImageWatchReserve; ++i)
            {
                KernelMonitor::ImageVerificationWork work;
                work.LastUsedMs = GetTickCount64();
                work.Sweep.Ranges.resize(2);
                work.Sweep.NextRange = 1;
                monitor.ImageWork.emplace(L"background-" + std::to_wstring(i), std::move(work));
            }
            ObservationIdentity backgroundIdentity = identity;
            backgroundIdentity.ProcessId = 0;
            const auto backgroundSize = monitor.ImageWork.size();
            referenceUnavailable = true;
            if (KmonImageTestAccess::Find(monitor, selfPath, selfBase, backgroundIdentity, &referenceUnavailable) != nullptr || referenceUnavailable ||
                monitor.ImageWork.size() != backgroundSize || monitor.ImageAdmissionDeferred != 1 ||
                monitor.ImageWatchAdmissionDeferred != 0) { break; }
            auto admitted = KmonImageTestAccess::Find(monitor, selfPath, selfBase, identity);
            if (admitted == nullptr || monitor.ImageWork.size() != backgroundSize + 1 ||
                monitor.ImageWork.at(L"background-0").Sweep.NextRange != 1 ||
                monitor.ImageWorkAdmissionLimit(0, &admissionWatched) != backgroundSize + 1 || admissionWatched) { break; }
            for (size_t i = 1; i < KernelMonitor::ImageWatchReserve; ++i)
            {
                KernelMonitor::ImageVerificationWork work;
                work.Identity = identity;
                work.LastUsedMs = GetTickCount64();
                monitor.ImageWork.emplace(L"watched-" + std::to_wstring(i), std::move(work));
            }
            if (monitor.ImageWork.size() != KernelMonitor::ImageWorkCapacity ||
                monitor.ImageWorkAdmissionLimit(0, &admissionWatched) != KernelMonitor::ImageWorkCapacity ||
                KmonImageTestAccess::Find(monitor, selfPath, selfBase + 4096, identity) != nullptr ||
                monitor.ImageAdmissionDeferred != 2 || monitor.ImageWatchAdmissionDeferred != 1 ||
                monitor.ImageWork.size() != KernelMonitor::ImageWorkCapacity) { break; }
            // Reclaiming completed work still permits new background admission;
            // removing the watch restores the ordinary capacity immediately.
            monitor.ImageWork.at(L"background-0").Sweep.Coverage.TraversalComplete = true;
            if (KmonImageTestAccess::Find(monitor, selfPath, selfBase, backgroundIdentity) == nullptr ||
                monitor.ImageWork.count(L"background-0") != 0 ||
                monitor.ImageWork.at(L"background-1").Sweep.NextRange != 1 ||
                monitor.ImageWork.size() != KernelMonitor::ImageWorkCapacity) { break; }
            monitor.ImageWork.clear();
            monitor.WatchPids.clear();
            if (monitor.ImageWorkAdmissionLimit(0, &admissionWatched) != KernelMonitor::ImageWorkCapacity) { break; }
            phase = "image_fairness";
            // A DLL-rich process must not consume every watched image turn.
            for (uint32_t index = 0; index < 20; ++index)
            {
                KernelMonitor::ImageVerificationWork work;
                work.Loaded = true;
                work.Identity.ProcessId = index == 19 ? 200 : 100;
                work.Identity.CreateTime = 1;
                work.Base = 0x10000 + index * 4096;
                monitor.ImageWork.emplace(std::to_wstring(index), std::move(work));
            }
            monitor.WatchPids.insert(100);
            monitor.WatchPids.insert(200);
            bool fair = true;
            for (uint32_t turn = 0; turn < 8; ++turn)
            {
                auto selected = monitor.SelectImageSweepWork(1000);
                fair = fair && selected != nullptr && selected->Identity.ProcessId == (turn % 2 == 0 ? 100u : 200u);
                if (selected) { selected->LastSweepMs = turn + 1; }
            }
            monitor.ImageWork.clear();
            monitor.WatchPids.clear();
            monitor.ImageSweepProcessCursors[0] = {};
            monitor.ImageSweepProcessCursors[1] = {};
            monitor.ImageSweepTurns = 0;
            monitor.ImageSweepGroupTurns = {};
            monitor.ImageSweepClassTurns = {};
            if (!fair) { break; }
            KernelMonitor::ImageVerificationWork initial, repeat;
            initial.Loaded = repeat.Loaded = true;
            initial.Identity.ProcessId = repeat.Identity.ProcessId = 100;
            initial.Identity.CreateTime = repeat.Identity.CreateTime = 1;
            initial.Base = 0x10000;
            initial.LastSweepMs = 900;
            repeat.Base = 0x20000;
            repeat.Sweep.LastCompleteMs = 1;
            monitor.ImageWork.emplace(L"initial", std::move(initial));
            monitor.ImageWork.emplace(L"repeat", std::move(repeat));
            monitor.WatchPids.insert(100);
            for (size_t turn = 0; turn < 8; ++turn)
            {
                auto selected = monitor.SelectImageSweepWork(1000);
                fair = fair && selected == &monitor.ImageWork.at(turn % 4 == 3 ? L"repeat" : L"initial");
            }
            monitor.ImageWork.clear();
            monitor.WatchPids.clear();
            monitor.ImageSweepProcessCursors[0] = {};
            monitor.ImageSweepProcessCursors[1] = {};
            monitor.ImageSweepTurns = 0;
            monitor.ImageSweepGroupTurns = {};
            monitor.ImageSweepClassTurns = {};
            if (!fair) { break; }
            // Many repeat-only processes must not dilute first traversal
            // service. Each repeat process still gets a turn, including an
            // evicted/recreated entry whose sweep itself has never completed.
            for (uint32_t index = 0; index < 14; ++index)
            {
                KernelMonitor::ImageVerificationWork work;
                work.Loaded = true;
                work.Identity.ProcessId = 100 + index;
                work.Identity.CreateTime = 1;
                work.Base = 0x10000;
                if (index != 0) { work.PriorTraversalMs = 1; }
                monitor.ImageWork.emplace(std::to_wstring(index), std::move(work));
                monitor.WatchPids.insert(100 + index);
            }
            std::set<uint32_t> repeatedPids;
            size_t firstService = 0;
            for (size_t turn = 0; turn < 104; ++turn)
            {
                auto selected = monitor.SelectImageSweepWork(1000);
                if (selected == nullptr) { fair = false; break; }
                if (turn % 4 == 3)
                {
                    fair &= selected->PriorTraversalMs != 0;
                    repeatedPids.insert(selected->Identity.ProcessId);
                }
                else { fair &= selected->Identity.ProcessId == 100; ++firstService; }
                // Completion/eviction of an individual image cannot reset the
                // group-level reservation for periodic rescans.
                selected->SweepSchedulingTurns = 0;
                selected->LastSweepMs = turn + 1;
            }
            fair &= firstService == 78 && repeatedPids.size() == 13;
            for (auto& item : monitor.ImageWork) { item.second.NextSweepDueMs = 2000; }
            const auto served = monitor.ImageSweepGroupTurns;
            fair &= monitor.SelectImageSweepWork(1000) == nullptr && monitor.ImageSweepGroupTurns == served;
            monitor.ImageWork.at(L"1").NextSweepDueMs = 0;
            fair &= monitor.SelectImageSweepWork(1000) == &monitor.ImageWork.at(L"1");
            monitor.ImageWork.clear(); monitor.WatchPids.clear();
            monitor.ImageSweepProcessCursors = {}; monitor.ImageSweepTurns = 0;
            monitor.ImageSweepGroupTurns = {}; monitor.ImageSweepClassTurns = {};
            if (!fair) { break; }
            // Lend unused watched initial slots to background first work,
            // while the planned watched counter still reaches its rescan slot.
            for (uint32_t index = 0; index < 3; ++index)
            {
                KernelMonitor::ImageVerificationWork work;
                work.Loaded = true; work.Identity.ProcessId = 100 + index;
                work.Identity.CreateTime = 1; work.Base = 0x10000;
                if (index == 0) { work.PriorTraversalMs = 1; }
                monitor.ImageWork.emplace(std::to_wstring(index), std::move(work));
            }
            monitor.WatchPids.insert(100);
            for (size_t turn = 0; turn < 64; ++turn)
            {
                auto selected = monitor.SelectImageSweepWork(1000);
                if (selected == nullptr) { fair = false; break; }
                selected->LastSweepMs = turn + 1;
            }
            fair &= monitor.ImageSweepClassTurns[0][1] == 12 && monitor.ImageSweepClassTurns[1][0] == 52 &&
                monitor.ImageBorrowedBackgroundTurns == 36;
            // With only background work, it receives the whole schedule and
            // keeps one in four turns for rescans, not just the native share.
            monitor.WatchPids.clear(); monitor.ImageSweepProcessCursors = {}; monitor.ImageSweepTurns = 0;
            monitor.ImageSweepGroupTurns = {}; monitor.ImageSweepClassTurns = {};
            monitor.ImageBorrowedBackgroundTurns = 0;
            for (size_t turn = 0; turn < 32; ++turn)
            {
                auto selected = monitor.SelectImageSweepWork(1000);
                if (selected == nullptr) { fair = false; break; }
                selected->LastSweepMs = turn + 1;
            }
            fair &= monitor.ImageSweepClassTurns[1][0] == 24 && monitor.ImageSweepClassTurns[1][1] == 8 &&
                monitor.ImageBorrowedBackgroundTurns == 0;
            monitor.ImageWork.clear(); monitor.ImageSweepProcessCursors = {}; monitor.ImageSweepTurns = 0;
            monitor.ImageSweepGroupTurns = {}; monitor.ImageSweepClassTurns = {};
            if (!fair) { break; }
            std::vector<KernelModuleInfo> owner{{selfBase, 1, selfPath, L"self"}};
            for (uint32_t i = 0; i < 5; ++i)
            {
                KernelMonitor::ImageVerificationWork work;
                work.Loaded = true; work.Identity.ProcessId = 100 + i; work.Identity.CreateTime = 1;
                work.Base = 0x10000 + i * 4096;
                work.Sweep.Ranges.resize(i == 2 || i == 3 ? 4096 : 4);
                if (i == 4) { work.PriorTraversalMs = 1; }
                monitor.ImageWork.emplace(std::to_wstring(i), std::move(work));
            }
            monitor.WatchPids.insert(100);
            size_t watchedTurns = 0, bulkTurns = 0, ordinaryTurns = 0, finishTurns = 0;
            monitor.ImageCompletionPriorityTurns = 0;
            monitor.ImageBulkProgressTurns = 0;
            std::set<uint32_t> bulkServed, ordinaryServed;
            for (size_t turn = 1; turn <= 64; ++turn)
            {
                auto selected = monitor.SelectImageSweepWork(1000);
                if (selected == nullptr) { fair = false; break; }
                const size_t backgroundPhase = ((turn - 1) / 4) % 4;
                if (turn % 4 == 0 && backgroundPhase == 1)
                {
                    fair &= selected->Identity.ProcessId == 102 || selected->Identity.ProcessId == 103;
                    ++bulkTurns;
                    bulkServed.insert(selected->Identity.ProcessId);
                    selected->Sweep.NextRange += 16;
                }
                else if (turn % 4 == 0 && backgroundPhase == 2)
                {
                    fair &= selected->Identity.ProcessId == 101;
                    ++finishTurns;
                }
                else if (turn % 4 != 0) { fair &= selected->Identity.ProcessId == 100; ++watchedTurns; }
                else
                {
                    fair &= selected->Identity.ProcessId != 100;
                    if (backgroundPhase == 3) { fair &= selected->Identity.ProcessId == 104; }
                    else { ordinaryServed.insert(selected->Identity.ProcessId); }
                    ++ordinaryTurns;
                }
                selected->LastSweepMs = turn;
            }
            fair &= watchedTurns == 48 && bulkTurns == 4 && ordinaryTurns == 8 && finishTurns == 4 &&
                monitor.ImageCompletionPriorityTurns == 4 && bulkServed.size() == 2 && ordinaryServed.size() == 3;
            fair &= monitor.ImageBulkProgressTurns == 4;
            fair &= monitor.ImageSweepClassTurns[1][0] == 12 && monitor.ImageSweepClassTurns[1][1] == 4;
            // No short tail: the completion slot goes back to large work.
            monitor.ImageWork.at(L"1").NextSweepDueMs = 2000;
            monitor.ImageSweepTurns = 3;
            monitor.ImageSweepGroupTurns[1] = 0;
            monitor.ImageSweepClassTurns[1][0] = 2;
            const auto fallback = monitor.SelectImageSweepWork(1000);
            fair &= fallback != nullptr && (fallback->Identity.ProcessId == 102 || fallback->Identity.ProcessId == 103) &&
                monitor.ImageCompletionPriorityTurns == 4;
            // A recent incidental read must not put a barely scanned large
            // image behind one that already advanced much farther.
            auto& ahead = monitor.ImageWork.at(L"2");
            auto& behind = monitor.ImageWork.at(L"3");
            ahead.Sweep.NextRange = 2048; ahead.LastSweepMs = 1;
            behind.Sweep.NextRange = 128; behind.LastSweepMs = 999;
            const auto selectBulk = [&]()
            {
                monitor.ImageSweepTurns = 3;
                monitor.ImageSweepGroupTurns[1] = 0;
                monitor.ImageSweepClassTurns[1][0] = 1;
                return monitor.SelectImageSweepWork(1000);
            };
            fair &= selectBulk() == &behind;
            behind.Sweep.Coverage.Attempted = true;
            behind.Sweep.Coverage.InventoryAvailable = false;
            behind.Sweep.NextRange = 0;
            fair &= selectBulk() == &ahead;
            // Failed identities keep ordinary service, including when all
            // large work is unavailable. They cannot monopolize the bulk lane.
            ahead.Sweep.Coverage.Attempted = true;
            ahead.Sweep.Coverage.InventoryAvailable = false;
            monitor.ImageWork.at(L"0").NextSweepDueMs = 2000;
            monitor.ImageWork.at(L"4").NextSweepDueMs = 2000;
            std::set<uint32_t> unavailableServed;
            for (size_t turn = 0; turn < 4; ++turn)
            {
                auto retry = selectBulk();
                fair &= retry != nullptr;
                if (retry) { unavailableServed.insert(retry->Identity.ProcessId); }
            }
            fair &= unavailableServed.size() == 2;
            monitor.ImageWork.clear(); monitor.WatchPids.clear();
            monitor.ImageSweepProcessCursors[0] = {}; monitor.ImageSweepProcessCursors[1] = {}; monitor.ImageSweepTurns = 0;
            monitor.ImageSweepGroupTurns = {}; monitor.ImageSweepClassTurns = {};
            if (!fair) { break; }
            phase = "capture_identity";
            const uint64_t code = reinterpret_cast<uint64_t>(&KmonPipelineSelfTest);
            // Allocation membership can extend beyond the reported module size;
            // it establishes neither matching code bytes nor a trusted image.
            if (!KmonLoadedImageAllocation(GetCurrentProcess(), code, owner) ||
                KmonLoadedImageAllocation(GetCurrentProcess(), reinterpret_cast<uint64_t>(allocation), owner) ||
                KmonLoadedImageAllocation(GetCurrentProcess(), code, {})) { break; }
            owner[0].ImagePath = L"C:\\nonexistent-kmon-image-reference.dll";
            if (KmonLoadedImageAllocation(GetCurrentProcess(), code, owner)) { break; }
            wchar_t otherPath[32768]{};
            GetModuleFileNameW(GetModuleHandleW(L"ntdll.dll"), otherPath, 32768);
            owner[0].ImagePath = otherPath;
            if (KmonLoadedImageAllocation(GetCurrentProcess(), code, owner)) { break; }
            if (monitor.CaptureRegion(L"selftest_stale_ti", 0x10000, 4096,
                    identity.ProcessId, true, nullptr, nullptr, nullptr, 4096, nullptr, 0,
                    identity.CreateTime + 1) || monitor.PriorityCaptures.Size() != 0)
            {
                break;
            }
            TiEventRecord source;
            source.TargetProcessId = identity.ProcessId;
            source.TargetProcessCreateTime = identity.CreateTime;
            source.Timestamp = ObservationFileTime();
            if (!TiCaptureMatchesIdentity(source, identity))
            {
                break;
            }
            ++source.TargetProcessCreateTime;
            if (TiCaptureMatchesIdentity(source, identity))
            {
                break;
            }
            source.TargetProcessCreateTime = 0;
            if (TiCaptureMatchesIdentity(source, identity))
            {
                break;
            }
            source.TargetProcessCreateTime = identity.CreateTime;
            source.Timestamp = identity.CreateTime - 1;
            if (TiCaptureMatchesIdentity(source, identity))
            {
                break;
            }
            phase = "page_capture";
            if (!monitor.QueueCapture(L"selftest_rx", reinterpret_cast<uint64_t>(allocation), 4096,
                identity, ObservationFileTime(), nullptr, 42))
            {
                break;
            }
            const uint64_t deadline = GetTickCount64() + 3000;
            while (monitor.CapturedPages.Size() == 0 && GetTickCount64() < deadline)
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
            if (monitor.CapturedPages.Size() != 1)
            {
                break;
            }
            phase = "evidence_capture";
            // The source disappears while persistence is deliberately paused.
            // The writer must consume preserved bytes rather than reread it.
            EvidenceBundle ownedEvidence;
            ownedEvidence.Acquisition = L"local_user_reader";
            ownedEvidence.CaptureStartedMs = GetTickCount64();
            KmonHuntReference ownedReference;
            ownedReference.Context.Identity = identity;
            TiEventRecord timedRecord;
            timedRecord.EtwHeader.emplace();
            timedRecord.EtwHeader->Provider.Data1 = 1;
            timedRecord.EtwHeader->SubscriptionGeneration = 1;
            timedRecord.Timestamp = ObservationFileTime();
            timedRecord.ProcessId = identity.ProcessId;
            timedRecord.ThreadId = GetCurrentThreadId();
            TiRingDeliveryEpoch testRing;
            uint64_t nextSequence = 1;
            testRing.Assign(timedRecord, nextSequence, true);
            const auto deliverySource = EtwReferenceClock(timedRecord);
            const auto firstQueue = ReadKmonClock();
            ownedReference.ReferenceTimestamp = timedRecord.Timestamp;
            ownedReference.Context.Source = L"owned_pointer_fixture";
            ownedReference.Context.DependencyGroup = L"owned_fixture_memory";
            ownedReference.Context.Ownership = CodeOwnership::UnownedExecutable;
            ownedReference.Address = ownedReference.Root = reinterpret_cast<uint64_t>(allocation);
            const uint64_t pointer = ownedReference.Address;
            ownedReference.Slot = reinterpret_cast<uint64_t>(&pointer);
            ownedReference.Role = L"manifest_vtable";
            ownedReference.SlotStable = true;
            std::vector<uint8_t> ownedHead(32), ownedSlot(8);
            SIZE_T headRead = 0, slotRead = 0;
            if (!ReadProcessMemory(GetCurrentProcess(), allocation, ownedHead.data(), ownedHead.size(), &headRead) || headRead != ownedHead.size() ||
                !ReadProcessMemory(GetCurrentProcess(), &pointer, ownedSlot.data(), ownedSlot.size(), &slotRead) || slotRead != ownedSlot.size()) { break; }
            ownedEvidence.Spans = {{ownedReference.Address, 32, L"target_head", L"valid", ownedHead},
                {ownedReference.Slot, 8, L"pointer_slot", L"valid", ownedSlot}};
            std::vector<uint8_t> ownedPage(expected.size());
            SIZE_T pageRead = 0;
            if (!ReadProcessMemory(GetCurrentProcess(), allocation, ownedPage.data(), ownedPage.size(), &pageRead) ||
                pageRead != ownedPage.size() || ownedPage != expected) { break; }
            ownedEvidence.Spans.push_back({ownedReference.Address, 4096, L"target_page", L"valid", ownedPage});
            ownedEvidence.ReferenceConsistent = true;
            const auto firstVerifier = ReadKmonClock();
            MEMORY_BASIC_INFORMATION catalogRegion{};
            const auto queryBegin = GetTickCount64();
            if (VirtualQueryEx(GetCurrentProcess(), allocation, &catalogRegion, sizeof(catalogRegion)) != sizeof(catalogRegion)) { break; }
            const auto allocationSample = CaptureCatalogAllocation(GetCurrentProcess(), ownedReference.Address, catalogRegion, queryBegin, GetTickCount64());
            ownedEvidence.CaptureEndedMs = GetTickCount64();
            ownedReference.Context.MonotonicMs = firstVerifier.TickMs;
            ownedReference.Context.Timestamp = firstVerifier.FileTime;
            ExecutableRegionObservation pageObservation;
            pageObservation.Context = ownedReference.Context;
            pageObservation.Context.AllocationBase = CatalogReadAllocationBase(ownedReference.Context, ownedReference.Address);
            pageObservation.Executable = true;
            pageObservation.Range = {ownedReference.Address, 4096};
            pageObservation.ContentSha256 = ContentHash::Bytes(ownedPage);
            pageObservation.ContentBytes = ownedPage.size();
            ownedReference.Context.MappingGeneration = monitor.ObserveExecutableRegion(pageObservation, &ownedReference.Context.Mapping);
            if (!ownedReference.Context.MappingGeneration) { break; }
            ownedReference.PageSha256 = pageObservation.ContentSha256;
            ownedReference.PageComparable = KmonComparablePage(ownedPage);
            const auto firstCaptureId = NewEvidenceScope();
            const auto sample = FinishCatalogPageRead(monitor.RegionCatalog, pageObservation, ownedReference.Context.MappingGeneration,
                firstCaptureId, ownedReference.Address, allocationSample);
            const auto& queryBase = monitor.RegionCatalog.Snapshot().at(ownedReference.Context.MappingGeneration).Mapping.AllocationBase;
            if (sample.Page.Context.AllocationBase || !queryBase.Known || queryBase.Value != pointer ||
                queryBase.QueryBeginMs != allocationSample.BeginMs || queryBase.TickMs != allocationSample.EndMs) { break; }
            const auto earlierOwnedReference = ownedReference;
            IssuedEvidenceArrival firstArrival;
            if (ObserveEvidenceArrival(monitor.HuntIndex, ownedReference, ownedEvidence.Receipt, firstArrival) == 0) { break; }
            monitor.BindEvidenceOrigin(ownedEvidence, firstCaptureId, 0, 0);
            if (!ownedEvidence.Origin.Valid()) { break; }
            auto changedConnection = ownedEvidence;
            monitor.BindEvidenceOrigin(changedConnection, NewEvidenceScope(), 7, 8);
            if (!changedConnection.Origin.Empty()) { break; }
            const auto firstClocks = IssueEventClocks(ownedEvidence.Receipt, deliverySource, timedRecord.Timestamp, firstQueue, firstVerifier);
            const auto firstMapping = IssueEvidenceMapping(sample, ownedEvidence);
            if (firstMapping.Facts.empty()) { break; }
            const uint64_t evidenceId = monitor.QueueEvidenceBundle(std::move(ownedEvidence), {}, firstArrival, firstClocks, firstMapping);
            if (evidenceId == 0) { break; }
            EvidenceBundle laterEvidence;
            laterEvidence.Acquisition = L"local_user_reader";
            const auto laterQueue = ReadKmonClock();
            laterEvidence.CaptureStartedMs = GetTickCount64();
            if (!ReadProcessMemory(GetCurrentProcess(), allocation, ownedHead.data(), ownedHead.size(), &headRead) || headRead != ownedHead.size() ||
                !ReadProcessMemory(GetCurrentProcess(), &pointer, ownedSlot.data(), ownedSlot.size(), &slotRead) || slotRead != ownedSlot.size()) { break; }
            laterEvidence.Spans = {{ownedReference.Address, 32, L"target_head", L"valid", ownedHead},
                {ownedReference.Slot, 8, L"pointer_slot", L"valid", ownedSlot}};
            laterEvidence.CaptureEndedMs = GetTickCount64();
            laterEvidence.ReferenceConsistent = true;
            const auto laterVerifier = ReadKmonClock();
            ownedReference.PageComparable = false;
            ownedReference.PageSha256.clear();
            ownedReference.Context.Mapping = {};
            ownedReference.Context.MonotonicMs = laterVerifier.TickMs;
            ownedReference.Context.Timestamp = laterVerifier.FileTime;
            IssuedEvidenceArrival laterArrival;
            if (ObserveEvidenceArrival(monitor.HuntIndex, ownedReference, laterEvidence.Receipt, laterArrival) == 0) { break; }
            monitor.BindEvidenceOrigin(laterEvidence, NewEvidenceScope(), 0, 0);
            if (!laterEvidence.Origin.Valid() || laterEvidence.Origin.CaptureId == firstCaptureId) { break; }
            auto laterClocks = IssueEventClocks(laterEvidence.Receipt, deliverySource, timedRecord.Timestamp, laterQueue, laterVerifier);
            const auto laterEvidenceId = monitor.QueueEvidenceBundle(std::move(laterEvidence), {}, std::move(laterArrival), std::move(laterClocks));
            if (laterEvidenceId == 0) { break; }
            phase = "reference_order";
            // Observe two actual owned slots in capture order, then deliver
            // their observations in reverse. Await the clock condition itself;
            // elapsed sleeping is not evidence that the ticks are distinct.
            const auto clockDeadline = GetTickCount64() + 250;
            while (GetTickCount64() <= earlierOwnedReference.Context.MonotonicMs && GetTickCount64() < clockDeadline)
            { std::this_thread::sleep_for(std::chrono::milliseconds(1)); }
            const uint64_t otherPointer = ownedReference.Address;
            if (!ReadProcessMemory(GetCurrentProcess(), &otherPointer, ownedSlot.data(), ownedSlot.size(), &slotRead) ||
                slotRead != ownedSlot.size()) { break; }
            auto laterOwnedReference = ownedReference;
            laterOwnedReference.Slot = reinterpret_cast<uint64_t>(&otherPointer);
            laterOwnedReference.Context.MonotonicMs = GetTickCount64();
            laterOwnedReference.Context.Timestamp = ObservationFileTime();
            if (laterOwnedReference.Context.MonotonicMs <= earlierOwnedReference.Context.MonotonicMs) { break; }
            KmonHuntIndex reverseArrival;
            if (reverseArrival.Observe(laterOwnedReference, GetTickCount64()) == 0 ||
                reverseArrival.Observe(earlierOwnedReference, GetTickCount64()) == 0 ||
                reverseArrival.Cases(GetTickCount64()).size() != 2) { break; }
            phase = "capture_write";
            VirtualFree(allocation, 0, MEM_RELEASE);
            allocation = nullptr;
            monitor.CaptureStopping.store(true);
            monitor.CaptureWorker.join();
            monitor.CaptureWriter = std::thread(&KernelMonitor::CaptureWriterLoop, &monitor);
            monitor.RequestWriterStop();
            monitor.CaptureWriter.join();
            const auto captures = monitor.SessionCapturePaths();
            ok = captures.size() == 1 && ContentHash::File(captures[0]) == ContentHash::Bytes(expected) &&
                monitor.CaptureFailed.load() == 0 && monitor.CaptureFirstMaxMs.load() < 3000;
            // From here on the checks accumulate in ok. Keep the first failed
            // phase even if further checks run before the fixture is released.
            if (ok) { phase = "receipt_replay"; }
            EvidenceBundle recovered;
            std::wstring recoveryError;
            const auto evidencePath = std::wstring(unique) + L"\\cases\\case-" +
                std::to_wstring(monitor.EvidenceCollectionEpoch.load()) + L"-" + std::to_wstring(evidenceId) + L".kncase";
            const auto laterPath = std::wstring(unique) + L"\\cases\\case-" +
                std::to_wstring(monitor.EvidenceCollectionEpoch.load()) + L"-" + std::to_wstring(laterEvidenceId) + L".kncase";
            const auto temporal = LoadTemporalFactStore({evidencePath, laterPath});
            const auto related = QueryTemporalFacts(temporal, {});
            const auto timed = LoadTemporalFactStoreWithReceipts({evidencePath, laterPath}, nullptr, 5000,
                {std::wstring(unique) + L"\\case-publication-times", std::wstring(unique) + L"\\case-arrival-times",
                 std::wstring(unique) + L"\\case-event-times", true, std::wstring(unique) + L"\\case-mapping-generations", true});
            const auto timedPage = QueryTemporalFacts(timed, {});
            const auto timedJson = TemporalFactsJson(timed, {}, timedPage);
            ok = ok && related.Status == L"ok" && related.TotalPairs == 1 && related.Supported == 1 &&
                monitor.EvidenceMappingReceiptBytes.load() > 0 &&
                monitor.EvidenceAllocationReceiptBytes.load() > 0 &&
                timedJson.find(L"\"allocation_receipt_status\":\"bound\"") != std::wstring::npos &&
                timedJson.find(L"\"allocation_receipt_status\":\"receipt_unavailable\"") != std::wstring::npos &&
                timedJson.find(L"\"allocation_base\":\"" + std::to_wstring(pointer) + L"\"") != std::wstring::npos &&
                timedJson.find(L"\"mapping_receipt_status\":\"bound\"") != std::wstring::npos &&
                timedJson.find(L"\"mapping_receipt_status\":\"receipt_unavailable\"") != std::wstring::npos &&
                timedPage.Decisions.find(L"\"mapping_comparison\":\"unestablished\"") != std::wstring::npos &&
                timedPage.Status == L"ok" && monitor.EvidencePublicationReceiptBytes.load() > 0 &&
                monitor.EvidenceArrivalReceiptBytes.load() > 0 &&
                monitor.EvidenceEventTimeReceiptBytes.load() > 0 &&
                timedPage.Decisions.find(L"\"identity\":\"same_ring_record\"") != std::wstring::npos &&
                (timedPage.Decisions.find(L"\"verifier_sample_order\":\"left_before_right\"") != std::wstring::npos ||
                 timedPage.Decisions.find(L"\"verifier_sample_order\":\"right_before_left\"") != std::wstring::npos) &&
                (timedPage.Decisions.find(L"\"index_order\":\"left_before_right\"") != std::wstring::npos ||
                 timedPage.Decisions.find(L"\"index_order\":\"right_before_left\"") != std::wstring::npos) &&
                (timedPage.Decisions.find(L"\"publication_order\":\"left_before_right\"") != std::wstring::npos ||
                 timedPage.Decisions.find(L"\"publication_order\":\"right_before_left\"") != std::wstring::npos) &&
                monitor.EvidenceWritten.load() == 2 && monitor.EvidenceFailed.load() == 0 &&
                monitor.EvidenceLedgerFailed.load() == 0 && LoadEvidenceBundle(evidencePath, &recovered, &recoveryError) &&
                recovered.Origin.Valid() && recovered.Origin.CollectorScope == monitor.EvidenceCollectorScope &&
                ReplayEvidence(recovered).ReferenceReached && ReplayEvidence(recovered).Gaps.empty();
            if (!ok)
            {
                std::fprintf(stderr, "[kmon.pipeline] retained clock query=%ls candidates=%zu saved=%llu clock_bytes=%llu\n",
                    timedPage.Status.c_str(), related.Supported, static_cast<unsigned long long>(monitor.EvidenceWritten.load()),
                    static_cast<unsigned long long>(monitor.EvidenceEventTimeReceiptBytes.load()));
            }
            if (ok)
            {
                phase = "receipt_limits";
                const auto pressureOwner = std::make_unique<KernelMonitor>();
                auto& pressure = *pressureOwner;
                for (size_t i = 0; i < 65; ++i) { pressure.QueueEvidenceBundle(recovered); }
                ok = pressure.EvidenceQueued.load() == 64 && pressure.EvidenceDropped.load() == 1 &&
                    pressure.CapturedEvidenceBundles.Size() == 64;
                const auto exhaustedOwner = std::make_unique<KernelMonitor>();
                auto& exhausted = *exhaustedOwner;
                exhausted.Options.LogDirectory = std::wstring(unique) + L"\\budget";
                exhausted.EvidenceBytes.store(128ull * 1024 * 1024);
                exhausted.QueueEvidenceBundle(recovered);
                exhausted.RequestWriterStop();
                exhausted.CaptureWriterLoop();
                ok = ok && exhausted.EvidenceWritten.load() == 0 && exhausted.EvidenceFailed.load() == 1 &&
                    exhausted.CapturedEvidenceBundles.Size() == 0;
                const auto noReceipt = std::make_unique<KernelMonitor>();
                noReceipt->Options.LogDirectory = std::wstring(unique) + L"\\receipt-budget";
                noReceipt->EvidencePublicationReceiptBytes.store(EvidenceReceiptBudget);
                noReceipt->EvidenceArrivalReceiptBytes.store(EvidenceReceiptBudget);
                noReceipt->EvidenceEventTimeReceiptBytes.store(EvidenceReceiptBudget);
                const auto id = noReceipt->QueueEvidenceBundle(recovered);
                const auto retryId = noReceipt->QueueEvidenceBundle(recovered, {}, firstArrival, firstClocks, firstMapping);
                noReceipt->RequestWriterStop();
                noReceipt->CaptureWriterLoop();
                const auto cases = std::filesystem::path(noReceipt->Options.LogDirectory) / L"cases";
                const auto collection = std::to_wstring(noReceipt->EvidenceCollectionEpoch.load());
                const auto original = cases / (L"case-" + collection + L"-" + std::to_wstring(id) + L".kncase");
                const auto retry = cases / (L"case-" + collection + L"-" + std::to_wstring(retryId) + L".kncase");
                std::wstring ledger;
                EvidenceSessionSummary summary;
                std::shared_ptr<KmonEvent> receiptEvent;
                bool reported = false, retryReported = false;
                while (noReceipt->PipelineEvents.Pop(&receiptEvent))
                {
                    const auto& event = *receiptEvent;
                    if (event.Kind == L"coverage.evidence_bundle")
                    {
                        const bool committed = event.Evidence.at(L"persistence") == L"committed" &&
                            event.Evidence.at(L"mapping_receipt") == L"no_matching_catalog_sample" &&
                            event.Evidence.at(L"allocation_receipt") == L"mapping_receipt_unavailable" &&
                            event.Evidence.at(L"publication_receipt") == L"receipt_budget_exhausted";
                        if (event.Evidence.at(L"evidence_id") == std::to_wstring(id))
                            { reported = committed && event.Evidence.at(L"arrival_receipt") == L"no_matching_admission_sample" &&
                                event.Evidence.at(L"event_clock_receipt") == L"no_matching_event_clocks" &&
                                event.Evidence.at(L"etw_delivery_receipt") == L"event_clock_unavailable"; }
                        if (event.Evidence.at(L"evidence_id") == std::to_wstring(retryId))
                            { retryReported = committed && event.Evidence.at(L"arrival_receipt") == L"receipt_budget_exhausted" &&
                                event.Evidence.at(L"event_clock_receipt") == L"receipt_budget_exhausted" &&
                                event.Evidence.at(L"etw_delivery_receipt") == L"event_clock_unavailable"; }
                    }
                }
                ok = ok && reported && retryReported && noReceipt->EvidenceWritten.load() == 2 && noReceipt->EvidenceFailed.load() == 0 &&
                    ReadAnalystSnapshot((cases / (L"session-" + collection + L".knledger")).wstring(), &ledger, nullptr) &&
                    ParseEvidenceSession(ledger, &summary) && summary.Written == 2 && summary.Failed == 0 &&
                    summary.Bytes == std::filesystem::file_size(original) + std::filesystem::file_size(retry) &&
                    noReceipt->EvidenceBytes.load() == summary.Bytes && noReceipt->EvidenceArrivalReceiptBytes.load() == EvidenceReceiptBudget &&
                    noReceipt->EvidenceEventTimeReceiptBytes.load() == EvidenceReceiptBudget;
                if (!ok) { std::fprintf(stderr, "[kmon.pipeline] receipt budget replay=%u issued=%u\n", reported, retryReported); }
            }
            if (ok) { phase = "capture_retry"; }
            monitor.CaptureStopping.store(false);
            monitor.CandidateCaptures.at(42).LastAttemptMs = 0;
            ok = ok && !monitor.QueueCapture(L"selftest_rx", 0x10000, 4096,
                identity, ObservationFileTime(), nullptr, 42);
            auto stale = identity;
            ++stale.CreateTime;
            monitor.CaptureWorker = std::thread(&KernelMonitor::CaptureLoop, &monitor);
            monitor.QueueCapture(L"selftest_stale", 0x10000, 4096, stale, ObservationFileTime(), nullptr, 43);
            monitor.CaptureStopping.store(true);
            monitor.CaptureWorker.join();
            ok = ok && monitor.CaptureFailed.load() == 1;
            monitor.CaptureStopping.store(false);
            ok = ok && !monitor.QueueCapture(L"selftest_stale", 0x10000, 4096,
                stale, ObservationFileTime(), nullptr, 43);
            monitor.CandidateCaptures.at(43).LastAttemptMs = 0;
            ok = ok && monitor.QueueCapture(L"selftest_stale", 0x10000, 4096,
                stale, ObservationFileTime(), nullptr, 43);
            KernelMonitor::CaptureRequest retry;
            ok = ok && monitor.PriorityCaptures.Pop(&retry) && retry.MappingGeneration == 43;
            monitor.CapturedKeys.erase(retry.Key);
            if (ok) { phase = "capture_roots"; }
            // The same virtual address in two roots must remain distinct.
            for (const uint64_t root : {0x1000ull, 0x2000ull})
            {
                ok = monitor.QueueCapture(L"selftest_root", 0x10000, 4096,
                    identity, ObservationFileTime(), nullptr, 0, root) && ok;
            }
            KernelMonitor::CaptureRequest rootFirst;
            KernelMonitor::CaptureRequest rootSecond;
            ok = monitor.PriorityCaptures.Pop(&rootFirst) && ok;
            ok = monitor.PriorityCaptures.Pop(&rootSecond) && ok;
            ok = ok && rootFirst.RootCr3 == 0x1000 && rootSecond.RootCr3 == 0x2000 &&
                rootFirst.Key != rootSecond.Key && rootFirst.Identity.SameInstance(identity) &&
                rootSecond.Identity.SameInstance(identity);
            monitor.CapturedKeys.erase(rootFirst.Key);
            monitor.CapturedKeys.erase(rootSecond.Key);
            monitor.CaptureStopping.store(true);
            const std::wstring blockedPath = std::wstring(unique) + L"\\blocked";
            HANDLE blocker = CreateFileW(blockedPath.c_str(), GENERIC_WRITE, 0, nullptr,
                CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (blocker == INVALID_HANDLE_VALUE)
            {
                ok = false;
                break;
            }
            CloseHandle(blocker);
            const uint64_t savedBudget = monitor.CapturedBytes;
            monitor.Options.LogDirectory = blockedPath;
            ObservationContext captureContext;
            captureContext.Identity = identity;
            const uint64_t queued = monitor.QueueCapturedBytes(L"selftest_persist_failure", 0x10000, captureContext, expected);
            monitor.CaptureWriterLoop();
            monitor.Options.LogDirectory = unique;
            DeleteFileW(blockedPath.c_str());
            ok = ok && queued != 0 && monitor.CapturedBytes == savedBudget && monitor.CaptureFailed.load() == 2;
            if (ok) { phase = "capture_traversal"; }
            // A failed middle page must not hide the readable tail, including
            // when stop is requested after admission. Guard protection must
            // survive; no kernel fallback is allowed for a known guard page.
            {
                const auto unavailableOwner = std::make_unique<KernelMonitor>();
                auto& unavailable = *unavailableOwner;
                const auto kernel = ObserveProcessIdentity(0);
                ok = unavailable.QueueCapture(L"selftest_kernel_unavailable", 0xFFFF900000001000ull,
                    9 * 4096, kernel, ObservationFileTime(), nullptr) && ok;
                ok = unavailable.QueueCapture(L"selftest_kernel_fairness", 0xFFFF900000020000ull,
                    4096, kernel, ObservationFileTime(), nullptr) && ok;
                unavailable.CaptureStopping.store(true);
                unavailable.CaptureLoop();
                ok = ok && unavailable.CaptureTraversed.load() == 2 && unavailable.CaptureKernelContinuations.load() == 6 &&
                    unavailable.CaptureReadFailedBytes.load() == 10 * 4096 &&
                    unavailable.CaptureReadBytes.load() == 0 && unavailable.CapturedPages.Size() == 0 &&
                    unavailable.PriorityCaptures.Loss() == 0 && unavailable.ContinuedCaptures.Loss() == 0;
                std::vector<std::wstring> order;
                for (const auto& queuedDiagnostic : unavailable.PipelineEvents.Drain(32))
                {
                    const auto& event = *queuedDiagnostic;
                    if (event.Kind == L"coverage.capture" && event.Observation.Coverage.FailedBytes == 4096)
                    { order.push_back(event.Evidence.at(L"capture_id")); }
                }
                const auto other = std::find_if(order.begin(), order.end(), [&](const auto& id) { return id != order.front(); });
                ok = ok && order.size() == 10 && other != order.end() &&
                    other - order.begin() == 4 && order.front() == order.back();
            }
            for (const DWORD protection : {PAGE_NOACCESS, PAGE_READWRITE | PAGE_GUARD})
            {
                auto memory = static_cast<uint8_t*>(VirtualAlloc(nullptr, 3 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
                if (memory == nullptr) { ok = false; break; }
                std::memset(memory, 0x53, 4096);
                std::memset(memory + 8192, 0x74, 4096);
                DWORD old = 0;
                const bool protectedPage = VirtualProtect(memory + 4096, 4096, protection, &old) != FALSE;
                const auto holesOwner = std::make_unique<KernelMonitor>();
                auto& holes = *holesOwner;
                const uint64_t start = reinterpret_cast<uint64_t>(memory) + 17;
                ok = protectedPage && holes.QueueCapture(L"selftest_hole", start, 12288 - 17,
                    identity, ObservationFileTime(), nullptr) && ok;
                holes.CaptureStopping.store(true);
                holes.CaptureLoop();
                const auto pages = holes.CapturedPages.Drain(8);
                MEMORY_BASIC_INFORMATION middle{};
                ok = ok && VirtualQuery(memory + 4096, &middle, sizeof(middle)) == sizeof(middle) &&
                    middle.Protect == protection && pages.size() == 2 &&
                    pages[0].Offset == 0 && pages[0].Bytes == std::vector<uint8_t>(4096 - 17, 0x53) &&
                    pages[1].Offset == 8192 - 17 && pages[1].Bytes == std::vector<uint8_t>(4096, 0x74) &&
                    holes.CaptureFailed.load() == 1 && holes.CaptureTraversed.load() == 1 &&
                    holes.CaptureReadBytes.load() == 8192 - 17 && holes.CaptureReadFailedBytes.load() == 0 &&
                    holes.CaptureUnreadableBytes.load() == 4096;
                bool honestResult = false;
                for (const auto& queuedDiagnostic : holes.PipelineEvents.Drain(16))
                {
                    const auto& event = *queuedDiagnostic;
                    const auto& coverage = event.Observation.Coverage;
                    honestResult = honestResult || (event.Kind == L"coverage.capture_result" &&
                        coverage.TraversalComplete && !coverage.Complete() && coverage.FailedBytes == 0 &&
                        coverage.ComparedBytes == 8192 - 17 && coverage.SkippedBytes == 4096);
                }
                ok = ok && honestResult;
                MEMORY_BASIC_INFORMATION head{};
                if (VirtualQuery(memory, &head, sizeof(head)) == sizeof(head))
                {
                    ProcessLayoutCandidate candidate;
                    candidate.Identity = identity;
                    candidate.Region = {reinterpret_cast<uint64_t>(head.BaseAddress), head.RegionSize,
                        reinterpret_cast<uint64_t>(head.AllocationBase), head.State, head.Protect, head.AllocationProtect, head.Type};
                    candidate.ObservedAt = ObservationFileTime();
                    candidate.ObservedMs = GetTickCount64();
                    candidate.Role = L"selftest_shutdown";
                    holes.LayoutCandidates.Push(candidate);
                    ++candidate.Identity.CreateTime;
                    holes.LayoutCandidates.Push(candidate);
                    holes.Options.LogDirectory = unique;
                    holes.Stop(nullptr);
                    ok = ok && holes.LayoutCandidates.Size() == 0 && holes.LayoutChecked.load() == 1 &&
                        holes.LayoutRejected.load() == 1 && holes.ShutdownLayoutProcessed == 2;
                }
                else { ok = false; }
                VirtualFree(memory, 0, MEM_RELEASE);
            }
            if (ok) { phase = "layout_shutdown"; }
            // Backpressure must preserve unread source events, including when
            // shutdown starts with a full analysis queue. Real source eviction
            // must still be reported instead of disguised as successful drain.
            {
                const auto boundedOwner = std::make_unique<KernelMonitor>();
                auto& bounded = *boundedOwner;
                for (size_t i = 0; i < 368; ++i) { bounded.QueueDiagnostic(KmonEvent{}); }
                ProcessLayoutNotice notice;
                notice.Identity = identity;
                notice.Status = L"complete";
                notice.Cycle = 1;
                notice.ChangedRanges = notice.CandidateRanges = 17;
                notice.Changes.resize(17);
                for (auto& change : notice.Changes) { change.Flags = process_layout::BecameExecutable; }
                bool atomic = !bounded.QueueLayoutNotice(notice) && bounded.PipelineEvents.Size() == 368 &&
                    bounded.PipelineEvents.Loss() == 0;
                bounded.PipelineEvents.Drain(512);
                atomic = bounded.QueueLayoutNotice(notice) && bounded.PipelineEvents.Size() == 17 && atomic;
                const auto records = bounded.PipelineEvents.Drain(512);
                atomic = records.size() == 17 && records.front()->Kind == L"coverage.layout" && atomic;
                for (size_t i = 1; i < records.size(); ++i) { atomic = records[i]->Kind == L"finding.layout_change" && atomic; }
                if (!atomic) { std::fprintf(stderr, "FAIL atomic layout diagnostic admission\n"); }
                ok = atomic && ok;
                // With no admitted candidates, stop must retry the source
                // notice after its first iteration frees the diagnostic queue.
                for (size_t i = 0; i < 368; ++i) { bounded.QueueDiagnostic(KmonEvent{}); }
                bounded.Options.LogDirectory = unique;
                bounded.LayoutMonitor.Reset();
                ProcessLayoutScope scope;
                scope.All = false;
                scope.Pids.insert(GetCurrentProcessId());
                std::atomic<bool> stop{false};
                const auto noticeDeadline = GetTickCount64() + 5000;
                while (bounded.LayoutMonitor.Stats().NoticesPending == 0 && GetTickCount64() < noticeDeadline)
                {
                    bounded.LayoutMonitor.Tick(scope, stop,
                        [&](const ProcessLayoutNotice& item) { return bounded.QueueLayoutNotice(item); },
                        [](ProcessLayoutCandidate) { return true; });
                }
                const bool retained = bounded.LayoutMonitor.Stats().NoticesPending == 1;
                bounded.Stop(nullptr);
                const bool drained = retained && bounded.LayoutMonitor.Stats().NoticesPending == 0 &&
                    bounded.PipelineEvents.Loss() == 0 && bounded.PipelineEvents.Size() == 0;
                if (!drained) { std::fprintf(stderr, "FAIL retained layout notice shutdown\n"); }
                ok = drained && ok;
            }
            if (ok) { phase = "source_shutdown"; }
            {
                // Stop freezes the old suffix. Clear and refill after the
                // snapshot must not substitute rows or inflate its loss.
                TimelineStore fencedTimeline(1024);
                const auto fencedOwner = std::make_unique<KernelMonitor>();
                auto& run = *fencedOwner;
                run.Options.LogDirectory = unique;
                const auto add = [&](uint32_t pid)
                {
                    TimelineEvent row;
                    row.Source = L"kernel-live";
                    row.Action = L"selftest-unclassified";
                    row.Entity = L"fixture-" + std::to_wstring(pid);
                    row.ProcessId = pid;
                    return fencedTimeline.IngestEvents({row}).Added == 1;
                };
                bool frozen = add(101);
                run.CollectLivePage(&fencedTimeline);
                frozen = frozen && add(102) && add(103);
                const auto fence = fencedTimeline.LiveTail();
                // Model the terminal status at an exhausted drain budget
                // independently of how long this machine takes to run.
                run.DrainPipelineEvents(true, UINT64_MAX, true, nullptr, nullptr, &fence);
                const auto frozenReports = run.Recent(0, false);
                const auto frozenSummary = std::find_if(frozenReports.begin(), frozenReports.end(),
                    [](const KmonEvent& row) { return row.Kind == L"coverage.pipeline"; });
                frozen = frozen && frozenSummary != frozenReports.end() &&
                    frozenSummary->Evidence.at(L"live_source_assigned") == L"3" &&
                    frozenSummary->Evidence.at(L"live_source_read") == L"1" &&
                    frozenSummary->Evidence.at(L"live_source_missing") == L"0" &&
                    frozenSummary->Evidence.at(L"live_source_deferred") == L"2" &&
                    frozenSummary->Evidence.at(L"live_source_groups_json").find(
                        L"\"label_other\":{\"assigned\":3,\"read\":1,\"missing\":0,\"deferred\":2,\"queued\":1,\"ingested\":0,")
                        != std::wstring::npos;
                auto invalidAdmission = fence;
                invalidAdmission.Admission.Pending = 1;
                frozen = frozen && frozenSummary->Evidence.at(L"live_source_admission_json").find(
                    L"\"baseline\":\"none\",\"begin\":null,\"end\":null") != std::wstring::npos &&
                    LiveAdmissionJson(run.LiveArm, invalidAdmission).find(L"\"balanced\":false") != std::wstring::npos;
                ++run.LiveFlow.Queued[TimelineStore::LabelOther];
                frozen = frozen && run.LiveSourceJson(fence) == L"{\"scope\":\"timeline_ids\",\"balanced\":false,\"groups\":null}";
                --run.LiveFlow.Queued[TimelineStore::LabelOther];
                fencedTimeline.Clear();
                frozen = frozen && add(201) && add(202) && add(203) && add(204);
                run.CollectLivePage(&fencedTimeline, &fence);
                run.CollectLivePage(&fencedTimeline, &fence);
                TimelineEvent kept;
                frozen = frozen && run.LiveCursor.At(fence) && run.LiveSourceMissing == 2 &&
                    run.LiveSourceRead == 1 && run.CollectionLost.load() == 2 &&
                    run.CollectedLive.Pop(&kept) && kept.ProcessId == 101 && run.CollectedLive.Size() == 0;
                if (!frozen) { std::fprintf(stderr, "FAIL live source reset past stop fence\n"); }
                ok = frozen && ok;
            }
            struct LivePressureCase { size_t Capacity; bool ClearWhenFull; };
            for (const auto liveCase : {LivePressureCase{4096, false}, LivePressureCase{1024, false}, LivePressureCase{4096, true}})
            {
                const size_t sourceCapacity = liveCase.Capacity;
                TimelineStore upstream(sourceCapacity);
                std::vector<TimelineEvent> rawEvents(3000);
                for (size_t index = 0; index < rawEvents.size(); ++index)
                {
                    auto& raw = rawEvents[index];
                    raw.Source = L"kernel-live";
                    raw.Action = L"selftest-unclassified";
                    raw.Entity = L"backpressure-" + std::to_wstring(index);
                    raw.TimestampFileTime = ObservationFileTime() + index;
                }
                const auto added = upstream.IngestEvents(rawEvents);
                const auto pressureOwner = std::make_unique<KernelMonitor>();
                auto& pressure = *pressureOwner;
                pressure.Options.LogDirectory = unique;
                pressure.Timeline = &upstream;
                bool preserved = added.Added == 3000;
                if (sourceCapacity == 4096)
                {
                    for (size_t page = 0; page < 4; ++page) { pressure.CollectLivePage(&upstream); }
                    preserved = preserved && pressure.CollectedLive.Available() == 0 &&
                        pressure.LiveCursor.EventId == 2048;
                    pressure.CollectLivePage(&upstream);
                    preserved = preserved && pressure.LiveCursor.EventId == 2048 &&
                        pressure.CollectedLive.Loss() == 0 && pressure.CollectionLost.load() == 0;
                    if (liveCase.ClearWhenFull)
                    {
                        upstream.Clear();
                        const auto refill = upstream.IngestEvents(rawEvents);
                        pressure.CollectLivePage(&upstream);
                        preserved = preserved && refill.Added == 3000 && pressure.LiveCursor.Generation == 0 &&
                            pressure.LiveCursor.EventId == 2048 && pressure.LiveSourceMissing == 0;
                    }
                }
                else
                {
                    // The first retained event lies one past the shutdown
                    // fence: the single evicted event must count as lost.
                    pressure.LiveCursor.EventId = 1975;
                    pressure.LiveCursor.Counts[TimelineStore::LabelOther] = 1975;
                    TimelineStore::LivePosition fence{0, 0, 1976};
                    fence.Counts[TimelineStore::LabelOther] = 1976;
                    pressure.CollectLivePage(&upstream, &fence);
                    preserved = preserved && pressure.LiveCursor.EventId == 1976 &&
                        pressure.CollectionLost.load() == 1 && pressure.CollectedLive.Size() == 0;
                    pressure.LiveCursor = {};
                    pressure.LiveSourceMissing = 0;
                    pressure.CollectionLost.store(0);
                }
                pressure.Stop(nullptr);
                // The full queue keeps 2048 copied rows through clear. Only
                // the 952 still upstream were lost. All 3000 new rows fit.
                const uint64_t retained = liveCase.ClearWhenFull ? 5048 : sourceCapacity == 4096 ? 3000 : 1024;
                const uint64_t missing = liveCase.ClearWhenFull ? 952 : 3000 - retained;
                preserved = preserved && pressure.LiveCursor.EventId == 3000 &&
                    pressure.LiveSourceRead == retained && pressure.LiveSourceMissing == missing &&
                    pressure.LiveIngested.load() == retained && pressure.ShutdownEventsProcessed == retained &&
                    pressure.CollectedLive.Size() == 0 && pressure.CollectedLive.Loss() == 0 &&
                    pressure.CollectionLost.load() == missing + (liveCase.ClearWhenFull ? 1 : 0) &&
                    pressure.ShutdownEventsUnanalyzed == 0 &&
                    pressure.LiveFlow.Read[TimelineStore::LabelOther] == retained &&
                    pressure.LiveFlow.Queued[TimelineStore::LabelOther] == retained &&
                    pressure.LiveFlow.DrainIngested[TimelineStore::LabelOther] == retained &&
                    pressure.LiveSourceJson(upstream.LiveTail()).find(L"\"balanced\":true") != std::wstring::npos;
                if (!preserved) { std::fprintf(stderr, "FAIL live source backpressure/shutdown capacity=%zu reset=%d\n", sourceCapacity, liveCase.ClearWhenFull); }
                ok = preserved && ok;
                for (const auto& path : pressure.SessionLogPaths()) { DeleteFileW(path.c_str()); }
            }
            {
                auto lossMonitor = std::make_unique<KernelMonitor>();
                TiSubscriber lossSource;
                lossSource.TraceLifecycle.Generation = lossSource.SessionLoss.Generation = 4;
                const auto agree = [&](bool sampled, uint64_t total, uint64_t delta) {
                    lossMonitor->CollectTiPage(&lossSource);
                    const auto stats = lossMonitor->SnapshotStats();
                    return stats.TiSessionLossSampled == sampled && stats.TiSessionLost == total && stats.CollectionLost == delta;
                };
                bool matched = agree(false, 0, 0);
                lossSource.SessionLoss.Sample = lossSource.SessionLoss.Attempt = TiLossRequest::Query;
                lossSource.SessionLoss.Events = 6;
                matched &= agree(true, 6, 0);
                lossSource.SessionLoss.Events = 8;
                matched &= agree(true, 8, 2);
                lossSource.SessionLoss.Win32Status = ERROR_MORE_DATA;
                matched &= agree(true, 8, 2);
                lossSource.SessionLoss = {};
                lossSource.TraceLifecycle.Generation = lossSource.SessionLoss.Generation = 5;
                matched &= agree(false, 0, 2);
                lossSource.SessionLoss.Sample = lossSource.SessionLoss.Attempt = TiLossRequest::Query;
                lossSource.SessionLoss.Events = 1;
                matched &= agree(true, 1, 2);
                lossSource.TraceLifecycle.Generation = lossSource.SessionLoss.Generation = 6;
                lossSource.SessionLoss.Events = 0;
                lossSource.TraceLifecycle.ThreadRunning = true;
                lossSource.ExcludedCallbacks = {6, 7, 0, 2, 0};
                matched &= agree(true, 0, 2) && lossMonitor->TiHealthState == L"loss_observed";
                std::shared_ptr<KmonEvent> stateRecord;
                bool noticeReported = false;
                while (lossMonitor->PipelineEvents.Pop(&stateRecord))
                {
                    const auto& stateEvent = *stateRecord;
                    const auto evidence = stateEvent.Evidence.find(L"ti_excluded_callbacks_json");
                    if (stateEvent.Summary == L"TI delivery state=loss_observed" && evidence != stateEvent.Evidence.end())
                    { noticeReported |= evidence->second == BuildTiExcludedCallbacksJson(lossSource.ExcludedCallbacks); }
                }
                matched &= noticeReported;
                if (!matched) { std::fprintf(stderr, "FAIL TI session loss baselines across failed reads and generations\n"); }
                ok &= matched;
            }
            do
            {
                TiSubscriber gapSource;
                gapSource.Options.RingCapacity = 2;
                gapSource.TraceLifecycle.Generation = 7;
                gapSource.LogHandle = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    nullptr, OPEN_EXISTING, 0, nullptr);
                if (gapSource.LogHandle == INVALID_HANDLE_VALUE) { ok = false; break; }
                const auto collector = std::make_unique<KernelMonitor>();
                collector->TiTraceGeneration = 7;
                for (unsigned i = 0; i < 6; ++i)
                {
                    TiEventRecord row;
                    auto& h = row.EtwHeader.emplace();
                    h.SubscriptionGeneration = 7;
                    h.LoggerId = 3;
                    h.Flags = EVENT_HEADER_FLAG_PROCESSOR_INDEX;
                    h.Processor = static_cast<uint16_t>(i % 2);
                    gapSource.RecordKeep(std::move(row));
                }
                TiSequenceSnapshot fence;
                fence.Generation = 7;
                fence.LatestAssignedSequence = 2;
                bool matched = collector->CollectTiPage(&gapSource, &fence).empty() && collector->TiCursorSequence == 2 &&
                    collector->CollectionLost.load() == 2 && collector->CollectTiPage(&gapSource, &fence).empty();
                matched &= collector->CollectTiPage(&gapSource).size() == 2 && collector->TiCursorSequence == 6 &&
                    collector->CollectionLost.load() == 4 && collector->CollectTiPage(&gapSource).empty();
                TiReaderGap expectedGap;
                expectedGap.ByProcessor[{7, 3, 0, true}].Overflow = 1;
                expectedGap.ByProcessor[{7, 3, 1, true}].Overflow = 1;
                unsigned reports = 0;
                std::shared_ptr<KmonEvent> collectedEvent;
                while (collector->PipelineEvents.Pop(&collectedEvent))
                {
                    const auto& event = *collectedEvent;
                    const auto field = event.Evidence.find(L"ti_ring_reader_gap_json");
                    if (field == event.Evidence.end()) { continue; }
                    expectedGap.FirstSequence = 1 + 2 * reports++;
                    expectedGap.LastSequence = expectedGap.FirstSequence + 1;
                    matched &= event.Kind == L"sensor.ti" && field->second == BuildTiReaderGapJson(expectedGap);
                }
                matched &= reports == 2;
                if (!matched) { std::fprintf(stderr, "FAIL TI reader gaps across shutdown fence\n"); }
                ok &= matched;
            } while (false);
            for (const size_t sourceCapacity : {4096u, 1024u})
            {
                // Seed a stopped subscriber's actual ring without starting ETW
                // or writing source logs. Sequence 1 is the consumer baseline.
                TiSubscriber upstream;
                upstream.TraceLifecycle.Generation = 7;
                upstream.NextRingSequence = 3002;
                for (uint64_t sequence = sourceCapacity == 4096 ? 1 : 1978; sequence <= 3001; ++sequence)
                {
                    TiEventRecord raw;
                    raw.Sequence = sequence;
                    raw.Timestamp = ObservationFileTime();
                    raw.TaskName = L"selftest-unclassified";
                    upstream.Ring.push_back(std::move(raw));
                }
                const auto pressureOwner = std::make_unique<KernelMonitor>();
                auto& pressure = *pressureOwner;
                pressure.Options.LogDirectory = unique;
                pressure.Ti = &upstream;
                pressure.TiTraceGeneration = 7;
                pressure.TiCursorSequence = 1;
                auto fence = upstream.RecentAfterSequenceWithStatus(pressure.TiCursorSequence, 1);
                bool preserved = true;
                if (sourceCapacity == 4096)
                {
                    // A restarted source and records past the frozen tail must
                    // neither satisfy the old fence nor advance its cursor.
                    upstream.TraceLifecycle.Generation = 8;
                    preserved &= pressure.CollectTiPage(&upstream, &fence).empty() &&
                        pressure.TiCursorSequence == 1 && pressure.TiTraceGeneration == 7;
                    upstream.TraceLifecycle.Generation = 7;
                    fence.LatestAssignedSequence = 17;
                    const auto fenced = pressure.CollectTiPage(&upstream, &fence);
                    preserved &= fenced.size() == 16 && pressure.TiCursorSequence == 17;
                    for (size_t index = 0; index < fenced.size(); ++index)
                    { preserved &= fenced[index].Sequence == index + 2; }
                    pressure.TiCursorSequence = 1;
                    for (size_t page = 0; page < 4; ++page)
                    {
                        const auto events = pressure.CollectTiPage(&upstream);
                        preserved &= events.size() == 512;
                        for (size_t index = 0; index < events.size(); ++index)
                        {
                            preserved &= events[index].Sequence == page * 512 + index + 2;
                            preserved &= pressure.CollectedTi.Push(events[index]);
                        }
                    }
                    preserved &= pressure.CollectedTi.Available() == 0 && pressure.TiCursorSequence == 2049 &&
                        pressure.CollectTiPage(&upstream).empty() && pressure.TiCursorSequence == 2049;
                    TiEventRecord consumed;
                    preserved &= pressure.CollectedTi.Pop(&consumed) && consumed.Sequence == 2;
                    const auto one = pressure.CollectTiPage(&upstream);
                    preserved &= one.size() == 1 && pressure.TiCursorSequence == 2050;
                    if (one.size() == 1) { preserved &= one.front().Sequence == 2050 && pressure.CollectedTi.Push(one.front()); }
                }
                else
                {
                    // Eviction beyond a shutdown boundary counts only the
                    // missing records through that boundary, never later ones.
                    pressure.TiCursorSequence = 1975;
                    fence.LatestAssignedSequence = 1976;
                    preserved &= pressure.CollectTiPage(&upstream, &fence).empty() &&
                        pressure.TiCursorSequence == 1976 && pressure.CollectionLost.load() == 1;
                    pressure.TiCursorSequence = 1;
                    pressure.CollectionLost.store(0);
                }
                pressure.Stop(nullptr);
                const uint64_t retained = sourceCapacity == 4096 ? 2999 : 1024;
                preserved &= pressure.TiCursorSequence == 3001 && pressure.TiIngested.load() == retained &&
                    pressure.ShutdownEventsProcessed == retained && pressure.CollectedTi.Size() == 0 &&
                    pressure.CollectedTi.Loss() == 0 && pressure.CollectionLost.load() == (sourceCapacity == 4096 ? 0 : 1976) &&
                    pressure.ShutdownEventsUnanalyzed == 0;
                if (!preserved) { std::fprintf(stderr, "FAIL TI source backpressure/shutdown capacity=%zu\n", sourceCapacity); }
                ok = preserved && ok;
                for (const auto& path : pressure.SessionLogPaths()) { DeleteFileW(path.c_str()); }
            }
            if (ok) { phase = "final_drain"; }
            // More than one normal analysis batch must survive final shutdown.
            monitor.WatchPids.insert(GetCurrentProcessId());
            for (uint64_t i = 0; i < 513; ++i)
            {
                TimelineEvent raw;
                raw.Source = L"kernel-live";
                raw.Action = L"process-create";
                raw.Entity = L"kn-shutdown-fixture.exe";
                raw.ProcessId = GetCurrentProcessId();
                raw.TimestampFileTime = ObservationFileTime();
                raw.EventId = i + 1;
                ok = monitor.CollectedLive.Push(std::move(raw)) && ok;
            }
            const auto recordsBeforeDrain = monitor.CatalogRecords.load();
            for (uint64_t i = 0; i < 600; ++i)
            {
                ExecutableRegionObservation region;
                region.Context.Identity = identity;
                region.Context.Source = L"shutdown_selftest";
                region.Context.MonotonicMs = GetTickCount64();
                region.Range = {0x100000 + i * 4096, 4096};
                region.Executable = true;
                ok = monitor.CapturedRegions.Push(std::move(region)) && ok;
            }
            monitor.NextPipelineStatusMs = UINT64_MAX;
            monitor.Stop(nullptr);
            ok = ok && recordsBeforeDrain == 1 && monitor.CapturedRegions.Size() == 0 &&
                monitor.CatalogRecords.load() == recordsBeforeDrain + 600 &&
                monitor.LiveIngested.load() == 513 && monitor.ShutdownEventsProcessed == 513 &&
                monitor.ShutdownEventsUnanalyzed == 0;
            bool finalStats = false;
            size_t classifiedShutdown = 0;
            for (const auto& event : monitor.Recent(0, false))
            {
                if (event.Kind == L"process.create" && event.Image == L"kn-shutdown-fixture.exe") { ++classifiedShutdown; }
                ok = ok && event.Kind != L"coverage.shutdown_event";
                const auto marker = event.Evidence.find(L"final_drain");
                finalStats = finalStats || (event.Kind == L"coverage.pipeline" &&
                    marker != event.Evidence.end() && marker->second == L"true");
            }
            if (!finalStats || classifiedShutdown != 513 || monitor.ShutdownEventsUnanalyzed != 0)
            {
                std::fprintf(stderr, "FAIL shutdown event analysis: classified=%zu unprocessed=%llu\n",
                    classifiedShutdown, static_cast<unsigned long long>(monitor.ShutdownEventsUnanalyzed));
            }
            ok = ok && finalStats && classifiedShutdown == 513;
            if (ok) { phase = "reference_fixture"; }
            const auto initialSetup = ObservationPublicationNowUs();
            wchar_t executable[32768] = {};
            const DWORD pathLength = GetModuleFileNameW(nullptr, executable, 32768);
            if (pathLength == 0 || pathLength >= 32768 || !CopyFileW(executable, referencePath.c_str(), TRUE))
            {
                ok = false;
                break;
            }
            // Establish that the new copy is readable and byte-identical before
            // starting the bounded asynchronous metadata check. This fixture
            // tests invalidation after an append, not first-open latency.
            const auto originalHash = ContentHash::File(executable);
            if (originalHash.empty() || ContentHash::File(referencePath) != originalHash)
            {
                ok = false;
                break;
            }
            if (ok) { phase = "reference_initial"; }
            monitor.StopRequested.store(false);
            monitor.ImageReferences->Reset();
            monitor.ImageContents->Reset();
            const auto findReference = [&](bool reload, uint64_t setup)
            {
                KmonImageTestAccess::ReferenceWait wait;
                const auto begin = ObservationPublicationNowUs();
                const auto report = [&](const char* outcome)
                {
                    ReportReferenceWait(reload ? "reload" : "initial", outcome, *monitor.ImageReferences, wait,
                        setup, begin, ObservationPublicationNowUs());
                };
                try
                {
                    auto result = KmonImageTestAccess::Find(monitor, referencePath, 0x140000000ull,
                        identity, nullptr, true, &wait);
                    report(result ? "loaded" : "unavailable");
                    // A failed open or metadata query also triggers a reload. It cannot
                    // demonstrate that the cached identity was compared and rejected.
                    const auto& a = wait.Admission;
                    if (reload ? (!a.Closed || a.Comparison != executable_image::DiskIdentityResult::Different)
                               : a.OpenBeginUs != 0) { ok = false; }
                    return result;
                }
                catch (...)
                {
                    report(wait.TimedOut ? "timeout" : "exception");
                    throw;
                }
            };
            auto work = findReference(false, initialSetup);
            if (work == nullptr || !work->Reference.HasFileIdentity || work->LastPreparationId == 0 ||
                work->PreparationSuccessEpisode != work->RetentionEpisode)
            {
                ok = false;
                break;
            }
            const auto fileBytes = [](const BY_HANDLE_FILE_INFORMATION& info)
            {
                return (static_cast<uint64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
            };
            const auto originalBytes = fileBytes(work->Reference.FileIdentity);
            const auto originalTicket = work->LastPreparationId;
            const auto originalEpisode = work->RetentionEpisode;
            if (ok) { phase = "reference_append"; }
            const auto appendSetup = ObservationPublicationNowUs();
            work->ManifestChecked = true;
            HANDLE append = CreateFileW(referencePath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ,
                nullptr, OPEN_EXISTING, 0, nullptr);
            DWORD written = 0;
            const uint8_t value = 0;
            const bool appended = append != INVALID_HANDLE_VALUE && WriteFile(append, &value, 1, &written, nullptr) && written == 1;
            if (append == INVALID_HANDLE_VALUE || !CloseHandle(append) || !appended)
            {
                ok = false;
                break;
            }
            if (ok) { phase = "reference_reload"; }
            work->LastReferenceCheckMs = 0;
            work = findReference(true, appendSetup);
            ok = ok && work != nullptr && !work->ManifestChecked && work->Reference.HasFileIdentity &&
                fileBytes(work->Reference.FileIdentity) == originalBytes + 1 &&
                work->LastPreparationId != 0 && work->LastPreparationId != originalTicket &&
                work->RetentionEpisode != originalEpisode && work->PreparationSuccessEpisode == work->RetentionEpisode;

            if (ok) { phase = "layout_image"; }
            // A queued image name must still describe the live allocation.
            monitor.StopRequested.store(false);
            ProcessLayoutCandidate candidate;
            candidate.Identity = identity;
            candidate.Role = L"layout_selftest";
            candidate.ObservedAt = ObservationFileTime();
            candidate.ObservedMs = GetTickCount64();
            MEMORY_BASIC_INFORMATION imageRegion{};
            wchar_t otherImage[1024]{};
            const DWORD otherLength = GetMappedFileNameW(GetCurrentProcess(), GetModuleHandleW(L"ntdll.dll"), otherImage, 1024);
            const bool imageReady = VirtualQuery(reinterpret_cast<void*>(&KmonPipelineSelfTest),
                &imageRegion, sizeof(imageRegion)) == sizeof(imageRegion) && otherLength != 0 && otherLength < 1024;
            if (imageReady)
            {
                candidate.Region = {reinterpret_cast<uint64_t>(imageRegion.BaseAddress), imageRegion.RegionSize,
                    reinterpret_cast<uint64_t>(imageRegion.AllocationBase), imageRegion.State, imageRegion.Protect,
                    imageRegion.AllocationProtect, imageRegion.Type};
                candidate.ImageName.assign(otherImage, otherLength);
                monitor.LayoutCandidates.Push(candidate);
                monitor.DrainLayoutCandidates();
            }
            const bool staleRejected = imageReady && monitor.LayoutRejected.load() == 1 && monitor.LayoutChecked.load() == 0;
            if (!staleRejected)
            {
                std::fprintf(stderr, "FAIL layout stale mapped-name revalidation\n");
            }
            ok = staleRejected && ok;

            const DWORD currentLength = imageReady ? GetMappedFileNameW(GetCurrentProcess(),
                imageRegion.BaseAddress, otherImage, 1024) : 0;
            if (currentLength != 0 && currentLength < 1024)
            {
                candidate.ImageName.assign(otherImage, currentLength);
                candidate.ObservedMs = GetTickCount64();
                monitor.LayoutCandidates.Push(candidate);
                monitor.DrainLayoutCandidates();
            }
            const bool imageChecked = currentLength != 0 && currentLength < 1024 &&
                monitor.LayoutChecked.load() == 1 && monitor.LayoutRejected.load() == 1;
            if (!imageChecked)
            {
                std::fprintf(stderr, "FAIL layout current mapped-name positive control\n");
            }
            ok = imageChecked && ok;

            if (ok) { phase = "layout_mapping"; }
            // A passive COW mapping exercises the actual catalog projection.
            HANDLE section = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_EXECUTE_READWRITE, 0, 4096, nullptr);
            const std::unique_ptr<void, decltype(&CloseHandle)> sectionOwner(section, &CloseHandle);
            void* view = section == nullptr ? nullptr : MapViewOfFile(section, FILE_MAP_COPY | FILE_MAP_EXECUTE, 0, 0, 4096);
            const std::unique_ptr<void, decltype(&UnmapViewOfFile)> viewOwner(view, &UnmapViewOfFile);
            MEMORY_BASIC_INFORMATION cowRegion{};
            const bool cowReady = view != nullptr && VirtualQuery(view, &cowRegion, sizeof(cowRegion)) == sizeof(cowRegion) &&
                cowRegion.Protect == PAGE_EXECUTE_WRITECOPY;
            if (cowReady)
            {
                candidate.Region = {reinterpret_cast<uint64_t>(cowRegion.BaseAddress), cowRegion.RegionSize,
                    reinterpret_cast<uint64_t>(cowRegion.AllocationBase), cowRegion.State, cowRegion.Protect,
                    cowRegion.AllocationProtect, cowRegion.Type};
                candidate.ImageName.clear();
                candidate.ObservedMs = GetTickCount64();
                monitor.LayoutCandidates.Push(candidate);
                monitor.DrainLayoutCandidates();
            }
            bool cowRecorded = false;
            for (const auto& record : monitor.RegionCatalog.Snapshot())
            {
                const auto& observed = record.second.Latest;
                cowRecorded = cowRecorded || (observed.Range.Address == reinterpret_cast<uint64_t>(view) &&
                    observed.Context.Source == L"layout_selftest" && observed.CopyOnWrite && observed.Writable);
            }
            if (!cowReady || !cowRecorded)
            {
                std::fprintf(stderr, "FAIL layout copy-on-write catalog metadata\n");
            }
            ok = cowReady && cowRecorded && ok;
            if (ok) { phase = "classification"; }
            // Classification is applied at the publication boundary, including
            // events with an older or overconfident producer-supplied category.
            KmonEvent normal;
            normal.Kind = L"finding.layout_change";
            normal.Evidence[L"event_category"] = L"finding";
            normal.Evidence[L"maliciousness"] = L"confirmed";
            monitor.RecordEvent(std::move(normal));
            KmonEvent lead;
            lead.Kind = L"driver.tampered";
            monitor.RecordEvent(std::move(lead));
            const auto published = monitor.Recent(2, true);
            const bool claims = published.size() == 2 &&
                published[0].Evidence.at(L"event_category") == L"lead" &&
                published[1].Evidence.at(L"event_category") == L"observation" &&
                published[0].Evidence.at(L"maliciousness") == L"not_established" &&
                published[1].Evidence.at(L"maliciousness") == L"not_established";
            if (!claims)
            {
                std::fprintf(stderr, "FAIL kmon event evidence classification\n");
            }
            ok = claims && ok;
            const std::wstring irpClaimFixture = L"{\"schema\":\"kn.irp_claim_report.v1\",\"owned_routing_fixture\":true}";
            KmonOptions unrelatedWatch;
            unrelatedWatch.WatchPids = {0xfffffffe};
            bool irpRouting = true;
            for (const auto* kind : {L"io.request_observation", L"io.claim_assessment"})
            {
                KmonEvent event;
                event.Kind = kind; event.ProcessId = 100;
                event.Evidence[L"capture_sha256"] = std::wstring(64, L'a');
                event.Evidence[L"irp_claims_json"] = irpClaimFixture;
                irpRouting = irpRouting && KmonWatchMatches(event, unrelatedWatch);
                monitor.RecordEvent(std::move(event));
            }
            const auto irpPublished = monitor.Recent(2, true);
            irpRouting = irpRouting && irpPublished.size() == 2 && irpPublished[0].Kind == L"io.claim_assessment" &&
                irpPublished[1].Kind == L"io.request_observation";
            for (const auto& event : irpPublished)
            {
                irpRouting = irpRouting && event.Evidence.at(L"event_category") == L"observation" &&
                    event.Evidence.at(L"display_suppressed") == L"true" && event.Evidence.at(L"maliciousness") == L"not_established" &&
                    event.Evidence.at(L"irp_claims_json") == irpClaimFixture && event.Evidence.at(L"capture_sha256") == std::wstring(64, L'a');
            }
            if (!irpRouting) { std::fprintf(stderr, "FAIL IRP observation/claim retention and classification\n"); }
            ok = irpRouting && ok;
            for (bool knownRange : {false, true})
            {
                KmonEvent load;
                load.Kind = L"driver.official_load";
                load.Driver = L"review-baseline.sys";
                if (knownRange)
                {
                    load.Evidence[L"image_base"] = L"0xfffff80000100000";
                    load.Evidence[L"image_size"] = L"0x4000";
                }
                const std::wstring stem = KmonDriverNameStem(load.Driver);
                monitor.DriverTamperBaselines[stem].HasImage = true;
                monitor.DriverTamperStrikes[stem].Image.Observe(L"old-image", 1, 10);
                monitor.DriverTamperLastCheckMs[stem] = 1;
                monitor.NoteDriverLoad(load);
                const bool reset = monitor.DriverTamperBaselines.count(stem) == 0 &&
                    monitor.DriverTamperStrikes.count(stem) == 0 && monitor.DriverTamperLastCheckMs.count(stem) == 0;
                if (!reset)
                {
                    std::fprintf(stderr, "[kmon.review] FAIL load with unavailable baseline resets prior instance\n");
                }
                ok = reset && ok;
            }
        } while (false);
    }
    catch (...)
    {
        fixtureException = true;
        ok = false;
    }
    if (!ok)
    {
        std::fprintf(stderr, "[kmon.pipeline] failed_phase=%s exception=%u\n", phase, fixtureException ? 1u : 0u);
    }
    monitor.Stop(nullptr);
    if (allocation != nullptr)
    {
        VirtualFree(allocation, 0, MEM_RELEASE);
    }
    // This invocation exclusively created unique. Release journals/store leases
    // before removing its full fixture tree; deleting only top-level logs left
    // nested evidence behind while the self-test still reported success.
    monitorOwner.reset();
    std::error_code cleanupError;
    const auto ownedRoot = std::filesystem::absolute(unique, cleanupError).lexically_normal();
    const bool ownedPath = !cleanupError && ownedRoot.is_absolute() && ownedRoot.has_filename() &&
        std::filesystem::equivalent(ownedRoot.parent_path(), std::filesystem::path(temporary), cleanupError) && !cleanupError;
    if (ownedPath) { std::filesystem::remove_all(ownedRoot, cleanupError); }
    std::error_code existsError;
    const bool cleaned = ownedPath && !cleanupError && !std::filesystem::exists(ownedRoot, existsError) && !existsError;
    std::fprintf(stderr, "[kmon.pipeline] owned_fixture_cleanup=%s\n", cleaned ? "passed" : "failed");
    ok = cleaned && ok;
    return ok;
}
