#pragma once
#include "SnapshotModel.h"
#include "TiSessionLoss.h"

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

enum class TimelineOrigin { Supplied, KernelRing, EtwHeader, EtwUnbound, Snapshot, SnapshotDiff, Controller };

struct TimelineEvent
{
    uint64_t EventId = 0;
    uint64_t TimestampFileTime = 0;
    std::wstring TimestampUtc;
    std::wstring Source;
    std::wstring Domain;
    std::wstring Action;
    uint32_t ProcessId = 0;
    uint32_t ThreadId = 0;
    uint32_t TargetProcessId = 0;
    std::wstring Entity;
    std::wstring Summary;
    std::wstring Risk;
    std::wstring Confidence;
    std::map<std::wstring, std::wstring> Evidence;
    // The store assigns acquisition information on ingestion, including resubmitted rows.
    TimelineOrigin Origin = TimelineOrigin::Supplied;
    SnapshotBootSource SnapshotBoot = SnapshotBootSource::Unspecified;
    uint64_t HeaderCreateTime = 0;
    uint32_t AcquiredTargetPid = 0;
};

struct TimelineQueryOptions
{
    std::wstring Source;
    std::wstring Domain;
    bool HasProcessId = false;
    uint32_t ProcessId = 0;
    size_t Limit = 50;
    bool NewestFirst = true;
};

struct TimelineIngestResult
{
    uint64_t SourceRecords = 0;
    uint64_t Added = 0;
    uint64_t Dropped = 0;
    std::vector<std::wstring> Warnings;
    size_t TiRingRecords = 0;
};

struct TimelineTiRingCoverage
{
    bool Sampled = false;
    uint64_t Cursor = 0;
    uint64_t Generation = 0;
    uint64_t GenerationFirstSequence = 0;
    uint64_t MissingSequences = 0;
    std::optional<TiReaderGap> LastReaderGap;
    uint64_t GenerationChanges = 0;
    uint64_t CursorResets = 0;
    bool ReadEarlierGeneration = false;
    TiSessionLoss SessionLoss;
    TiSessionLoss LastPositiveSessionLoss;
    TiExcludedCallbacks ExcludedCallbacks;
    TiExcludedCallbacks LastCallbackLoss;
};

struct TimelineStats
{
    uint64_t Stored = 0;
    uint64_t Capacity = 0;
    uint64_t NextEventId = 0;
    uint64_t Dropped = 0;
    std::map<std::wstring, uint64_t> BySource;
    std::map<std::wstring, uint64_t> ByDomain;
    TimelineTiRingCoverage TiRing;
};

struct TimelineGraphQueryOptions
{
    std::wstring Source;
    std::wstring Domain;
    std::wstring Image;
    bool HasProcessId = false;
    uint32_t ProcessId = 0;
    size_t Limit = 200;
    bool NewestFirst = true;
};

struct TimelineGraphNode
{
    std::wstring Id;
    std::wstring Kind;
    std::wstring Label;
    uint64_t EventCount = 0;
};

inline constexpr wchar_t TimelineImageBackingPolicy[] = L"kn.timeline_image_backing.v1";

struct TimelineReferenceRetention
{
    std::wstring Policy, PolicySha256;
    uint64_t VerifiedUtc = 0;
};

struct TimelineStreamReference
{
    std::wstring Comparison, Sha256;
    uint64_t Bytes = 0, ReadBeginUtc = 0, ReadEndUtc = 0, CompareBeginUtc = 0, CompareEndUtc = 0;
    std::optional<TimelineReferenceRetention> Retention;
    bool InvalidRetention = false;
};

struct TimelineImageBacking
{
    std::wstring OriginalSha256;
    std::wstring VolumeFileIdentity;
    uint64_t QueryBeginUtc = 0;
    uint64_t QueryEndUtc = 0;
    std::optional<TimelineStreamReference> Reference;
    uint64_t Sequence = 0;
    uint64_t TimestampFileTime = 0;
    uint64_t ImageBytes = 0;
    uint32_t ProcessId = 0;
    bool PartialMap = false;
    bool SystemMode = false;
};

struct TimelineGraphEdge
{
    std::wstring From;
    std::wstring To;
    std::wstring Kind;
    uint64_t EventCount = 0;
    uint64_t FirstEventId = 0;
    uint64_t LastEventId = 0;
    std::optional<TimelineImageBacking> ImageBacking;
};

struct TimelineGraphResult
{
    uint64_t TotalEvents = 0;
    uint64_t MatchedEvents = 0;
    bool Truncated = false;
    TimelineGraphQueryOptions Options;
    std::vector<TimelineGraphNode> Nodes;
    std::vector<TimelineGraphEdge> Edges;
};

struct TimelineReconcileOptions
{
    std::wstring Source;
    std::wstring Domain;
    bool HasProcessId = false;
    uint32_t ProcessId = 0;
    size_t Limit = 50;
    std::optional<uint64_t> LiveDropped;
    std::wstring LiveStatusError;

    const wchar_t* KernelRingLossStatus() const
    {
        if (LiveDropped.has_value()) { return L"sampled"; }
        return LiveStatusError.empty() ? L"not_sampled" : L"unavailable";
    }
};

struct TimelineReconcileFinding
{
    std::wstring Kind;
    std::wstring Domain;
    std::wstring Subject;
    std::wstring Risk;
    std::wstring Confidence;
    std::wstring Summary;
    uint64_t EventId = 0;
    uint32_t ProcessId = 0;
    std::map<std::wstring, std::wstring> Evidence;
};

struct TimelineReconcileResult
{
    std::wstring SnapshotLabel;
    std::wstring SnapshotBootSource;
    std::wstring BootComparison;
    uint64_t TimelineEvents = 0;
    uint64_t SnapshotEvents = 0, ObserverEvents = 0, UnboundEvents = 0, LocalTargetEvents = 0;
    uint64_t ComparedEvents = 0, GenerationMatches = 0, GenerationConflicts = 0, UnassessedGenerations = 0;
    uint64_t CandidateRecords = 0, UnassessedRecords = 0, TimelineDropped = 0;
    uint64_t SnapshotProcesses = 0;
    uint64_t SnapshotRecords = 0;
    uint64_t LiveDropped = 0;
    bool Truncated = false;
    TimelineReconcileOptions Options;
    std::vector<std::wstring> Warnings;
    std::vector<TimelineReconcileFinding> Findings;
    TimelineTiRingCoverage TiRing;
};

struct TimelineAnalysisFinding
{
    std::wstring Kind;
    std::wstring Risk;
    std::wstring Confidence;
    std::wstring Summary;
    uint64_t FirstEventId = 0;
    uint64_t LastEventId = 0;
    uint32_t ProcessId = 0;
    uint32_t ThreadId = 0;
    uint32_t TargetProcessId = 0;
    std::map<std::wstring, std::wstring> Evidence;
};

struct TimelineAnalysisResult
{
    uint64_t TotalEvents = 0;
    size_t Limit = 0;
    bool Truncated = false;
    std::vector<TimelineAnalysisFinding> Findings;
};

std::wstring TimelineToLower(const std::wstring& value);
const wchar_t* TimelineOriginName(TimelineOrigin origin);
std::wstring TimelineEventToJson(const TimelineEvent& event);
std::wstring TimelineGraphEdgeToJson(const TimelineGraphEdge& edge);
std::wstring BuildTimelineEventsJson(
    const std::vector<TimelineEvent>& events,
    const TimelineQueryOptions& options,
    uint64_t totalStored);
std::wstring BuildTimelineStatusJson(const TimelineStats& stats);
std::wstring BuildTimelineJsonl(const std::vector<TimelineEvent>& events);
std::wstring BuildTimelineGraphJson(const TimelineGraphResult& graph);
std::wstring BuildTimelineReconcileJson(const TimelineReconcileResult& result);
std::wstring BuildTimelineAnalysisJson(const TimelineAnalysisResult& result);
