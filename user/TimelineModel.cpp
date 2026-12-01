#include "TimelineModel.h"

#include "McpJson.h"

#include <cwctype>

namespace
{
    std::wstring TiRecentRingJson(const TimelineTiRingCoverage& ring)
    {
        std::wstring out = ring.Sampled ? L"{\"sampled\":true" : L"{\"sampled\":false";
        out += L",\"cursor\":" + std::to_wstring(ring.Cursor);
        out += L",\"generation\":" + std::to_wstring(ring.Generation);
        out += L",\"generationFirstSequence\":" + std::to_wstring(ring.GenerationFirstSequence);
        out += L",\"missingSequences\":" + std::to_wstring(ring.MissingSequences);
        out += L",\"lastReaderGap\":";
        out += ring.LastReaderGap ? BuildTiReaderGapJson(*ring.LastReaderGap) : L"null";
        out += L",\"generationChanges\":" + std::to_wstring(ring.GenerationChanges);
        out += L",\"cursorResets\":" + std::to_wstring(ring.CursorResets);
        out += ring.ReadEarlierGeneration ? L",\"readEarlierGeneration\":true" : L",\"readEarlierGeneration\":false";
        out += L",\"tiSessionLoss\":" + BuildTiSessionLossJson(ring.SessionLoss);
        out += L",\"lastPositiveTiSessionLoss\":";
        out += ring.LastPositiveSessionLoss.HasReportedLoss() ? BuildTiSessionLossJson(ring.LastPositiveSessionLoss) : L"null";
        out += L",\"tiExcludedCallbacks\":" + BuildTiExcludedCallbacksJson(ring.ExcludedCallbacks);
        out += L",\"lastTiCallbackLoss\":";
        out += ring.LastCallbackLoss.HasLossNotice() ? BuildTiExcludedCallbacksJson(ring.LastCallbackLoss) : L"null";
        out += L"}";
        return out;
    }

    void AppendJsonStringMap(std::wstring* out, const std::map<std::wstring, std::wstring>& values)
    {
        bool first = true;
        *out += L"{";
        for (const auto& item : values)
        {
            if (!first)
            {
                *out += L",";
            }
            first = false;
            *out += mcpjson::Quote(item.first);
            *out += L":";
            *out += mcpjson::Quote(item.second);
        }
        *out += L"}";
    }

    void AppendJsonCounterMap(std::wstring* out, const std::map<std::wstring, uint64_t>& values)
    {
        bool first = true;
        *out += L"{";
        for (const auto& item : values)
        {
            if (!first)
            {
                *out += L",";
            }
            first = false;
            *out += mcpjson::Quote(item.first);
            *out += L":";
            *out += std::to_wstring(item.second);
        }
        *out += L"}";
    }
}

std::wstring TimelineToLower(const std::wstring& value)
{
    std::wstring out = value;
    for (wchar_t& ch : out)
    {
        ch = static_cast<wchar_t>(std::towlower(ch));
    }
    return out;
}

const wchar_t* TimelineOriginName(TimelineOrigin origin)
{
    switch (origin)
    {
    case TimelineOrigin::KernelRing: return L"local_kernel_ring";
    case TimelineOrigin::EtwHeader: return L"local_etw_header";
    case TimelineOrigin::EtwUnbound: return L"unbound_etw";
    case TimelineOrigin::Snapshot: return L"snapshot";
    case TimelineOrigin::SnapshotDiff: return L"snapshot_diff";
    case TimelineOrigin::Controller: return L"controller";
    default: return L"supplied_record";
    }
}

std::wstring TimelineEventToJson(const TimelineEvent& event)
{
    std::wstring out = L"{\"eventId\":" + std::to_wstring(event.EventId);

    if (event.TimestampFileTime != 0)
    {
        out += L",\"timestampFileTime\":" + std::to_wstring(event.TimestampFileTime);
    }
    if (!event.TimestampUtc.empty())
    {
        out += L",\"timestampUtc\":" + mcpjson::Quote(event.TimestampUtc);
    }

    out += L",\"source\":" + mcpjson::Quote(event.Source);
    out += L",\"acquisition\":" + mcpjson::Quote(TimelineOriginName(event.Origin));
    if (event.Origin == TimelineOrigin::Snapshot)
    {
        out += L",\"snapshotBootSource\":" + mcpjson::Quote(SnapshotBootSourceName(event.SnapshotBoot));
    }
    out += L",\"domain\":" + mcpjson::Quote(event.Domain);
    out += L",\"action\":" + mcpjson::Quote(event.Action);

    if (event.ProcessId != 0)
    {
        out += L",\"pid\":" + std::to_wstring(event.ProcessId);
    }
    if (event.ThreadId != 0)
    {
        out += L",\"tid\":" + std::to_wstring(event.ThreadId);
    }
    if (event.TargetProcessId != 0)
    {
        out += L",\"targetPid\":" + std::to_wstring(event.TargetProcessId);
    }
    if (!event.Entity.empty())
    {
        out += L",\"entity\":" + mcpjson::Quote(event.Entity);
    }
    if (!event.Summary.empty())
    {
        out += L",\"summary\":" + mcpjson::Quote(event.Summary);
    }
    if (!event.Risk.empty())
    {
        out += L",\"risk\":" + mcpjson::Quote(event.Risk);
    }
    if (!event.Confidence.empty())
    {
        out += L",\"confidence\":" + mcpjson::Quote(event.Confidence);
    }

    out += L",\"evidence\":";
    AppendJsonStringMap(&out, event.Evidence);
    out += L"}";
    return out;
}

std::wstring BuildTimelineEventsJson(
    const std::vector<TimelineEvent>& events,
    const TimelineQueryOptions& options,
    uint64_t totalStored)
{
    std::wstring out = L"{\"schema\":\"kn-live-dbg.timeline.v1\"";
    out += L",\"count\":" + std::to_wstring(events.size());
    out += L",\"totalStored\":" + std::to_wstring(totalStored);
    out += L",\"limit\":" + std::to_wstring(options.Limit);
    if (!options.Source.empty())
    {
        out += L",\"source\":" + mcpjson::Quote(options.Source);
    }
    if (!options.Domain.empty())
    {
        out += L",\"domain\":" + mcpjson::Quote(options.Domain);
    }
    if (options.HasProcessId)
    {
        out += L",\"pid\":" + std::to_wstring(options.ProcessId);
    }
    out += L",\"newestFirst\":";
    out += options.NewestFirst ? L"true" : L"false";
    out += L",\"events\":[";
    for (size_t i = 0; i < events.size(); ++i)
    {
        if (i > 0)
        {
            out += L",";
        }
        out += TimelineEventToJson(events[i]);
    }
    out += L"]}";
    return out;
}

std::wstring BuildTimelineStatusJson(const TimelineStats& stats)
{
    std::wstring out = L"{\"schema\":\"kn-live-dbg.timeline-status.v1\"";
    out += L",\"stored\":" + std::to_wstring(stats.Stored);
    out += L",\"capacity\":" + std::to_wstring(stats.Capacity);
    out += L",\"nextEventId\":" + std::to_wstring(stats.NextEventId);
    out += L",\"dropped\":" + std::to_wstring(stats.Dropped);
    out += L",\"tiRecentRing\":" + TiRecentRingJson(stats.TiRing);
    out += L",\"bySource\":";
    AppendJsonCounterMap(&out, stats.BySource);
    out += L",\"byDomain\":";
    AppendJsonCounterMap(&out, stats.ByDomain);
    out += L"}";
    return out;
}

std::wstring BuildTimelineJsonl(const std::vector<TimelineEvent>& events)
{
    std::wstring out;
    for (const TimelineEvent& event : events)
    {
        out += TimelineEventToJson(event);
        out += L"\n";
    }
    return out;
}

std::wstring TimelineGraphEdgeToJson(const TimelineGraphEdge& edge)
{
    std::wstring out = L"{\"from\":" + mcpjson::Quote(edge.From);
    out += L",\"to\":" + mcpjson::Quote(edge.To);
    out += L",\"kind\":" + mcpjson::Quote(edge.Kind);
    out += L",\"eventCount\":" + std::to_wstring(edge.EventCount);
    if (edge.FirstEventId) { out += L",\"firstEventId\":" + std::to_wstring(edge.FirstEventId); }
    if (edge.LastEventId) { out += L",\"lastEventId\":" + std::to_wstring(edge.LastEventId); }
    if (edge.ImageBacking)
    {
        const auto& proof = *edge.ImageBacking;
        out += L",\"evidence\":{\"policy\":" + mcpjson::Quote(TimelineImageBackingPolicy) + L",\"scope\":\"image_load_callback\"";
        out += L",\"original_event_sha256\":" + mcpjson::Quote(proof.OriginalSha256);
        out += L",\"sequence\":" + mcpjson::Quote(std::to_wstring(proof.Sequence));
        out += L",\"timestamp_filetime\":" + mcpjson::Quote(std::to_wstring(proof.TimestampFileTime));
        out += L",\"pid\":" + std::to_wstring(proof.ProcessId);
        out += L",\"image_bytes\":" + mcpjson::Quote(std::to_wstring(proof.ImageBytes));
        out += proof.PartialMap ? L",\"partial_map\":true" : L",\"partial_map\":false";
        out += proof.SystemMode ? L",\"system_mode\":true" : L",\"system_mode\":false";
        out += L",\"source_fields\":[\"/evidence/image_base\",\"/evidence/image_size\",\"/evidence/file_object\"]";
        if (!proof.VolumeFileIdentity.empty())
        {
            out += L",\"file_id_query\":{\"scope\":\"retained_callback_file_object\",\"begin_utc\":" +
                mcpjson::Quote(std::to_wstring(proof.QueryBeginUtc)) + L",\"end_utc\":" + mcpjson::Quote(std::to_wstring(proof.QueryEndUtc)) +
                L",\"source_fields\":[\"/evidence/image_file_query\",\"/evidence/image_file_ntstatus\",\"/evidence/image_file_returned_bytes\","
                L"\"/evidence/image_file_begin_utc\",\"/evidence/image_file_end_utc\",\"/evidence/image_file_volume_serial\",\"/evidence/image_file_id_128\"]}";
        }
        if (proof.Reference)
        {
            const auto& ref = *proof.Reference;
            out += L",\"stream_comparison\":{\"status\":" + mcpjson::Quote(ref.Comparison) +
                L",\"reference_sha256\":" + mcpjson::Quote(ref.Sha256) +
                L",\"reference_bytes\":" + mcpjson::Quote(std::to_wstring(ref.Bytes)) +
                L",\"read_begin_utc\":" + mcpjson::Quote(std::to_wstring(ref.ReadBeginUtc)) +
                L",\"read_end_utc\":" + mcpjson::Quote(std::to_wstring(ref.ReadEndUtc));
            if (ref.CompareBeginUtc)
            {
                out += L",\"compare_begin_utc\":" + mcpjson::Quote(std::to_wstring(ref.CompareBeginUtc)) +
                    L",\"compare_end_utc\":" + mcpjson::Quote(std::to_wstring(ref.CompareEndUtc));
            }
            if (ref.Retention)
            {
                const auto& stored = *ref.Retention;
                out += L",\"retention\":{\"status\":\"recorded\",\"policy\":" + mcpjson::Quote(stored.Policy) +
                    L",\"policy_sha256\":" + mcpjson::Quote(stored.PolicySha256) +
                    L",\"verified_utc\":" + mcpjson::Quote(std::to_wstring(stored.VerifiedUtc)) +
                    L",\"source_fields\":[\"/evidence/image_stream_store_policy\",\"/evidence/image_stream_store_policy_sha256\","
                    L"\"/evidence/image_stream_retained_utc\"]}";
            }
            else if (ref.InvalidRetention) { out += L",\"retention\":{\"status\":\"invalid_record\"}"; }
            out += L",\"source_fields\":[\"/evidence/image_stream_comparison\",\"/evidence/image_file_query\","
                L"\"/evidence/image_stream_reference_sha256\",\"/evidence/image_stream_reference_bytes\","
                L"\"/evidence/image_stream_read_begin_utc\",\"/evidence/image_stream_read_end_utc\"";
            if (ref.CompareBeginUtc) { out += L",\"/evidence/image_stream_compare_begin_utc\",\"/evidence/image_stream_compare_end_utc\""; }
            out += L"]}";
        }
        out += L"}";
    }
    return out + L"}";
}

std::wstring BuildTimelineGraphJson(const TimelineGraphResult& graph)
{
    std::wstring out = L"{\"schema\":\"kn-live-dbg.timeline-graph.v1\"";
    out += L",\"totalEvents\":" + std::to_wstring(graph.TotalEvents);
    out += L",\"matchedEvents\":" + std::to_wstring(graph.MatchedEvents);
    out += L",\"truncated\":";
    out += graph.Truncated ? L"true" : L"false";
    out += L",\"limit\":" + std::to_wstring(graph.Options.Limit);
    if (!graph.Options.Source.empty())
    {
        out += L",\"source\":" + mcpjson::Quote(graph.Options.Source);
    }
    if (!graph.Options.Domain.empty())
    {
        out += L",\"domain\":" + mcpjson::Quote(graph.Options.Domain);
    }
    if (!graph.Options.Image.empty())
    {
        out += L",\"image\":" + mcpjson::Quote(graph.Options.Image);
    }
    if (graph.Options.HasProcessId)
    {
        out += L",\"pid\":" + std::to_wstring(graph.Options.ProcessId);
    }
    out += L",\"newestFirst\":";
    out += graph.Options.NewestFirst ? L"true" : L"false";

    out += L",\"nodes\":[";
    for (size_t i = 0; i < graph.Nodes.size(); ++i)
    {
        if (i > 0)
        {
            out += L",";
        }
        const TimelineGraphNode& node = graph.Nodes[i];
        out += L"{\"id\":" + mcpjson::Quote(node.Id);
        out += L",\"kind\":" + mcpjson::Quote(node.Kind);
        out += L",\"label\":" + mcpjson::Quote(node.Label);
        out += L",\"eventCount\":" + std::to_wstring(node.EventCount);
        out += L"}";
    }
    out += L"]";

    out += L",\"edges\":[";
    for (size_t i = 0; i < graph.Edges.size(); ++i)
    {
        if (i > 0)
        {
            out += L",";
        }
        out += TimelineGraphEdgeToJson(graph.Edges[i]);
    }
    out += L"]}";
    return out;
}

std::wstring BuildTimelineReconcileJson(const TimelineReconcileResult& result)
{
    std::wstring out = L"{\"schema\":\"kn-live-dbg.timeline-reconcile.v1\"";
    out += L",\"snapshotLabel\":" + mcpjson::Quote(result.SnapshotLabel);
    out += L",\"snapshotBootSource\":" + mcpjson::Quote(result.SnapshotBootSource);
    out += L",\"bootComparison\":" + mcpjson::Quote(result.BootComparison);
    out += L",\"snapshotEvents\":" + std::to_wstring(result.SnapshotEvents);
    out += L",\"observerEvents\":" + std::to_wstring(result.ObserverEvents);
    out += L",\"unboundEvents\":" + std::to_wstring(result.UnboundEvents);
    out += L",\"localTargetEvents\":" + std::to_wstring(result.LocalTargetEvents);
    out += L",\"comparedEvents\":" + std::to_wstring(result.ComparedEvents);
    out += L",\"generationMatches\":" + std::to_wstring(result.GenerationMatches);
    out += L",\"generationConflicts\":" + std::to_wstring(result.GenerationConflicts);
    out += L",\"unassessedGenerations\":" + std::to_wstring(result.UnassessedGenerations);
    out += L",\"candidateRecords\":" + std::to_wstring(result.CandidateRecords);
    out += L",\"unassessedRecords\":" + std::to_wstring(result.UnassessedRecords);
    out += L",\"timelineDropped\":" + std::to_wstring(result.TimelineDropped);
    out += L",\"tiRecentRing\":" + TiRecentRingJson(result.TiRing);
    out += L",\"timelineEvents\":" + std::to_wstring(result.TimelineEvents);
    out += L",\"snapshotProcesses\":" + std::to_wstring(result.SnapshotProcesses);
    out += L",\"snapshotRecords\":" + std::to_wstring(result.SnapshotRecords);
    out += L",\"liveDropped\":" + std::to_wstring(result.LiveDropped);
    out += L",\"kernelRingLoss\":{\"status\":" + mcpjson::Quote(result.Options.KernelRingLossStatus());
    out += L",\"dropped\":";
    out += result.Options.LiveDropped ? std::to_wstring(result.LiveDropped) : L"null";
    if (!result.Options.LiveDropped && !result.Options.LiveStatusError.empty())
    {
        out += L",\"error\":" + mcpjson::Quote(result.Options.LiveStatusError);
    }
    out += L"}";
    out += L",\"truncated\":";
    out += result.Truncated ? L"true" : L"false";
    out += L",\"limit\":" + std::to_wstring(result.Options.Limit);
    if (!result.Options.Source.empty())
    {
        out += L",\"source\":" + mcpjson::Quote(result.Options.Source);
    }
    if (!result.Options.Domain.empty())
    {
        out += L",\"domain\":" + mcpjson::Quote(result.Options.Domain);
    }
    if (result.Options.HasProcessId)
    {
        out += L",\"pid\":" + std::to_wstring(result.Options.ProcessId);
    }

    out += L",\"warnings\":[";
    for (size_t i = 0; i < result.Warnings.size(); ++i)
    {
        if (i > 0)
        {
            out += L",";
        }
        out += mcpjson::Quote(result.Warnings[i]);
    }
    out += L"]";

    out += L",\"findings\":[";
    for (size_t i = 0; i < result.Findings.size(); ++i)
    {
        if (i > 0)
        {
            out += L",";
        }
        const TimelineReconcileFinding& finding = result.Findings[i];
        out += L"{\"kind\":" + mcpjson::Quote(finding.Kind);
        out += L",\"domain\":" + mcpjson::Quote(finding.Domain);
        out += L",\"subject\":" + mcpjson::Quote(finding.Subject);
        out += L",\"risk\":" + mcpjson::Quote(finding.Risk);
        out += L",\"confidence\":" + mcpjson::Quote(finding.Confidence);
        out += L",\"summary\":" + mcpjson::Quote(finding.Summary);
        if (finding.EventId != 0)
        {
            out += L",\"eventId\":" + std::to_wstring(finding.EventId);
        }
        if (finding.ProcessId != 0)
        {
            out += L",\"pid\":" + std::to_wstring(finding.ProcessId);
        }
        out += L",\"evidence\":";
        AppendJsonStringMap(&out, finding.Evidence);
        out += L"}";
    }
    out += L"]}";
    return out;
}

std::wstring BuildTimelineAnalysisJson(const TimelineAnalysisResult& result)
{
    std::wstring out = L"{\"schema\":\"kn-live-dbg.timeline-analysis.v1\"";
    out += L",\"totalEvents\":" + std::to_wstring(result.TotalEvents);
    out += L",\"limit\":" + std::to_wstring(result.Limit);
    out += L",\"truncated\":";
    out += result.Truncated ? L"true" : L"false";
    out += L",\"findings\":[";
    for (size_t i = 0; i < result.Findings.size(); ++i)
    {
        if (i > 0)
        {
            out += L",";
        }
        const TimelineAnalysisFinding& finding = result.Findings[i];
        out += L"{\"kind\":" + mcpjson::Quote(finding.Kind);
        out += L",\"risk\":" + mcpjson::Quote(finding.Risk);
        out += L",\"confidence\":" + mcpjson::Quote(finding.Confidence);
        out += L",\"summary\":" + mcpjson::Quote(finding.Summary);
        if (finding.FirstEventId != 0)
        {
            out += L",\"firstEventId\":" + std::to_wstring(finding.FirstEventId);
        }
        if (finding.LastEventId != 0)
        {
            out += L",\"lastEventId\":" + std::to_wstring(finding.LastEventId);
        }
        if (finding.ProcessId != 0)
        {
            out += L",\"pid\":" + std::to_wstring(finding.ProcessId);
        }
        if (finding.ThreadId != 0)
        {
            out += L",\"tid\":" + std::to_wstring(finding.ThreadId);
        }
        if (finding.TargetProcessId != 0)
        {
            out += L",\"targetPid\":" + std::to_wstring(finding.TargetProcessId);
        }
        out += L",\"evidence\":";
        AppendJsonStringMap(&out, finding.Evidence);
        out += L"}";
    }
    out += L"]}";
    return out;
}
