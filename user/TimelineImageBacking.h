#pragma once

#include "TimelineModel.h"

struct TimelineLiveEvent;
void RecordTimelineImageFileQuery(TimelineEvent& event, const TimelineLiveEvent& load);
std::optional<TimelineGraphEdge> TimelineImageBackingEdge(const TimelineEvent& event);

struct TimelineImageBackingReplay
{
    std::wstring Status;
    std::wstring ArchiveSha256;
    std::wstring ReceiptSha256;
    uint64_t Line = 0;
    std::optional<TimelineGraphEdge> Edge;
    std::wstring ReferenceStatus, ReferenceSha256;
    uint64_t ReferenceBytes = 0;
    bool RetainedRequested = false, RetentionVerified = false;
};

TimelineImageBackingReplay ReplayTimelineImageBacking(const std::wstring& jsonlPath, const std::wstring& receiptPath,
    const std::wstring& referencePath = {}, bool requireRetained = false);
std::wstring TimelineImageBackingReplayJson(const TimelineImageBackingReplay& result);
