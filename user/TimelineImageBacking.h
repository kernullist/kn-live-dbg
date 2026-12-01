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
};

TimelineImageBackingReplay ReplayTimelineImageBacking(const std::wstring& jsonlPath, const std::wstring& receiptPath);
std::wstring TimelineImageBackingReplayJson(const TimelineImageBackingReplay& result);
