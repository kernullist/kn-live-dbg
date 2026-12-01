#pragma once

#include "TimelineModel.h"
#include <string_view>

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

class SchemaArtifact;
namespace timeline_image_backing
{
    constexpr uint64_t MaxArchiveBytes = 512ull << 20;
    constexpr size_t MaxEventBytes = 1u << 20;
    const wchar_t* VerifyReceipt(const std::wstring& json, size_t bytes, uint64_t& id, std::wstring& digest);
    const wchar_t* VerifyRow(std::string_view row, uint64_t id, const std::wstring& digest,
        std::optional<TimelineGraphEdge>& edge);
    const wchar_t* FindOriginal(SchemaArtifact& archive, uint64_t id, const std::wstring& digest,
        TimelineImageBackingReplay& result, std::string* original = nullptr);
    void CompareBytes(TimelineImageBackingReplay& result, const std::wstring& sha256, uint64_t bytes);
}

int RunTimelineImageArchiveCommand(const std::vector<std::wstring>& args, bool pack);
