#pragma once

#include <cstdint>
#include <optional>
#include <string>

// Collector steady microseconds. These observations never enter a file,
// a journal hash, or a publication decision.
struct JournalFileTiming
{
    uint64_t Begin = 0, FlushBegin = 0, FlushEnd = 0, Saved = 0;

    bool Ordered() const noexcept
    {
        return Begin <= FlushBegin && FlushBegin <= FlushEnd && FlushEnd <= Saved;
    }
};

struct JournalCommitSteps
{
    uint64_t Entered = 0, MembersVerified = 0;
    JournalFileTiming Segment;
    uint64_t IndexBegin = 0;
    JournalFileTiming Chunk;
    uint64_t IndexEnd = 0;

    bool Ordered(uint64_t start, uint64_t accepted, uint64_t end) const noexcept
    {
        return start <= Entered && Entered <= MembersVerified && MembersVerified <= Segment.Begin &&
            Segment.Ordered() && Segment.Saved <= accepted && accepted <= IndexBegin &&
            IndexBegin <= Chunk.Begin && Chunk.Ordered() && Chunk.Saved <= IndexEnd && IndexEnd <= end;
    }

    // The caller supplies the enclosing publication clocks. A missing or
    // reused chunk has no fresh file work to report.
    static std::wstring Member(const std::optional<JournalCommitSteps>& steps, std::optional<uint64_t> start,
        std::optional<uint64_t> accepted, std::optional<uint64_t> end)
    {
        if (!steps || !start || !accepted || !end || !steps->Ordered(*start, *accepted, *end)) { return {}; }
        const auto& s = *steps;
        const auto n = [](uint64_t value) { return L"\"" + std::to_wstring(value) + L"\""; };
        return L",\"journal_steps\":{\"schema\":\"kn.journal_steps.v1\",\"commit_entry_us\":" + n(s.Entered) +
            L",\"members_verified_us\":" + n(s.MembersVerified) +
            L",\"segment_save_start_us\":" + n(s.Segment.Begin) +
            L",\"segment_flush_start_us\":" + n(s.Segment.FlushBegin) +
            L",\"segment_flush_end_us\":" + n(s.Segment.FlushEnd) +
            L",\"segment_save_end_us\":" + n(s.Segment.Saved) +
            L",\"chunk_start_us\":" + n(s.IndexBegin) +
            L",\"chunk_save_start_us\":" + n(s.Chunk.Begin) +
            L",\"chunk_flush_start_us\":" + n(s.Chunk.FlushBegin) +
            L",\"chunk_flush_end_us\":" + n(s.Chunk.FlushEnd) +
            L",\"chunk_save_end_us\":" + n(s.Chunk.Saved) +
            L",\"chunk_verified_us\":" + n(s.IndexEnd) + L"}";
    }
};
