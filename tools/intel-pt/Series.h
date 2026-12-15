#pragma once

#include "Segment.h"
#include "../../user/EtlCaptureStatement.h"

namespace intel_pt
{
    constexpr size_t MaxSegments = etl_profile::MaxProcessorTraceSegments;
    constexpr size_t MaxSeriesIndex = 8192;
    constexpr uint32_t MaxSeriesBytes = MaxTrace * MaxSegments;

    inline bool Hash(const std::wstring& text)
    {
        return text.size() == 64 && text.find_first_not_of(L"0123456789abcdef") == std::wstring::npos;
    }

    struct SeriesIndex
    {
        struct Member
        {
            std::wstring Digest;
            uint32_t Offset, Bytes;
        };
        std::wstring StreamHash;
        uint32_t Bytes = 0;
        std::vector<Member> Parts;

        bool Parse(const std::string& raw)
        {
            using namespace trace_json;
            const auto json = mcpjson::Utf8ToWide(raw);
            Object root;
            std::wstring schema;
            std::vector<std::wstring> rows;
            if (raw.size() > MaxSeriesIndex || json.empty() || json.front() == 0xfeff || mcpjson::WideToUtf8(json) != raw ||
                !Members(json, {L"schema", L"pt_stream_sha256", L"pt_segments"}, &root) ||
                !Text(root[L"schema"], &schema) || schema != L"kn.intel_pt_series.v1" ||
                !Text(root[L"pt_stream_sha256"], &StreamHash, 64) || !Hash(StreamHash) ||
                !Array(root[L"pt_segments"], MaxSegments, &rows) || rows.size() < 2) return false;
            for (const auto& row : rows)
            {
                Object fields;
                Member part{};
                if (!Members(row, {L"segment_sha256", L"pt_stream_bytes"}, &fields) ||
                    !Text(fields[L"segment_sha256"], &part.Digest, 64) || !Hash(part.Digest) ||
                    !Number(fields[L"pt_stream_bytes"], &part.Bytes) || !part.Bytes || part.Bytes > MaxTrace ||
                    std::any_of(Parts.begin(), Parts.end(), [&](const auto& p) { return p.Digest == part.Digest; }))
                    return false;
                part.Offset = Bytes;
                Bytes += part.Bytes;
                Parts.push_back(part);
            }
            return true;
        }
    };

    inline bool SameSource(const ExecutionTrace& a, const ExecutionTrace& b)
    {
        return a.SourceId == b.SourceId && a.Producer == b.Producer && a.TargetId == b.TargetId &&
            a.BootId == b.BootId && a.VmId == b.VmId && a.ClockDomain == b.ClockDomain &&
            a.TicksPerSecond == b.TicksPerSecond;
    }

    inline bool SameMapping(const TraceAddressSpace& a, const TraceAddressSpace& b)
    {
        return a.Domain == b.Domain && a.ProcessId == b.ProcessId && a.ProcessCreateTime == b.ProcessCreateTime &&
            a.RootIdentity == b.RootIdentity && a.Epoch == b.Epoch &&
            a.Format.VirtualAddressBits == b.Format.VirtualAddressBits;
    }

    using Timeline = std::vector<const Segment*>;

    inline bool ReportedLoss(const Timeline& timeline, uint64_t from, uint64_t to)
    {
        for (const auto* part : timeline)
            for (const auto& loss : part->Context.Loss)
                if (loss.FirstTick <= to && from <= loss.LastTick) return true;
        return false;
    }

    // A separate manifest can carry loss or code evidence for this interval,
    // even if that manifest cannot itself be decoded. Never use its bytes
    // to fill a missing local version.
    inline const wchar_t* WindowConflict(const Timeline& timeline, const Segment& current, uint32_t i)
    {
        const auto& in = current.Request.Windows[i];
        const auto& selected = *current.Code[i];
        const auto& space = current.Context.Spaces.front();
        for (const auto* part : timeline)
        {
            if (part == &current || part->Context.Vtl != current.Context.Vtl ||
                part->Request.NonRoot != current.Request.NonRoot) continue;
            for (const auto& alias : part->Context.Spaces)
            {
                if (!SameMapping(space, alias)) continue;
                for (const auto& other : part->Context.Code)
                {
                    if (other.Space != alias.Id) continue;
                    if (other.Id == selected.Id)
                    {
                        if (other.Base != selected.Base || other.Sha256 != selected.Sha256)
                            return L"code_version_conflict";
                        continue;
                    }
                    if (other.LastTick < in.BeginTick || other.FirstTick > in.EndTick) continue;
                    const bool overlap = other.Base >= selected.Base ? other.Base - selected.Base < selected.Bytes.size() :
                        selected.Base - other.Base < other.Bytes.size();
                    if (overlap) return L"code_version_conflict";
                }
            }
        }
        return nullptr;
    }

    inline const wchar_t* ConflictingEvidence(const Timeline& timeline, const Segment& current)
    {
        if (ReportedLoss(timeline, current.Context.Samples.front().Tick, current.Context.Samples.back().Tick))
            return L"trace_loss";
        for (uint32_t i = 0; i < current.Request.WindowCount; ++i)
            if (const auto conflict = WindowConflict(timeline, current, i)) return conflict;
        return nullptr;
    }

    // The controller may report a very large number of slots. Compute the
    // complement in member order without enumerating slots or incrementing
    // UINT64_MAX. Signature verification established 0 < ordinal <= count.
    inline std::wstring MissingRanges(const etl_profile::ProcessorTraceInventory& inventory)
    {
        std::wstring ranges;
        const auto add = [&](uint64_t first, uint64_t last) {
            if (!ranges.empty()) ranges += L",";
            ranges += L"{\"first\":\"" + std::to_wstring(first) + L"\",\"last\":\"" +
                std::to_wstring(last) + L"\"}";
        };
        uint64_t previous = 0;
        for (const auto ordinal : inventory.Ordinals)
        {
            if (ordinal - previous > 1) add(previous + 1, ordinal - 1);
            previous = ordinal;
        }
        if (previous < inventory.SegmentCount) add(previous + 1, inventory.SegmentCount);
        return L"[" + ranges + L"]";
    }

    inline std::wstring Boundary(const Timeline& timeline, size_t right, bool missingPath, bool& partial,
        bool missingSegment = false)
    {
        using mcpjson::Quote;
        const auto number = [](uint64_t value) { return Quote(std::to_wstring(value)); };
        const auto& left = *timeline[right - 1];
        const auto& next = *timeline[right];
        const auto& a = left.Context.Samples.back();
        const auto& b = next.Context.Samples.front();
        std::wstring issues;
        const auto add = [&](const wchar_t* issue) {
            if (!issues.empty()) issues += L",";
            issues += Quote(issue);
            partial = true;
        };
        if (missingPath) add(L"member_partial");
        if (missingSegment) add(L"capture_segment_gap");
        const bool ordered = left.Context.ClockDomain == L"intel_pt_tsc" && a.Tick <= b.Tick && b.Tick < (1ull << 56);
        if (!ordered) add(L"clock_conflict");
        else
        {
            if (a.Tick < b.Tick) add(L"time_gap");
            if (ReportedLoss(timeline, a.Tick, b.Tick)) add(L"trace_loss");
        }
        if (b.Sequence <= a.Sequence) add(L"sequence_conflict");
        else if (b.Sequence - a.Sequence != 1) add(L"sequence_gap");
        if (!a.Cpu || a.Cpu != b.Cpu || left.Vendor != next.Vendor || left.Request.Family != next.Request.Family ||
            left.Request.Model != next.Request.Model || left.Request.Stepping != next.Request.Stepping)
            add(L"cpu_changed_or_unknown");
        if (left.Context.Vtl != next.Context.Vtl || left.Request.NonRoot != next.Request.NonRoot ||
            left.Context.Spaces.size() != 1 || next.Context.Spaces.size() != 1 || a.Space != b.Space ||
            !SameMapping(left.Context.Spaces.front(), next.Context.Spaces.front())) add(L"address_space_changed");
        if (a.ThreadId != b.ThreadId || a.ThreadCreateTime != b.ThreadCreateTime) add(L"thread_changed");
        if (a.Ip != b.Ip) add(L"ip_changed");
        const auto* lastCode = left.Request.WindowCount ? left.Code[left.Request.WindowCount-1] : nullptr;
        const auto* firstCode = next.Code[0];
        if (a.CodeVersion != b.CodeVersion || (lastCode && firstCode &&
            (lastCode->Sha256 != firstCode->Sha256 || lastCode->Base != firstCode->Base))) add(L"code_version_changed");
        return L"{\"left\":" + number(right - 1) + L",\"right\":" + number(right) +
            L",\"pt_from_tick\":" + number(a.Tick) + L",\"pt_to_tick\":" + number(b.Tick) +
            L",\"pt_unobserved_ticks\":" + (ordered ? number(b.Tick - a.Tick) : L"null") +
            L",\"pt_missing_samples\":" + (b.Sequence > a.Sequence ? number(b.Sequence - a.Sequence - 1) : L"null") +
            L",\"continuous_execution\":false,\"pt_boundary_issues\":[" + issues + L"]}";
    }
}
