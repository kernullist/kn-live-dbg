#pragma once

#include <array>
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

struct JournalMemberTiming
{
    enum class Kind { Unknown, Reads, Slice, Reference, Sweep };
    Kind Role = Kind::Unknown;
    uint64_t Begin = 0, End = 0;

    struct FileTiming
    {
        uint64_t OpenBegin = 0, OpenEnd = 0, StreamBegin = 0, StreamEnd = 0, DigestEnd = 0;
        std::optional<uint64_t> DocumentEnd;
    };
    std::optional<FileTiming> File; // Empty only for a reference already held by this journal.

    const wchar_t* Name() const noexcept
    {
        switch (Role)
        {
        case Kind::Reads: return L"reads";
        case Kind::Slice: return L"slice";
        case Kind::Reference: return L"reference";
        case Kind::Sweep: return L"sweep";
        default: return nullptr;
        }
    }

    bool Ordered() const noexcept
    {
        if (!Name() || Begin > End) { return false; }
        if (!File) { return Role == Kind::Reference; }
        const auto& f = *File;
        return Begin <= f.OpenBegin && f.OpenBegin <= f.OpenEnd && f.OpenEnd <= f.StreamBegin &&
            f.StreamBegin <= f.StreamEnd && f.StreamEnd <= f.DigestEnd &&
            f.DocumentEnd.has_value() == (Role != Kind::Reference) &&
            f.DigestEnd <= f.DocumentEnd.value_or(End) && f.DocumentEnd.value_or(End) <= End;
    }
};

// The image writer submits at most a read set, a slice and one reference.
// Larger/general journal transactions retain the original outer clocks.
struct JournalVerificationTiming
{
    uint64_t TransactionBegin = 0, TransactionEnd = 0;
    static constexpr size_t Capacity = 3;
    std::array<JournalMemberTiming, Capacity> Checks;
    size_t Count = 0;

    bool Ordered(uint64_t entered, uint64_t verified) const noexcept
    {
        if (entered > TransactionBegin || TransactionBegin > TransactionEnd || !Count || Count > Checks.size())
            { return false; }
        auto previous = TransactionEnd;
        for (size_t i = 0; i < Count; ++i)
        {
            if (previous > Checks[i].Begin || !Checks[i].Ordered()) { return false; }
            previous = Checks[i].End;
        }
        return previous <= verified;
    }
};

struct JournalCommitSteps
{
    uint64_t Entered = 0, MembersVerified = 0;
    std::optional<JournalVerificationTiming> Verification;
    JournalFileTiming Segment;
    uint64_t IndexBegin = 0;
    JournalFileTiming Chunk;
    uint64_t IndexEnd = 0;

    bool Ordered(uint64_t start, uint64_t accepted, uint64_t end) const noexcept
    {
        return start <= Entered && Entered <= MembersVerified &&
            (!Verification || Verification->Ordered(Entered, MembersVerified)) && MembersVerified <= Segment.Begin &&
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
        std::wstring fields = L"\"schema\":\"kn.journal_steps.v1\"";
        if (s.Verification)
        {
            const auto& v = *s.Verification;
            fields = L"\"schema\":\"kn.journal_steps.v2\",\"transaction_check_start_us\":" + n(v.TransactionBegin) +
                L",\"transaction_check_end_us\":" + n(v.TransactionEnd) + L",\"member_checks\":[";
            for (size_t i = 0; i < v.Count; ++i)
            {
                const auto& m = v.Checks[i];
                if (i) { fields += L","; }
                fields += std::wstring(L"{\"role\":\"") + m.Name() + L"\",\"check_start_us\":" + n(m.Begin) +
                    L",\"check_end_us\":" + n(m.End) + L",\"read\":";
                if (!m.File) { fields += L"null}"; continue; }
                const auto& f = *m.File;
                fields += L"{\"open_start_us\":" + n(f.OpenBegin) + L",\"open_end_us\":" + n(f.OpenEnd) +
                    L",\"stream_start_us\":" + n(f.StreamBegin) + L",\"stream_end_us\":" + n(f.StreamEnd) +
                    L",\"digest_end_us\":" + n(f.DigestEnd) +
                    L",\"document_end_us\":" + (f.DocumentEnd ? n(*f.DocumentEnd) : L"null") + L"}}";
            }
            fields += L"]";
        }
        return L",\"journal_steps\":{" + fields + L",\"commit_entry_us\":" + n(s.Entered) +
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
