#include "EvidenceArrival.h"
#include "BoundedObservationJson.h"
#include "EvidenceOrigin.h"
#include "EvidenceTimeReceipt.h"
#include "KmonHuntingJson.h"
#include "ObservationWindows.h"
#include "SnapshotBootReceipt.h"

namespace
{
    bool IssuedId(const std::wstring& value)
    {
        return EvidenceOrigin::Id(value) && value.find_first_not_of(L'0') != std::wstring::npos;
    }

    bool Matches(const KmonHuntReceipt& receipt, const EvidenceArrivalSample& s)
    {
        const auto& context = receipt.Reference.Context;
        return !receipt.Disposition.empty() && !receipt.ArrivalInferred && s.Sequence == context.ArrivalSequence &&
            s.TickMs == context.ArrivalMonotonicMs && s.Sequence && s.TickMs;
    }

    std::wstring Statement(const EvidenceArrivalSample& s, const std::wstring& hash)
    {
        using bounded_observation_json::N;
        if (!IssuedId(s.Recorder) || !IssuedId(s.BootId) || !s.IndexEpoch || !s.Sequence || !s.TickMs ||
            !s.BeginQpc || s.EndQpc < s.BeginQpc || s.EndQpc > INT64_MAX || !s.Frequency || s.Frequency > INT64_MAX ||
            !KmonHuntHash(hash)) { return {}; }
        return L"{\"operation\":\"hunt_index_admission_tick_sample\",\"clock\":\"collector_qpc\",\"admission_recorder\":" +
            mcpjson::Quote(s.Recorder) + L",\"admission_boot_id\":" + mcpjson::Quote(s.BootId) +
            L",\"index_epoch\":" + N(s.IndexEpoch) + L",\"arrival_sequence\":" + N(s.Sequence) +
            L",\"arrival_tick_ms\":" + N(s.TickMs) + L",\"begin_qpc\":" + N(s.BeginQpc) + L",\"end_qpc\":" + N(s.EndQpc) +
            L",\"frequency_hz\":" + N(s.Frequency) + L",\"comparison_padding_ticks\":\"1\",\"original_bytes_sha256\":" +
            mcpjson::Quote(hash) + L"}";
    }

    std::wstring Envelope(const std::wstring& statement, const std::wstring& protection)
    {
        return L"{\"schema\":\"kn.evidence_arrival.v1\",\"statement\":" + statement +
            L",\"local_protection\":" + mcpjson::Quote(protection) + L"}";
    }

    std::string ProtectedMessage(const std::wstring& statement)
    {
        return "kn.evidence_arrival.v1:" + mcpjson::WideToUtf8(statement);
    }
}

uint64_t ObserveEvidenceArrival(KmonHuntIndex& index, const KmonHuntReference& reference,
    KmonHuntReceipt& receipt, IssuedEvidenceArrival& sample)
{
    sample = {};
    LARGE_INTEGER lo{}, hi{}, frequency{};
    const bool began = QueryPerformanceCounter(&lo) != FALSE;
    const auto tick = GetTickCount64();
    const bool ended = QueryPerformanceCounter(&hi) != FALSE;
    const auto id = index.Observe(reference, tick, &receipt);
    if (!receipt.Disposition.empty() && !receipt.ArrivalInferred && began && ended && lo.QuadPart > 0 &&
        hi.QuadPart >= lo.QuadPart && QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0)
    {
        try
        {
            static const auto recorder = NewEvidenceScope();
            sample = {{recorder, ObservationBootId(), index.Epoch(), receipt.Reference.Context.ArrivalSequence, tick,
                static_cast<uint64_t>(lo.QuadPart), static_cast<uint64_t>(hi.QuadPart), static_cast<uint64_t>(frequency.QuadPart)},
                KmonHuntReceiptJson(receipt)};
        }
        catch (const std::bad_alloc&) {} // The index has already issued its receipt.
    }
    return id;
}

std::wstring EvidenceArrivalPath(const std::wstring& directory, const std::wstring& bundlePath)
{
    return (std::filesystem::path(directory) / (std::filesystem::path(bundlePath).filename().wstring() + L".knarrival")).wstring();
}

const wchar_t* SaveEvidenceArrival(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& originalHash, const KmonHuntReceipt& receipt, const IssuedEvidenceArrival& sample,
    size_t budget, size_t& written)
{
    written = 0;
    if (!Matches(receipt, sample) || sample.ReceiptJson != KmonHuntReceiptJson(receipt)) { return L"no_matching_admission_sample"; }
    if (!budget) { return L"receipt_budget_exhausted"; }
    const auto statement = Statement(sample, originalHash);
    if (statement.empty()) { return L"clock_or_original_hash_unavailable"; }
    const auto protection = ProtectLocalStatement(ProtectedMessage(statement));
    if (protection.empty()) { return L"local_protection_unavailable"; }
    if (directory.empty()) { return L"receipt_write_failed"; }
    return evidence_time_receipt::Write(EvidenceArrivalPath(directory, bundlePath), Envelope(statement, protection), budget, written);
}

EvidenceArrivalTime ReadEvidenceArrival(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& originalHash, const KmonHuntReceipt& receipt, SnapshotFileRead* observation)
{
    using bounded_observation_json::Number;
    EvidenceArrivalTime time;
    std::wstring json, raw, protection, hash;
    size_t bytes = 0;
    if (directory.empty() || !evidence_time_receipt::Read(EvidenceArrivalPath(directory, bundlePath),
        json, bytes, time.ReceiptSha256, observation))
        { return time; }
    EvidenceArrivalSample s;
    time.Status = L"invalid_receipt";
    if (bytes != json.size() || !KmonHuntHash(time.ReceiptSha256) || !mcpjson::FindRawValue(json, L"statement", &raw) ||
        !mcpjson::GetString(json, L"local_protection", &protection) || protection.empty() || protection.size() > 8192 ||
        !mcpjson::GetString(raw, L"admission_recorder", &s.Recorder) || !mcpjson::GetString(raw, L"admission_boot_id", &s.BootId) ||
        !Number(raw, L"index_epoch", &s.IndexEpoch) || !Number(raw, L"arrival_sequence", &s.Sequence) ||
        !Number(raw, L"arrival_tick_ms", &s.TickMs) || !Number(raw, L"begin_qpc", &s.BeginQpc) ||
        !Number(raw, L"end_qpc", &s.EndQpc) || !Number(raw, L"frequency_hz", &s.Frequency) ||
        !mcpjson::GetString(raw, L"original_bytes_sha256", &hash) || raw != Statement(s, hash) ||
        json != Envelope(raw, protection)) { return time; }
    if (!VerifyLocalStatement(ProtectedMessage(raw), protection)) { time.Status = L"local_protection_unverified"; return time; }
    if (hash != originalHash) { time.Status = L"original_bytes_mismatch"; return time; }
    if (!Matches(receipt, s)) { time.Status = L"arrival_fields_mismatch"; return time; }
    time.Status = L"bound";
    time.Statement = std::move(raw);
    time.Sample = std::move(s);
    return time;
}

std::wstring EvidenceArrivalOrderJson(const EvidenceArrivalTime& left, const EvidenceArrivalTime& right)
{
    const wchar_t* sequence = L"unestablished";
    const wchar_t* clock = L"unestablished";
    if (!left.Statement.empty() && !right.Statement.empty())
    {
        const auto& a = left.Sample;
        const auto& b = right.Sample;
        if (a.Recorder != b.Recorder || a.BootId != b.BootId || a.IndexEpoch != b.IndexEpoch || a.Frequency != b.Frequency)
            { sequence = clock = L"different_index_clock"; }
        else
        {
            const bool before = a.EndQpc + 1 < b.BeginQpc - 1;
            const bool after = b.EndQpc + 1 < a.BeginQpc - 1;
            if (a.Sequence == b.Sequence) { sequence = clock = L"duplicate_sequence"; }
            else if ((a.Sequence < b.Sequence && (after || a.TickMs > b.TickMs)) ||
                     (b.Sequence < a.Sequence && (before || b.TickMs > a.TickMs)))
                { sequence = clock = L"inconsistent_admission_records"; }
            else
            {
                sequence = a.Sequence < b.Sequence ? L"left_before_right" : L"right_before_left";
                clock = before ? L"left_before_right" : after ? L"right_before_left" : L"indeterminate_within_bounds";
            }
        }
    }
    return L"{\"index_order\":" + mcpjson::Quote(sequence) + L",\"sample_time_order\":" + mcpjson::Quote(clock) + L"}";
}
