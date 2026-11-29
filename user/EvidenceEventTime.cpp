#include "EvidenceEventTime.h"
#include "BoundedObservationJson.h"
#include "EvidenceOrigin.h"
#include "EvidenceTimeReceipt.h"
#include "KmonHuntingJson.h"
#include "ObservationWindows.h"
#include "SnapshotBootReceipt.h"
#include "ThreatIntelSubscriber.h"
#include <objbase.h>
#include <evntcons.h>

#pragma comment(lib, "ole32.lib")

namespace
{
    using bounded_observation_json::N;
    using bounded_observation_json::Number;

    bool ValidId(const std::wstring& id)
    {
        return EvidenceOrigin::Id(id) && id.find_first_not_of(L'0') != std::wstring::npos;
    }

    bool GuidText(const std::wstring& value)
    {
        if (value.size() != 38 || value.front() != L'{' || value.back() != L'}') { return false; }
        for (size_t i = 1; i < 37; ++i)
        {
            const auto c = value[i];
            if (i == 9 || i == 14 || i == 19 || i == 24) { if (c != L'-') { return false; } }
            else if (!(c >= L'0' && c <= L'9') && !(c >= L'A' && c <= L'F')) { return false; }
        }
        return value != L"{00000000-0000-0000-0000-000000000000}";
    }

    const wchar_t* Kind(KmonReferenceClockKind kind)
    {
        switch (kind)
        {
        case KmonReferenceClockKind::Queue: return L"local_reference_queue";
        case KmonReferenceClockKind::SurfaceStart: return L"local_surface_scan_start";
        case KmonReferenceClockKind::EtwHeader: return L"etw_event_header";
        default: return L"caller_supplied";
        }
    }

    bool ValidRead(const KmonClockRead& r)
    {
        return r.FileTime && r.FileTime <= INT64_MAX && r.TickMs &&
            ((!r.Begin && !r.End && !r.Frequency) || (r.Begin && r.Begin <= r.End && r.End <= INT64_MAX &&
                r.Frequency && r.Frequency <= INT64_MAX));
    }

    bool PossibleSequence(const KmonClockRead& a, const KmonClockRead& b)
    {
        return a.TickMs <= b.TickMs && (!a.Frequency || !b.Frequency ||
            (a.Frequency == b.Frequency && a.End <= b.Begin + 2));
    }

    std::wstring ReadJson(const KmonClockRead& r)
    {
        return L"{\"filetime\":" + N(r.FileTime) + L",\"tick_ms\":" + N(r.TickMs) + L",\"qpc_interval\":" +
            (r.Frequency ? L"{\"begin\":" + N(r.Begin) + L",\"end\":" + N(r.End) + L",\"frequency_hz\":" + N(r.Frequency) + L"}" : L"null") + L"}";
    }

    bool ParseRead(const std::wstring& object, const wchar_t* field, KmonClockRead& r)
    {
        std::wstring raw, qpc;
        return mcpjson::FindRawValue(object, field, &raw) && Number(raw, L"filetime", &r.FileTime) &&
            Number(raw, L"tick_ms", &r.TickMs) && mcpjson::FindRawValue(raw, L"qpc_interval", &qpc) &&
            (qpc == L"null" || (Number(qpc, L"begin", &r.Begin) && Number(qpc, L"end", &r.End) && Number(qpc, L"frequency_hz", &r.Frequency)));
    }

    bool Valid(const KmonEventClocks& c)
    {
        const auto& s = c.Reference;
        if (!ValidId(c.Recorder) || !ValidId(c.Boot) || !c.ReferenceFileTime ||
            !ValidRead(c.Queue) || !ValidRead(c.Verifier) || !PossibleSequence(c.Queue, c.Verifier)) { return false; }
        switch (s.Kind)
        {
        case KmonReferenceClockKind::Queue: return c.ReferenceFileTime == c.Queue.FileTime;
        case KmonReferenceClockKind::Supplied: return true;
        case KmonReferenceClockKind::SurfaceStart:
            return ValidRead(s.Surface) && s.Surface.FileTime == c.ReferenceFileTime &&
                PossibleSequence(s.Surface, c.Queue) && PossibleSequence(s.Surface, c.Verifier);
        case KmonReferenceClockKind::EtwHeader:
            return s.EtwFileTime == c.ReferenceFileTime && s.EtwFileTime <= INT64_MAX && GuidText(s.Provider) && s.Generation && s.Sequence && s.Pid &&
                !(s.Flags & (EVENT_HEADER_FLAG_CLASSIC_HEADER | EVENT_HEADER_FLAG_TRACE_MESSAGE));
        }
        return false;
    }

    bool Matches(const KmonHuntReceipt& receipt, const KmonEventClocks& c)
    {
        const auto& r = receipt.Reference;
        return !receipt.Disposition.empty() && r.ReferenceTimestamp == c.ReferenceFileTime &&
            r.Context.Timestamp == c.Verifier.FileTime && r.Context.MonotonicMs == c.Verifier.TickMs &&
            (c.Reference.Kind != KmonReferenceClockKind::EtwHeader || c.Reference.Pid == r.Context.Identity.ProcessId);
    }

    std::wstring Statement(const KmonEventClocks& c, const std::wstring& hash)
    {
        if (!Valid(c) || !KmonHuntHash(hash)) { return {}; }
        const auto& s = c.Reference;
        std::wstring event = L"null";
        if (s.Kind == KmonReferenceClockKind::EtwHeader)
        {
            event = L"{\"filetime\":" + N(s.EtwFileTime) + L",\"provider_guid\":" + mcpjson::Quote(s.Provider) +
                L",\"subscriber_generation\":" + N(s.Generation) + L",\"ring_sequence\":" + N(s.Sequence) +
                L",\"event_id\":" + N(s.EventId) + L",\"version\":" + N(s.Version) + L",\"pid\":" + N(s.Pid) +
                L",\"tid\":" + N(s.Tid) + L",\"logger_id\":" + N(s.Logger) + L",\"processor\":" + N(s.Processor) +
                L",\"header_flags\":" + N(s.Flags) + L",\"clock_error_100ns\":null,\"earliest_collector_qpc\":null,\"latest_collector_qpc\":" +
                (c.Queue.Frequency ? N(c.Queue.End + 1) : L"null") + L"}";
        }
        return L"{\"operation\":\"kmon_reference_clock_reads\",\"clock_recorder\":" + mcpjson::Quote(c.Recorder) +
            L",\"clock_boot_id\":" + mcpjson::Quote(c.Boot) + L",\"reference_clock_origin\":" + mcpjson::Quote(Kind(s.Kind)) +
            L",\"reference_filetime\":" + N(c.ReferenceFileTime) + L",\"source_event_clock\":" + event +
            L",\"surface_scan_clock\":" + (s.Kind == KmonReferenceClockKind::SurfaceStart ? ReadJson(s.Surface) : L"null") +
            L",\"reference_queue_clock\":" + ReadJson(c.Queue) + L",\"verifier_clock_read\":" + ReadJson(c.Verifier) +
            L",\"comparison_padding_ticks\":\"1\",\"utc_conversion_error_100ns\":null,\"original_bytes_sha256\":" + mcpjson::Quote(hash) + L"}";
    }

    bool ParseStatement(const std::wstring& raw, KmonEventClocks& c, std::wstring& hash)
    {
        auto& s = c.Reference;
        std::wstring kind;
        if (!mcpjson::GetString(raw, L"clock_recorder", &c.Recorder) || !mcpjson::GetString(raw, L"clock_boot_id", &c.Boot) ||
            !mcpjson::GetString(raw, L"reference_clock_origin", &kind) || !Number(raw, L"reference_filetime", &c.ReferenceFileTime) ||
            !ParseRead(raw, L"reference_queue_clock", c.Queue) || !ParseRead(raw, L"verifier_clock_read", c.Verifier) ||
            !mcpjson::GetString(raw, L"original_bytes_sha256", &hash)) { return false; }
        if (kind == Kind(KmonReferenceClockKind::Queue)) { s.Kind = KmonReferenceClockKind::Queue; }
        else if (kind == Kind(KmonReferenceClockKind::SurfaceStart))
        {
            s.Kind = KmonReferenceClockKind::SurfaceStart;
            if (!ParseRead(raw, L"surface_scan_clock", s.Surface)) { return false; }
        }
        else if (kind == Kind(KmonReferenceClockKind::EtwHeader))
        {
            s.Kind = KmonReferenceClockKind::EtwHeader;
            std::wstring event;
            if (!mcpjson::FindRawValue(raw, L"source_event_clock", &event) || !mcpjson::GetString(event, L"provider_guid", &s.Provider) ||
                !Number(event, L"filetime", &s.EtwFileTime) ||
                !Number(event, L"subscriber_generation", &s.Generation) || !Number(event, L"ring_sequence", &s.Sequence) ||
                !Number(event, L"event_id", &s.EventId) || !Number(event, L"version", &s.Version) || !Number(event, L"pid", &s.Pid) ||
                !Number(event, L"tid", &s.Tid) || !Number(event, L"logger_id", &s.Logger) || !Number(event, L"processor", &s.Processor) ||
                !Number(event, L"header_flags", &s.Flags)) { return false; }
        }
        return raw == Statement(c, hash);
    }

    std::wstring Envelope(const std::wstring& statement, const std::wstring& protection)
    {
        return L"{\"schema\":\"kn.evidence_event_time.v1\",\"statement\":" + statement + L",\"local_protection\":" + mcpjson::Quote(protection) + L"}";
    }

    std::string ProtectedMessage(const std::wstring& statement)
    {
        return "kn.evidence_event_time.v1:" + mcpjson::WideToUtf8(statement);
    }

    const wchar_t* Order(const KmonClockRead& a, const KmonClockRead& b)
    {
        if (!a.Frequency || !b.Frequency) { return L"unestablished"; }
        if (a.Frequency != b.Frequency) { return L"different_clock_domain"; }
        if (a.End + 1 < b.Begin - 1) { return L"left_before_right"; }
        if (b.End + 1 < a.Begin - 1) { return L"right_before_left"; }
        return L"indeterminate_within_bounds";
    }
}

KmonReferenceClock EtwReferenceClock(const TiEventRecord& record)
{
    wchar_t text[39]{};
    KmonReferenceClock s;
    if (!record.EtwHeader || !record.Timestamp || record.Timestamp > INT64_MAX || !record.Sequence || !record.ProcessId) { return s; }
    const auto& h = *record.EtwHeader;
    if (!h.SubscriptionGeneration || (h.Flags & (EVENT_HEADER_FLAG_CLASSIC_HEADER | EVENT_HEADER_FLAG_TRACE_MESSAGE)) ||
        !StringFromGUID2(h.Provider, text, 39) || !GuidText(text)) { return s; }
    s.Kind = KmonReferenceClockKind::EtwHeader;
    s.Provider = text;
    s.EtwFileTime = record.Timestamp;
    s.Generation = h.SubscriptionGeneration;
    s.Sequence = record.Sequence;
    s.Pid = record.ProcessId;
    s.Tid = record.ThreadId;
    s.EventId = h.EventId;
    s.Version = h.Version;
    s.Logger = h.LoggerId;
    s.Processor = h.Processor;
    s.Flags = h.Flags;
    return s;
}

IssuedEventClocks IssueEventClocks(const KmonHuntReceipt& receipt, const KmonReferenceClock& reference,
    uint64_t referenceAt, const KmonClockRead& queue, const KmonClockRead& verifier)
{
    try
    {
        static const auto recorder = NewEvidenceScope();
        KmonEventClocks c{reference, referenceAt, queue, verifier, recorder, ObservationBootId()};
        if (Valid(c) && Matches(receipt, c)) { return {std::move(c), KmonHuntReceiptJson(receipt)}; }
    }
    catch (const std::bad_alloc&) {}
    return {};
}

std::wstring EvidenceEventTimePath(const std::wstring& directory, const std::wstring& bundlePath)
{
    return (std::filesystem::path(directory) / (std::filesystem::path(bundlePath).filename().wstring() + L".kneventtime")).wstring();
}

const wchar_t* SaveEvidenceEventTime(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& hash, const KmonHuntReceipt& receipt, const IssuedEventClocks& issued, size_t budget, size_t& written)
{
    written = 0;
    if (issued.ReceiptJson.empty() || !Matches(receipt, issued.Clocks) || issued.ReceiptJson != KmonHuntReceiptJson(receipt))
        { return L"no_matching_event_clocks"; }
    if (!budget) { return L"receipt_budget_exhausted"; }
    const auto statement = Statement(issued.Clocks, hash);
    if (statement.empty()) { return L"clock_or_original_hash_unavailable"; }
    const auto protection = ProtectLocalStatement(ProtectedMessage(statement));
    if (protection.empty()) { return L"local_protection_unavailable"; }
    const auto path = directory.empty() ? L"" : EvidenceEventTimePath(directory, bundlePath);
    return evidence_time_receipt::Write(path, Envelope(statement, protection), budget, written);
}

EvidenceEventTime ReadEvidenceEventTime(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& hash, const KmonHuntReceipt& receipt)
{
    EvidenceEventTime time;
    std::wstring json, raw, protection, recordedHash;
    size_t bytes = 0;
    if (directory.empty() || !evidence_time_receipt::Read(EvidenceEventTimePath(directory, bundlePath), json, bytes, time.ReceiptSha256))
        { return time; }
    KmonEventClocks c;
    time.Status = L"invalid_receipt";
    if (bytes != json.size() || !KmonHuntHash(time.ReceiptSha256) || !mcpjson::FindRawValue(json, L"statement", &raw) ||
        !mcpjson::GetString(json, L"local_protection", &protection) || protection.empty() || protection.size() > 8192 ||
        !ParseStatement(raw, c, recordedHash) || json != Envelope(raw, protection)) { return time; }
    if (!VerifyLocalStatement(ProtectedMessage(raw), protection)) { time.Status = L"local_protection_unverified"; return time; }
    if (recordedHash != hash) { time.Status = L"original_bytes_mismatch"; return time; }
    if (!Matches(receipt, c)) { time.Status = L"event_fields_mismatch"; return time; }
    time.Status = L"bound";
    time.Statement = std::move(raw);
    time.Clocks = std::move(c);
    return time;
}

std::wstring EvidenceEventOrderJson(const EvidenceEventTime& left, const EvidenceEventTime& right)
{
    const wchar_t* queue = L"unestablished";
    const wchar_t* verifier = L"unestablished";
    const wchar_t* surface = L"unestablished";
    bool leftSourceBeforeRightVerifier = false, rightSourceBeforeLeftVerifier = false;
    if (!left.Statement.empty() && !right.Statement.empty())
    {
        const auto& a = left.Clocks;
        const auto& b = right.Clocks;
        if (a.Recorder == b.Recorder && a.Boot == b.Boot)
        {
            queue = Order(a.Queue, b.Queue);
            verifier = Order(a.Verifier, b.Verifier);
            // The header had already been delivered when its reference was
            // queued. This supplies an upper bound, independent of UTC.
            leftSourceBeforeRightVerifier = a.Reference.Kind == KmonReferenceClockKind::EtwHeader &&
                std::wstring_view(Order(a.Queue, b.Verifier)) == L"left_before_right";
            rightSourceBeforeLeftVerifier = b.Reference.Kind == KmonReferenceClockKind::EtwHeader &&
                std::wstring_view(Order(b.Queue, a.Verifier)) == L"left_before_right";
            if (a.Reference.Kind == KmonReferenceClockKind::SurfaceStart && b.Reference.Kind == KmonReferenceClockKind::SurfaceStart)
                { surface = Order(a.Reference.Surface, b.Reference.Surface); }
        }
        else
        {
            queue = verifier = L"different_clock_domain";
            if (a.Reference.Kind == KmonReferenceClockKind::SurfaceStart && b.Reference.Kind == KmonReferenceClockKind::SurfaceStart)
                { surface = L"different_clock_domain"; }
        }
    }
    return L"{\"queue_sample_order\":" + mcpjson::Quote(queue) + L",\"verifier_sample_order\":" + mcpjson::Quote(verifier) +
        L",\"surface_sample_order\":" + mcpjson::Quote(surface) + L",\"source_event_order\":\"unestablished\"" +
        L",\"left_source_before_right_verifier\":" + (leftSourceBeforeRightVerifier ? L"true" : L"null") +
        L",\"right_source_before_left_verifier\":" + (rightSourceBeforeLeftVerifier ? L"true" : L"null") + L"}";
}
