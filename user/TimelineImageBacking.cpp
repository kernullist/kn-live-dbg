#include "TimelineImageBacking.h"

#include "BoundedObservationJson.h"
#include "CommandInput.h"
#include "DeviceClient.h"
#include "EvidenceTimeReceipt.h"
#include "SchemaArtifact.h"
#include "SnapshotBootReceipt.h"
#include "TimelineStore.h"
#include "TimelineImageReference.h"
#include "../shared/TimelineImageFilePins.h"

#include <array>
#include <charconv>
#include <string_view>

namespace
{
    bool Decimal(const std::wstring& text, uint64_t& number)
    {
        return text.size() <= 20 && commandinput::ParseDigits(text, 10, &number) && text == std::to_wstring(number);
    }

    bool PositiveHex(const std::wstring& text, uint64_t& number)
    {
        return text.size() == 18 && text.compare(0, 2, L"0x") == 0 && text.find_first_not_of(L"0123456789abcdef", 2) == text.npos &&
            commandinput::ParseDigits(text.substr(2), 16, &number) && number != 0;
    }

    bool Digest(const std::wstring& value)
    {
        return value.size() == 64 && value.find_first_not_of(L"0123456789abcdef") == value.npos;
    }

    std::wstring RowHash(std::string_view bytes)
    {
        ContentHash hash;
        return hash.Add(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size()) ? hash.Finish() : std::wstring{};
    }

    using Object = bounded_observation_json::IndexedObject;

    const wchar_t* StreamState(unsigned state)
    {
        switch (state)
        {
        case KNDBG_IMAGE_STREAM_UNMEASURED: return L"not_measured";
        case KNDBG_IMAGE_STREAM_CLEANUP: return L"file_cleanup_completed";
        case KNDBG_IMAGE_STREAM_UNAVAILABLE: return L"stream_unavailable";
        case KNDBG_IMAGE_STREAM_CHANGED: return L"source_stream_changed";
        case KNDBG_IMAGE_STREAM_SAME: return L"same_stream";
        case KNDBG_IMAGE_STREAM_DIFFERENT: return L"different_stream";
        default: return L"invalid_sample";
        }
    }

    void ReadRetention(const Object& evidence, uint64_t loadTime, TimelineStreamReference& ref)
    {
        std::wstring raw;
        if (!evidence.Raw(L"image_stream_store_policy", &raw) && !evidence.Raw(L"image_stream_store_policy_sha256", &raw) &&
            !evidence.Raw(L"image_stream_retained_utc", &raw)) { return; }
        TimelineReferenceRetention stored;
        stored.Policy = evidence.String(L"image_stream_store_policy");
        stored.PolicySha256 = evidence.String(L"image_stream_store_policy_sha256");
        if ((stored.Policy == L"kn.current_principal_acl.v1" || stored.Policy == L"kn.current_principal_efs.v1") &&
            Digest(stored.PolicySha256) && Decimal(evidence.String(L"image_stream_retained_utc"), stored.VerifiedUtc) &&
            stored.VerifiedUtc >= ref.ReadEndUtc && stored.VerifiedUtc <= loadTime)
            { ref.Retention = std::move(stored); }
        else { ref.InvalidRetention = true; }
    }

    void ReadStreamReference(const Object& evidence, TimelineImageBacking& proof)
    {
        TimelineStreamReference ref;
        ref.Comparison = evidence.String(L"image_stream_comparison");
        if (ref.Comparison.empty()) { return; }
        ref.Sha256 = evidence.String(L"image_stream_reference_sha256");
        if (!Digest(ref.Sha256) || !Decimal(evidence.String(L"image_stream_reference_bytes"), ref.Bytes) ||
            !ref.Bytes || ref.Bytes > ReferenceArtifactMaxBytes ||
            !Decimal(evidence.String(L"image_stream_read_begin_utc"), ref.ReadBeginUtc) || !ref.ReadBeginUtc ||
            !Decimal(evidence.String(L"image_stream_read_end_utc"), ref.ReadEndUtc) || ref.ReadEndUtc < ref.ReadBeginUtc ||
            ref.ReadEndUtc > proof.TimestampFileTime) { return; }
        ReadRetention(evidence, proof.TimestampFileTime, ref);
        const auto query = evidence.String(L"image_file_query");
        if (ref.Comparison == L"not_measured" && query == L"reference_not_retained") { ref.Comparison = query; }
        else if ((ref.Comparison != L"same_stream" && ref.Comparison != L"different_stream" &&
            ref.Comparison != L"stream_unavailable" && ref.Comparison != L"source_stream_changed" &&
            ref.Comparison != L"file_cleanup_completed") || (query != L"queried" && query != L"file_cleanup_completed") ||
            !Decimal(evidence.String(L"image_stream_compare_begin_utc"), ref.CompareBeginUtc) ||
            ref.CompareBeginUtc < proof.TimestampFileTime ||
            !Decimal(evidence.String(L"image_stream_compare_end_utc"), ref.CompareEndUtc) || ref.CompareEndUtc < ref.CompareBeginUtc)
        {
            if (!ref.Retention) { return; }
            ref.Comparison = L"comparison_unavailable";
            ref.CompareBeginUtc = 0;
            ref.CompareEndUtc = 0;
        }
        proof.Reference = std::move(ref);
    }

    void ReadFileId(const Object& evidence, TimelineImageBacking& proof)
    {
        uint64_t serial = 0, begin = 0, end = 0;
        const auto volume = evidence.String(L"image_file_volume_serial");
        const auto id = evidence.String(L"image_file_id_128");
        if (evidence.String(L"image_file_query") == L"queried" &&
            evidence.String(L"image_file_ntstatus") == L"0" &&
            evidence.String(L"image_file_returned_bytes") == std::to_wstring(timeline_image_files::IdInformationBytes) &&
            Decimal(volume, serial) && serial && id.size() == 32 &&
            id.find_first_not_of(L"0123456789abcdef") == id.npos && id.find_first_not_of(L'0') != id.npos &&
            Decimal(evidence.String(L"image_file_begin_utc"), begin) && begin >= proof.TimestampFileTime &&
            Decimal(evidence.String(L"image_file_end_utc"), end) && end >= begin)
        {
            proof.VolumeFileIdentity = volume + L":" + id;
            proof.QueryBeginUtc = begin;
            proof.QueryEndUtc = end;
        }
    }

    bool ImageFlag(const Object& evidence, const wchar_t* key, bool& flag)
    {
        std::wstring raw;
        flag = evidence.Raw(key, &raw);
        return !flag || raw == L"\"true\"";
    }

    // Callers establish provenance either from the store or from the local
    // receipt and the exact original bytes before interpreting these fields.
    std::optional<TimelineGraphEdge> FromOriginal(const std::wstring& json, const std::wstring& digest)
    {
        Object row, evidence;
        std::wstring raw;
        uint64_t id = 0, pid = 0, base = 0, fileObject = 0;
        TimelineImageBacking proof;
        if (!Digest(digest) || !row.Parse(json) || row.String(L"acquisition") != L"local_kernel_ring" ||
            row.String(L"source") != L"kernel-live" || row.String(L"domain") != L"image" ||
            row.String(L"action") != L"image-load" || !row.Raw(L"eventId", &raw) || !Decimal(raw, id) || !id ||
            !row.Raw(L"timestampFileTime", &raw) || !Decimal(raw, proof.TimestampFileTime) || !proof.TimestampFileTime ||
            (row.Raw(L"pid", &raw) && (!Decimal(raw, pid) || pid > UINT32_MAX)) ||
            !row.Raw(L"evidence", &raw) || !evidence.Parse(raw) ||
            evidence.String(L"type") != std::to_wstring(KNDBG_TIMELINE_EVENT_IMAGE_LOAD) ||
            evidence.String(L"extended_info") != L"true" || !Decimal(evidence.String(L"sequence"), proof.Sequence) || !proof.Sequence ||
            !PositiveHex(evidence.String(L"image_base"), base) || !PositiveHex(evidence.String(L"image_size"), proof.ImageBytes) ||
            !commandinput::IsValidAddressRange(base, proof.ImageBytes) || !PositiveHex(evidence.String(L"file_object"), fileObject) ||
            !ImageFlag(evidence, L"partial_map", proof.PartialMap) || !ImageFlag(evidence, L"system_mode", proof.SystemMode) ||
            (!pid && !proof.SystemMode)) { return {}; }
        proof.ProcessId = static_cast<uint32_t>(pid);
        proof.OriginalSha256 = digest;
        ReadFileId(evidence, proof);
        ReadStreamReference(evidence, proof);
        TimelineGraphEdge edge;
        edge.From = L"image-mapping:" + digest;
        edge.To = proof.VolumeFileIdentity.empty() ? L"file-object-at-load:" + digest :
            L"volume-file:" + proof.VolumeFileIdentity + L":" + digest;
        edge.Kind = L"mapped_from";
        edge.EventCount = 1;
        edge.FirstEventId = edge.LastEventId = id;
        edge.ImageBacking = std::move(proof);
        return edge;
    }

    std::wstring Statement(uint64_t id, const std::wstring& digest)
    {
        return L"{\"event_id\":" + mcpjson::Quote(std::to_wstring(id)) +
            L",\"original_event_sha256\":" + mcpjson::Quote(digest) + L"}";
    }

    std::string ProtectedMessage(const std::wstring& statement)
    {
        return mcpjson::WideToUtf8(std::wstring(TimelineImageBackingPolicy) + L":" + statement);
    }

    std::wstring Envelope(const std::wstring& statement, const std::wstring& protection)
    {
        return L"{\"schema\":" + mcpjson::Quote(TimelineImageBackingPolicy) + L",\"statement\":" + statement +
            L",\"local_protection\":" + mcpjson::Quote(protection) + L"}";
    }

    const wchar_t* ReadReceipt(const std::wstring& path, uint64_t& id, std::wstring& digest, std::wstring& receiptHash)
    {
        size_t bytes = 0;
        std::wstring json;
        if (!evidence_time_receipt::Read(path, json, bytes, receiptHash) || !Digest(receiptHash)) { return L"receipt_unavailable"; }
        return timeline_image_backing::VerifyReceipt(json, bytes, id, digest);
    }

    bool ReadLineId(std::string_view header, uint64_t& id)
    {
        constexpr std::string_view prefix = "{\"eventId\":";
        if (header.size() <= prefix.size() || header.substr(0, prefix.size()) != prefix) { return false; }
        const auto* begin = header.data() + prefix.size();
        const auto* end = header.data() + header.size();
        const auto parsed = std::from_chars(begin, end, id);
        return *begin != '0' && parsed.ec == std::errc{} && parsed.ptr != end && *parsed.ptr == ',';
    }

}

namespace timeline_image_backing
{
    const wchar_t* VerifyReceipt(const std::wstring& json, size_t bytes, uint64_t& id, std::wstring& digest)
    {
        std::wstring statement, seal;
        if (bytes != json.size() || !mcpjson::FindRawValue(json, L"statement", &statement) ||
            !bounded_observation_json::Number(statement, L"event_id", &id) || !id ||
            !mcpjson::GetString(statement, L"original_event_sha256", &digest) || !Digest(digest) ||
            !mcpjson::GetString(json, L"local_protection", &seal) ||
            statement != Statement(id, digest) || json != Envelope(statement, seal)) { return L"invalid_receipt"; }
        return VerifyLocalStatement(ProtectedMessage(statement), seal) ? nullptr : L"local_protection_unverified";
    }

    const wchar_t* VerifyRow(std::string_view row, uint64_t id, const std::wstring& digest, std::optional<TimelineGraphEdge>& edge)
    {
        if (RowHash(row) != digest) { return L"original_bytes_mismatch"; }
        auto selected = FromOriginal(mcpjson::Utf8ToWide(std::string(row)), digest);
        if (!selected || selected->FirstEventId != id) { return L"unqualified_original"; }
        edge = std::move(selected);
        return nullptr;
    }

    const wchar_t* FindOriginal(SchemaArtifact& archive, uint64_t requested, const std::wstring& digest,
        TimelineImageBackingReplay& result, std::string* original)
    {
        const std::string prefix = "{\"eventId\":" + std::to_string(requested) + ",";
        std::array<char, 64 * 1024> block;
        ContentHash membership;
        std::string header, row;
        uint64_t last = 0, line = 1, selectedLine = 0;
        std::optional<TimelineGraphEdge> selected;
        const auto start = GetTickCount64();
        for (uint64_t offset = 0; offset < archive.Bytes();)
        {
            const auto count = static_cast<DWORD>((std::min<uint64_t>)(block.size(), archive.Bytes() - offset));
            DWORD got = 0;
            if (GetTickCount64() - start >= 30000 || !approved_file::ReadAt(archive.Handle(), offset, block.data(), count, &got) ||
                got != count) { return L"archive_read_incomplete"; }
            offset += got;
            if (!membership.Add(reinterpret_cast<const uint8_t*>(block.data()), got)) { return L"archive_hash_unavailable"; }
            std::string_view remaining(block.data(), got);
            while (!remaining.empty())
            {
                const auto end = remaining.find('\n');
                const auto part = remaining.substr(0, end);
                // Retain only the eventId prefix of unrelated rows, even across block boundaries.
                header.append(part.substr(0, 40 - header.size()));
                const auto common = (std::min)(header.size(), prefix.size());
                if (header.compare(0, common, prefix, 0, common) == 0)
                {
                    if (part.size() > MaxEventBytes - row.size()) { return L"source_event_too_large"; }
                    row.append(part);
                }
                if (end == remaining.npos) { break; }
                uint64_t id = 0;
                if (!ReadLineId(header, id) || id <= last) { return L"invalid_archive_order_or_format"; }
                last = id;
                if (id == requested)
                {
                    if (const auto issue = VerifyRow(row, id, digest, selected)) { return issue; }
                    if (original) { *original = std::move(row); }
                    selectedLine = line;
                }
                ++line;
                header.clear();
                row.clear();
                remaining.remove_prefix(end + 1);
            }
        }
        if (!header.empty()) { return L"incomplete_final_line"; }
        if (!selected) { return L"original_event_missing"; }
        if (membership.Finish() != archive.Sha256) { return L"archive_changed_during_lookup"; }
        result.Line = selectedLine;
        result.ArchiveSha256 = archive.Sha256;
        result.Edge = std::move(selected);
        return L"bound";
    }

    void CompareBytes(TimelineImageBackingReplay& result, const std::wstring& sha256, uint64_t bytes)
    {
        const auto& reference = *result.Edge->ImageBacking->Reference;
        result.ReferenceBytes = bytes;
        result.ReferenceSha256 = sha256;
        const bool match = bytes == reference.Bytes && sha256 == reference.Sha256;
        result.ReferenceStatus = match ? reference.Comparison : L"reference_bytes_mismatch";
        result.RetentionVerified = result.RetainedRequested && match;
    }
}

void RecordTimelineImageFileQuery(TimelineEvent& event, const TimelineLiveEvent& load)
{
    const auto& q = load.ImageFile;
    auto& fields = event.Evidence;
    if (!load.ReferenceSha256.empty() && (load.Flags & KNDBG_TIMELINE_IMAGE_FLAG_FILE_ID_REQUESTED))
    {
        const auto& stream = load.ImageStream;
        fields[L"image_stream_reference_sha256"] = load.ReferenceSha256;
        fields[L"image_stream_reference_bytes"] = std::to_wstring(load.ReferenceBytes);
        fields[L"image_stream_read_begin_utc"] = std::to_wstring(load.ReferenceReadBeginUtc);
        fields[L"image_stream_read_end_utc"] = std::to_wstring(load.ReferenceReadEndUtc);
        if (load.ReferenceRetention)
        {
            const auto& retained = *load.ReferenceRetention;
            fields[L"image_stream_store_policy"] = retained.Policy;
            fields[L"image_stream_store_policy_sha256"] = retained.PolicySha256;
            fields[L"image_stream_retained_utc"] = std::to_wstring(retained.VerifiedUtc);
        }
        fields[L"image_stream_comparison"] = stream.Reserved || (!stream.State && (stream.BeginUtc || stream.EndUtc)) ?
            L"invalid_sample" : StreamState(stream.State);
        if (stream.State || stream.BeginUtc || stream.EndUtc)
        {
            fields[L"image_stream_compare_begin_utc"] = std::to_wstring(stream.BeginUtc);
            fields[L"image_stream_compare_end_utc"] = std::to_wstring(stream.EndUtc);
        }
    }
    if (!timeline_image_files::ValidSample(load.Type, load.Flags, load.FileObject, q))
    {
        fields[L"image_file_query"] = L"invalid_sample";
        return;
    }
    switch (q.State)
    {
    case KNDBG_IMAGE_FILE_NOT_REQUESTED: return;
    case KNDBG_IMAGE_FILE_NO_OBJECT: fields[L"image_file_query"] = L"no_file_object"; return;
    case KNDBG_IMAGE_FILE_NOT_RETAINED: fields[L"image_file_query"] = L"reference_not_retained"; return;
    case KNDBG_IMAGE_FILE_CLEANED_UP: fields[L"image_file_query"] = L"file_cleanup_completed"; return;
    }
    fields[L"image_file_query"] = L"queried";
    fields[L"image_file_ntstatus"] = std::to_wstring(q.NtStatus);
    fields[L"image_file_returned_bytes"] = std::to_wstring(q.ReturnedBytes);
    fields[L"image_file_begin_utc"] = std::to_wstring(q.BeginUtc);
    fields[L"image_file_end_utc"] = std::to_wstring(q.EndUtc);
    if (!q.NtStatus && q.ReturnedBytes == timeline_image_files::IdInformationBytes)
    {
        fields[L"image_file_volume_serial"] = std::to_wstring(q.VolumeSerial);
        auto& id = fields[L"image_file_id_128"];
        for (const auto byte : q.FileId)
        {
            id.push_back(L"0123456789abcdef"[byte >> 4]);
            id.push_back(L"0123456789abcdef"[byte & 15]);
        }
    }
}

std::optional<TimelineGraphEdge> TimelineImageBackingEdge(const TimelineEvent& event)
{
    if (event.Origin != TimelineOrigin::KernelRing || event.Domain != L"image" ||
        !event.Evidence.count(L"file_object") || !event.Evidence.count(L"extended_info")) { return {}; }
    const auto json = TimelineEventToJson(event);
    const auto bytes = mcpjson::WideToUtf8(json);
    if (bytes.empty() || bytes.size() > timeline_image_backing::MaxEventBytes) { return {}; }
    return FromOriginal(json, RowHash(bytes));
}

std::wstring TimelineStore::SaveImageBackingReceipt(uint64_t eventId, const std::wstring& originalSha256,
    const std::wstring& newPath) const
{
    TimelineEvent row;
    {
        std::lock_guard<std::mutex> lock(Mutex);
        if (Events.empty() || eventId < Events.front().EventId || eventId - Events.front().EventId >= Events.size())
            { return L"event_not_retained"; }
        row = Events[static_cast<size_t>(eventId - Events.front().EventId)];
    }
    auto edge = TimelineImageBackingEdge(row);
    if (!edge || row.EventId != eventId) { return L"unqualified_event"; }
    if (edge->ImageBacking->OriginalSha256 != originalSha256) { return L"original_bytes_mismatch"; }
    const auto statement = Statement(eventId, originalSha256);
    const auto seal = ProtectLocalStatement(ProtectedMessage(statement));
    if (seal.empty()) { return L"local_protection_unavailable"; }
    size_t written = 0;
    return evidence_time_receipt::Write(newPath, Envelope(statement, seal), evidence_time_receipt::MaximumBytes, written);
}

TimelineImageBackingReplay ReplayTimelineImageBacking(const std::wstring& jsonlPath, const std::wstring& receiptPath,
    const std::wstring& referencePath, bool requireRetained)
{
    TimelineImageBackingReplay result;
    result.RetainedRequested = requireRetained;
    const bool checkReference = requireRetained || !referencePath.empty();
    if (checkReference) { result.ReferenceStatus = L"original_unverified"; }
    uint64_t id = 0;
    std::wstring digest, receiptHash;
    if (const auto status = ReadReceipt(receiptPath, id, digest, receiptHash)) { result.Status = status; return result; }
    std::filesystem::path local;
    symbol_artifacts::Directories parents;
    SchemaArtifact archive;
    if (!symbol_artifacts::LocalRoot(jsonlPath, &local) || !parents.Pin(local.parent_path(), false, FILE_SHARE_READ | FILE_SHARE_WRITE) ||
        !archive.Open(local.wstring(), timeline_image_backing::MaxArchiveBytes)) { result.Status = L"archive_unavailable"; return result; }
    result.Status = timeline_image_backing::FindOriginal(archive, id, digest, result);
    if (result.Edge) { result.ReceiptSha256 = std::move(receiptHash); }
    if (result.Edge && checkReference)
    {
        const auto& reference = result.Edge->ImageBacking->Reference;
        if (!reference) { result.ReferenceStatus = L"comparison_unavailable"; return result; }
        TimelineImageReference supplied;
        if (requireRetained)
        {
            if (!reference->Retention)
            {
                result.ReferenceStatus = reference->InvalidRetention ? L"retention_invalid" : L"retention_not_recorded";
                return result;
            }
            if (const auto issue = supplied.OpenRetained(referencePath, reference->Sha256, *reference->Retention))
                { result.ReferenceStatus = issue; return result; }
        }
        else if (!supplied.Open(referencePath)) { result.ReferenceStatus = L"reference_unavailable"; return result; }
        timeline_image_backing::CompareBytes(result, supplied.File.Sha256, supplied.File.Bytes());
    }
    return result;
}

std::wstring TimelineImageBackingReplayJson(const TimelineImageBackingReplay& result)
{
    std::wstring out = L"{\"schema\":\"kn.timeline_image_backing_replay.v1\",\"status\":" + mcpjson::Quote(result.Status);
    if (result.Edge)
    {
        out += L",\"archive_sha256\":" + mcpjson::Quote(result.ArchiveSha256) +
            L",\"receipt_sha256\":" + mcpjson::Quote(result.ReceiptSha256) + L",\"line\":" + std::to_wstring(result.Line);
    }
    out += L",\"edge\":" + (result.Edge ? TimelineGraphEdgeToJson(*result.Edge) : L"null");
    if (!result.ReferenceStatus.empty())
    {
        out += L",\"reference_stream\":{\"status\":" + mcpjson::Quote(result.ReferenceStatus);
        if (result.RetainedRequested)
        {
            out += result.RetentionVerified ? L",\"retention_verified\":true,\"reference_trust\":\"R-retained\"" :
                L",\"retention_verified\":false";
        }
        if (result.Edge && result.Edge->ImageBacking->Reference && result.Edge->ImageBacking->Reference->Comparison != L"comparison_unavailable")
        {
            out += L",\"recorded_comparison\":" + mcpjson::Quote(result.Edge->ImageBacking->Reference->Comparison);
        }
        if (!result.ReferenceSha256.empty())
        {
            out += L",\"supplied_sha256\":" + mcpjson::Quote(result.ReferenceSha256) +
                L",\"supplied_bytes\":" + mcpjson::Quote(std::to_wstring(result.ReferenceBytes));
            out += result.ReferenceStatus == L"reference_bytes_mismatch" ? L",\"supplied_bytes_match\":false" : L",\"supplied_bytes_match\":true";
        }
        out += L",\"edge\":";
        if (result.ReferenceStatus == L"same_stream")
        {
            const auto& original = result.Edge->ImageBacking->OriginalSha256;
            out += L"{\"kind\":\"mapped_from\",\"scope\":\"compared_file_stream\",\"from\":" + mcpjson::Quote(result.Edge->From) +
                L",\"to\":" + mcpjson::Quote(L"stream-reference:" + result.ReferenceSha256 + L":" + original) + L"}";
        }
        else { out += L"null"; }
        out += L"}";
    }
    return out + L"}";
}
