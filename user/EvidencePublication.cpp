#include "EvidencePublication.h"
#include "BoundedObservationJson.h"
#include "EvidenceOrigin.h"
#include "ObservationWindows.h"
#include "SnapshotBootReceipt.h"
#include "SymbolArtifactCache.h"

namespace
{
    using bounded_observation_json::N;
    constexpr size_t MaxReceiptBytes = 12 * 1024;

    std::wstring FileIdHex(const FILE_ID_INFO& id)
    {
        std::wstring result;
        for (const auto byte : id.FileId.Identifier)
        {
            result += L"0123456789abcdef"[byte >> 4];
            result += L"0123456789abcdef"[byte & 15];
        }
        return result;
    }

    bool Hex(const std::wstring& text, size_t length)
    {
        return text.size() == length && text.find_first_not_of(L"0123456789abcdef") == std::wstring::npos;
    }

    std::wstring Statement(const EvidencePublicationTime& time, const std::wstring& hash, uint64_t volume, const std::wstring& id)
    {
        if (!Hex(hash, 64) || !Hex(id, 32) || id.find_first_not_of(L'0') == std::wstring::npos ||
            !EvidenceOrigin::Id(time.Publisher) || time.Publisher.find_first_not_of(L'0') == std::wstring::npos ||
            !EvidenceOrigin::Id(time.BootId) || time.BootId.find_first_not_of(L'0') == std::wstring::npos || !time.Begin ||
            time.End < time.Begin || time.End > INT64_MAX || !time.Frequency || time.Frequency > INT64_MAX) { return {}; }
        return L"{\"operation\":\"create_new_file_rename\",\"clock\":\"publisher_qpc\",\"publisher_scope\":" +
            mcpjson::Quote(time.Publisher) + L",\"publisher_boot_id\":" + mcpjson::Quote(time.BootId) +
            L",\"frequency_hz\":" + N(time.Frequency) + L",\"begin_qpc\":" + N(time.Begin) + L",\"end_qpc\":" + N(time.End) +
            L",\"comparison_padding_ticks\":\"1\",\"original_bytes_sha256\":" + mcpjson::Quote(hash) +
            L",\"volume_serial\":" + N(volume) + L",\"file_id_128\":" + mcpjson::Quote(id) + L"}";
    }

    std::wstring Envelope(const std::wstring& statement, const std::wstring& protection)
    {
        return L"{\"schema\":\"kn.evidence_publication.v1\",\"statement\":" + statement +
            L",\"local_protection\":" + mcpjson::Quote(protection) + L"}";
    }

    std::string ProtectedMessage(const std::wstring& statement)
    {
        return "kn.evidence_publication.v1:" + mcpjson::WideToUtf8(statement);
    }
}

std::wstring EvidencePublicationPath(const std::wstring& directory, const std::wstring& bundlePath)
{
    return (std::filesystem::path(directory) / (std::filesystem::path(bundlePath).filename().wstring() + L".knpubtime")).wstring();
}

const wchar_t* SaveEvidencePublication(const std::wstring& directory, const std::wstring& bundlePath, const ObservationFilePublication& publication,
    size_t availableBytes, size_t& writtenBytes)
{
    writtenBytes = 0;
    if (!availableBytes) { return L"receipt_budget_exhausted"; }
    static const auto publisher = NewEvidenceScope();
    EvidencePublicationTime time;
    time.Publisher = publisher;
    time.BootId = ObservationBootId();
    time.Begin = publication.BeginQpc;
    time.End = publication.EndQpc;
    time.Frequency = publication.Frequency;
    const auto statement = Statement(time, publication.BytesSha256, publication.FileId.VolumeSerialNumber, FileIdHex(publication.FileId));
    if (statement.empty()) { return L"clock_or_file_identity_unavailable"; }
    const auto protection = ProtectLocalStatement(ProtectedMessage(statement));
    if (protection.empty()) { return L"local_protection_unavailable"; }
    const auto json = Envelope(statement, protection);
    // All fields use bounded ASCII, so this is also the encoded file length.
    if (json.size() > (std::min)(availableBytes, MaxReceiptBytes)) { return L"receipt_budget_exhausted"; }
    std::filesystem::path path;
    symbol_artifacts::Directories parents;
    if (directory.empty() || !symbol_artifacts::LocalRoot(EvidencePublicationPath(directory, bundlePath), &path) ||
        !parents.Pin(path.parent_path(), true, FILE_SHARE_READ | FILE_SHARE_WRITE) ||
        !SaveObservationJson(path.wstring(), json, nullptr)) { return L"receipt_write_failed"; }
    writtenBytes = json.size();
    return L"recorded";
}

EvidencePublicationTime ReadEvidencePublication(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& bytesSha256, const FILE_ID_INFO& fileId)
{
    using bounded_observation_json::Number;
    EvidencePublicationTime time;
    std::wstring json, raw, protection, hash, id;
    uint64_t volume = 0;
    size_t receiptBytes = 0;
    std::filesystem::path path;
    symbol_artifacts::Directories parents;
    if (directory.empty() || !symbol_artifacts::LocalRoot(EvidencePublicationPath(directory, bundlePath), &path) ||
        !parents.Pin(path.parent_path(), false, FILE_SHARE_READ | FILE_SHARE_WRITE) ||
        !ReadAnalystSnapshot(path.wstring(), &json, nullptr, MaxReceiptBytes, &receiptBytes, true, &time.ReceiptSha256))
        { return time; }
    time.Status = L"invalid_receipt";
    if (receiptBytes != json.size() || !Hex(time.ReceiptSha256, 64) || !mcpjson::FindRawValue(json, L"statement", &raw) ||
        !mcpjson::GetString(json, L"local_protection", &protection) || protection.empty() || protection.size() > 8192 ||
        !mcpjson::GetString(raw, L"publisher_scope", &time.Publisher) || !mcpjson::GetString(raw, L"publisher_boot_id", &time.BootId) ||
        !Number(raw, L"frequency_hz", &time.Frequency) || !Number(raw, L"begin_qpc", &time.Begin) || !Number(raw, L"end_qpc", &time.End) ||
        !mcpjson::GetString(raw, L"original_bytes_sha256", &hash) || !Number(raw, L"volume_serial", &volume) ||
        !mcpjson::GetString(raw, L"file_id_128", &id) || raw != Statement(time, hash, volume, id) || json != Envelope(raw, protection))
        { return time; }
    if (!VerifyLocalStatement(ProtectedMessage(raw), protection)) { time.Status = L"local_protection_unverified"; return time; }
    if (!Hex(bytesSha256, 64)) { time.Status = L"original_bytes_unavailable"; return time; }
    if (hash != bytesSha256) { time.Status = L"original_bytes_mismatch"; return time; }
    const auto currentId = FileIdHex(fileId);
    if (currentId.find_first_not_of(L'0') == std::wstring::npos) { time.Status = L"original_file_identity_unavailable"; return time; }
    if (volume != fileId.VolumeSerialNumber || id != currentId) { time.Status = L"original_file_identity_mismatch"; return time; }
    time.Status = L"bound";
    time.Statement = std::move(raw);
    return time;
}

std::wstring EvidencePublicationOrder(const EvidencePublicationTime& left, const EvidencePublicationTime& right)
{
    if (left.Statement.empty() || right.Statement.empty()) { return L"unestablished"; }
    if (left.Publisher != right.Publisher || left.BootId != right.BootId || left.Frequency != right.Frequency)
        { return L"different_publisher_clock"; }
    // Widen both brackets by a counter tick before comparing across threads.
    if (left.End + 1 < right.Begin - 1) { return L"left_before_right"; }
    if (right.End + 1 < left.Begin - 1) { return L"right_before_left"; }
    return L"indeterminate_within_bounds";
}
