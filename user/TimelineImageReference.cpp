#include "TimelineImageReference.h"
#include "TimelineModel.h"
#include "EvidenceArtifactPublication.h"

namespace fs = std::filesystem;

bool TimelineImageReference::Retain(const std::wstring& storeRoot, std::wstring* error)
{
    const auto fail = [&](const wchar_t* reason) { if (error) { *error = reason; } return false; };
    if (File.Sha256.empty() || Retention) { return fail(L"Image reference unavailable or already retained"); }
    auto privacy = std::make_unique<EvidencePrivacyGuard>();
    EvidencePrivacyReport policy;
    fs::path root;
    if (!symbol_artifacts::LocalRoot(storeRoot, &root) || !privacy->Open(root.wstring(), false, &policy))
        { return fail(L"Cannot verify the private reference store"); }
    FILE_ATTRIBUTE_TAG_INFO source{};
    if (!GetFileInformationByHandleEx(File.Handle(), FileAttributeTagInfo, &source, sizeof(source)))
        { return fail(L"Cannot verify the reference file's encryption attributes"); }
    if ((source.FileAttributes & FILE_ATTRIBUTE_ENCRYPTED) && !policy.EfsRequired)
        { return fail(L"An encrypted reference requires an EFS private store"); }
    ReferenceArtifact bytes;
    if (!bytes.OpenHandle(File.Handle(), nullptr) || bytes.Bytes().size() != File.Bytes() || bytes.Sha256() != File.Sha256)
        { return fail(L"Cannot reproduce the reference bytes from the held file"); }
    const auto path = fs::path(policy.RootPath) / (File.Sha256 + L".knstreamref");
    std::unique_ptr<SchemaArtifact> blob;
    bool created = false;
    if (!evidence_artifact_publication::Retain(path, bytes.Bytes(), File.Sha256, *privacy, &blob, &created))
        { return fail(L"Cannot publish or verify the private reference blob"); }
    if (!DistinctLocalFileHandles(File.Handle(), blob->Handle()))
        { return fail(L"The retained blob must be independent of the source file"); }
    const auto verified = TimelineControlUtc();
    if (!ReadBeginUtc || ReadEndUtc < ReadBeginUtc || verified < ReadEndUtc)
        { return fail(L"Reference retention clock order could not be verified"); }
    Retention = std::make_shared<TimelineReferenceRetention>(TimelineReferenceRetention{policy.Policy, policy.PolicySha256, verified});
    Store = std::move(privacy);
    RetainedFile = std::move(blob);
    return true;
}

const wchar_t* TimelineImageReference::OpenRetained(const std::wstring& name, const std::wstring& expectedHash,
    const TimelineReferenceRetention& retention)
{
    fs::path path;
    if (!symbol_artifacts::LocalRoot(name, &path) ||
        _wcsicmp(path.filename().c_str(), (expectedHash + L".knstreamref").c_str()) != 0) { return L"retained_name_mismatch"; }
    Store = std::make_unique<EvidencePrivacyGuard>();
    EvidencePrivacyReport policy;
    if (!Store->Open(path.parent_path().wstring(), false, &policy)) { return L"retained_store_unavailable"; }
    if (policy.Policy != retention.Policy || policy.PolicySha256 != retention.PolicySha256) { return L"retained_policy_mismatch"; }
    const auto raw = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL, nullptr);
    if (raw == INVALID_HANDLE_VALUE) { return L"reference_unavailable"; }
    const evidence_artifact_publication::Handle member(raw, &CloseHandle);
    if (!Store->CheckFile(raw)) { return L"retained_file_protection_mismatch"; }
    if (!File.OpenHandle(raw, ReferenceArtifactMaxBytes, approved_file::Access::Duplicate)) { return L"reference_unavailable"; }
    return nullptr;
}
