#include "TimelineImageBacking.h"
#include "TimelineImageReference.h"
#include "ArtifactOutput.h"
#include "EvidenceTimeReceipt.h"
#include "McpJson.h"
#include "SnapshotBootReceipt.h"
#include <array>
#include <iostream>

namespace fs = std::filesystem;
namespace backing = timeline_image_backing;

namespace
{
    // Little-endian Windows format. The local packaging statement covers the entire header
    // and four length-delimited originals. The original event keeps its separate capture receipt.
    struct Header
    {
        char Magic[8];
        uint64_t Line;
        uint32_t RequireEfs, RowBytes, ReceiptBytes, PolicyBytes, ReferenceBytes, Reserved;
        char TimelineSha256[64];
    };
    static_assert(sizeof(Header) == 104 && offsetof(Header, TimelineSha256) == 40);
    constexpr char Magic[] = "KNTLIMG1";
    constexpr size_t MaxPolicy = 4096, MaxSeal = 8192;
    constexpr uint64_t MaxPackage = sizeof(Header) + backing::MaxEventBytes + evidence_time_receipt::MaximumBytes +
        MaxPolicy + ReferenceArtifactMaxBytes + MaxSeal;

    struct Result
    {
        TimelineImageBackingReplay Observation;
        std::wstring PackageHash;
        bool RequireEfs = false;
    };

    bool Digest(const std::wstring& value)
    {
        return value.size() == 64 && value.find_first_not_of(L"0123456789abcdef") == value.npos;
    }

    std::wstring Hash(std::string_view bytes)
    {
        ContentHash hash;
        return hash.Add(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size()) ? hash.Finish() : std::wstring{};
    }

    bool ReadExact(HANDLE file, uint64_t offset, void* output, size_t bytes)
    {
        DWORD got = 0;
        return bytes <= MAXDWORD && approved_file::ReadAt(file, offset, output, static_cast<DWORD>(bytes), &got) && got == bytes;
    }

    bool OpenOriginal(const std::wstring& name, uint64_t limit, symbol_artifacts::Directories& pins, SchemaArtifact& file)
    {
        fs::path path;
        return symbol_artifacts::LocalRoot(name, &path) && pins.Pin(path.parent_path(), false) && file.Open(path.wstring(), limit);
    }

    bool EncryptionAllowed(HANDLE file, const EvidencePrivacyReport& destination)
    {
        FILE_ATTRIBUTE_TAG_INFO attrs{};
        return GetFileInformationByHandleEx(file, FileAttributeTagInfo, &attrs, sizeof(attrs)) &&
            (destination.EfsRequired || !(attrs.FileAttributes & FILE_ATTRIBUTE_ENCRYPTED));
    }

    bool PackageFile(HANDLE file, EvidencePrivacyGuard& store, const EvidencePrivacyReport& destination)
    {
        FILE_ATTRIBUTE_TAG_INFO attrs{};
        if (!store.CheckFile(file) || !GetFileInformationByHandleEx(file, FileAttributeTagInfo, &attrs, sizeof(attrs)) ||
            (attrs.FileAttributes & (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)) ||
            (!destination.EfsRequired && (attrs.FileAttributes & FILE_ATTRIBUTE_ENCRYPTED))) { return false; }
        alignas(FILE_STREAM_INFO) std::array<uint8_t, 1024> buffer{};
        if (!GetFileInformationByHandleEx(file, FileStreamInfo, buffer.data(), static_cast<DWORD>(buffer.size()))) { return false; }
        const auto info = reinterpret_cast<const FILE_STREAM_INFO*>(buffer.data());
        constexpr wchar_t unnamed[] = L"::$DATA";
        return !info->NextEntryOffset && info->StreamNameLength == sizeof(unnamed) - sizeof(wchar_t) &&
            std::memcmp(info->StreamName, unnamed, info->StreamNameLength) == 0;
    }

    std::string PackagingStatement(const std::wstring& payloadHash)
    {
        return "kn.timeline_image_archive.v1:" + mcpjson::WideToUtf8(payloadHash);
    }

    const wchar_t* Inspect(const fs::path& path, EvidencePrivacyGuard& store, const EvidencePrivacyReport& destination,
        const std::wstring& expectedFile, const std::wstring& expectedPayload, Result& result)
    {
        const auto raw = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL, nullptr);
        if (raw == INVALID_HANDLE_VALUE) { return L"package_unavailable"; }
        const std::unique_ptr<void, decltype(&CloseHandle)> file(raw, CloseHandle);
        if (!PackageFile(raw, store, destination)) { return L"package_file_protection_mismatch"; }
        Header header{};
        LARGE_INTEGER size{};
        if (!GetFileSizeEx(raw, &size) || size.QuadPart <= static_cast<LONGLONG>(sizeof(Header)) || static_cast<uint64_t>(size.QuadPart) > MaxPackage ||
            !ReadExact(raw, 0, &header, sizeof(header))) { return L"invalid_package_size"; }
        const std::wstring timelineHash(std::begin(header.TimelineSha256), std::end(header.TimelineSha256));
        if (std::memcmp(header.Magic, Magic, sizeof(header.Magic)) || header.Reserved || header.RequireEfs > 1 ||
            !header.Line || !Digest(timelineHash) || !header.RowBytes || header.RowBytes > backing::MaxEventBytes ||
            !header.ReceiptBytes || header.ReceiptBytes > evidence_time_receipt::MaximumBytes ||
            !header.PolicyBytes || header.PolicyBytes > MaxPolicy || !header.ReferenceBytes ||
            header.ReferenceBytes > ReferenceArtifactMaxBytes) { return L"invalid_package_header"; }
        if (header.RequireEfs && !destination.EfsRequired) { return L"package_requires_efs"; }
        const size_t payload = sizeof(Header) + header.RowBytes + header.ReceiptBytes + header.PolicyBytes + header.ReferenceBytes;
        const size_t total = static_cast<size_t>(size.QuadPart);
        if (total <= payload || total - payload > MaxSeal) { return L"invalid_package_extent"; }
        std::string bytes(total, '\0');
        if (!ReadExact(raw, 0, bytes.data(), bytes.size()) || std::memcmp(bytes.data(), &header, sizeof(header)))
            { return L"package_read_incomplete"; }
        std::string_view all(bytes);
        const auto complete = Hash(all);
        if (complete.empty() || (!expectedFile.empty() && complete != expectedFile)) { return L"package_digest_mismatch"; }
        const auto payloadHash = Hash(all.substr(0, payload));
        if (payloadHash.empty() || (!expectedPayload.empty() && payloadHash != expectedPayload)) { return L"package_inputs_differ"; }
        const auto seal = all.substr(payload);
        if (!VerifyLocalStatement(PackagingStatement(payloadHash), std::wstring(seal.begin(), seal.end())))
            { return L"packaging_protection_unverified"; }

        auto members = all.substr(sizeof(Header));
        const auto take = [&](size_t length) { auto member = members.substr(0, length); members.remove_prefix(length); return member; };
        const auto row = take(header.RowBytes), receipt = take(header.ReceiptBytes), policy = take(header.PolicyBytes);
        const auto reference = take(header.ReferenceBytes);
        TimelineImageBackingReplay observed;
        uint64_t id = 0;
        std::wstring digest;
        if (const auto issue = backing::VerifyReceipt(mcpjson::Utf8ToWide(std::string(receipt)), receipt.size(), id, digest)) { return issue; }
        if (const auto issue = backing::VerifyRow(row, id, digest, observed.Edge)) { return issue; }
        const auto& recorded = observed.Edge->ImageBacking->Reference;
        if (!recorded || !recorded->Retention) { return L"retention_unverified"; }
        if (recorded->Retention->PolicySha256 != Hash(policy)) { return L"origin_policy_mismatch"; }
        if (recorded->Retention->Policy == L"kn.current_principal_efs.v1" && !header.RequireEfs) { return L"origin_requires_efs"; }
        observed.RetainedRequested = true;
        backing::CompareBytes(observed, Hash(reference), reference.size());
        if (!observed.RetentionVerified) { return L"reference_bytes_mismatch"; }
        observed.Status = L"bound";
        observed.Line = header.Line;
        observed.ArchiveSha256 = timelineHash;
        observed.ReceiptSha256 = Hash(receipt);
        if (observed.ReceiptSha256.empty()) { return L"receipt_hash_unavailable"; }
        result.Observation = std::move(observed);
        result.PackageHash = complete;
        result.RequireEfs = header.RequireEfs != 0;
        return nullptr;
    }

    const wchar_t* Pack(const std::vector<std::wstring>& args, const fs::path& target, EvidencePrivacyGuard& store,
        const EvidencePrivacyReport& destination, Result& result)
    {
        symbol_artifacts::Directories pins;
        SchemaArtifact timeline, receipt;
        if (!OpenOriginal(args[3], evidence_time_receipt::MaximumBytes, pins, receipt)) { return L"receipt_unavailable"; }
        std::string envelope(static_cast<size_t>(receipt.Bytes()), '\0');
        if (!ReadExact(receipt.Handle(), 0, envelope.data(), envelope.size()) || Hash(envelope) != receipt.Sha256)
            { return L"receipt_read_incomplete"; }
        uint64_t id = 0;
        std::wstring digest;
        if (const auto issue = backing::VerifyReceipt(mcpjson::Utf8ToWide(envelope), envelope.size(), id, digest)) { return issue; }
        if (!OpenOriginal(args[2], backing::MaxArchiveBytes, pins, timeline)) { return L"archive_unavailable"; }
        TimelineImageBackingReplay original;
        std::string row;
        const auto status = backing::FindOriginal(timeline, id, digest, original, &row);
        if (!original.Edge) { return status; }
        const auto& recorded = original.Edge->ImageBacking->Reference;
        if (!recorded || !recorded->Retention) { return L"retention_unverified"; }
        TimelineImageReference reference;
        if (const auto issue = reference.OpenRetained(args[4], recorded->Sha256, *recorded->Retention)) { return issue; }
        if (reference.File.Sha256 != recorded->Sha256 || reference.File.Bytes() != recorded->Bytes) { return L"reference_bytes_mismatch"; }
        SchemaArtifact policy;
        fs::path blob;
        if (!symbol_artifacts::LocalRoot(args[4], &blob) || !policy.Open((blob.parent_path() / L"store.knprivacy").wstring(), MaxPolicy) ||
            !reference.Store->CheckFile(policy.Handle()) || policy.Sha256 != recorded->Retention->PolicySha256)
            { return L"origin_policy_mismatch"; }
        for (const auto file : {timeline.Handle(), receipt.Handle(), reference.File.Handle(), policy.Handle()})
        {
            if (!EncryptionAllowed(file, destination)) { return L"source_requires_efs"; }
        }

        Header header{};
        std::memcpy(header.Magic, Magic, sizeof(header.Magic));
        header.Line = original.Line;
        header.RequireEfs = destination.EfsRequired ? 1 : 0;
        header.RowBytes = static_cast<uint32_t>(row.size());
        header.ReceiptBytes = static_cast<uint32_t>(envelope.size());
        header.PolicyBytes = static_cast<uint32_t>(policy.Bytes());
        header.ReferenceBytes = static_cast<uint32_t>(reference.File.Bytes());
        const auto timelineHash = mcpjson::WideToUtf8(original.ArchiveSha256);
        if (timelineHash.size() != sizeof(header.TimelineSha256)) { return L"archive_hash_unavailable"; }
        std::memcpy(header.TimelineSha256, timelineHash.data(), timelineHash.size());
        const size_t size = sizeof(header) + row.size() + envelope.size() + header.PolicyBytes + header.ReferenceBytes;
        std::string bytes;
        bytes.reserve(size + MaxSeal);
        bytes.append(reinterpret_cast<const char*>(&header), sizeof(header)).append(row).append(envelope);
        const auto readMember = [&](SchemaArtifact& member)
        {
            const auto offset = bytes.size(), count = static_cast<size_t>(member.Bytes());
            bytes.resize(offset + count);
            return ReadExact(member.Handle(), 0, bytes.data() + offset, count) && Hash(std::string_view(bytes).substr(offset)) == member.Sha256;
        };
        if (!readMember(policy) || !readMember(reference.File)) { return L"retained_member_read_incomplete"; }
        const auto payloadHash = Hash(bytes);
        if (payloadHash.empty()) { return L"package_hash_unavailable"; }
        const auto inspectWinner = [&]()
        {
            std::string().swap(bytes);
            return Inspect(target, store, destination, {}, payloadHash, result);
        };
        if (GetFileAttributesW(target.c_str()) != INVALID_FILE_ATTRIBUTES) { return inspectWinner(); }
        if (GetLastError() != ERROR_FILE_NOT_FOUND) { return L"package_destination_unavailable"; }
        const auto seal = ProtectLocalStatement(PackagingStatement(payloadHash));
        if (seal.empty() || seal.size() > MaxSeal) { return L"packaging_protection_unavailable"; }
        bytes.append(mcpjson::WideToUtf8(seal));
        // Re-open the winner and verify the complete signed contents on disk. A retry can
        // reuse a separately sealed copy of these exact inputs, never replace another case.
        if (!PublishNewArtifactAt(target.wstring(), reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size(),
            [&](HANDLE file) { return PackageFile(file, store, destination); }) &&
            GetFileAttributesW(target.c_str()) == INVALID_FILE_ATTRIBUTES) { return L"package_publication_failed"; }
        return inspectWinner();
    }
}

int RunTimelineImageArchiveCommand(const std::vector<std::wstring>& args, bool pack)
{
    std::wstring pin;
    if (!pack && args.size() == 4 && args[3].size() == 64)
    {
        pin = args[3];
        for (auto& c : pin) { if (c >= L'A' && c <= L'F') { c += L'a' - L'A'; } }
    }
    if ((pack && args.size() != 6) || (!pack && !Digest(pin)))
    {
        // A misplaced operand can designate a private file outside the expected slots.
        if (GetFileType(GetStdHandle(STD_ERROR_HANDLE)) != FILE_TYPE_DISK)
        {
            std::wcerr << (pack ? L"usage: --offline !timeline pack-mapped-from <timeline.jsonl> <receipt.knimagemap> <blob.knstreamref> <case.kntimeline>\n" :
                L"usage: --offline !timeline replay-mapped-from <case.kntimeline> <package-sha256>\n");
        }
        return 2;
    }
    std::vector<std::wstring> paths(args.begin() + 2, pack ? args.end() : args.begin() + 3);
    const size_t firstStorePath = pack ? 4 : 2, lastStorePath = pack ? 5 : 2;
    for (size_t i = firstStorePath; i <= lastStorePath && i < args.size(); ++i)
    {
        paths.push_back((fs::path(args[i]).parent_path() / L"store.knprivacy").wstring());
    }
    std::vector<DistinctArtifactInput> guards(paths.size() * 2);
    size_t used = 0;
    for (DWORD stream : {STD_OUTPUT_HANDLE, STD_ERROR_HANDLE})
    {
        const auto sink = GetStdHandle(stream);
        if (GetFileType(sink) != FILE_TYPE_DISK) { continue; }
        for (const auto& path : paths)
        {
            if (!guards[used++].Hold(sink, path, true)) { return 2; }
        }
    }
    Result result;
    EvidencePrivacyGuard store;
    EvidencePrivacyReport destination;
    fs::path path;
    const wchar_t* issue = nullptr;
    if (!symbol_artifacts::LocalRoot(pack ? args[5] : args[2], &path) || _wcsicmp(path.extension().c_str(), L".kntimeline"))
        { issue = L"package_name_rejected"; }
    else if (!store.Open(path.parent_path().wstring(), false, &destination)) { issue = L"package_store_unavailable"; }
    else
    {
        try { issue = pack ? Pack(args, path, store, destination, result) : Inspect(path, store, destination, pin, {}, result); }
        catch (const std::bad_alloc&) { issue = L"insufficient_memory"; }
    }
    std::wstring json = L"{\"schema\":\"kn.timeline_image_archive.v1\",\"status\":" +
        mcpjson::Quote(issue ? L"rejected" : (pack ? L"archived" : L"replayed"));
    if (issue) { json += L",\"reason\":" + mcpjson::Quote(issue); }
    else
    {
        json += L",\"package_sha256\":" + mcpjson::Quote(result.PackageHash) +
            L",\"package_requires_efs\":" + std::wstring(result.RequireEfs ? L"true" : L"false") +
            L",\"current_store_policy\":" + mcpjson::Quote(destination.Policy) +
            L",\"current_store_policy_sha256\":" + mcpjson::Quote(destination.PolicySha256) +
            L",\"included_events\":1,\"source_timeline_membership\":\"locally_attested_at_pack\",\"observation\":" +
            TimelineImageBackingReplayJson(result.Observation);
    }
    std::wcout << json << L"}" << std::endl;
    if (!std::wcout) { return 2; }
    return issue ? 1 : 0;
}
