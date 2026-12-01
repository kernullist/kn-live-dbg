#include "ProcessImageSourceReceipt.h"
#include "ReferenceArtifact.h"

#include "BoundedObservationJson.h"
#include "CommandInput.h"
#include "ImageVerificationRecipe.h"
#include "ObservationWindows.h"
#include "SnapshotBootReceipt.h"
#include "SnapshotModel.h"

#include <cstring>
#include <string_view>

namespace
{
    namespace json = bounded_observation_json;
    constexpr wchar_t Policy[] = L"kn.process_primary_image_file.v1";
    constexpr ULONG ProcessImageFileMappingClass = 44;
    using QueryProcess = LONG (NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

    struct Observation
    {
        std::wstring Step, FileId, RecipeHash, ReferenceHash, BootId;
        DWORD Pid = 0, Code = 0;
        uint64_t Creation = 0, Started = 0, Returned = 0;
    };

    uint64_t Now()
    {
        FILETIME time{};
        GetSystemTimePreciseAsFileTime(&time);
        return ProcessHandleFileTime(time);
    }

    bool Hash(const std::wstring& digest)
    {
        return digest.size() == 64 && digest.find_first_not_of(L"0123456789abcdef") == digest.npos;
    }

    bool VolumeFileId(const std::wstring& value, bool requireUsable)
    {
        const auto colon = value.find(L':');
        uint64_t volume = 0;
        if (colon == value.npos || colon > 20 || value.size() - colon != 33) { return false; }
        const auto serial = value.substr(0, colon);
        return commandinput::ParseDigits(serial, 10, &volume) && serial == std::to_wstring(volume) &&
            value.find_first_not_of(L"0123456789abcdef", colon + 1) == value.npos &&
            (!requireUsable || (volume && value.find_first_not_of(L'0', colon + 1) != value.npos));
    }

    const wchar_t* Domain(const std::wstring& step)
    {
        if (step == L"compare_creation_image") { return L"ntstatus"; }
        if (step == L"check_file_id") { return L"collector"; }
        if (step == L"reopen_file" || step == L"query_file_id" || step == L"resolve_query") { return L"win32"; }
        return nullptr;
    }

    std::wstring Statement(const Observation& o)
    {
        return L"{\"recipe_sha256\":" + mcpjson::Quote(o.RecipeHash) + L",\"reference_sha256\":" + mcpjson::Quote(o.ReferenceHash) +
            L",\"original_file_identity\":" + mcpjson::Quote(o.FileId) + L",\"boot_id\":" + mcpjson::Quote(o.BootId) +
            L",\"pid\":" + json::N(o.Pid) +
            L",\"creation_filetime\":" + json::N(o.Creation) + L",\"started_filetime\":" + json::N(o.Started) +
            L",\"returned_filetime\":" + json::N(o.Returned) + L",\"step\":" + mcpjson::Quote(o.Step) +
            L",\"status_domain\":" + mcpjson::Quote(Domain(o.Step)) + L",\"status_code\":" + json::N(o.Code) + L"}";
    }

    std::string ProtectedMessage(const std::wstring& statement)
    {
        return mcpjson::WideToUtf8(std::wstring(Policy) + L":" + statement);
    }

    std::wstring Envelope(const std::wstring& statement, const std::wstring& seal)
    {
        return L"{\"schema\":" + mcpjson::Quote(Policy) + L",\"statement\":" + statement +
            L",\"local_protection\":" + mcpjson::Quote(seal) + L"}";
    }

    void Compare(HANDLE process, HANDLE original, const FILE_ID_INFO& expected, Observation& o)
    {
        // This information class checks FILE_EXECUTE | SYNCHRONIZE on the input
        // file. ReOpenFile keeps the original object selected by the read lease.
        const auto raw = ReOpenFile(original, FILE_EXECUTE | SYNCHRONIZE | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ, FILE_FLAG_OPEN_REPARSE_POINT);
        if (raw == INVALID_HANDLE_VALUE) { o.Code = GetLastError(); o.Step = L"reopen_file"; return; }
        const std::unique_ptr<void, decltype(&CloseHandle)> held(raw, &CloseHandle);
        FILE_ID_INFO id{};
        if (!GetFileInformationByHandleEx(raw, FileIdInfo, &id, sizeof(id)))
            { o.Code = GetLastError(); o.Step = L"query_file_id"; return; }
        if (std::memcmp(&id, &expected, sizeof(id)) || !VolumeFileId(o.FileId, true)) { o.Step = L"check_file_id"; return; }
        const auto library = GetModuleHandleW(L"ntdll.dll");
        if (!library) { o.Code = GetLastError(); o.Step = L"resolve_query"; return; }
        const auto query = reinterpret_cast<QueryProcess>(GetProcAddress(library, "NtQueryInformationProcess"));
        if (!query) { o.Code = GetLastError(); o.Step = L"resolve_query"; return; }
        HANDLE input = raw;
        o.Step = L"compare_creation_image";
        o.Code = static_cast<DWORD>(query(process, ProcessImageFileMappingClass, &input, sizeof(input), nullptr));
    }

    bool Parse(const std::wstring& receipt, Observation& o, std::wstring& statement, std::wstring& seal)
    {
        if (receipt.size() > 12 * 1024 || !mcpjson::FindRawValue(receipt, L"statement", &statement) ||
            !mcpjson::GetString(receipt, L"local_protection", &seal) || !mcpjson::GetString(statement, L"step", &o.Step) ||
            !Domain(o.Step) || !mcpjson::GetString(statement, L"recipe_sha256", &o.RecipeHash) || !Hash(o.RecipeHash) ||
            !mcpjson::GetString(statement, L"reference_sha256", &o.ReferenceHash) || !Hash(o.ReferenceHash) ||
            !mcpjson::GetString(statement, L"original_file_identity", &o.FileId) || !VolumeFileId(o.FileId, false) ||
            !mcpjson::GetString(statement, L"boot_id", &o.BootId) || (!o.BootId.empty() && !SnapshotHasBootGuid(o.BootId)) ||
            !json::Number(statement, L"pid", &o.Pid) || !o.Pid || !json::Number(statement, L"creation_filetime", &o.Creation) || !o.Creation ||
            !json::Number(statement, L"started_filetime", &o.Started) || !o.Started ||
            !json::Number(statement, L"returned_filetime", &o.Returned) || !o.Returned || !json::Number(statement, L"status_code", &o.Code))
            { return false; }
        if ((o.Step == L"compare_creation_image" && !VolumeFileId(o.FileId, true)) ||
            (o.Step == L"check_file_id" && o.Code) || (std::wstring_view(Domain(o.Step)) == L"win32" && !o.Code)) { return false; }
        return statement == Statement(o) && receipt == Envelope(statement, seal);
    }
}

std::wstring ReferenceArtifact::CapturePrimaryImageFileReceipt(HANDLE process, const std::wstring& recipeSha256) const
{
    const auto identity = ReadProcessHandleIdentity(process);
    if (!identity.Created || identity.Error || !Content || !Hash(recipeSha256)) { return {}; }
    Observation o;
    o.Pid = identity.Pid;
    o.Creation = identity.Created;
    o.RecipeHash = recipeSha256;
    o.ReferenceHash = Sha256();
    o.FileId = FileIdentity();
    if (SnapshotHasBootGuid(ObservationBootId())) { o.BootId = ObservationBootId(); }
    o.Started = Now();
    Compare(process, File, Identity, o);
    o.Returned = Now();
    const auto statement = Statement(o);
    return Envelope(statement, ProtectLocalStatement(ProtectedMessage(statement)));
}

std::wstring ReplayPrimaryImageFile(const std::wstring& receipt, const ImageVerificationRecipe& recipe,
    const std::wstring& recipeSha256, const std::wstring& reportSha256, ReplayedProcessCreationImage* verified)
{
    if (verified) { *verified = {}; }
    const auto unavailable = [](const wchar_t* status)
    {
        return L"{\"status\":" + mcpjson::Quote(status) + L",\"edge\":null}";
    };
    Observation o;
    std::wstring statement, seal;
    if (receipt == L"null") { return unavailable(L"not_measured"); }
    if (!Parse(receipt, o, statement, seal)) { return unavailable(L"invalid_receipt"); }
    if (!VerifyLocalStatement(ProtectedMessage(statement), seal)) { return unavailable(L"local_protection_unverified"); }
    const auto target = L"process:" + std::to_wstring(o.Pid) + L":" + std::to_wstring(o.Creation);
    if (target != recipe.ReadSet.TargetId || o.RecipeHash != recipeSha256 || o.ReferenceHash != recipe.ReferenceSha256 ||
        o.FileId != recipe.OriginalFileIdentity) { return unavailable(L"original_mismatch"); }
    const bool same = o.Step == L"compare_creation_image" && o.Code == 0;
    const auto status = same ? L"bound" : o.Step == L"compare_creation_image" ? L"not_established" : L"query_unavailable";
    std::wstring result = L"{\"status\":" + mcpjson::Quote(status) + L",\"statement\":" + statement + L",\"edge\":";
    if (!same) { return result + L"null}"; }
    // The receipt scopes the observed file object. Windows can reuse an ID
    // after deletion, even if the next query runs on the same boot and volume.
    const auto sourceScope = o.BootId.empty() ? recipeSha256 : o.BootId;
    const auto image = L"process-creation-image:" + sourceScope + L":" + std::to_wstring(o.Pid) + L":" + std::to_wstring(o.Creation);
    if (verified) { *verified = {o.BootId, image, o.Pid, o.Creation}; }
    return result + L"{\"kind\":\"mapped_from\",\"scope\":\"process_creation_image\",\"from\":" + mcpjson::Quote(image) +
        L",\"to\":" + mcpjson::Quote(L"volume-file:" + o.FileId + L":" + recipeSha256) + L",\"target_id\":" + mcpjson::Quote(target) +
        L",\"policy\":" + mcpjson::Quote(Policy) +
        L",\"report_sha256\":" + mcpjson::Quote(reportSha256) + L",\"receipt_pointer\":\"/primary_image_file/statement\"}}";
}
