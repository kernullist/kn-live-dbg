#include "ReferenceArtifact.h"
#include "ResidentRead.h"
#include "ContentHash.h"
#include <algorithm>
#include <cstddef>
#include <cstring>
#include <filesystem>
#include <memory>
#include <new>
#include <string_view>
#include <winternl.h>

namespace
{
    constexpr DWORD ResidentFileAccess = FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;

    template<typename Function>
    Function NativeFileFunction(const char* name)
    {
        const auto entry = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), name);
        Function function = nullptr;
        static_assert(sizeof(function) == sizeof(entry));
        std::memcpy(&function, &entry, sizeof(function));
        return function;
    }

    std::wstring LocalPath(const std::wstring& path)
    {
        if (path.empty() || path.size() > 30000 || path.find(L'\0') != std::wstring::npos ||
            path.rfind(L"\\\\", 0) == 0 || path.rfind(L"\\??\\", 0) == 0)
        {
            return L"";
        }
        std::error_code error;
        auto absolute = std::filesystem::absolute(path, error).wstring();
        return !error && absolute.size() > 3 && absolute.size() <= 30000 && absolute[1] == L':' &&
            absolute.find(L':', 2) == std::wstring::npos ? absolute : L"";
    }

    void Stage(ResidentReadReceipt* receipt, const wchar_t* stage)
    {
        if (receipt)
        {
            receipt->Stage = stage;
            receipt->Status = L"interrupted";
        }
    }

    bool Failed(ResidentReadReceipt* receipt, const wchar_t* status, DWORD error = ERROR_SUCCESS)
    {
        if (receipt)
        {
            receipt->Status = status;
            receipt->Win32Error = error;
        }
        return false;
    }

    bool FailedQuery(ResidentReadReceipt* receipt, const wchar_t* status, NTSTATUS result)
    {
        if (receipt)
        {
            receipt->FailedQueryStatus = static_cast<ULONG>(result);
        }
        return Failed(receipt, status);
    }

    bool OnLocalDevice(HANDLE file, ResidentReadReceipt* receipt = nullptr)
    {
        if (file == nullptr || file == INVALID_HANDLE_VALUE)
        {
            return Failed(receipt, L"invalid_handle");
        }
        using QueryFile = NTSTATUS (NTAPI*)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);
        const auto queryFile = NativeFileFunction<QueryFile>("NtQueryInformationFile");
        constexpr ULONG fileIsRemoteDeviceInformation = 51; // WDK FILE_INFORMATION_CLASS, answered by the I/O manager.
        IO_STATUS_BLOCK result{};
        BOOLEAN remote = TRUE;
        if (!queryFile)
        {
            return Failed(receipt, L"device_query_unavailable");
        }
        const auto status = queryFile(file, &result, &remote, sizeof(remote), fileIsRemoteDeviceInformation);
        if (status != 0)
        {
            return FailedQuery(receipt, L"device_query_failed", status);
        }
        if (result.Information != sizeof(remote))
        {
            return Failed(receipt, L"device_query_incomplete");
        }
        return !remote || Failed(receipt, L"remote_device");
    }

    bool ResidentLocalDiskFile(HANDLE file, bool requireReadAccess = true, ResidentReadReceipt* receipt = nullptr)
    {
        if (file == nullptr || file == INVALID_HANDLE_VALUE)
        {
            return Failed(receipt, L"invalid_handle");
        }
        // Only the input reader reopens a handle. Never upgrade its access.
        if (requireReadAccess)
        {
            const auto query = NativeFileFunction<decltype(&NtQueryObject)>("NtQueryObject");
            PUBLIC_OBJECT_BASIC_INFORMATION access{};
            if (!query)
            {
                return Failed(receipt, L"access_query_unavailable");
            }
            const auto status = query(file, ObjectBasicInformation, &access, sizeof(access), nullptr);
            if (status != 0)
            {
                return FailedQuery(receipt, L"access_query_failed", status);
            }
            if ((access.GrantedAccess & ResidentFileAccess) != ResidentFileAccess)
            {
                return Failed(receipt, L"read_access_missing");
            }
        }
        if (!OnLocalDevice(file, receipt))
        {
            return false;
        }
        if (GetFileType(file) != FILE_TYPE_DISK)
        {
            return Failed(receipt, L"not_disk_file");
        }
        std::wstring path(32768, L'\0');
        const DWORD size = GetFinalPathNameByHandleW(file, path.data(), static_cast<DWORD>(path.size()),
            FILE_NAME_OPENED | VOLUME_NAME_GUID);
        if (!size)
        {
            return Failed(receipt, L"volume_path_failed", GetLastError());
        }
        if (size >= path.size())
        {
            return Failed(receipt, L"volume_path_too_long");
        }
        path.resize(size);
        const auto volumeEnd = path.find(L"}\\");
        if (path.rfind(L"\\\\?\\Volume{", 0) != 0 || volumeEnd == std::wstring::npos ||
            volumeEnd + 2 >= path.size() || path.find(L':') != std::wstring::npos)
        {
            return Failed(receipt, L"volume_path_rejected");
        }
        if (GetDriveTypeW(path.substr(0, volumeEnd + 2).c_str()) != DRIVE_FIXED)
        {
            return Failed(receipt, L"fixed_volume_required");
        }
        FILE_ATTRIBUTE_TAG_INFO tag{};
        constexpr DWORD excluded = FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT |
            FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
        if (!GetFileInformationByHandleEx(file, FileAttributeTagInfo, &tag, sizeof(tag)))
        {
            return Failed(receipt, L"attributes_failed", GetLastError());
        }
        return (tag.FileAttributes & excluded) == 0 || Failed(receipt, L"attributes_rejected");
    }

    std::wstring Hex(const uint8_t* bytes, size_t size)
    {
        std::wstring text;
        for (size_t i = 0; i < size; ++i)
        {
            text += L"0123456789abcdef"[bytes[i] >> 4];
            text += L"0123456789abcdef"[bytes[i] & 15];
        }
        return text;
    }

    bool Cancelled(const std::atomic<bool>* stop, ResidentReadReceipt* receipt)
    {
        if (!stop || !stop->load())
        {
            return false;
        }
        Failed(receipt, L"cancelled");
        SetLastError(ERROR_OPERATION_ABORTED);
        return true;
    }

    bool Read(HANDLE file, std::vector<uint8_t>* bytes, size_t maximumBytes, const std::atomic<bool>* stop = nullptr,
        ContentHash* hash = nullptr, ResidentReadReceipt* receipt = nullptr)
    {
        Stage(receipt, L"read");
        if (Cancelled(stop, receipt))
        {
            return false;
        }
        LARGE_INTEGER size{}, zero{};
        if (!GetFileSizeEx(file, &size))
        {
            return Failed(receipt, L"size_failed", GetLastError());
        }
        if (size.QuadPart < 0)
        {
            return Failed(receipt, L"invalid_size");
        }
        if (receipt)
        {
            receipt->FileBytes = static_cast<uint64_t>(size.QuadPart);
        }
        if (!size.QuadPart)
        {
            return Failed(receipt, L"empty_file");
        }
        if (static_cast<uint64_t>(size.QuadPart) > (std::min)(maximumBytes, ReferenceArtifactMaxBytes))
        {
            return Failed(receipt, L"size_limit_exceeded");
        }
        if (!SetFilePointerEx(file, zero, nullptr, FILE_BEGIN))
        {
            return Failed(receipt, L"seek_failed", GetLastError());
        }
        bytes->resize(static_cast<size_t>(size.QuadPart));
        size_t offset = 0;
        const uint64_t started = GetTickCount64();
        while (offset < bytes->size())
        {
            if (Cancelled(stop, receipt))
            {
                bytes->clear();
                return false;
            }
            DWORD received = 0;
            const DWORD count = static_cast<DWORD>((std::min)(bytes->size() - offset, size_t{65536}));
            if (GetTickCount64() - started > 30000)
            {
                bytes->clear();
                return Failed(receipt, L"read_deadline");
            }
            const BOOL success = ReadFile(file, bytes->data() + offset, count, &received, nullptr);
            const DWORD error = success ? ERROR_SUCCESS : GetLastError();
            if (receipt)
            {
                ++receipt->ReadCalls;
                receipt->RequestedBytes += count;
                receipt->BytesRead += received;
            }
            if (!success || received != count)
            {
                bytes->clear();
                return Failed(receipt, success ? L"short_read" : L"read_failed", error);
            }
            // Hash only a complete block. Unchanged() needs a fresh byte
            // comparison, so its reread does not create or update a hash.
            if (hash)
            {
                if (Cancelled(stop, receipt))
                {
                    return false;
                }
                if (!hash->Add(bytes->data() + offset, received))
                {
                    return Failed(receipt, L"hash_update_failed");
                }
            }
            offset += received;
        }
        LARGE_INTEGER finalSize{};
        Stage(receipt, L"final_size");
        if (!GetFileSizeEx(file, &finalSize))
        {
            return Failed(receipt, L"size_failed", GetLastError());
        }
        if (receipt && finalSize.QuadPart >= 0)
        {
            receipt->FinalFileBytes = static_cast<uint64_t>(finalSize.QuadPart);
        }
        return finalSize.QuadPart == size.QuadPart || Failed(receipt, L"size_changed");
    }
}

bool IsLocalFileDevice(HANDLE file) { return OnLocalDevice(file); }
bool IsResidentLocalReadFile(HANDLE file) { return ResidentLocalDiskFile(file); }

bool IsLocalConsoleOrPipe(HANDLE output)
{
    // Classify the device before issuing any console or filesystem queries.
    if (!OnLocalDevice(output)) { return false; }
    DWORD mode = 0;
    const auto type = GetFileType(output);
    return type == FILE_TYPE_PIPE || (type == FILE_TYPE_CHAR && GetConsoleMode(output, &mode));
}

bool IsLocalReportOutput(HANDLE output, HANDLE input)
{
    if (IsLocalConsoleOrPipe(output)) { return true; }
    if (!ResidentLocalDiskFile(output, false)) { return false; }
    if (!input || input == INVALID_HANDLE_VALUE) { return true; }
    if (!OnLocalDevice(input)) { return false; }
    const auto type = GetFileType(input);
    return type == FILE_TYPE_CHAR || type == FILE_TYPE_PIPE ||
        (type == FILE_TYPE_DISK && DistinctLocalFileHandles(input, output));
}

bool DistinctLocalFileHandles(HANDLE input, HANDLE output)
{
    FILE_ID_INFO sourceId{}, sinkId{};
    return OnLocalDevice(input) && OnLocalDevice(output) &&
        GetFileInformationByHandleEx(input, FileIdInfo, &sourceId, sizeof(sourceId)) &&
        GetFileInformationByHandleEx(output, FileIdInfo, &sinkId, sizeof(sinkId)) &&
        std::memcmp(&sourceId, &sinkId, sizeof(sourceId)) != 0;
}

ReferenceArtifact::~ReferenceArtifact()
{
    if (File != INVALID_HANDLE_VALUE)
    {
        CloseHandle(File);
    }
}

bool ReferenceArtifact::Open(const std::wstring& path, std::wstring* error, size_t maximumBytes)
{
    if (error != nullptr)
    {
        *error = L"reference must be a stable local regular file within the byte limit";
    }
    const auto absolute = LocalPath(path);
    if (File != INVALID_HANDLE_VALUE || absolute.empty())
    {
        return false;
    }
    File = CreateFileW(absolute.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    return Initialize(error, maximumBytes);
}

bool ReferenceArtifact::OpenHandle(HANDLE file, std::wstring* error, size_t maximumBytes)
{
    return OpenHandleImpl(file, error, maximumBytes, nullptr);
}

static HANDLE OpenResidentLease(HANDLE file, ResidentReadReceipt* receipt)
{
    Stage(receipt, L"input_check");
    if (!ResidentLocalDiskFile(file, true, receipt))
    {
        SetLastError(ERROR_FILE_INVALID);
        return INVALID_HANDLE_VALUE;
    }
    Stage(receipt, L"lease_open");
    // Empty relative name reopens the supplied object with its own cursor.
    // The Win32 ReOpenFile flag set does not support no-recall.
    const auto open = NativeFileFunction<decltype(&NtOpenFile)>("NtOpenFile");
    UNICODE_STRING empty{};
    OBJECT_ATTRIBUTES attributes{};
    InitializeObjectAttributes(&attributes, &empty, 0, file, nullptr);
    IO_STATUS_BLOCK result{};
    HANDLE lease = nullptr;
    if (!open)
    {
        Failed(receipt, L"reopen_unavailable");
        SetLastError(ERROR_PROC_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    const auto status = open(&lease, ResidentFileAccess, &attributes, &result, FILE_SHARE_READ,
        FILE_OPEN_NO_RECALL | FILE_OPEN_REPARSE_POINT | FILE_NON_DIRECTORY_FILE |
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_SEQUENTIAL_ONLY);
    if (receipt)
    {
        receipt->ReopenStatus = static_cast<ULONG>(status);
    }
    if (status != 0)
    {
        const auto convert = NativeFileFunction<ULONG (WINAPI*)(NTSTATUS)>("RtlNtStatusToDosError");
        const DWORD error = convert ? convert(status) : ERROR_OPEN_FAILED;
        Failed(receipt, L"reopen_failed", convert ? error : ERROR_SUCCESS);
        SetLastError(error);
        return INVALID_HANDLE_VALUE;
    }
    std::unique_ptr<void, decltype(&CloseHandle)> held(lease, &CloseHandle);
    Stage(receipt, L"lease_check");
    if (!ResidentLocalDiskFile(lease, true, receipt))
    {
        held.reset();
        SetLastError(ERROR_FILE_INVALID);
        return INVALID_HANDLE_VALUE;
    }
    return held.release();
}

HANDLE ReopenResidentReadFile(HANDLE file)
{
    return OpenResidentLease(file, nullptr);
}

bool ReferenceArtifact::OpenResidentLocalHandle(HANDLE file, std::wstring* error, size_t maximumBytes,
    ResidentReadReceipt* receipt, const std::atomic<bool>* stop)
{
    if (receipt)
    {
        *receipt = {};
    }
    if (error)
    {
        *error = L"standard input must be a resident regular file on a fixed local volume within the byte limit";
    }
    if (File != INVALID_HANDLE_VALUE)
    {
        return Failed(receipt, L"already_open");
    }
    if (Cancelled(stop, receipt))
    {
        return false;
    }
    try
    {
        File = OpenResidentLease(file, receipt);
        return File != INVALID_HANDLE_VALUE && Initialize(error, maximumBytes, stop, receipt);
    }
    catch (const std::bad_alloc&)
    {
        if (!receipt)
        {
            throw;
        }
        return Failed(receipt, L"allocation_failed");
    }
}

bool ReferenceArtifact::OpenHandleCancelable(HANDLE file, std::wstring* error, const std::atomic<bool>& stop, size_t maximumBytes)
{
    return OpenHandleImpl(file, error, maximumBytes, &stop);
}

bool ReferenceArtifact::OpenHandleImpl(HANDLE file, std::wstring* error, size_t maximumBytes, const std::atomic<bool>* stop)
{
    ResidentReadReceipt receipt;
    bool opened = false;
    do
    {
        Stage(&receipt, L"input_check");
        if (Cancelled(stop, &receipt))
        {
            break;
        }
        if (File != INVALID_HANDLE_VALUE)
        {
            Failed(&receipt, L"already_open");
            break;
        }
        if (!file || file == INVALID_HANDLE_VALUE)
        {
            Failed(&receipt, L"invalid_handle");
            break;
        }
        SetLastError(ERROR_SUCCESS);
        const auto type = GetFileType(file);
        if (type != FILE_TYPE_DISK)
        {
            Failed(&receipt, L"not_disk_file", type == FILE_TYPE_UNKNOWN ? GetLastError() : ERROR_SUCCESS);
            break;
        }
        Stage(&receipt, L"lease_open");
        File = ReOpenFile(file, GENERIC_READ, FILE_SHARE_READ, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN);
        if (File == INVALID_HANDLE_VALUE)
        {
            Failed(&receipt, L"reopen_failed", GetLastError());
            break;
        }
        opened = Initialize(error, maximumBytes, stop, &receipt);
    } while (false);

    if (!opened)
    {
        // Keep the inherited-input receipt contract separate. Only fixed
        // labels and measured numbers may enter the private archive.
        const DWORD code = std::wstring_view(receipt.Status) == L"cancelled" ? ERROR_OPERATION_ABORTED : receipt.Win32Error;
        if (error)
        {
            std::wstring detail = L"stage=";
            detail += receipt.Stage;
            detail += L" status=";
            detail += receipt.Status;
            if (code)
            {
                detail += L" win32=" + std::to_wstring(code);
            }
            if (receipt.FileBytes)
            {
                detail += L" file_bytes=" + std::to_wstring(*receipt.FileBytes) +
                    L" limit_bytes=" + std::to_wstring((std::min)(maximumBytes, ReferenceArtifactMaxBytes)) +
                    L" read_bytes=" + std::to_wstring(receipt.BytesRead);
            }
            if (receipt.FinalFileBytes)
            {
                detail += L" final_bytes=" + std::to_wstring(*receipt.FinalFileBytes);
            }
            *error = std::move(detail);
        }
        if (code)
        {
            SetLastError(code);
        }
    }
    return opened;
}

bool ReferenceArtifact::Initialize(std::wstring* error, size_t maximumBytes, const std::atomic<bool>* stop,
    ResidentReadReceipt* receipt)
{
    Stage(receipt, L"metadata");
    auto content = std::make_shared<RetainedReferenceArtifact>();
    FILE_ATTRIBUTE_TAG_INFO attributes{};
    if (File == INVALID_HANDLE_VALUE || GetFileType(File) != FILE_TYPE_DISK)
    {
        return Failed(receipt, L"not_disk_file");
    }
    if (!GetFileInformationByHandleEx(File, FileAttributeTagInfo, &attributes, sizeof(attributes)))
    {
        return Failed(receipt, L"attributes_failed", GetLastError());
    }
    if ((attributes.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0)
    {
        return Failed(receipt, L"attributes_rejected");
    }
    if (!GetFileInformationByHandleEx(File, FileIdInfo, &Identity, sizeof(Identity)))
    {
        return Failed(receipt, L"identity_failed", GetLastError());
    }
    ContentHash hash;
    if (!Read(File, &content->Bytes, maximumBytes, stop, &hash, receipt))
    {
        return false;
    }
    Stage(receipt, L"final_path");
    std::vector<wchar_t> pathBuffer(32768);
    const DWORD length = GetFinalPathNameByHandleW(File, pathBuffer.data(), static_cast<DWORD>(pathBuffer.size()), 0);
    if (length < 7 || length >= pathBuffer.size())
    {
        return Failed(receipt, L"final_path_unavailable", length ? ERROR_SUCCESS : GetLastError());
    }
    content->OriginalPath.assign(pathBuffer.data(), length);
    // Keep a local DOS path for callers that reject device namespaces.
    if (content->OriginalPath.rfind(L"\\\\?\\", 0) != 0 || content->OriginalPath[5] != L':')
    {
        return Failed(receipt, L"final_path_rejected");
    }
    content->OriginalPath.erase(0, 4);
    Stage(receipt, L"final_hash");
    if (Cancelled(stop, receipt))
    {
        return false;
    }
    content->Sha256 = hash.Finish();
    if (Cancelled(stop, receipt))
    {
        return false;
    }
    if (content->Sha256.empty())
    {
        return Failed(receipt, L"hash_unavailable");
    }
    content->OriginalFileIdentity = std::to_wstring(Identity.VolumeSerialNumber) + L":" +
        Hex(Identity.FileId.Identifier, sizeof(Identity.FileId.Identifier));
    Content = std::move(content);
    if (receipt)
    {
        receipt->Stage = L"complete";
        receipt->Status = L"complete";
    }
    if (error != nullptr)
    {
        error->clear();
    }
    return true;
}

std::shared_ptr<const RetainedReferenceArtifact> ReferenceArtifact::Snapshot() const
{
    return Content;
}

bool ReferenceArtifact::Unchanged()
{
    if (Content == nullptr)
    {
        return false;
    }
    HANDLE reopened = CreateFileW(Content->OriginalPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    const std::unique_ptr<void, decltype(&CloseHandle)> owner(reopened == INVALID_HANDLE_VALUE ? nullptr : reopened, &CloseHandle);
    FILE_ID_INFO identity{};
    std::vector<uint8_t> current;
    return owner && GetFileInformationByHandleEx(reopened, FileIdInfo, &identity, sizeof(identity)) &&
        std::memcmp(&identity, &Identity, sizeof(identity)) == 0 && Read(File, &current, Content->Bytes.size()) && current == Content->Bytes;
}

const std::wstring& ReferenceArtifact::Path() const
{
    static const std::wstring empty;
    return Content == nullptr ? empty : Content->OriginalPath;
}

const std::wstring& ReferenceArtifact::Sha256() const
{
    static const std::wstring empty;
    return Content == nullptr ? empty : Content->Sha256;
}

const std::vector<uint8_t>& ReferenceArtifact::Bytes() const
{
    static const std::vector<uint8_t> empty;
    return Content == nullptr ? empty : Content->Bytes;
}

std::wstring ReferenceArtifact::FileIdentity() const
{
    return Content == nullptr ? L"" : Content->OriginalFileIdentity;
}

bool PublishReferenceArtifact(const std::wstring& path, const std::vector<uint8_t>& bytes, std::wstring* error,
    const std::function<bool(HANDLE)>& admitOutput)
{
    const auto absolute = LocalPath(path);
    const bool published = !absolute.empty() && bytes.size() <= ReferenceArtifactMaxBytes &&
        PublishNewArtifactAt(absolute, bytes.data(), bytes.size(), admitOutput);
    if (error) { *error = published ? L"" : L"reference blob publication failed; an existing file is never replaced"; }
    return published;
}

bool PublishNewArtifactAt(const std::wstring& absolute, const uint8_t* bytes, size_t count,
    const std::function<bool(HANDLE)>& admitOutput)
{
    if (!bytes || !count || count > MAXDWORD || absolute.size() > 32766 || absolute.find(L'\0') != std::wstring::npos ||
        !std::filesystem::path(absolute).is_absolute()) { return false; }
    static LONG serial = 0;
    const auto temporary = absolute + L".pending-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64()) + L"-" + std::to_wstring(InterlockedIncrement(&serial));
    HANDLE file = CreateFileW(temporary.c_str(), GENERIC_WRITE | DELETE | (admitOutput ? READ_CONTROL | FILE_READ_ATTRIBUTES : 0),
        0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE)
    {
        return false;
    }
    const std::unique_ptr<void, decltype(&CloseHandle)> owner(file, &CloseHandle);
    DWORD written = 0;
    bool ok = false;
    try
    {
        // Policy admission sees the actual CREATE_NEW handle before any raw
        // bytes are written. Failure/exception disposes only this owned file.
        if (GetFileType(file) == FILE_TYPE_DISK && (!admitOutput || admitOutput(file)) &&
            WriteFile(file, bytes, static_cast<DWORD>(count), &written, nullptr) &&
            written == count && FlushFileBuffers(file))
        {
            std::vector<uint8_t> storage(offsetof(FILE_RENAME_INFO, FileName) + (absolute.size() + 1) * sizeof(wchar_t), 0);
            auto rename = reinterpret_cast<FILE_RENAME_INFO*>(storage.data());
            rename->FileNameLength = static_cast<DWORD>(absolute.size() * sizeof(wchar_t));
            std::memcpy(rename->FileName, absolute.data(), rename->FileNameLength);
            ok = SetFileInformationByHandle(file, FileRenameInfo, rename, static_cast<DWORD>(storage.size())) != FALSE;
        }
    }
    catch (...) { ok = false; }
    if (!ok)
    {
        FILE_DISPOSITION_INFO remove{TRUE};
        SetFileInformationByHandle(file, FileDispositionInfo, &remove, sizeof(remove));
    }
    return ok;
}

bool PublishReferenceBlob(const std::wstring& directory, const RetainedReferenceArtifact& artifact,
    uint64_t maximumNewBytes, std::unique_ptr<ReferenceArtifact>* lease, bool* created, std::wstring* error)
{
    if (lease != nullptr) { lease->reset(); }
    if (created != nullptr) { *created = false; }
    if (error != nullptr) { *error = L"invalid_retained_reference"; }
    if (lease == nullptr || created == nullptr || artifact.Bytes.empty() || artifact.Bytes.size() > ReferenceArtifactMaxBytes ||
        artifact.Sha256.size() != 64 || artifact.Sha256 != ContentHash::Bytes(artifact.Bytes)) { return false; }
    const auto root = LocalPath(directory);
    if (root.empty()) { return false; }
    const auto path = (std::filesystem::path(root) / (artifact.Sha256 + L".knblob")).wstring();
    const auto acquire = [&]()
    {
        auto candidate = std::make_unique<ReferenceArtifact>();
        if (!candidate->Open(path, nullptr, artifact.Bytes.size()) ||
            candidate->Sha256() != artifact.Sha256 || candidate->Bytes() != artifact.Bytes)
        {
            return false;
        }
        *lease = std::move(candidate);
        if (error != nullptr) { error->clear(); }
        return true;
    };
    if (acquire()) { return true; }
    if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES)
    {
        if (error != nullptr) { *error = L"reference_store_existing_blob_unverified"; }
        return false;
    }
    if (artifact.Bytes.size() > maximumNewBytes)
    {
        if (error != nullptr) { *error = L"reference_store_byte_budget"; }
        return false;
    }
    std::error_code ec;
    std::filesystem::create_directories(root, ec);
    if (ec)
    {
        if (error != nullptr) { *error = L"reference_store_directory_unavailable"; }
        return false;
    }
    *created = PublishReferenceArtifact(path, artifact.Bytes, error);
    // A simultaneous publisher may have won CREATE_NEW. Reuse only after
    // opening and comparing the actual existing content; never replace it.
    if (acquire()) { return true; }
    if (error != nullptr) { *error = L"reference_store_publication_or_verification_failed"; }
    return false;
}
