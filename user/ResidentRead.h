#pragma once
#include <Windows.h>
#include <cstdint>
#include <optional>

// Measurements from the original inherited input and its read lease only.
// A zero status from NtOpenFile is different from a skipped reopen.
struct ResidentReadReceipt
{
    const wchar_t* Stage = L"not_attempted";
    const wchar_t* Status = L"not_attempted";
    std::optional<ULONG> ReopenStatus, FailedQueryStatus;
    DWORD Win32Error = ERROR_SUCCESS;
    std::optional<uint64_t> FileBytes, FinalFileBytes;
    uint64_t ReadCalls = 0, RequestedBytes = 0, BytesRead = 0;
};

// Open the same resident local file with a separate cursor and no recall.
// Requires data, attributes and synchronization rights on the supplied handle.
// The caller owns the result on success. Failure returns INVALID_HANDLE_VALUE.
HANDLE ReopenResidentReadFile(HANDLE file);
