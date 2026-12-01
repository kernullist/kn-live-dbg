#pragma once

#include <Windows.h>
#include <cstdint>
#include <optional>
#include <string>

// Observations from the original bounded read. A size requires an opened file.
struct SnapshotFileRead
{
    const wchar_t* Status = L"not_attempted";
    std::optional<uint64_t> FileBytes;
    uint64_t BytesRead = 0;
    DWORD Win32Error = ERROR_SUCCESS;

    bool Fail(const wchar_t* status, DWORD error = ERROR_SUCCESS)
    {
        Status = status;
        Win32Error = error;
        return false;
    }
};

bool ReadAnalystSnapshot(const std::wstring& path, std::wstring* json, std::wstring* error,
    size_t maximumBytes, size_t* bytesRead, bool directFile, std::wstring* byteDigest, FILE_ID_INFO* fileId,
    SnapshotFileRead* observation);
