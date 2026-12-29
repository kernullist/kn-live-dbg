#pragma once

#include "AnalystSnapshot.h"
#include "BoundedObservationJson.h"
#include "SnapshotFileRead.h"
#include "SymbolArtifactCache.h"

namespace evidence_time_receipt
{
    constexpr size_t MaximumBytes = 12 * 1024;

    inline std::wstring InputReadJson(const SnapshotFileRead& read, size_t limit, const std::wstring& sha)
    {
        using bounded_observation_json::N;
        return L"{\"status\":" + mcpjson::Quote(read.Status) + L",\"limit_bytes\":" + N(limit) +
            L",\"file_bytes\":" + (read.FileBytes ? N(*read.FileBytes) : L"null") + L",\"bytes_read\":" + N(read.BytesRead) +
            L",\"win32_error\":" + (read.Win32Error ? N(read.Win32Error) : L"null") +
            L",\"bytes_sha256\":" + (sha.empty() ? L"null" : mcpjson::Quote(sha)) + L"}";
    }

    inline const wchar_t* Write(const std::wstring& path, const std::wstring& json, size_t budget, size_t& written,
        ObservationFilePublication* publication = nullptr)
    {
        // The canonical envelope and protected statement encoding use ASCII.
        if (json.size() > (std::min)(budget, MaximumBytes)) { return L"receipt_budget_exhausted"; }
        std::filesystem::path local;
        symbol_artifacts::Directories parents;
        if (path.empty() || !symbol_artifacts::LocalRoot(path, &local) ||
            !parents.Pin(local.parent_path(), true, FILE_SHARE_READ | FILE_SHARE_WRITE) ||
            !SaveObservationJson(local.wstring(), json, nullptr, {}, publication)) { return L"receipt_write_failed"; }
        written = json.size();
        return L"recorded";
    }

    inline bool Read(const std::wstring& path, std::wstring& json, size_t& bytes, std::wstring& digest,
        SnapshotFileRead* observation = nullptr)
    {
        std::filesystem::path local;
        symbol_artifacts::Directories parents;
        if (observation) { *observation = {}; }
        if (!symbol_artifacts::LocalRoot(path, &local))
        {
            if (observation) { observation->Fail(L"path_rejected"); }
            return false;
        }
        DWORD error = ERROR_SUCCESS;
        if (!parents.Pin(local.parent_path(), false, FILE_SHARE_READ | FILE_SHARE_WRITE, &error))
        {
            if (observation) { observation->Fail(L"parent_unavailable", error); }
            return false;
        }
        return ReadAnalystSnapshot(local.wstring(), &json, nullptr, MaximumBytes, &bytes, true, &digest, nullptr, observation);
    }
}
