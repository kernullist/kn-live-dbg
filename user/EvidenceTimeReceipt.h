#pragma once

#include "AnalystSnapshot.h"
#include "SymbolArtifactCache.h"

namespace evidence_time_receipt
{
    constexpr size_t MaximumBytes = 12 * 1024;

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

    inline bool Read(const std::wstring& path, std::wstring& json, size_t& bytes, std::wstring& digest)
    {
        std::filesystem::path local;
        symbol_artifacts::Directories parents;
        return symbol_artifacts::LocalRoot(path, &local) &&
            parents.Pin(local.parent_path(), false, FILE_SHARE_READ | FILE_SHARE_WRITE) &&
            ReadAnalystSnapshot(local.wstring(), &json, nullptr, MaximumBytes, &bytes, true, &digest);
    }
}
