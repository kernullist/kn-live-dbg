#pragma once

#include "ReferenceArtifact.h"
#include "SymbolArtifactCache.h"

namespace disclosure_input
{
    using ReadLease = std::unique_ptr<void, decltype(&CloseHandle)>;

    inline ReadLease OpenLocalInput(const std::wstring& name, symbol_artifacts::Directories& parents)
    {
        ReadLease lease(nullptr, CloseHandle);
        std::filesystem::path path;
        if (!symbol_artifacts::LocalRoot(name, &path) || !parents.Pin(path.parent_path(), false)) { return lease; }
        const auto raw = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL, nullptr);
        if (raw != INVALID_HANDLE_VALUE) { lease.reset(raw); }
        return lease;
    }

    struct FollowupFile
    {
        symbol_artifacts::Directories Parents;
        SchemaArtifact File;

        bool Open(const std::wstring& name, size_t limit)
        {
            const auto lease = OpenLocalInput(name, Parents);
            return lease && IsResidentLocalReadFile(lease.get()) &&
                File.OpenHandle(lease.get(), limit, approved_file::Access::Duplicate);
        }

        bool Intact() { return IsResidentLocalReadFile(File.Handle()) && File.Unchanged(); }
    };
}
