#pragma once

#include "DisclosureInput.h"
#include "SnapshotJson.h"

// The first approval permits only the named local reads. The execution
// review owns immutable parsed documents and holds no filesystem locks.
struct AiSnapshotReview
{
    struct File
    {
        std::wstring AbsolutePath;
        std::wstring Sha256;
        size_t Bytes = 0;
        std::shared_ptr<const SnapshotDocument> Document;
    };

    std::map<std::wstring, File> Files;
    std::shared_ptr<const SnapshotDocument> Baseline;
    bool UsesCapturedBaseline = false;
    bool Prepared = false;

    bool NeedsRead() const { return !Files.empty() && !Prepared; }

    // Resolve relative spelling for display without probing the proposed file.
    static bool LocalPath(const std::wstring& name, std::wstring& absolute)
    {
        if (name.empty() || name.find(L'\0') != name.npos || name.front() == L'\\' || name.front() == L'/')
            { return false; }
        std::filesystem::path path(name);
        if (path.has_root_name() && !path.is_absolute()) { return false; }
        if (!path.is_absolute())
        {
            std::error_code ec;
            const auto current = std::filesystem::current_path(ec);
            if (ec) { return false; }
            path = current / path;
        }
        const auto full = path.lexically_normal().wstring();
        if (full.size() < 4 || full.size() > 29000 || full[1] != L':' || full[2] != L'\\' ||
            full.find(L':', 2) != full.npos || full.find_first_of(L"<>\"|?*") != full.npos)
            { return false; }
        absolute = full;
        return true;
    }

    bool Add(const std::wstring& name)
    {
        if (Files.count(name)) { return true; }
        std::wstring path;
        if (!LocalPath(name, path)) { return false; }
        Files[name].AbsolutePath = std::move(path);
        return true;
    }

    bool Prepare()
    {
        if (!NeedsRead()) { return false; }
        size_t remaining = SnapshotMaxTextFileBytes;
        for (auto& item : Files)
        {
            auto& input = item.second;
            symbol_artifacts::Directories parents;
            const auto lease = disclosure_input::OpenLocalInput(input.AbsolutePath, parents);
            ReferenceArtifact artifact;
            if (!remaining || !lease || !artifact.OpenResidentLocalHandle(lease.get(), nullptr, remaining))
                { return false; }
            SnapshotDocument document;
            if (!ParseSnapshotJsonBytes(input.AbsolutePath, artifact.Bytes(), &document, nullptr) ||
                !artifact.Unchanged()) { return false; }
            input.Bytes = artifact.Bytes().size();
            remaining -= input.Bytes;
            input.Sha256 = artifact.Sha256();
            input.Document = std::make_shared<const SnapshotDocument>(std::move(document));
        }
        Prepared = true;
        return true;
    }

    static bool Read(const AiSnapshotReview* review, const std::wstring& key,
        SnapshotDocument* document, std::wstring* error)
    {
        if (!review) { return ReadSnapshotJsonFile(key, document, error); }
        const auto found = review->Files.find(key);
        if (!review->Prepared || found == review->Files.end() || !found->second.Document)
        {
            if (error) { *error = L"snapshot was not approved"; }
            return false;
        }
        *document = *found->second.Document;
        return true;
    }
};
