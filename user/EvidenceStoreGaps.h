#pragma once

#include "EvidenceStoreComparison.h"
#include "ImageArchiveDependencies.h"
#include <algorithm>
#include <array>
#include <set>
#include <string_view>
#include <tuple>

namespace store_gaps
{
    constexpr size_t Absent = SIZE_MAX;
    using Stores = std::array<const EvidenceStoreInventory*, store_comparison::MaxStores>;

    struct Peer
    {
        size_t Row = Absent;
        bool Matched = false, OwnGap = false;
        std::wstring Retention;
    };
    struct Gap
    {
        size_t Store = 0, PublicationRow = Absent, LocalRow = Absent;
        std::wstring Publication;
        const wchar_t* Family = L"";
        const wchar_t* Reason = L"";
        EvidenceJournalMember Expected;
        bool Payload = false;
        std::array<Peer, store_comparison::MaxStores> Peers;
    };

    // Artifacts are emitted from the inventory's ordered path map. These
    // positions address the entire array, even when the caller pages it.
    inline size_t Locate(const EvidenceStoreInventory& store, const std::wstring& path)
    {
        const auto& files = store.Artifacts;
        const auto it = std::lower_bound(files.begin(), files.end(), path,
            [](const auto& a, const auto& value) { return a.Artifact.Path < value; });
        return it != files.end() && it->Artifact.Path == path ? static_cast<size_t>(it - files.begin()) : Absent;
    }
    inline bool Matches(const Gap& gap, const EvidenceStoreArtifact& file)
    {
        const auto& input = gap.Expected;
        return file.Verified && input.Path == file.Artifact.Path &&
            (input.Schema.empty() || input.Schema == file.Artifact.Schema) &&
            MatchesImageArchiveInput({input.Sha256, input.Bytes, gap.Payload}, file.Artifact, file.ImagePayloadSha256);
    }
    inline bool HasGap(const EvidenceStoreArtifact& file)
    {
        const auto incomplete = [](const auto& catalog) { return !catalog.empty() && catalog != L"resolved"; };
        return incomplete(file.ImageCatalog) || incomplete(file.ApprovalCatalog) || incomplete(file.IrpCatalog);
    }

    struct Survey
    {
        explicit Survey(size_t maximum) : Maximum(maximum) {}
        size_t Maximum, StoreCount = 0, First = 0;
        bool Exhausted = false;
        std::vector<Gap> Rows;
        uint64_t Missing = 0, Mismatched = 0, Unreadable = 0, Uncaptured = 0;
        uint64_t WithMatch = 0, OnlyPolicy = 0, Paths = 0, Bytes = 0, PolicyPaths = 0, PolicyBytes = 0;

        void Record(const std::wstring& publication, const wchar_t* family, const EvidenceJournalMember& expected,
            bool payload = false, const wchar_t* reason = L"")
        {
            if (Rows.size() >= Maximum) { Exhausted = true; return; }
            auto& gap = Rows.emplace_back();
            gap.Store = StoreCount;
            gap.Publication = publication;
            gap.Family = family;
            gap.Expected = expected;
            gap.Payload = payload;
            gap.Reason = reason;
        }

        // A catalog we cannot read contributes one uncertainty, never a
        // guessed path. A recorded absence of an IRP reference is distinct.
        bool CloseStore(const EvidenceStoreInventory& store)
        {
            const auto declared = Rows.size() - First;
            for (const auto& a : store.Artifacts)
            {
                const auto& path = a.Artifact.Path;
                if (a.ApprovalCatalog == L"unreadable") { Record(path, L"approval", {}, false, L"unreadable_catalog"); }
                if (a.ImageCatalog == L"unreadable") { Record(path, L"image", {}, false, L"unreadable_catalog"); }
                if (a.IrpCatalog == L"unreadable") { Record(path, L"irp", {}, false, L"unreadable_catalog"); }
                if (a.IrpCatalog == L"not_captured") { Record(path, L"irp", {}, false, L"not_captured"); ++Uncaptured; }
            }
            if (Exhausted) { return false; }
            uint64_t missing = 0, mismatched = 0, unreadable = 0;
            for (size_t i = First; i < Rows.size(); ++i)
            {
                auto& gap = Rows[i];
                gap.PublicationRow = Locate(store, gap.Publication);
                if (gap.PublicationRow == Absent) { return false; }
                if (gap.Expected.Path.empty())
                {
                    if (std::wstring_view(gap.Reason) == L"unreadable_catalog") { ++unreadable; }
                    continue;
                }
                gap.LocalRow = Locate(store, gap.Expected.Path);
                if (gap.LocalRow == Absent) { gap.Reason = L"missing"; ++missing; }
                else
                {
                    if (Matches(gap, store.Artifacts[gap.LocalRow])) { return false; }
                    gap.Reason = L"mismatched";
                    ++mismatched;
                }
            }
            if (missing + mismatched != declared ||
                missing != store.MissingApprovalInputs + store.MissingImageInputs + store.MissingIrpReferences ||
                mismatched != store.MismatchedApprovalInputs + store.MismatchedImageInputs + store.MismatchedIrpReferences ||
                unreadable != store.UnreadableApprovalCatalogs + store.UnreadableImageCatalogs + store.UnreadableIrpCatalogs)
                { return false; }
            Missing += missing;
            Mismatched += mismatched;
            Unreadable += unreadable;
            First = Rows.size();
            ++StoreCount;
            return true;
        }

        // Called under all publisher leases. Only ordinals and value copies
        // survive the innermost inspection. No matching file changes a local gap.
        bool Resolve(const Stores& stores, uint64_t start, uint64_t deadline)
        {
            std::sort(Rows.begin(), Rows.end(), [](const Gap& a, const Gap& b) {
                return std::tie(a.Store, a.PublicationRow, a.Expected.Path) < std::tie(b.Store, b.PublicationRow, b.Expected.Path);
            });
            std::set<std::pair<size_t, size_t>> seen;
            for (auto& gap : Rows)
            {
                if (GetTickCount64() - start > deadline) { return false; }
                if (gap.Expected.Path.empty()) { continue; }
                bool found = false, onlyPolicy = true;
                for (size_t i = 0; i < StoreCount; ++i)
                {
                    if (gap.Store == i) { continue; }
                    auto& peer = gap.Peers[i];
                    peer.Row = Locate(*stores[i], gap.Expected.Path);
                    if (peer.Row == Absent) { continue; }
                    const auto& file = stores[i]->Artifacts[peer.Row];
                    if (!Matches(gap, file)) { continue; }
                    found = peer.Matched = true;
                    peer.Retention = file.Retention;
                    peer.OwnGap = HasGap(file);
                    const bool policy = file.Retention == L"retired_requires_policy" || file.Retention == L"uncommitted_requires_policy";
                    if (!policy) { onlyPolicy = false; }
                    if (seen.emplace(i, peer.Row).second)
                    {
                        ++Paths; Bytes += file.Artifact.Bytes;
                        if (policy) { ++PolicyPaths; PolicyBytes += file.Artifact.Bytes; }
                    }
                }
                if (found) { ++WithMatch; if (onlyPolicy) { ++OnlyPolicy; } }
            }
            return true;
        }
    };
}
