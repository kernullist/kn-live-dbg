#pragma once

#include "EvidenceStoreGaps.h"
#include <map>

namespace store_paths
{
    using store_gaps::Absent;
    enum Field : size_t { FileDigest, PayloadDigest, Length, Schema, FieldCount };
    inline constexpr const wchar_t* Fields[] = { L"file_sha256", L"payload_sha256", L"bytes", L"schema" };

    struct Requirement
    {
        size_t Store, Row;
        std::wstring Parent, Digest, Type;
        uint64_t Bytes;
        bool Payload, Journal;

        std::wstring Value(size_t field) const
        {
            if (field == Schema) { return Type; }
            if (field == Length) { return Bytes ? std::to_wstring(Bytes) : L""; }
            return (field == PayloadDigest) == Payload ? Digest : L"";
        }
        bool Matches(const EvidenceStoreArtifact& file) const
        {
            return (Type.empty() || file.Artifact.Schema == Type) &&
                MatchesImageArchiveInput({Digest, Bytes, Payload}, file.Artifact, file.ImagePayloadSha256);
        }
    };

    struct Copy
    {
        size_t Store, Row, Matches = 0;
    };
    struct Witness
    {
        size_t First = Absent, Second = Absent;
    };
    struct Path
    {
        std::vector<Requirement> Needs;
        std::vector<Copy> Files;
        std::array<Witness, FieldCount> Conflicts;
        size_t Pins = 0, Variants = 0, Unsupported = 0, Providers = 0;
        bool Conflict = false;
        const wchar_t* State = L"unconstrained";

        // File and inner payload digests live in separate domains. An omitted
        // type or byte length imposes no constraint. Keep a bounded example
        // of each contradiction even when thousands of parents name a path.
        void Compare(size_t index)
        {
            for (size_t field = 0; field < FieldCount; ++field)
            {
                auto& pair = Conflicts[field];
                if (pair.Second != Absent) { continue; }
                const auto value = Needs[index].Value(field);
                if (value.empty()) { continue; }
                if (pair.First == Absent) { pair.First = index; }
                else if (Needs[pair.First].Value(field) != value) { pair.Second = index; Conflict = true; }
            }
        }
    };

    struct Survey
    {
        explicit Survey(size_t maximum) : Maximum(maximum) {}
        size_t Maximum, StoreCount = 0, Declarations = 0, Pins = 0;
        size_t Covered = 0, Conflicts = 0, Unmet = 0, VariantPaths = 0, Unsupported = 0;
        uint64_t Unreadable = 0, Uncaptured = 0, LocalGaps = 0;
        bool Exhausted = false;
        const wchar_t* Issue = L"path_inventory_conflict";
        std::map<std::wstring, Path> Rows;

        Path* Find(const std::wstring& name)
        {
            if (Exhausted) { return nullptr; }
            if (Rows.size() == Maximum && !Rows.count(name)) { Exhausted = true; return nullptr; }
            return &Rows[name];
        }
        void Require(const std::wstring& parent, const std::wstring& path, const ImageArchiveInput& input,
            const std::wstring& type = {})
        {
            if (Declarations + Unreadable + Uncaptured >= Maximum) { Exhausted = true; return; }
            auto* row = Find(path);
            if (!row) { return; }
            ++Declarations;
            row->Needs.push_back({StoreCount, Absent, parent, input.Sha256, type, input.Bytes, input.PayloadDigest, false});
        }
        void Require(const std::wstring& parent, const std::wstring& path, const EvidenceJournalMember& input)
        {
            Require(parent, path, {input.Sha256, input.Bytes, false}, input.Schema);
        }

        bool CloseStore(const EvidenceStoreInventory& store)
        {
            Unreadable += store.UnreadableApprovalCatalogs + store.UnreadableImageCatalogs + store.UnreadableIrpCatalogs;
            for (size_t i = 0; i < store.Artifacts.size(); ++i)
            {
                const auto& file = store.Artifacts[i];
                if (!file.Verified) { return false; }
                if (file.IrpCatalog == L"not_captured") { ++Uncaptured; }
                const auto& member = file.Artifact;
                auto* row = Find(member.Path);
                if (!row) { return false; }
                row->Files.push_back({StoreCount, i});
                // Repeated active journal references at the same verified name
                // pin a single original in this store. Retired owners do not.
                if (file.JournalReferences)
                {
                    ++Pins; ++row->Pins;
                    row->Needs.push_back({StoreCount, i, member.Path, member.Sha256, member.Schema, member.Bytes, false, true});
                }
            }
            ++StoreCount;
            if (Declarations + Unreadable + Uncaptured > Maximum) { Exhausted = true; }
            return !Exhausted;
        }

        bool Resolve(const store_gaps::Stores& stores, uint64_t start, uint64_t deadline)
        {
            std::array<uint64_t, store_comparison::MaxStores> missing{}, mismatched{};
            for (auto& entry : Rows)
            {
                if (GetTickCount64() - start > deadline) { Issue = L"comparison_deadline_exhausted"; return false; }
                auto& row = entry.second;
                std::sort(row.Needs.begin(), row.Needs.end(), [](const Requirement& a, const Requirement& b) {
                    return std::tie(a.Store, a.Parent, a.Journal) < std::tie(b.Store, b.Parent, b.Journal);
                });
                for (size_t i = 0; i < row.Needs.size(); ++i)
                {
                    auto& need = row.Needs[i];
                    if (!need.Journal) { need.Row = store_gaps::Locate(*stores[need.Store], need.Parent); }
                    if (need.Row == Absent) { return false; }
                    row.Compare(i);
                    bool present = false, local = false, found = false;
                    for (auto& copy : row.Files)
                    {
                        const bool own = copy.Store == need.Store;
                        present |= own;
                        if (!need.Matches(stores[copy.Store]->Artifacts[copy.Row])) { continue; }
                        ++copy.Matches; found = true; local |= own;
                    }
                    if (!local)
                    {
                        if (need.Journal) { return false; }
                        if (present) { ++mismatched[need.Store]; } else { ++missing[need.Store]; }
                    }
                    if (!found) { ++row.Unsupported; ++Unsupported; }
                }
                std::set<std::wstring> digests;
                for (const auto& copy : row.Files)
                {
                    digests.insert(stores[copy.Store]->Artifacts[copy.Row].Artifact.Sha256);
                    if (!row.Needs.empty() && copy.Matches == row.Needs.size()) { ++row.Providers; }
                }
                row.Variants = digests.size();
                if (row.Variants > 1) { ++VariantPaths; }
                if (row.Needs.empty()) { continue; }
                if (row.Conflict)
                {
                    if (row.Providers) { return false; }
                    ++Conflicts; row.State = L"conflict";
                }
                else if (row.Providers) { ++Covered; row.State = L"covered"; }
                else { ++Unmet; row.State = L"no_common_file"; }
            }
            for (size_t i = 0; i < StoreCount; ++i)
            {
                const auto& s = *stores[i];
                if (missing[i] != s.MissingApprovalInputs + s.MissingImageInputs + s.MissingIrpReferences ||
                    mismatched[i] != s.MismatchedApprovalInputs + s.MismatchedImageInputs + s.MismatchedIrpReferences)
                    { return false; }
                LocalGaps += missing[i] + mismatched[i];
            }
            return true;
        }

        bool CoveredInputs() const { return !Conflicts && !Unmet && !Unreadable && !Uncaptured; }
        const wchar_t* ResultIssue() const
        {
            if (Conflicts) { return L"conflicting_path_requirements"; }
            if (!CoveredInputs()) { return L"unresolved_path_inputs"; }
            if (LocalGaps) { return L"local_input_gaps"; }
            return VariantPaths ? L"multiple_file_variants" : L"";
        }
    };
}
