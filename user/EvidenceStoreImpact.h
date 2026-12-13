#pragma once

#include "EvidenceStore.h"
#include "EvidenceStorePaths.h"
#include <algorithm>
#include <map>
#include <set>

namespace store_impact
{
    // The impact, chain and path queries need the verified committed edges.
    // The ordinary inventory already contains loose roots and all IRP referrers.
    struct Declarations
    {
        std::map<std::wstring, std::set<std::wstring>> Parents;
        std::set<std::wstring> Uncertain;
        uint64_t Edges = 0;
        bool Exhausted = false;
        store_paths::Survey* Paths = nullptr;

        template<class Inputs>
        void Record(const std::wstring& parent, const Inputs& inputs, uint64_t limit)
        {
            for (const auto& input : inputs)
            {
                if (Edges == limit)
                {
                    const auto found = Parents.find(input.first);
                    if (found != Parents.end() && found->second.count(parent)) { continue; }
                    Exhausted = true;
                    return;
                }
                if (Parents[input.first].insert(parent).second)
                {
                    ++Edges;
                    if (Paths) { Paths->Require(parent, input.first, input.second); }
                }
            }
        }
    };

    enum class Reason : size_t { Ledger, Shared, External, Unknown, Held, NoParent, Internal, Cycle, Count };
    inline constexpr const wchar_t* Names[] = { L"failure_ledger", L"shared_owner", L"external_referrer",
        L"unresolved_catalog", L"retained_chain", L"no_declared_referrer", L"internal_referrers", L"cycle_or_downstream" };

    struct Row
    {
        size_t Artifact = 0;
        std::map<size_t, bool> Parents;
        std::vector<size_t> Children;
        Reason State = Reason::Cycle;
        bool Uncertain = false;
        size_t Pending = 0, Depth = 0;
    };

    struct Graph
    {
        std::vector<Row> Rows;
        bool Partial = false;

        // Parent -> input. An input with a surviving parent stays referenced,
        // even when another parent in the selection could be withdrawn.
        void Resolve()
        {
            std::vector<size_t> held, free;
            for (size_t i = 0; i < Rows.size(); ++i)
            {
                auto& row = Rows[i];
                if (row.State != Reason::Cycle) { held.push_back(i); }
                else if (row.Pending == 0) { row.State = Reason::NoParent; free.push_back(i); }
            }
            for (size_t i = 0; i < held.size(); ++i)
            {
                for (auto child : Rows[held[i]].Children)
                {
                    if (Rows[child].State != Reason::Cycle) { continue; }
                    Rows[child].State = Reason::Held;
                    held.push_back(child);
                }
            }
            // A layer is a property of the declarations. It grants no authority
            // to remove originals and does not predict a future file identity.
            for (size_t i = 0; i < free.size(); ++i)
            {
                const auto& parent = Rows[free[i]];
                for (auto child : parent.Children)
                {
                    auto& input = Rows[child];
                    if (input.State != Reason::Cycle) { continue; }
                    input.Depth = std::max(input.Depth, parent.Depth + 1);
                    if (--input.Pending == 0)
                    {
                        input.State = Reason::Internal;
                        free.push_back(child);
                    }
                }
            }
            if (held.size() + free.size() != Rows.size()) { Partial = true; }
        }

        bool Build(const EvidenceStoreInventory& store, const Declarations& declarations, const std::wstring& id)
        {
            std::map<std::wstring, size_t> catalog;
            std::map<size_t, size_t> selected;
            for (size_t i = 0; i < store.Artifacts.size(); ++i)
            {
                const auto& file = store.Artifacts[i];
                if (!file.Verified || !catalog.emplace(file.Artifact.Path, i).second) { return false; }
                if (std::find(file.Collections.begin(), file.Collections.end(), id) == file.Collections.end()) { continue; }
                if (!file.RetiredCollections.empty() && !file.RetiredOriginalMatched) { return false; }
                selected.emplace(i, Rows.size());
                Rows.emplace_back().Artifact = i;
            }
            for (size_t i = 0; i < Rows.size(); ++i)
            {
                auto& row = Rows[i];
                const auto& file = store.Artifacts[row.Artifact];
                const auto& path = file.Artifact.Path;
                row.Uncertain = declarations.Uncertain.count(path) != 0;
                const auto committed = declarations.Parents.find(path);
                if (committed != declarations.Parents.end())
                {
                    for (const auto& parent : committed->second)
                    {
                        const auto p = catalog.find(parent);
                        if (p == catalog.end() || !store.Artifacts[p->second].JournalReferences) { return false; }
                        row.Parents.emplace(p->second, true);
                    }
                }
                const auto attach = [&](const auto& refs)
                {
                    for (const auto& ref : refs)
                    {
                        const auto p = catalog.find(ref.Path);
                        if (p == catalog.end() || store.Artifacts[p->second].Artifact.Sha256 != ref.Sha256 ||
                            !row.Parents.emplace(p->second, ref.InputMatched).second) { return false; }
                    }
                    return true;
                };
                if (!attach(file.IrpReferrers) || !attach(file.ApprovalReferrers) || !attach(file.ImageReferrers)) { return false; }
                bool external = false;
                for (const auto& ref : row.Parents)
                {
                    if (!ref.second) { Partial = true; }
                    const auto p = selected.find(ref.first);
                    if (p == selected.end()) { external = true; }
                    else { Rows[p->second].Children.push_back(i); ++row.Pending; }
                }
                if (row.Uncertain) { Partial = true; }
                if (file.Retention == L"failure_ledger_protected") { row.State = Reason::Ledger; }
                else if (file.Collections.size() > 1) { row.State = Reason::Shared; }
                else if (external) { row.State = Reason::External; }
                else if (row.Uncertain) { row.State = Reason::Unknown; }
            }
            Resolve();
            return true;
        }
    };
}
