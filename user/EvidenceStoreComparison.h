#pragma once

#include "EvidenceStore.h"
#include <map>

namespace store_comparison
{
    constexpr size_t MaxStores = 4;

    // A path is local to one inventory. Neither the collection ID nor the
    // filename is a portable identity. Keep positions in the hashed arrays.
    struct Membership
    {
        size_t Store;
        std::vector<size_t> Rows;
    };
    struct Content
    {
        std::vector<Membership> Members;
        uint64_t Bytes = 0, Active = 0, RetiredOnly = 0, Unattributed = 0;
        uint64_t Ledgers = 0, JournalReferences = 0, CatalogReferrers = 0, UnresolvedHolds = 0;
        CollectionPriority Priority = CollectionPriority::Empty;
    };
    struct Accounting
    {
        std::map<std::wstring, Content> Groups;
        uint64_t Paths = 0, NamedBytes = 0, DistinctBytes = 0, SharedGroups = 0;
        uint64_t WithinStoreBytes = 0, AcrossStoresBytes = 0;

        bool Add(size_t index, const EvidenceStoreInventory& store)
        {
            std::map<std::wstring, CollectionPriority> priorities;
            for (const auto& c : store.Collections)
            {
                if (c.Recovery.Status == L"verified_prefix" && c.Recovery.Closed)
                    { priorities.emplace(c.Id, c.Retention.Priority); }
            }
            for (size_t i = 0; i < store.Artifacts.size(); ++i)
            {
                const auto& a = store.Artifacts[i];
                const auto& file = a.Artifact;
                if (!a.Verified || file.Sha256.size() != 64) { return false; }
                auto& group = Groups[file.Sha256];
                if (group.Members.empty())
                {
                    group.Bytes = file.Bytes;
                    DistinctBytes += file.Bytes;
                }
                else if (group.Bytes != file.Bytes) { return false; }
                else if (group.Members.back().Store == index) { WithinStoreBytes += file.Bytes; }
                else
                {
                    if (group.Members.size() == 1) { ++SharedGroups; }
                    AcrossStoresBytes += file.Bytes;
                }
                if (group.Members.empty() || group.Members.back().Store != index)
                    { group.Members.push_back({index, {}}); }
                group.Members.back().Rows.push_back(i);
                ++Paths;
                NamedBytes += file.Bytes;

                if (!a.Collections.empty())
                {
                    ++group.Active;
                    for (const auto& id : a.Collections)
                    {
                        const auto owner = priorities.find(id);
                        if (owner == priorities.end()) { return false; }
                        group.Priority = CombineCollectionPriority(group.Priority, owner->second);
                    }
                }
                else if (a.RetiredOriginalMatched) { ++group.RetiredOnly; }
                else { ++group.Unattributed; }
                if (a.Retention == L"failure_ledger_protected") { ++group.Ledgers; }
                if (a.Retention.rfind(L"unresolved_", 0) == 0) { ++group.UnresolvedHolds; }
                group.JournalReferences += a.JournalReferences;
                group.CatalogReferrers += a.ApprovalReferrers.size() + a.ImageReferrers.size() + a.IrpReferrers.size();
            }
            return true;
        }
    };
}
