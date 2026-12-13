#pragma once

#include "EvidenceStoreGaps.h"
#include "EvidenceStoreImpact.h"
#include <functional>
#include <queue>

namespace store_chains
{
    using store_gaps::Absent;

    // One path in one inventory. Two byte-identical copies may have different
    // local inputs. Never merge their outgoing declarations by content digest.
    struct File
    {
        size_t Store = 0, Row = 0, Inputs = 0, Pending = 0;
        size_t Hops = 0, Depth = 0;
        uint64_t Bytes = 0;
        std::vector<size_t> Consumers;
    };

    struct Input
    {
        size_t Owner = 0, Gap = Absent, Count = 0, Choice = Absent;
        const wchar_t* Family = L"";
        std::array<size_t, store_comparison::MaxStores> Candidates{};
    };

    struct Graph
    {
        std::vector<File> Files;
        std::vector<Input> Inputs;
        std::array<size_t, store_comparison::MaxStores> Base{};
        size_t Local = 0, ViaPeers = 0, Blocked = 0, Longest = 0, MaxHops = 0;
        size_t PeerChoices = 0, PeerPaths = 0;
        uint64_t PeerBytes = 0;
        const wchar_t* Issue = L"chain_inventory_conflict";

        // Committed image and approval edges were checked while reopening the
        // journal. The inventory has the loose edges and all IRP references.
        // Only local matches are mandatory. Mismatches enter via the gap table.
        bool Add(size_t index, const EvidenceStoreInventory& store, const store_impact::Declarations& declarations,
            size_t available)
        {
            if (declarations.Exhausted || Inputs.size() > available)
                { Issue = L"chain_budget_exhausted"; return false; }
            const size_t base = Base[index] = Files.size();
            for (size_t i = 0; i < store.Artifacts.size(); ++i)
            {
                const auto& artifact = store.Artifacts[i];
                if (!artifact.Verified) { return false; }
                auto& file = Files.emplace_back();
                file.Store = index; file.Row = i; file.Bytes = artifact.Artifact.Bytes;
            }
            const auto attach = [&](size_t parent, size_t child, const wchar_t* family)
            {
                if (Inputs.size() == available) { Issue = L"chain_budget_exhausted"; return false; }
                auto& input = Inputs.emplace_back();
                input.Owner = base + parent;
                input.Family = family;
                input.Candidates[input.Count++] = base + child;
                return true;
            };
            for (const auto& pair : declarations.Parents)
            {
                const auto child = store_gaps::Locate(store, pair.first);
                if (child == Absent || !store.Artifacts[child].JournalReferences) { return false; }
                for (const auto& name : pair.second)
                {
                    const auto parent = store_gaps::Locate(store, name);
                    if (parent == Absent || !store.Artifacts[parent].JournalReferences ||
                        !attach(parent, child, name.rfind(L"image-approvals/", 0) == 0 ? L"approval" : L"image")) { return false; }
                }
            }
            uint64_t mismatches = 0;
            for (size_t i = 0; i < store.Artifacts.size(); ++i)
            {
                const auto& file = store.Artifacts[i];
                const auto addRefs = [&](const auto& refs, const wchar_t* family)
                {
                    for (const auto& ref : refs)
                    {
                        const auto parent = store_gaps::Locate(store, ref.Path);
                        if (parent == Absent || store.Artifacts[parent].Artifact.Sha256 != ref.Sha256) { return false; }
                        if (!ref.InputMatched) { ++mismatches; continue; }
                        if (!attach(parent, i, family)) { return false; }
                    }
                    return true;
                };
                if (!addRefs(file.ApprovalReferrers, L"approval") || !addRefs(file.ImageReferrers, L"image") ||
                    !addRefs(file.IrpReferrers, L"irp")) { return false; }
            }
            return mismatches == store.MismatchedApprovalInputs + store.MismatchedImageInputs + store.MismatchedIrpReferences;
        }

        bool Resolve(const store_gaps::Survey& gaps, uint64_t start, uint64_t deadline)
        {
            for (size_t i = 0; i < gaps.Rows.size(); ++i)
            {
                const auto& gap = gaps.Rows[i];
                auto& input = Inputs.emplace_back();
                input.Owner = Base[gap.Store] + gap.PublicationRow;
                input.Gap = i;
                input.Family = gap.Family;
                for (size_t s = 0; s < gaps.StoreCount; ++s)
                {
                    if (gap.Peers[s].Matched) { input.Candidates[input.Count++] = Base[s] + gap.Peers[s].Row; }
                }
            }
            return Solve(start, deadline);
        }

        // Each declaration needs one complete provider. A file needs all of
        // its declarations. Propagate only from proved leaves, so a cycle
        // cannot prove itself. Alternatives for a gap all cross one store.
        bool Solve(uint64_t start, uint64_t deadline)
        {
            Issue = L"comparison_deadline_exhausted";
            std::sort(Inputs.begin(), Inputs.end(), [](const Input& a, const Input& b)
            {
                return std::tie(a.Owner, a.Gap, a.Candidates[0]) < std::tie(b.Owner, b.Gap, b.Candidates[0]);
            });
            for (size_t i = 0; i < Inputs.size(); ++i)
            {
                const auto& input = Inputs[i];
                ++Files[input.Owner].Inputs;
                for (size_t j = 0; j < input.Count; ++j) { Files[input.Candidates[j]].Consumers.push_back(i); }
            }
            // Prefer the fewest store crossings on the longest crossing path,
            // then the shallowest selected tree and finally inventory order.
            using Rank = std::tuple<size_t, size_t, size_t>;
            std::priority_queue<Rank, std::vector<Rank>, std::greater<Rank>> ready;
            for (size_t i = 0; i < Files.size(); ++i)
            {
                auto& file = Files[i];
                file.Pending = file.Inputs;
                if (!file.Pending) { ready.emplace(0, 0, i); }
            }
            while (!ready.empty())
            {
                if (GetTickCount64() - start > deadline) { return false; }
                const size_t source = std::get<2>(ready.top());
                ready.pop();
                const auto& file = Files[source];
                bool peer = false;
                for (auto i : file.Consumers)
                {
                    auto& input = Inputs[i];
                    if (input.Choice != Absent) { continue; }
                    auto& owner = Files[input.Owner];
                    for (size_t j = 0; j < input.Count; ++j)
                    {
                        if (input.Candidates[j] == source) { input.Choice = j; break; }
                    }
                    const bool remote = owner.Store != file.Store;
                    if (remote) { peer = true; ++PeerChoices; }
                    owner.Hops = std::max(owner.Hops, file.Hops + (remote ? 1u : 0u));
                    owner.Depth = std::max(owner.Depth, file.Depth + 1);
                    if (--owner.Pending == 0) { ready.emplace(owner.Hops, owner.Depth, input.Owner); }
                }
                if (peer) { ++PeerPaths; PeerBytes += file.Bytes; }
            }
            for (const auto& file : Files)
            {
                if (!file.Inputs) { continue; }
                if (file.Pending) { ++Blocked; continue; }
                if (file.Hops) { ++ViaPeers; } else { ++Local; }
                Longest = std::max(Longest, file.Depth);
                MaxHops = std::max(MaxHops, file.Hops);
            }
            return GetTickCount64() - start <= deadline;
        }
    };
}
