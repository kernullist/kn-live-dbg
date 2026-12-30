#include "../user/KmonHunting.h"
#include <algorithm>
#include <array>
#include <cstdio>
#include <exception>
#include <future>
#include <utility>

uint64_t KmonPeerQueryEpoch();
KmonHuntQueryPage KmonPeerQuery(const KmonHuntIndex& index, const std::wstring& cursor);

namespace
{
    bool CheckCursorOwnership()
    {
        KmonHuntIndex index;
        const auto first = index.Epoch();
        if (!first || KmonPeerQueryEpoch() != first + 1)
        {
            return false;
        }
        for (uint32_t pid : {1000u, 1001u})
        {
            KmonHuntReference row;
            row.Context.Identity.BootId = L"fixture";
            row.Context.Identity.ProcessId = pid;
            row.Context.Identity.CreateTime = 1;
            row.Context.MonotonicMs = 100;
            row.Context.Ownership = CodeOwnership::UnownedExecutable;
            row.Role = L"fixture";
            row.Address = 0x12345000;
            if (!index.Observe(row))
            {
                return false;
            }
        }
        const auto page = index.Query(100, {}, {1, {}});
        const auto& cursor = page.NextCursor;
        const auto next = KmonPeerQuery(index, cursor);
        if (page.Matched != 2 || cursor.empty() || next.Status != L"ok" || next.AsOfMs != 100 ||
            next.Offset != 1 || next.Cases.size() != 1 || !next.NextCursor.empty())
        {
            return false;
        }
        auto copy = index;
        const auto copyCursor = copy.Query(100, {}, {1, {}}).NextCursor;
        if (copy.Epoch() != first + 2 || copyCursor.empty() || KmonPeerQuery(copy, cursor).Status != L"stale_cursor" ||
            KmonPeerQuery(index, copyCursor).Status != L"stale_cursor")
        {
            return false;
        }
        auto moved = std::move(copy);
        if (moved.Epoch() != first + 3 || moved.Epoch() == copy.Epoch() ||
            KmonPeerQuery(moved, copyCursor).Status != L"stale_cursor")
        {
            return false;
        }
        index = moved;
        if (index.Epoch() != first + 4 || KmonPeerQuery(index, cursor).Status != L"stale_cursor")
        {
            return false;
        }
        const auto prior = index.Query(100, {}, {1, {}}).NextCursor;
        index = std::move(moved);
        return !prior.empty() && index.Epoch() == first + 5 && index.Epoch() != moved.Epoch() &&
            KmonPeerQuery(index, prior).Status == L"stale_cursor" && KmonPeerQueryEpoch() == first + 6;
    }

    bool CheckParallelConstruction()
    {
        // Each task owns its indexes. Only the epoch allocator is shared.
        constexpr size_t Workers = 4;
        constexpr size_t Rounds = 64;
        using Batch = std::array<uint64_t, Rounds>;
        std::array<std::future<Batch>, Workers> jobs;
        const auto first = KmonPeerQueryEpoch();
        for (auto& job : jobs)
        {
            job = std::async(std::launch::async, []()
                {
                    Batch batch{};
                    for (size_t i = 0; i < batch.size(); ++i)
                    {
                        batch[i] = i % 2 ? KmonPeerQueryEpoch() : KmonHuntIndex().Epoch();
                    }
                    return batch;
                });
        }
        std::array<uint64_t, Workers * Rounds> epochs{};
        auto position = epochs.begin();
        for (auto& job : jobs)
        {
            const auto batch = job.get();
            position = std::copy(batch.begin(), batch.end(), position);
        }
        std::sort(epochs.begin(), epochs.end());
        for (size_t i = 0; i < epochs.size(); ++i)
        {
            if (epochs[i] != first + 1 + i)
            {
                return false;
            }
        }
        return true;
    }
}

int main()
{
    try
    {
        if (!CheckCursorOwnership())
        {
            std::fputs("Query epoch ownership failed\n", stderr);
            return 1;
        }
        if (!CheckParallelConstruction())
        {
            std::fputs("Concurrent query epoch allocation failed\n", stderr);
            return 1;
        }
    }
    catch (const std::exception&)
    {
        std::fputs("Query epoch check raised an exception\n", stderr);
        return 1;
    }
    std::puts("Query epochs passed across two translation units and 256 independent indexes");
    return 0;
}
