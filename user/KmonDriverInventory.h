#pragma once

#include "SymbolEngine.h"
#include "KmonDriverPassTiming.h"
#include <algorithm>
#include <limits>
#include <utility>

inline bool KmonModuleSnapshotComplete(const std::vector<KernelModuleInfo>& modules)
{
    bool complete = !modules.empty();
    std::vector<std::pair<uint64_t, uint64_t>> ranges;
    ranges.reserve(modules.size());
    for (const KernelModuleInfo& module : modules)
    {
        if (module.Base < 0xFFFF800000000000ull || module.Size == 0 ||
            module.Base > (std::numeric_limits<uint64_t>::max)() - module.Size)
        {
            complete = false;
            break;
        }
        ranges.emplace_back(module.Base, module.Base + module.Size);
    }
    if (complete)
    {
        std::sort(ranges.begin(), ranges.end());
        for (size_t index = 1; index < ranges.size(); ++index)
        {
            if (ranges[index].first < ranges[index - 1].second)
            {
                complete = false;
                break;
            }
        }
    }
    return complete;
}

// One stack-local directory walk and at most two dependent views. No
// module, parser, scanner or review is kept alive by the continuation.
class KmonDriverInventory
{
public:
    enum class View { Directory, Backrefs, TypeList };
    KmonDriverInventory() = default;
    KmonDriverInventory(const KmonDriverInventory&) = delete;
    KmonDriverInventory& operator=(const KmonDriverInventory&) = delete;

    bool Prepare(SymbolEngine& symbols, View view, std::wstring* error)
    {
        return PrepareWith(symbols, view, error, [&]()
        {
            return GetTickCount64();
        }, [&](std::vector<KernelModuleInfo>* modules)
        {
            return symbols.EnumKernelModules(modules, error);
        });
    }

    bool Reused() const noexcept
    {
        return Status == KmonDriverMetadata::Retained;
    }

    KmonDriverMetadata State() const noexcept
    {
        return Status;
    }

private:
    friend struct SymbolEngineTestAccess;
    std::weak_ptr<const SymbolEngine::ReviewEpoch> Generation;
    View Next = View::Directory;
    uint64_t Started = 0;
    uint64_t Last = 0;
    KmonDriverMetadata Status = KmonDriverMetadata::Unreported;

    KmonDriverMetadata Compare(const SymbolEngine& symbols, View view, uint64_t begin, uint64_t end,
        const std::vector<KernelModuleInfo>& discovered) const
    {
        using Metadata = KmonDriverMetadata;
        if (view == View::Directory || view != Next)
        {
            return Metadata::Sequence;
        }
        if (begin < Last || end < begin)
        {
            return Metadata::Clock;
        }
        if (end - Started >= 10000)
        {
            return Metadata::Window;
        }
        if (!symbols.indexFailures_.empty())
        {
            return Metadata::PreviousFailure;
        }
        const auto& current = symbols.modules_;
        if (!KmonModuleSnapshotComplete(current) || std::any_of(current.begin(), current.end(), [](const auto& row)
            {
                return row.ImageName.empty() || row.ImagePath.empty();
            }))
        {
            return Metadata::Invalid;
        }
        const bool same = std::equal(current.begin(), current.end(), discovered.begin(), discovered.end(),
            [](const KernelModuleInfo& left, const KernelModuleInfo& right)
            {
                return left.Base == right.Base && left.Size == right.Size &&
                    left.ImageName == right.ImageName && left.ImagePath == right.ImagePath;
            });
        return same ? Metadata::Retained : Metadata::Changed;
    }

    template<class Clock, class Enumerate>
    bool PrepareWith(SymbolEngine& symbols, View view, std::wstring* error, Clock clock, Enumerate enumerate)
    {
        std::lock_guard<std::recursive_mutex> lock(symbols.symbolMutex_);
        Status = KmonDriverMetadata::Unavailable;
        const auto begin = clock();
        const bool current = symbols.reviewEpoch_ && Generation.lock() == symbols.reviewEpoch_;
        Generation.reset();
        if (symbols.reviewOnly_ || !symbols.ready_)
        {
            Next = View::Directory;
            Status = KmonDriverMetadata::Generation;
            return symbols.LoadKernelModules(error);
        }

        // Expire every pending review before the query. Even identical
        // inventories never revive a review or a prior pass token.
        symbols.reviewEpoch_.reset();
        std::vector<KernelModuleInfo> discovered;
        bool ok = false;
        uint64_t end = 0;
        try
        {
            ok = enumerate(&discovered);
            end = clock();
            if (ok)
            {
                Status = view != View::Directory && view == Next && !current ? KmonDriverMetadata::Generation :
                    Compare(symbols, view, begin, end, discovered);
            }
        }
        catch (...)
        {
            Next = View::Directory;
            symbols.ClearMetadata();
            std::lock_guard<std::mutex> modulesLock(symbols.modulesMutex_);
            symbols.modules_.clear();
            throw;
        }
        Next = View::Directory;
        if (!Reused())
        {
            symbols.ClearMetadata();
            std::lock_guard<std::mutex> modulesLock(symbols.modulesMutex_);
            if (ok)
            {
                symbols.modules_ = std::move(discovered);
            }
            else
            {
                symbols.modules_.clear();
            }
        }
        if (ok && ((view == View::Directory && end >= begin) || (view == View::Backrefs && Reused())))
        {
            if (view == View::Directory)
            {
                Started = begin;
            }
            Next = view == View::Directory ? View::Backrefs : View::TypeList;
            Last = end;
            symbols.reviewEpoch_ = std::make_shared<const SymbolEngine::ReviewEpoch>();
            Generation = symbols.reviewEpoch_;
        }
        if (ok && error)
        {
            error->clear();
        }
        return ok;
    }
};
