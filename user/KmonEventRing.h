#pragma once

#include <array>
#include <cstddef>
#include <deque>
#include <iterator>
#include <memory>
#include <utility>
#include <vector>

// The monitor serializes all access. Group the immutable event references
// so growing the ring does not require a deque allocation per event on MSVC.
template<typename Event> class KmonEventRing
{
    using Entry = std::shared_ptr<const Event>;
public:
    static constexpr size_t BlockSize = 256;

    void Append(const Entry& entry)
    {
        const size_t next = First + Count;
        // Grow before changing any visible state. Copying the reference
        // into an unused slot cannot throw.
        if (next / BlockSize == Blocks.size()) { Blocks.emplace_back(); }
        Blocks[next / BlockSize][next % BlockSize] = entry;
        ++Count;
    }

    // Return the owner to the caller for release outside the ring lock.
    Entry TakeOldest() noexcept
    {
        auto entry = std::move(Blocks.front()[First]);
        --Count;
        if (++First == BlockSize)
        {
            Blocks.pop_front();
            First = 0;
        }
        return entry;
    }

    size_t size() const noexcept { return Count; }
    bool empty() const noexcept { return Count == 0; }
    const Entry& back() const noexcept { return (*this)[Count - 1]; }
    const Entry& operator[](size_t i) const noexcept
    {
        const size_t slot = First + i;
        return Blocks[slot / BlockSize][slot % BlockSize];
    }

    struct const_iterator
    {
        using iterator_category = std::forward_iterator_tag;
        using value_type = Entry;
        using difference_type = std::ptrdiff_t;
        using pointer = const Entry*;
        using reference = const Entry&;

        const KmonEventRing* Owner = nullptr;
        size_t Index = 0;
        reference operator*() const { return (*Owner)[Index]; }
        pointer operator->() const { return &**this; }
        const_iterator& operator++() { ++Index; return *this; }
        const_iterator operator++(int) { auto previous = *this; ++*this; return previous; }
        bool operator==(const const_iterator& other) const { return Owner == other.Owner && Index == other.Index; }
        bool operator!=(const const_iterator& other) const { return !(*this == other); }
    };
    const_iterator begin() const { return {this, 0}; }
    const_iterator end() const { return {this, Count}; }

    std::vector<Entry> Snapshot(size_t maxCount) const
    {
        const size_t start = maxCount && maxCount < Count ? Count - maxCount : 0;
        // Construct the result directly. MSVC's debug vector may allocate
        // an iterator proxy in its noexcept default and move constructors.
        return {const_iterator{this, start}, end()};
    }

    void Swap(KmonEventRing& other) noexcept
    {
        Blocks.swap(other.Blocks);
        std::swap(First, other.First);
        std::swap(Count, other.Count);
    }

private:
    std::deque<std::array<Entry, BlockSize>> Blocks;
    size_t First = 0, Count = 0;
};

// The block layout is an opt-in build for paired workload comparisons.
#ifdef KN_KMON_EVENT_RING_BLOCKS
template<typename Event> using KmonEventStorage = KmonEventRing<Event>;
#else
template<typename Event> using KmonEventStorage = std::deque<std::shared_ptr<const Event>>;
#endif
