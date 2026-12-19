// Standalone, single-threaded test. These allocation hooks must never be
// linked into the monitor or a shared test binary.
#include "../user/KmonEventRing.h"
#include <cstdlib>
#include <iostream>
#include <new>
#include <stdexcept>

namespace
{
    bool Counting = false;
    size_t Calls = 0, FailAt = 0;
}

void* operator new(size_t bytes)
{
    if (Counting && ++Calls == FailAt) { throw std::bad_alloc(); }
    if (void* result = std::malloc(bytes ? bytes : 1)) { return result; }
    throw std::bad_alloc();
}

void operator delete(void* ptr) noexcept { std::free(ptr); }
void operator delete(void* ptr, size_t) noexcept { std::free(ptr); }

namespace
{
    using Ring = KmonEventRing<size_t>;
    using Entry = std::shared_ptr<const size_t>;
    constexpr size_t Events = 2069;

    struct Probe
    {
        explicit Probe(size_t failAt = 0)
        {
            Calls = 0;
            FailAt = failAt;
            Counting = true;
        }
        ~Probe() { Counting = false; }
    };

    void Check(bool ok, const char* what)
    {
        if (!ok) { throw std::runtime_error(what); }
    }

    void Compare(const Ring& ring, const std::deque<Entry>& reference)
    {
        Check(ring.size() == reference.size() && ring.empty() == reference.empty(), "size");
        if (!ring.empty()) { Check(ring.back() == reference.back(), "back"); }
        for (const size_t maximum : {size_t{0}, size_t{1}, Ring::BlockSize - 1, Ring::BlockSize,
            Ring::BlockSize + 1, reference.size() + 1})
        {
            const auto actual = ring.Snapshot(maximum);
            const size_t n = maximum && maximum < reference.size() ? maximum : reference.size();
            Check(actual.size() == n, "suffix size");
            for (size_t i = 0; i < n; ++i)
            {
                Check(actual[i] == reference[reference.size() - n + i], "FIFO suffix");
            }
        }
    }

    void Exercise(const std::vector<Entry>& input, size_t capacity)
    {
        Ring ring;
        std::deque<Entry> reference;
        for (size_t i = 0; i < input.size(); ++i)
        {
            ring.Append(input[i]);
            reference.push_back(input[i]);
            if (reference.size() > capacity)
            {
                Check(ring.TakeOldest() == reference.front(), "eviction");
                reference.pop_front();
            }
            if (i % 127 == 0 || i % Ring::BlockSize < 2) { Compare(ring, reference); }
        }
        Ring retired;
        retired.Swap(ring);
        Compare(retired, reference);
        Compare(ring, {});
        ring.Append(input.front());
        Compare(ring, {input.front()});
        ring.Swap(retired);
        Compare(ring, reference);
        Compare(retired, {input.front()});
    }

    void RejectGrowth(const std::vector<Entry>& input, size_t failure)
    {
        Ring ring;
        size_t next = 0;
        try
        {
            const Probe probe(failure);
            for (; next < input.size(); ++next) { ring.Append(input[next]); }
        }
        catch (const std::bad_alloc&) {}
        Check(Calls == failure && next < input.size(), "expected allocation failure");
        Check(ring.size() == next, "failed append spent a slot");
        for (size_t i = 0; i < next; ++i) { Check(ring[i] == input[i], "failed append replaced an owner"); }
        for (; next < input.size(); ++next) { ring.Append(input[next]); }
        Check(ring.Snapshot(0) == input, "retry after growth failure");
    }
}

int main()
{
    try
    {
        std::vector<Entry> input;
        for (size_t i = 0; i < Events; ++i) { input.push_back(std::make_shared<const size_t>(i)); }
        for (size_t capacity : {size_t{0}, size_t{1}, Ring::BlockSize - 1, Ring::BlockSize,
            Ring::BlockSize + 1, 2 * Ring::BlockSize, Events})
        {
            Exercise(input, capacity);
        }

        std::deque<Entry> original;
        {
            const Probe probe;
            for (const auto& entry : input) { original.push_back(entry); }
        }
        const auto baseline = Calls;
        Ring ring;
        {
            const Probe probe;
            for (const auto& entry : input) { ring.Append(entry); }
        }
        const auto grouped = Calls;
        Check(grouped && grouped < baseline, "no reduction in growth allocations");
        Compare(ring, original);
        for (size_t fail = 1; fail <= grouped; ++fail) { RejectGrowth(input, fail); }
        // Include the debug iterator proxy as well as the reference array.
        // Both allocations must propagate failure and leave the ring intact.
        {
            const Probe probe;
            (void)ring.Snapshot(0);
        }
        const auto copies = Calls;
        Check(copies > 0, "missing snapshot allocation");
        for (size_t fail = 1; fail <= copies; ++fail)
        {
            bool rejected = false;
            try
            {
                const Probe probe(fail);
                (void)ring.Snapshot(0);
            }
            catch (const std::bad_alloc&) { rejected = true; }
            Check(rejected, "expected snapshot allocation failure");
            Compare(ring, original);
        }
        std::cout << "event ring entries=" << Events << " deque_allocations=" << baseline
                  << " grouped_allocations=" << grouped << " snapshot_allocations=" << copies
                  << " recovered_failures=" << grouped + copies << "\n";
        return 0;
    }
    catch (const std::exception& error)
    {
        std::cerr << "event ring failure: " << error.what() << "\n";
        return 1;
    }
}
