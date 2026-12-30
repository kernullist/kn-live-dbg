#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>
#include <optional>
#include <vector>

struct KmonQueueTiming
{
    size_t Pending = 0;
    size_t Capacity = 0;
    uint64_t OldestQueueWaitMs = 0;
    uint64_t OldestRequestAgeMs = 0;
    size_t InvalidClocks = 0;
};

template<typename T>
class KmonWorkQueue
{
public:
    enum class PopLock { Request, Acquired };

private:
    struct IgnorePopLock
    {
        void operator()(PopLock) const noexcept {}
    };

public:
    explicit KmonWorkQueue(size_t capacity, size_t resumeBelow = SIZE_MAX) :
        Capacity(capacity), ResumeBelow((std::min)(capacity, resumeBelow))
    {
    }

    bool Push(T item)
    {
        size_t depth = 0;
        return PushWithDepth(std::move(item), depth);
    }

    // Sample under the same lock as the decision. Another producer or a
    // consumer may change Size() between polling and this insertion.
    bool PushWithDepth(T&& item, size_t& depth)
    {
        return PushObserved(std::move(item), depth, [](size_t) noexcept {});
    }

    // Observe only successful insertions. As on pop, copy bounded
    // state under Mutex and leave notification to the caller.
    template<typename Observer>
    bool PushObserved(T&& item, size_t& depth, Observer observe)
    {
        static_assert(noexcept(observe(size_t{})), "a completed push cannot be rolled back");
        std::lock_guard<std::mutex> lock(Mutex);
        depth = Items.size();
        if (Items.size() >= Capacity)
        {
            ++Dropped;
            return false;
        }
        Items.push_back(std::move(item));
        observe(depth);
        HighWater = (std::max)(HighWater, Items.size());
        if (Waiters) { DepthChanged.notify_all(); }
        return true;
    }

    bool Pop(T* item)
    {
        return PopObserved(item, [](size_t) noexcept {});
    }

    // Observers run under Mutex. Only copy bounded state here. Never
    // acquire another lock or call back into this queue.
    template<typename Observer>
    bool PopObserved(T* item, Observer observe)
    {
        return PopImpl(item, observe, nullptr);
    }

    // Single consumer, scoped to one drain. Only the notification can be
    // deferred. Writers always test depth or stop under Mutex, including
    // after a refill, an unrelated wake, or registration during a drain.
    class PopBatch
    {
    public:
        PopBatch(KmonWorkQueue& queue, size_t lowWater, uint64_t maxDelayUs) noexcept :
            Queue(queue), LowWater(lowWater), MaxDelayUs(maxDelayUs) {}
        PopBatch(const PopBatch&) = delete;
        PopBatch& operator=(const PopBatch&) = delete;
        ~PopBatch() { Flush(); }

        // The crossing starts under Mutex. The consumer can lose time even
        // before returning from PopImpl, so test the deadline after unlock.
        template<typename Observer, typename AfterUnlock, typename LockObserver = IgnorePopLock>
        bool PopObserved(T* item, Observer observe, AfterUnlock afterUnlock, LockObserver observeLock = {})
        {
            static_assert(noexcept(observe(size_t{})), "a completed pop cannot be rolled back");
            static_assert(noexcept(afterUnlock(false, false)), "the unlocked clock cannot throw");
            bool crossed = false;
            uint64_t removed = 0;
            size_t remaining = 0;
            auto sample = [&](size_t before) noexcept
            {
                remaining = before - 1;
                removed = observe(before);
            };
            if (!Queue.PopImpl(item, sample, MaxDelayUs ? &crossed : nullptr, observeLock))
            {
                Flush();
                return false;
            }
            if (crossed && !Pending) { Pending = removed; }
            const auto now = afterUnlock(crossed, WakePending());
            if (remaining <= LowWater) { Flush(); }
            else { CheckTime(now); }
            return true;
        }

        bool CheckTime(uint64_t nowUs) noexcept
        {
            if (!Pending || (nowUs >= *Pending && nowUs - *Pending < MaxDelayUs)) { return false; }
            Flush();
            return true;
        }

        bool WakePending() const noexcept { return Pending.has_value(); }

        void Flush() noexcept
        {
            if (!Pending) { return; }
            Pending.reset();
            Queue.DepthChanged.notify_all();
        }

    private:
        KmonWorkQueue& Queue;
        const size_t LowWater;
        const uint64_t MaxDelayUs;
        std::optional<uint64_t> Pending;
    };

    template<typename Observer>
    size_t ObserveDepth(Observer observe) const
    {
        static_assert(noexcept(observe(size_t{})), "queue observation cannot throw");
        std::lock_guard<std::mutex> lock(Mutex);
        const size_t depth = Items.size();
        observe(depth);
        return depth;
    }

    // Wake at a depth threshold, including work queued before registration.
    // The timeout does not guarantee the caller will be scheduled by then.
    // As in ObserveDepth, the registration hook runs under Mutex.
    template<typename Observer>
    size_t WaitForDepth(size_t minimum, std::chrono::milliseconds timeout, Observer registered)
    {
        static_assert(noexcept(registered()), "registration cannot throw");
        std::unique_lock<std::mutex> lock(Mutex);
        const auto ready = [&] { return Items.size() >= minimum; };
        if (!ready())
        {
            struct Registration
            {
                size_t& Count;
                ~Registration() { --Count; }
            } registration{Waiters};
            ++Waiters;
            registered();
            DepthChanged.wait_for(lock, timeout, ready);
        }
        return Items.size();
    }

    enum class TimedSpace { AlreadyBelow, BelowAfterWait, StillFull };

    // Unlike WaitForSpace's fixed threshold, the capture producer reserves
    // different amounts of headroom for ordinary and immediate work. The
    // deadline bounds the requested wait, not the time until execution.
    template<typename Observer>
    TimedSpace WaitBelowFor(size_t limit, std::chrono::milliseconds timeout, Observer registered)
    {
        static_assert(noexcept(registered()), "registration cannot throw");
        std::unique_lock<std::mutex> lock(Mutex);
        const auto below = [&] { return Items.size() < limit; };
        if (below()) { return TimedSpace::AlreadyBelow; }
        struct Registration
        {
            size_t& Count;
            ~Registration() { --Count; }
        } registration{TimedSpaceWaiters};
        ++TimedSpaceWaiters;
        registered();
        return DepthChanged.wait_for(lock, timeout, below) ?
            TimedSpace::BelowAfterWait : TimedSpace::StillFull;
    }

    // A single queue can have both a reader waiting for arrivals and
    // writers waiting for space. Both predicates run under Mutex. Sample
    // the cursor in the same critical section that approves the retry.
    template<typename Pending, typename Complete>
    void WaitForSpace(const std::atomic<bool>& stop, Pending pending, Complete complete)
    {
        static_assert(noexcept(pending(size_t{})) && noexcept(complete(size_t{}, false)),
            "space observers cannot throw");
        std::unique_lock<std::mutex> lock(Mutex);
        struct Registration
        {
            size_t& Count;
            ~Registration() { --Count; }
        } registration{SpaceWaiters};
        ++SpaceWaiters;
        DepthChanged.wait(lock, [&]
        {
            const bool stopped = stop.load();
            if (stopped || Items.size() < ResumeBelow)
            {
                complete(Items.size(), stopped);
                return true;
            }
            pending(Items.size());
            return false;
        });
    }

    // Store the stop flag first. Taking Mutex closes the gap between
    // the writer's last predicate check and condition registration.
    void WakeSpaceWaiters()
    {
        std::lock_guard<std::mutex> lock(Mutex);
        if (SpaceWaiters) { DepthChanged.notify_all(); }
    }

    size_t WaitingForSpace() const
    {
        std::lock_guard<std::mutex> lock(Mutex);
        return SpaceWaiters;
    }

    // All-or-none admission for a retained source record and its related leads.
    bool TryPushBatch(std::vector<T> items, size_t admissionLimit)
    {
        return TryPushBatchObserved(std::move(items), admissionLimit, [](size_t) noexcept {});
    }

    // One observation per committed, nonempty batch. Rolled-back entries
    // must not affect the peak or signal a depth that never became visible.
    template<typename Observer>
    bool TryPushBatchObserved(std::vector<T> items, size_t admissionLimit, Observer observe)
    {
        static_assert(noexcept(observe(size_t{})), "a completed batch cannot be rolled back");
        std::lock_guard<std::mutex> lock(Mutex);
        const size_t limit = (std::min)(Capacity, admissionLimit);
        const size_t prior = Items.size();
        if (prior > limit || items.size() > limit - prior) { return false; }
        if (items.empty()) { return true; }
        try
        {
            for (auto& item : items) { Items.push_back(std::move(item)); }
        }
        catch (...)
        {
            while (Items.size() > prior) { Items.pop_back(); }
            throw;
        }
        observe(prior);
        HighWater = (std::max)(HighWater, Items.size());
        if (Waiters) { DepthChanged.notify_all(); }
        return true;
    }

    template<typename SameWork>
    bool PushLatest(T item, SameWork sameWork)
    {
        return InsertLatest(std::move(item), sameWork, Capacity, true);
    }

    // Admission refusal is not loss when the producer retains its work.
    // Existing entries can still refresh at the admission limit.
    template<typename SameWork>
    bool TryPushLatest(T item, SameWork sameWork, size_t admissionLimit)
    {
        return InsertLatest(std::move(item), sameWork, admissionLimit, false);
    }

private:
    template<typename SameWork>
    bool InsertLatest(T item, SameWork sameWork, size_t admissionLimit, bool countLoss)
    {
        std::lock_guard<std::mutex> lock(Mutex);
        for (auto& pending : Items)
        {
            if (sameWork(pending, item))
            {
                pending = std::move(item); // Refresh evidence without moving its FIFO position.
                ++Coalesced;
                return true;
            }
        }
        if (Items.size() >= (std::min)(Capacity, admissionLimit))
        {
            if (countLoss) { ++Dropped; }
            return false;
        }
        Items.push_back(std::move(item));
        HighWater = (std::max)(HighWater, Items.size());
        if (Waiters) { DepthChanged.notify_all(); }
        return true;
    }

public:
    uint64_t Replacements() const
    {
        std::lock_guard<std::mutex> lock(Mutex);
        return Coalesced;
    }

    std::vector<T> Drain(size_t limit)
    {
        std::vector<T> result;
        std::lock_guard<std::mutex> lock(Mutex);
        while (!Items.empty() && result.size() < limit)
        {
            result.push_back(std::move(Items.front()));
            Items.pop_front();
            SignalSpace(Items.size() + 1);
        }
        return result;
    }

    size_t Size() const
    {
        std::lock_guard<std::mutex> lock(Mutex);
        return Items.size();
    }

    // The projection returns queue-admission and original-request timestamps.
    // It must be bounded, nonblocking, and must not call back into this queue.
    template<typename Timestamps>
    KmonQueueTiming Timing(uint64_t now, Timestamps timestamps) const
    {
        std::lock_guard<std::mutex> lock(Mutex);
        KmonQueueTiming timing;
        timing.Pending = Items.size();
        timing.Capacity = Capacity;
        for (const auto& item : Items)
        {
            const auto times = timestamps(item);
            if (times.first > now || times.second > times.first)
            {
                ++timing.InvalidClocks;
                continue;
            }
            timing.OldestQueueWaitMs = (std::max)(timing.OldestQueueWaitMs, now - times.first);
            timing.OldestRequestAgeMs = (std::max)(timing.OldestRequestAgeMs, now - times.second);
        }
        return timing;
    }

    // Bounded inspection under the queue lock; the visitor must not block,
    // retain references, mutate entries, or call back into this queue.
    template<typename Visitor> void Inspect(Visitor visitor) const
    {
        std::lock_guard<std::mutex> lock(Mutex);
        for (const auto& item : Items) { visitor(item); }
    }

    // A sole producer can use this as a source read budget. Concurrent
    // consumers only increase the available room; zero must not mean unlimited.
    size_t Available() const
    {
        std::lock_guard<std::mutex> lock(Mutex);
        return Capacity - Items.size();
    }

    uint64_t Loss() const
    {
        std::lock_guard<std::mutex> lock(Mutex);
        return Dropped;
    }

    size_t Peak() const
    {
        std::lock_guard<std::mutex> lock(Mutex);
        return HighWater;
    }

    void Reset()
    {
        std::lock_guard<std::mutex> lock(Mutex);
        Items.clear();
        if (SpaceWaiters || TimedSpaceWaiters) { DepthChanged.notify_all(); }
        Dropped = 0;
        HighWater = 0;
        Coalesced = 0;
    }

private:
    template<typename Observer, typename LockObserver = IgnorePopLock>
    bool PopImpl(T* item, Observer& observe, bool* deferred, LockObserver observeLock = {})
    {
        static_assert(noexcept(observe(size_t{})), "a completed pop cannot be rolled back");
        static_assert(noexcept(observeLock(PopLock::Request)), "queue clocks cannot throw");
        // Include empty attempts. The acquired callback runs under Mutex.
        // Both callbacks must be bounded and must not take any other lock.
        observeLock(PopLock::Request);
        std::lock_guard<std::mutex> lock(Mutex);
        observeLock(PopLock::Acquired);
        if (Items.empty()) { return false; }
        const size_t before = Items.size();
        *item = std::move(Items.front());
        Items.pop_front();
        observe(before);
        SignalSpace(before, deferred);
        return true;
    }

    void SignalSpace(size_t before, bool* deferred = nullptr) noexcept
    {
        // Different timed waiters may become eligible on different pops.
        // Each rechecks its own limit under Mutex, including after refill.
        if (TimedSpaceWaiters) { DepthChanged.notify_all(); }
        if (!SpaceWaiters || before != ResumeBelow) { return; }
        if (deferred) { *deferred = true; }
        else { DepthChanged.notify_all(); }
    }

    size_t Capacity;
    const size_t ResumeBelow;
    size_t SpaceWaiters = 0, TimedSpaceWaiters = 0;
    size_t HighWater = 0;
    uint64_t Dropped = 0;
    uint64_t Coalesced = 0;
    mutable std::mutex Mutex;
    std::condition_variable DepthChanged;
    size_t Waiters = 0;
    std::deque<T> Items;
};

// A full source walk can keep its cheap anomaly checks while rotating the
// expensive code-reference work. Backpressure never advances past unqueued work.
class KmonReferenceProgress
{
public:
    KmonReferenceProgress(size_t cursor, size_t budget) : Start(cursor), Next(cursor), Budget(budget)
    {
    }
    // Only a finished traversal establishes the length of the source.
    size_t CompletedCursor() const noexcept
    {
        return Next >= Seen ? 0 : Next;
    }
    bool Select(bool available)
    {
        const size_t index = Seen++;
        if (index < Start || Accepted >= Budget || Blocked)
        {
            return false;
        }
        if (!available)
        {
            Next = index;
            Blocked = true;
            return false;
        }
        ++Accepted;
        Next = index + 1;
        return true;
    }
private:
    size_t Start;
    size_t Next;
    size_t Budget;
    size_t Seen = 0;
    size_t Accepted = 0;
    bool Blocked = false;
};

class KmonReferenceWindow
{
public:
    KmonReferenceWindow(size_t& cursor, size_t budget) : Cursor(cursor), Progress(cursor, budget)
    {
    }
    ~KmonReferenceWindow()
    {
        if (!Cancelled)
        {
            Cursor = Progress.CompletedCursor();
        }
    }
    void Cancel() noexcept
    {
        Cancelled = true;
    }
    KmonReferenceWindow(const KmonReferenceWindow&) = delete;
    KmonReferenceWindow& operator=(const KmonReferenceWindow&) = delete;
    bool Select(bool available)
    {
        return Progress.Select(available);
    }
private:
    size_t& Cursor;
    KmonReferenceProgress Progress;
    bool Cancelled = false;
};

inline bool KmonWorkQueueSelfTest()
{
    KmonWorkQueue<uint64_t> queue(2);
    bool ok = queue.Push(11) && queue.Push(12) && !queue.Push(13) && queue.Loss() == 1;
    uint64_t value = 0;
    ok = ok && queue.Pop(&value) && value == 11 && queue.Push(14);
    const auto batch = queue.Drain(2);
    ok = ok && batch.size() == 2 && batch[0] == 12 && batch[1] == 14 && !queue.Pop(&value);
    queue.Reset();
    ok = ok && queue.Loss() == 0 && queue.Size() == 0 && queue.Peak() == 0;
    ok = ok && !queue.TryPushBatch({1, 2, 3}, 2) && queue.Size() == 0 && queue.Loss() == 0 &&
        queue.TryPushBatch({1, 2}, 2) && !queue.TryPushBatch({3}, 2) && queue.Size() == 2 && queue.Loss() == 0;
    queue.Reset();
    KmonWorkQueue<std::pair<int, int>> latest(2);
    const auto same = [](const auto& a, const auto& b) { return a.first == b.first; };
    ok = ok && latest.PushLatest({1, 10}, same) && latest.PushLatest({2, 20}, same) &&
        latest.PushLatest({1, 30}, same) && latest.Replacements() == 1 && latest.Loss() == 0 &&
        latest.Peak() == 2 && !latest.PushLatest({3, 40}, same) && latest.Loss() == 1;
    const auto refreshed = latest.Drain(2);
    ok = ok && refreshed.size() == 2 && refreshed[0] == std::make_pair(1, 30) && refreshed[1].first == 2;
    latest.Reset();
    ok = ok && latest.TryPushLatest({1, 1}, same, 1) &&
        !latest.TryPushLatest({2, 2}, same, 1) && latest.Loss() == 0 && latest.Size() == 1 &&
        latest.TryPushLatest({1, 3}, same, 0) && latest.Replacements() == 1;
    const auto limited = latest.Drain(2);
    ok = ok && limited.size() == 1 && limited[0] == std::make_pair(1, 3);
    latest.Reset();
    for (int n = 0; n < 1000; ++n) { ok = ok && latest.PushLatest({n % 2, n}, same); }
    ok = ok && latest.Size() == 2 && latest.Loss() == 0 && latest.Replacements() == 998;
    size_t cursor = 0;
    std::vector<size_t> selected;
    for (size_t pass = 0; pass < 4; ++pass)
    {
        KmonReferenceWindow window(cursor, 3);
        for (size_t i = 0; i < 10; ++i)
        {
            if (window.Select(true)) { selected.push_back(i); }
        }
    }
    ok = ok && selected.size() == 10 && cursor == 0;
    for (size_t i = 0; i < selected.size(); ++i) { ok = ok && selected[i] == i; }
    cursor = 4;
    {
        KmonReferenceWindow window(cursor, 3);
        for (size_t i = 0; i < 10; ++i) { ok = ok && !window.Select(false); }
    }
    ok = ok && cursor == 4; // Retry the same tail after a full queue.
    for (size_t seen : {size_t{0}, size_t{2}, size_t{7}, size_t{10}})
    {
        ok = ok && cursor == 4;
        KmonReferenceWindow window(cursor, 3);
        for (size_t i = 0; i < seen; ++i)
        {
            window.Select(true);
        }
        window.Cancel();
    }
    ok = ok && cursor == 4;
    {
        KmonReferenceWindow window(cursor, 3);
        for (size_t i = 0; i < 2; ++i) { ok = ok && !window.Select(true); }
    }
    // Splitting one logical window must not multiply the budget, lose
    // the first blocked slot or commit an interrupted prefix.
    for (size_t block : {size_t{0}, size_t{11}, size_t{66}, size_t{95}})
    {
        size_t saved = 3;
        KmonReferenceProgress progress(saved, 64);
        size_t selectedCount = 0;
        for (size_t section = 0; section < 7; ++section)
        {
            auto resumed = progress;
            for (size_t offset = 0; offset < 12; ++offset)
            {
                const size_t row = section * 12 + offset;
                const bool chosen = resumed.Select(row != block);
                const bool expected = row >= 3 && row < 67 && (block < 3 || row < block);
                ok = ok && chosen == expected;
                selectedCount += chosen ? 1 : 0;
            }
            progress = resumed;
            ok = ok && saved == 3;
        }
        saved = progress.CompletedCursor();
        ok = ok && saved == selectedCount + 3 && selectedCount <= 64;
    }
    return ok && cursor == 0; // A shrinking source cannot strand its cursor.
}
