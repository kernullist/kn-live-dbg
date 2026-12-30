#pragma once
#include "../user/KmonPublicationScheduling.h"
#include "../user/KmonWorkQueue.h"
#include <iostream>
#include <atomic>
#include <chrono>
#include <thread>
#include <future>

template<typename Check>
inline void CheckCaptureSpaceWaits(const Check& check)
{
    using Queue = KmonWorkQueue<unsigned>;
    using Space = Queue::TimedSpace;
    using Millis = std::chrono::milliseconds;
    Queue pages(512);
    std::atomic<unsigned> registered{0};
    const auto onWait = [&]() noexcept { ++registered; };
    const auto observe = [&](unsigned count)
    {
        const auto end = std::chrono::steady_clock::now() + Millis(5000);
        while (registered.load() < count && std::chrono::steady_clock::now() < end)
        { std::this_thread::yield(); }
        return registered.load() == count;
    };
    for (unsigned i = 0; i < 384; ++i) { pages.Push(i); }
    check(pages.WaitBelowFor(388, Millis(0), onWait) == Space::AlreadyBelow && registered.load() == 0,
        "immediate work has room without a wait");
    check(pages.WaitBelowFor(384, Millis(2), onWait) == Space::StillFull &&
        registered.load() == 1 && pages.Size() == 384, "timeout cannot reclassify the threshold as free space");
    for (unsigned i = 384; i < 388; ++i) { pages.Push(i); }

    const auto wait = [&](size_t limit) { return pages.WaitBelowFor(limit, Millis(15000), onWait); };
    auto ordinary = std::async(std::launch::async, wait, 384);
    auto immediate = std::async(std::launch::async, wait, 388);
    // Each callback runs under the queue lock. Pop can follow the two
    // registrations only after both waiters release that lock.
    check(observe(3), "both capture limits registered");
    unsigned value = 0;
    check(pages.Pop(&value) && !value && immediate.wait_for(Millis(5000)) == std::future_status::ready,
        "immediate continuation wakes on the first removal");
    check(pages.Drain(3) == std::vector<unsigned>({1, 2, 3}) && pages.Size() == 384 &&
        ordinary.wait_for(Millis(0)) == std::future_status::timeout, "ordinary work remains blocked at 384");
    check(pages.Drain(1) == std::vector<unsigned>({4}) &&
        ordinary.wait_for(Millis(5000)) == std::future_status::ready, "bulk drain wakes ordinary capture");
    check(immediate.get() == Space::BelowAfterWait && ordinary.get() == Space::BelowAfterWait &&
        pages.WaitBelowFor(384, Millis(0), onWait) == Space::AlreadyBelow && registered.load() == 3,
        "a prior release needs no further signal");

    // A retained page can take the newly available slot before another
    // attempt. A past wake must not grant admission across that refill.
    check(pages.Push(388) && pages.WaitBelowFor(384, Millis(0), onWait) == Space::StillFull &&
        registered.load() == 4 && !pages.Loss(), "refill closes the gate again");
    auto reset = std::async(std::launch::async, wait, 384);
    check(observe(5), "capture wait registered before reset");
    pages.Reset();
    check(reset.wait_for(Millis(5000)) == std::future_status::ready &&
        reset.get() == Space::BelowAfterWait && !pages.Size() && !pages.Peak(), "cleared queue wakes a timed waiter");
}

template<typename Check>
inline void CheckDiagnosticSpaceWaits(const Check& check)
{
    using Millis = std::chrono::milliseconds;
    const auto until = [](const auto& predicate)
    {
        const auto end = std::chrono::steady_clock::now() + Millis(10000);
        while (!predicate() && std::chrono::steady_clock::now() < end) { std::this_thread::yield(); }
        return predicate();
    };
    {
        using TimedQueue = KmonWorkQueue<unsigned>;
        TimedQueue target(4);
        TimedQueue::PopBatch batch(target, 0, 0);
        std::atomic<bool> held{false}, requested{false}, leaving{false};
        bool registered = false, inserted = false;
        std::thread producer([&] {
            size_t depth = 0;
            inserted = target.PushObserved(7u, depth, [&](size_t) noexcept {
                held.store(true);
                registered = until([&] { return requested.load(); });
                leaving.store(true);
            });
        });
        // Force a request while the producer owns the queue. Never use
        // elapsed time to infer whether the callbacks straddled the lock.
        const bool ready = until([&] { return held.load(); });
        unsigned order = 0, value = 0;
        bool beforeRelease = false, afterRelease = false;
        const auto observe = [&](TimedQueue::PopLock point) noexcept {
            if (point == TimedQueue::PopLock::Request)
            {
                order = order * 10 + 1;
                beforeRelease = held.load() && !leaving.load();
                requested.store(true);
            }
            else
            {
                order = order * 10 + 2;
                afterRelease = leaving.load();
            }
        };
        const auto pop = [&] {
            return batch.PopObserved(&value, [&](size_t) noexcept {
                order = order * 10 + 3;
                return uint64_t{1};
            }, [&](bool, bool) noexcept {
                order = order * 10 + 4;
                return uint64_t{2};
            }, observe);
        };
        const bool popped = pop();
        producer.join();
        check(ready && registered && inserted && popped && value == 7 && order == 1234 &&
            beforeRelease && afterRelease, "pop request precedes acquisition, removal and unlock");
        order = 0;
        check(!pop() && order == 12 && !target.Size(), "an empty attempt only observes request and acquisition");
    }
    KmonWorkQueue<unsigned> queue(KmonDiagnosticCapacity, KmonDiagnosticThrottle);
    for (unsigned variant = 0; variant < 5; ++variant)
    {
        queue.Reset();
        KmonDiagnosticCursor cursor;
        for (unsigned i = 0; i < 385; ++i) { queue.Push(i); }
        std::atomic<bool> stop{false}, finished{false};
        std::atomic<size_t> attempts{0};
        KmonDiagnosticWait episode;
        queue.ObserveDepth([&](size_t depth) noexcept { episode.Start(cursor, depth); });
        unsigned value = 0;
        const auto remove = [&]
        {
            return queue.PopObserved(&value, [&](size_t before) noexcept { cursor.Removed(before, 1); });
        };
        if (variant == 2 || variant == 3)
        {
            check(remove() && remove() && cursor.Crossings == 1, "space before registration");
            if (variant == 3) { check(queue.Push(385), "refill before registration"); }
        }
        if (variant == 4) { stop.store(true); queue.WakeSpaceWaiters(); }
        size_t finalDepth = 0;
        bool cancelled = false;
        std::thread writer([&]
        {
            queue.WaitForSpace(stop, [&](size_t) noexcept { ++attempts; },
                [&](size_t depth, bool stopping) noexcept
                {
                    cancelled = stopping;
                    finalDepth = depth;
                    if (!stopping) { episode.Resume(cursor, depth, 2); }
                });
            finished.store(true);
        });
        if (variant != 2 && variant != 4)
        {
            check(until([&] { return queue.WaitingForSpace() == 1; }), "registered producer");
            const auto prior = attempts.load();
            queue.WakeSpaceWaiters();
            check(until([&] { return attempts.load() > prior; }) && !finished.load(),
                "signal alone cannot resume a throttled producer");
            if (variant != 3)
            {
                check(remove() && value == 0 && queue.WaitingForSpace() == 1 && !finished.load(),
                    "385 to 384 does not make room");
            }
            if (variant == 0 || variant == 3)
            {
                check(remove() && queue.Size() == 383, "pop below threshold");
            }
            else
            {
                stop.store(true);
                queue.WakeSpaceWaiters();
            }
        }
        const bool timely = until([&] { return finished.load(); });
        if (!timely) { stop.store(true); queue.WakeSpaceWaiters(); }
        writer.join();
        check(timely && !queue.WaitingForSpace() && !queue.Loss() &&
            (attempts.load() == 0) == (variant == 2 || variant == 4), "blocking and immediate wait outcomes");
        if (variant == 1 || variant == 4)
        {
            check(cancelled && finalDepth == (variant == 1 ? 384u : 385u) &&
                episode.Valid(0, 2, 0, 385, true), "stop does not fabricate a relief");
        }
        else
        {
            check(!cancelled && finalDepth == 383 && episode.Valid(0, 2, 0, 385, false) &&
                episode.End.Crossings == (variant == 3 ? 2u : 1u), "resume sees the last crossing at the locked depth");
        }
    }

    // Check notification ownership separately from thread scheduling. A
    // writer may return on a spurious wake as soon as the depth permits.
    using PopBatch = KmonWorkQueue<unsigned>::PopBatch;
    enum class Release { Clock, NextPop, LowWater, Exit, Throw, Refill, Immediate, Rewind, Empty, Unlock, Entry };
    for (const auto mode : {Release::Clock, Release::NextPop, Release::LowWater, Release::Exit, Release::Throw,
                            Release::Refill, Release::Immediate, Release::Rewind, Release::Empty, Release::Unlock, Release::Entry})
    {
        queue.Reset();
        for (unsigned i = 0; i < 384; ++i) { queue.Push(i); }
        std::atomic<bool> stop{false}, finished{false};
        size_t finalDepth = 0;
        bool cancelled = false;
        std::thread writer([&]
        {
            queue.WaitForSpace(stop, [](size_t) noexcept {}, [&](size_t depth, bool stopping) noexcept
            {
                finalDepth = depth;
                cancelled = stopping;
            });
            finished.store(true);
        });
        check(until([&] { return queue.WaitingForSpace() == 1; }), "batch writer registered");
        unsigned value = 0;
        uint64_t tick = mode == Release::Rewind ? 100 : 0;
        const auto sample = [&](size_t) noexcept { return tick; };
        unsigned returns = 0, crossings = 0;
        bool pendingAtUnlock = false;
        const auto unlocked = [&](bool crossed, bool pending) noexcept
        {
            ++returns;
            if (crossed) { ++crossings; }
            pendingAtUnlock = pending;
            if (mode == Release::Unlock) { tick = 1000; }
            if (mode == Release::Entry) { tick = 999; }
            return tick;
        };
        try
        {
            PopBatch pops(queue, mode == Release::Empty ? 0 : 256, mode == Release::Immediate ? 0 : 1000);
            check(pops.PopObserved(&value, sample, unlocked) && !value &&
                pops.WakePending() == (mode != Release::Immediate && mode != Release::Unlock),
                "an expired head start signals before the first recording");
            check(returns == 1 && crossings == (mode == Release::Immediate ? 0u : 1u) &&
                pendingAtUnlock == (mode != Release::Immediate), "distinguish crossing, immediate and deferred release");
            if (mode == Release::Unlock)
            {
                check(!pops.CheckTime(1001) && !pops.WakePending(), "no second signal after delayed unlock");
            }
            if (mode == Release::Entry)
            {
                check(pops.WakePending() && !pops.CheckTime(999) && pops.CheckTime(1000) &&
                    !pops.CheckTime(1000), "fresh record clock releases exactly once across a delayed probe");
            }
            if (mode == Release::Throw) { throw mode; }
            if (mode == Release::Clock || mode == Release::NextPop)
            {
                pops.CheckTime(999);
                check(pops.WakePending(), "zero timestamp and 999us still pending");
                tick = 1000;
                if (mode == Release::Clock) { pops.CheckTime(tick); }
                else { check(pops.PopObserved(&value, sample, unlocked) && value == 1, "second record starts at deadline"); }
            }
            if (mode == Release::Rewind) { pops.CheckTime(99); }
            if (mode == Release::LowWater || mode == Release::Empty)
            {
                const unsigned count = mode == Release::Empty ? 384u : 128u;
                bool ordered = true;
                for (unsigned i = 1; i < count; ++i)
                {
                    ordered = ordered && pops.WakePending() && pops.PopObserved(&value, sample, unlocked) && value == i;
                }
                check(ordered && queue.Size() == 384 - count, "batch preserves FIFO down to release depth");
                if (mode == Release::Empty)
                {
                    check(!pops.PopObserved(&value, sample, unlocked) && returns == 384 && crossings == 1,
                        "an empty pop releases without inventing an unlocked item");
                }
            }
            if (mode == Release::Refill)
            {
                check(queue.Push(384), "refill before deferred signal");
                // Register a second writer at the refilled depth. It cannot
                // consume old space, and stop must release it inside the batch.
                std::atomic<unsigned> attempts{0};
                std::atomic<bool> stopped{false};
                std::thread second([&]
                {
                    queue.WaitForSpace(stop, [&](size_t) noexcept { ++attempts; }, [&](size_t depth, bool stopping) noexcept
                    { stopped.store(stopping && depth == 384); });
                });
                check(until([&] { return attempts.load() > 0; }), "refill writer registered");
                const auto before = attempts.load();
                queue.WakeSpaceWaiters();
                check(until([&] { return attempts.load() > before; }) && pops.WakePending(), "refill denies stale space");
                stop.store(true);
                queue.WakeSpaceWaiters();
                const bool timely = until([&] { return stopped.load(); });
                check(timely && pops.WakePending(), "stop bypasses deferred wake");
                pops.Flush();
                second.join();
            }
            check(pops.WakePending() == (mode == Release::Exit), "exact release boundary or scope exit");
            if (mode != Release::Exit)
            {
                check(until([&] { return finished.load(); }), "writer released while batch still alive");
                pops.Flush();
            }
        }
        catch (Release reason) { check(reason == Release::Throw, "unwind with pending signal"); }
        const bool timely = until([&] { return finished.load(); });
        if (!timely) { stop.store(true); queue.WakeSpaceWaiters(); }
        writer.join();
        check(timely && !queue.WaitingForSpace() && !queue.Loss() &&
            (cancelled ? (mode == Release::Refill && finalDepth == 384) : finalDepth < 384),
            "no stranded writer or admission at the wrong depth");
    }

    // A reader and two writers share the condition variable. Arrivals
    // must satisfy only the reader, then one bulk drain releases both writers.
    queue.Reset();
    for (unsigned i = 0; i < 384; ++i) { queue.Push(i); }
    std::atomic<bool> stop{false}, reading{false};
    std::atomic<unsigned> completed{0};
    const auto waitSpace = [&]
    {
        queue.WaitForSpace(stop, [](size_t) noexcept {}, [&](size_t depth, bool cancelled) noexcept
        { if (!cancelled && depth == 382) { ++completed; } });
    };
    size_t observed = 0;
    std::thread first(waitSpace), second(waitSpace);
    std::thread reader([&] { observed = queue.WaitForDepth(385, Millis(15000), [&]() noexcept { reading.store(true); }); });
    check(until([&] { return reading.load() && queue.WaitingForSpace() == 2; }), "both wait directions registered");
    const bool pushed = queue.Push(384);
    reader.join();
    check(pushed && observed == 385 && queue.WaitingForSpace() == 2, "arrival releases only the reader");
    const auto removed = queue.Drain(3);
    const bool resumed = until([&] { return completed.load() == 2; });
    stop.store(true);
    queue.WakeSpaceWaiters();
    first.join();
    second.join();
    check(resumed && !queue.WaitingForSpace() && removed == std::vector<unsigned>({0, 1, 2}) &&
        queue.Peak() == 385 && queue.Size() == 382 && !queue.Loss(), "bulk release preserves FIFO and wakes both writers");
}

struct PublicationQueueProbe
{
    struct Entry { KmonPublicationStamp Publication; };
    std::deque<Entry> Items;
    mutable size_t Counts = 0, Scans = 0, Visits = 0;
    void Push(uint64_t queued, bool known = true) { Items.push_back({{{}, queued, known}}); }
    size_t Size() const { ++Counts; return Items.size(); }
    template<typename Visitor> void Inspect(Visitor visitor) const
    {
        ++Scans;
        for (const auto& item : Items) { ++Visits; visitor(item); }
    }
};

template<typename Check> void CheckPublicationDispatch(Check check)
{
    KmonPublicationPicker picker;
    PublicationQueueProbe images, evidence, irps, pages;
    const auto snapshot = [&] { return picker.PendingForPick(2000, images, evidence, irps, pages); };
    for (size_t i = 0; i < 384; ++i) { pages.Push(i); }
    size_t fullVisits = 0;
    for (size_t i = 0; i < 1024; ++i)
    {
        const auto pending = snapshot();
        fullVisits += pages.Items.size();
        check(pending[3].Count == pages.Items.size() && picker.Pick(pending) == KmonPublicationFamily::Page,
            "page-only dispatch preserves the observed depth and family");
        pages.Items.pop_front();
        if (i + 384 < 1024) { pages.Push(i + 384); }
    }
    check(fullVisits == 319680 && pages.Counts == 1024 && !pages.Scans && !pages.Visits &&
        pages.Items.empty() && !picker.DebtLoans(), "no page stamp visits for the page-only backlog");
    for (const auto* queue : {&images, &evidence, &irps})
    {
        check(queue->Counts == 768 && queue->Scans == 256, "one observation per queue and ages only on loan turns");
    }

    for (size_t i = 0; i < 3; ++i)
    {
        pages.Push(i);
        check(picker.Pick(snapshot()) == KmonPublicationFamily::Page, "advance to loan turn");
        pages.Items.clear();
    }
    check(picker.Pick(snapshot()) == KmonPublicationFamily::None, "empty loan turn stays available");
    images.Push(0, false);
    images.Push(2001);
    pages.Push(20);
    pages.Push(0);
    const auto loan = snapshot();
    check(loan[0].UnknownQueued == 1 && loan[0].InvalidClocks == 1 && !loan[0].OldestKnown &&
        loan[3].OldestKnown && loan[3].OldestQueued == 0 && pages.Visits == 2,
        "an undated competitor still requires all page stamps, including valid zero");
    check(picker.BeforeSweep(loan, true, false) == KmonPublicationFamily::None &&
        picker.BeforeSweep(snapshot(), false, true) == KmonPublicationFamily::None &&
        picker.BeforeSweep(snapshot(), false, false) == KmonPublicationFamily::Page &&
        picker.DebtLoans() == 1 && picker.Pick(snapshot()) == KmonPublicationFamily::Image &&
        pages.Visits == 6 && images.Visits == 6, "blocked previews preserve the loan and ordinary cursor");
}

inline bool KmonPublicationSchedulingSelfTest()
{
    size_t checks = 0, failures = 0;
    const auto check = [&](bool ok, const char* message)
    { ++checks; if (!ok) { ++failures; std::cerr << "[publication.scheduler] FAIL " << message << "\n"; } };
    CheckPublicationDispatch(check);
    KmonPublicationPicker picker;
    std::array<KmonPublicationPending, 4> pending{};
    check(picker.Pick(pending) == KmonPublicationFamily::None && picker.DebtLoans() == 0, "empty does not dispatch or consume a loan slot");
    for (size_t i = 0; i < 4; ++i) { pending[i].Add({{}, i, true}, 1000); }
    std::array<size_t, 4> previous{}, counts{};
    for (size_t turn = 1; turn <= 512; ++turn)
    {
        const auto family = static_cast<size_t>(picker.Pick(pending));
        if (family >= 4) { check(false, "nonempty picker cannot return none"); break; }
        check(family < 4 && (previous[family] == 0 || turn - previous[family] <= 6), "permanent oldest cannot starve a continuously ready family");
        previous[family] = turn; ++counts[family];
    }
    check(picker.DebtLoans() != 0 && std::all_of(counts.begin(), counts.end(), [](size_t count) { return count >= 90; }),
        "bounded loans retain ordinary progress");
    KmonPublicationPending invalid;
    invalid.Add({}, 20); invalid.Add({{}, 21, true}, 20); invalid.Add({{}, 0, true}, 20);
    check(invalid.Count == 3 && invalid.UnknownQueued == 1 && invalid.InvalidClocks == 1 &&
        invalid.OldestKnown && invalid.OldestQueued == 0, "zero, missing and future queue times are distinct");
    KmonPublicationTimings timing;
    KmonPublicationStamp stamp{{10, 20, true}, 30, true};
    timing.Admission(KmonPublicationFamily::Image, true);
    timing.Begin(KmonPublicationFamily::Image, stamp, 40, false, 1);
    timing.Finish(KmonPublicationFamily::Image, stamp, 40, 80, false, {true, true, true, 50, 70, {}, {}});
    timing.Finish(KmonPublicationFamily::Image, stamp, 40, 90, false, {true, false, false, 60, 0, {}, {}});
    timing.Finish(KmonPublicationFamily::Image, stamp, 40, 100, true, {});
    timing.Finish(KmonPublicationFamily::Evidence, {{}, 30, true}, 40, 50, false, {true, false, true, 45, 0, {}, {}});
    const auto normal = timing.Snapshot(KmonPublicationFamily::Image), stopped = timing.Snapshot(KmonPublicationFamily::Image, true);
    check(normal.Attempts == 2 && normal.Complete == 1 && normal.Partial == 1 && normal.Files == 2 && normal.Journals == 1 &&
        normal.InvalidClocks == 0 && stopped.Failed == 1 && stopped.Attempts == 1, "file-only and journal-qualified completion are distinct");
    check(timing.Snapshot(KmonPublicationFamily::Evidence).UnknownAcquisition == 1, "admission cannot invent acquisition freshness");
    const auto validJson = timing.Json({}, 100);
    check(mcpjson::ValidateDocument(validJson) && validJson.find(L"\"active_family\":null") != std::wstring::npos,
        "bounded report and inactive state");
    timing.Finish(KmonPublicationFamily::Page, {{50, 40, true}, 30, true}, 40, 60, false, {true, false, true, 70, 0, {}, {}});
    timing.Finish(KmonPublicationFamily::Page, {}, 40, 39, false, {});
    check(timing.Snapshot(KmonPublicationFamily::Page).InvalidClocks == 3, "invalid acquisition, milestone and service clocks do not underflow");
    using Outcome = KmonPageWriteOutcome;
    KmonPageIoStats faults;
    for (const auto fault : {Outcome::Write, Outcome::Flush, Outcome::Close, Outcome::Published})
    {
        KmonPageIo io;
        check(!io.Observe(L"failed", [] { return false; }) && !io.Source && !io.ReadStart && !io.ReadEnd &&
            io.Observe(L"fixture", [] { return true; }), "only a successful read supplies an origin");
        io.Queued = io.Dispatched = ObservationPublicationNowUs();
        unsigned sequence = 0;
        const bool complete = io.Store([&] { sequence = sequence * 10 + 1; return fault != Outcome::Write; },
            [&] { sequence = sequence * 10 + 2; return fault != Outcome::Flush; },
            [&] { sequence = sequence * 10 + 3; return fault != Outcome::Close; });
        io.Returned = ObservationPublicationNowUs();
        check(sequence == (fault == Outcome::Write ? 13u : 123u) && complete == (fault == Outcome::Published) &&
            io.Outcome == fault && io.Ordered() && io.Eligible(complete) == complete,
            "failed write skips flush, every open handle closes once and failed close cannot publish");
        const auto row = io.Json(7, L"1:0", 1, {}, false, complete);
        check(mcpjson::ValidateDocument(row) &&
            (row.find(L"\"read_end_to_close_us\":null") == std::wstring::npos) == complete,
            "failed storage never emits read-to-close latency");
        faults.Record(io, false, complete);
    }
    check(faults.Attempts == 4 && faults.FailedReturn.Samples == 3 && faults.Invalid == 0 &&
        faults.EndToClose.Samples == 1 && faults.Flush.Samples == 1, "successful and failed denominators stay separate");

    KmonPageIo page;
    page.Source = L"fixture";
    page.ReadStart = 0; page.ReadEnd = 3; page.Queued = 7; page.Dispatched = 14; page.WriteStart = 25;
    page.WriteEnd = 38; page.FlushStart = 41; page.FlushEnd = 60; page.Closed = 83; page.Returned = 95;
    page.WriteOk = page.FlushOk = page.CloseOk = true;
    page.Outcome = Outcome::Published;
    KmonPageIoStats phases;
    phases.Record(page, false, true);
    check(page.Eligible(true) && phases.Read.MaximumMs == 3 && phases.ToQueue.MaximumMs == 4 &&
        phases.QueueWait.MaximumMs == 7 && phases.BeforeWrite.MaximumMs == 11 && phases.Write.MaximumMs == 13 &&
        phases.ToFlush.MaximumMs == 3 && phases.Flush.MaximumMs == 19 && phases.AfterFlush.MaximumMs == 23 &&
        phases.StartToClose.MaximumMs == 83 && phases.EndToClose.MaximumMs == 80 &&
        phases.EndToClose.UpperPercentile(99) == 127, "tick zero is valid and writer return is later than close");
    auto bad = page;
    bad.ReadEnd = 8;
    phases.Record(bad, false, true);
    check(!bad.Eligible(true), "read after enqueue cannot wrap");
    bad = page; bad.Closed = 59;
    phases.Record(bad, false, true);
    bad = page; bad.FlushStart.reset();
    phases.Record(bad, false, true);
    bad = page; bad.CloseOk = false;
    phases.Record(bad, false, true);
    phases.Record(page, false, false);
    bad = page; bad.Source = nullptr; bad.ReadStart.reset(); bad.ReadEnd.reset();
    phases.Record(bad, false, true);
    check(phases.Attempts == 7 && phases.Invalid == 5 && phases.NoRead == 1 && !bad.Eligible(true) &&
        phases.EndToClose.Samples == 1 && phases.FailedReturn.Samples == 0,
        "contradictions, incomplete clocks and retained bytes do not contribute durations");
    KmonArtifactIo original;
    original.Reads.First = 0; original.Reads.Last = 9;
    original.Reads.Count = original.ExpectedCount = 2;
    original.Reads.Bytes = original.ExpectedBytes = 40;
    original.Queued = 13; original.Dispatched = 21;
    original.SaveStart = 26; original.Renamed = 30; original.SaveEnd = 31;
    original.Published = original.Complete = true;
    original.Returned = 74;
    check(original.Eligible() && original.Completion() == 30, "bundle completes at rename before its optional receipts");
    auto image = original;
    image.Image = image.PrimaryMember = image.Committed = true;
    image.JournalStart = 44; image.Accepted = 53; image.JournalEnd = 69;
    image.Sequence = 3;
    KmonArtifactStats stats;
    stats.Record(image);
    check(image.Eligible() && stats.Window.MaximumMs == 9 && stats.Wait.MaximumMs == 8 &&
        stats.ToRename.MaximumMs == 9 && stats.ToJournal.MaximumMs == 23 && stats.JournalTail.MaximumMs == 16 &&
        stats.FirstToPublication.MaximumMs == 53 && stats.LastToPublication.MaximumMs == 44 &&
        stats.AfterPublication.MaximumMs == 21 && stats.Indexed == 0,
        "verified segment completes publication even when indexing fails");
    auto changed = image;
    changed.Reused = true; changed.Accepted.reset();
    stats.Record(changed);
    check(changed.Ordered() && !changed.Eligible(), "reused transaction has no fresh acceptance");
    changed = image; changed.Complete = false;
    stats.Record(changed);
    check(changed.Partial() && changed.Ordered() && !changed.Eligible(), "raw member alone cannot complete missing inputs");
    changed = image; changed.Reads = {};
    stats.Record(changed);
    check(changed.Ordered() && !changed.Eligible(), "historical inputs have no read timestamp");
    changed = image; changed.Gaps = true;
    stats.Record(changed);
    check(changed.Ordered() && !changed.Eligible(), "gapped acquisition cannot enter a complete read distribution");
    changed = image; changed.Reads.Bytes = 39;
    stats.Record(changed);
    changed = image; changed.PrimaryMember = false;
    stats.Record(changed);
    changed = image; changed.Accepted = 43;
    stats.Record(changed);
    changed = image; changed.Reused = true;
    stats.Record(changed);
    changed = image; changed.Renamed.reset();
    stats.Record(changed);
    changed = original; changed.JournalStart = 45;
    stats.Record(changed);
    check(stats.Invalid == 6 && stats.NoRead == 1 && stats.Gaps == 1 && stats.Attempts == 11 &&
        stats.LastToPublication.Samples == 1 && stats.IncompleteReturn.Samples == 1 && stats.IncompleteReturn.MaximumMs == 65,
        "invalid inputs and clocks cannot leak into latency samples");
    KmonArtifactReads shared;
    KmonArtifactReads onePage;
    check(!shared.Observe(4096, [] { return false; }) && onePage.Observe(4096, [] { return true; }) &&
        shared.Observe(8, [] { return true; }), "observe successful page and confirmation separately");
    auto otherPage = shared;
    onePage.Append(shared);
    check(onePage.Count == 2 && onePage.Bytes == 4104 && onePage.Last == shared.Last &&
        otherPage.Count == 1 && otherPage.Bytes == 8 && !onePage.Invalid, "one target cannot inherit another target page");
    const auto emptyArtifacts = timing.ArtifactJson(7);
    original.Reads.Shutdown = true;
    timing.Finish(KmonPublicationFamily::Evidence, stamp, 40, 80, false, {true, false, true, 50, 0, {}, {}}, nullptr, &original);
    check(timing.ArtifactJson(7) != emptyArtifacts && mcpjson::ValidateDocument(timing.ArtifactJson(7)),
        "producer shutdown is accounted independently of writer dispatch");
    const auto emptySweeps = timing.SweepJson(7);
    {
        KmonSweepIo io;
        io.Trigger = 2; io.Ready = 0; io.OtherId = 4; io.OtherStart = 3; io.OtherEnd = 13;
        io.Started = 18; io.ClaimStart = 20; io.ClaimEnd = 35;
        io.SaveStart = 36; io.Renamed = 44; io.SaveEnd = 45;
        io.JournalStart = 46; io.Accepted = 60; io.JournalEnd = 70; io.Finished = 71;
        io.ClaimWritten = io.Written = io.Committed = io.Indexed = true; io.Sequence = 2;
        KmonSweepIoStats sweepStats;
        sweepStats.Record(io);
        check(io.Ordered() && sweepStats.Attempts == 1 && sweepStats.Evidence == 1 && sweepStats.Delay.MaximumMs == 18 &&
            sweepStats.Claim.MaximumMs == 15 && sweepStats.Save.MaximumMs == 9 && sweepStats.Acceptance.MaximumMs == 14 &&
            sweepStats.IndexTail.MaximumMs == 10 && sweepStats.Service.MaximumMs == 53 &&
            mcpjson::ValidateDocument(io.Json(L"7", L"7:1")), "sweep stages have distinct clocks and a real zero");
        auto badSweep = io; badSweep.OtherEnd = 19; sweepStats.Record(badSweep);
        badSweep = io; badSweep.OtherId = 0; sweepStats.Record(badSweep);
        badSweep = io; badSweep.ReadyShutdown = true; sweepStats.Record(badSweep);
        badSweep = io; badSweep.AtClose = badSweep.Shutdown = true; sweepStats.Record(badSweep);
        badSweep = io; badSweep.ClaimEnd.reset(); sweepStats.Record(badSweep);
        badSweep = io; badSweep.Accepted = 71; sweepStats.Record(badSweep);
        badSweep = io; badSweep.Accepted.reset(); sweepStats.Record(badSweep);
        badSweep = io; badSweep.Reused = true; sweepStats.Record(badSweep);
        check(sweepStats.Invalid == 8 && sweepStats.Service.Samples == 1, "invalid ordering or identity cannot supply timings");
        badSweep.Accepted.reset(); sweepStats.Record(badSweep);
        check(badSweep.Ordered() && sweepStats.Service.Samples == 1, "verified reuse cannot invent a new segment time");
        KmonSweepIo failed;
        failed.Trigger = 8; failed.Ready = 0; failed.Started = 1; failed.Finished = 3;
        sweepStats.Record(failed);
        check(failed.Ordered() && sweepStats.Incomplete.Samples == 1 && sweepStats.Incomplete.MaximumMs == 2 &&
            sweepStats.Service.Samples == 1, "no save attempt stays separate");
        timing.ReadySweep(*io.Ready);
        check(timing.SweepPending() && timing.SweepJson(7).find(L"\"pending_since_us\":\"0\",\"active_since_us\":null") !=
            std::wstring::npos, "a held sweep prevents drain before dispatch");
        timing.BeginSweep(*io.Started);
        check(timing.SweepPending() && timing.SweepJson(7).find(L"\"active_since_us\":\"18\"") != std::wstring::npos,
            "an active sweep still prevents drain");
        io.Shutdown = true;
        timing.FinishSweep(io);
        check(!timing.SweepPending() && timing.SweepJson(7).find(L"\"shutdown\":{\"attempts\":\"1\"") != std::wstring::npos,
            "stop during independent job completes the held manifest in shutdown");
    }
    {
        KmonWorkQueue<size_t> diagnostics(KmonDiagnosticCapacity);
        size_t priorDepth = 0, headValue = 1;
        bool depthsMatch = true;
        for (size_t k = 0; k < KmonDiagnosticCapacity; ++k)
        {
            size_t valueToPush = k;
            depthsMatch &= diagnostics.PushWithDepth(std::move(valueToPush), priorDepth) && priorDepth == k;
        }
        auto delivered = page;
        auto& report = delivered.Reporting;
        report.HashStart = 84; report.HashEnd = 86; report.EventStart = 87; report.Ready = 88;
        report.Consumer.Start({}, 512);
        report.WaitStart = 89; report.Waits = 1; report.WaitUs = 2; report.WaitPeak = 512; report.StopObserved = true;
        report.PushStart = 92; report.PushEnd = 93;
        report.Accepted = diagnostics.PushWithDepth(size_t{512}, report.Depth);
        check(depthsMatch && !*report.Accepted && report.Depth == 512 && diagnostics.Loss() == 1 &&
            diagnostics.Pop(&headValue) && headValue == 0 && diagnostics.PushWithDepth(size_t{513}, priorDepth) &&
            priorDepth == 511 && diagnostics.Peak() == 512, "depth and insertion result use the same queue state");
        KmonPageIoStats diagStats;
        diagStats.Record(delivered, false, true);
        auto& tail = diagStats.Reporting;
        tail.Receipt(true);
        check(diagStats.EndToClose.Samples == 1 && tail.CaptureRejected == 1 && tail.ReceiptAccepted == 1 &&
            tail.Stopping == 1 && tail.Throttled == 1 && tail.Waits == 1 && tail.WaitUs == 2 &&
            tail.BeforeHash.MaximumMs == 1 && tail.Hash.MaximumMs == 2 && tail.BeforeEvent.MaximumMs == 1 &&
            tail.Build.MaximumMs == 1 && tail.BeforePush.MaximumMs == 4 && tail.Sleep.MaximumMs == 2 &&
            tail.Push.MaximumMs == 1 && tail.AfterPush.MaximumMs == 2 && tail.Total.MaximumMs == 12 &&
            mcpjson::ValidateDocument(delivered.Json(7, L"2:0", 4096, {}, false, true)),
            "missing capture event preserves file and reporting clocks");
        auto altered = report;
        altered.HashStart = 82; tail.Record(altered, 83, 95, true);
        altered = report; altered.EventStart = 89; tail.Record(altered, 83, 95, true);
        altered = report; altered.WaitPeak = 383; tail.Record(altered, 83, 95, true);
        altered = report; altered.WaitStart.reset(); tail.Record(altered, 83, 95, true);
        altered = report; altered.WaitUs = 4; tail.Record(altered, 83, 95, true);
        altered = report; altered.Waits = 0; tail.Record(altered, 83, 95, true);
        altered = report; altered.Depth = 511; tail.Record(altered, 83, 95, true);
        altered = report; altered.Accepted = true; tail.Record(altered, 83, 95, true);
        altered = report; altered.Accepted.reset(); tail.Record(altered, 83, 95, true);
        altered = report; altered.PushEnd = 96; tail.Record(altered, 83, 95, true);
        check(tail.Invalid == 10 && tail.Total.Samples == 1 && tail.CaptureUnknown == 1,
            "invalid or unfinished reporting cannot inflate close-to-return samples");
        delivered.Source = nullptr; delivered.ReadStart.reset(); delivered.ReadEnd.reset();
        report.Accepted = true; report.Depth = 511;
        diagStats.Record(delivered, true, true);
        tail.Receipt(false);
        check(diagStats.NoRead == 1 && diagStats.EndToClose.Samples == 1 && tail.Total.Samples == 2 &&
            tail.ReceiptRejected == 1, "retained bytes have a close clock but no read clock");
        KmonPageReporting instant;
        instant.HashStart = instant.HashEnd = instant.EventStart = instant.Ready = instant.PushStart = instant.PushEnd = 0;
        instant.Accepted = true;
        tail.Record(instant, 0, 0, false);
        tail.Receipt({});
        check(instant.Ordered(0, 0) && tail.Invalid == 10 && tail.Total.Samples == 2 && tail.ReceiptUnknown == 1,
            "zero-duration reporting of an unsuccessful file is counted separately");
    }
    {
        using Cost = KmonRecordCost;
        KmonRecordTotals recorded;
        Cost item;
        item.WatchSnapshot = true;
        item.Boundaries.fill(0);
        for (size_t i = 0; i <= Cost::Filter; ++i) { item.End[i] = i; }
        item.End[Cost::Return] = 20;
        recorded.Add(item, 0, 20);
        check(recorded.Outcomes[Cost::Filtered] == 1 && recorded.Samples[Cost::Prepare] == 1 &&
            recorded.Elapsed[Cost::Prepare] == 0 && recorded.Elapsed[Cost::Return] == 15 &&
            recorded.Samples[Cost::RingLock] == 0, "unvisited stages are distinct from a zero-length interval");
        item.Sequence = 1;
        item.Outcome = Cost::Inactive;
        item.End[Cost::RingPrepare] = 5;
        item.End[Cost::RingLock] = 6;
        item.End[Cost::RingPublish] = 7;
        item.End[Cost::RingUnlock] = 7;
        KmonRecordTotals eviction;
        auto retiring = item;
        retiring.End[Cost::Probe] = 8;
        retiring.End[Cost::LogReturn] = 14;
        retiring.End[Cost::RingDetach] = 7;
        eviction.Add(retiring, 0, 20);
        retiring.End[Cost::RingRetire] = 8;
        eviction.Add(retiring, 0, 20);
        retiring.End[Cost::RingDetach].reset();
        eviction.Add(retiring, 0, 20);
        check(eviction.Invalid == 2 && eviction.Samples[Cost::RingDetach] == 1 &&
            eviction.Elapsed[Cost::RingDetach] == 0 && eviction.Elapsed[Cost::RingRetire] == 1,
            "a displaced event leaves the ring before unlock and releases its pin afterwards");
        item.End[Cost::Probe] = 8;
        item.End[Cost::LogReturn] = 14;
        KmonRecordTotals independent;
        auto direct = item;
        direct.WatchSnapshot = false;
        independent.Add(direct, 0, 20);
        direct.End[Cost::WatchLock].reset();
        independent.Add(direct, 0, 20);
        direct.End[Cost::WatchCopy].reset();
        independent.Add(direct, 0, 20);
        direct.WatchSnapshot = true;
        independent.Add(direct, 0, 20);
        direct.End[Cost::WatchLock] = 3;
        independent.Add(direct, 0, 20);
        direct.WatchSnapshot = false;
        direct.End[Cost::WatchLock].reset();
        direct.Outcome = Cost::Filtered;
        direct.Sequence = 0;
        for (size_t i = Cost::RingPrepare; i < Cost::Return; ++i) { direct.End[i].reset(); }
        independent.Add(direct, 0, 20);
        check(independent.Invalid == 5 && independent.Outcomes[Cost::Inactive] == 1 &&
            independent.Samples[Cost::WatchLock] == 0 && independent.Samples[Cost::WatchCopy] == 0 &&
            independent.Elapsed[Cost::Filter] == 3, "watch snapshots require both endpoints and all rejections use one");
        recorded.Add(item, 0, 20);
        check(recorded.Outcomes[Cost::Inactive] == 1 && recorded.Elapsed[Cost::LogReturn] == 6 &&
            recorded.Samples[Cost::Encode] == 0, "no encoding sample for an inactive log");
        item.End[Cost::Encode] = 9;
        recorded.Add(item, 0, 20);
        item.Outcome = Cost::Closed;
        item.End[Cost::LogLock] = 10;
        recorded.Add(item, 0, 20);
        item.Outcome = Cost::Failed;
        item.End[Cost::Open] = 11;
        recorded.Add(item, 0, 20);
        item.Outcome = Cost::Written;
        recorded.Add(item, 0, 20);
        item.End[Cost::Write] = 12;
        item.End[Cost::Flush] = 13;
        item.End[Cost::Output] = 16;
        item.Printed = true;
        recorded.Add(item, 0, 20);
        item.FlushOk = true;
        recorded.Add(item, 0, 20);
        check(recorded.Invalid == 2 && recorded.Outcomes[Cost::Closed] == 1 && recorded.Outcomes[Cost::Failed] == 1 &&
            recorded.Outcomes[Cost::Written] == 2 && recorded.Flushed == 1 && recorded.Printed == 2 &&
            recorded.Samples[Cost::Flush] == 2 && recorded.Elapsed[Cost::Output] == 4 &&
            mcpjson::ValidateDocument(item.Json()), "close during encoding, failed open and flush results stay separate");
        KmonRecordTotals rejected;
        for (size_t i = 0; i < Cost::Stages; ++i)
        {
            Cost backwards = item;
            backwards.End[i] = 21;
            rejected.Add(backwards, 0, 20);
        }
        item.End[Cost::Write] = 10;
        rejected.Add(item, 0, 20);
        item.End[Cost::Write] = 12;
        item.End[Cost::StateCopy].reset();
        rejected.Add(item, 0, 20);
        recorded.Merge(rejected);
        check(recorded.Invalid == Cost::Stages + 4 && recorded.Samples[Cost::Return] == 6 &&
            recorded.Elapsed[Cost::Write] == 2 && mcpjson::ValidateDocument(recorded.Json()),
            "reversed, incomplete or out-of-range clocks cannot add duration");

        Cost timed;
        timed.WatchSnapshot = true;
        timed.Boundaries = {10, 12, 12, 15};
        for (size_t i = 0; i <= Cost::Filter; ++i) { timed.End[i] = 16 + i; }
        timed.End[Cost::Return] = 24;
        timed.Cpu = Cost::ThreadSample{7, 27, 100, 123, 12, 12, 12};
        check(timed.Ordered(8, 24), "all classification boundaries can share a tick");
        auto classified = timed;
        classified.Boundaries[Cost::Classification] = 15;
        classified.Cpu->CategoryStored = 13;
        classified.Cpu->MaliciousnessStored = 14;
        check(classified.Ordered(8, 24), "category lookup and three stores fit their parent");
        KmonRecordTotals badClassification;
        for (auto member : {&Cost::ThreadSample::CategoryLookup, &Cost::ThreadSample::CategoryStored,
            &Cost::ThreadSample::MaliciousnessStored})
        {
            auto invalidCost = classified;
            ((*invalidCost.Cpu).*member).reset();
            badClassification.Add(invalidCost, 8, 24);
            (*invalidCost.Cpu).*member = 11;
            badClassification.Add(invalidCost, 8, 24);
            (*invalidCost.Cpu).*member = 16;
            badClassification.Add(invalidCost, 8, 24);
        }
        classified.Cpu->CategoryStored = 15;
        badClassification.Add(classified, 8, 24);
        classified.Cpu->CategoryStored = 12;
        classified.Cpu->CategoryLookup = 13;
        badClassification.Add(classified, 8, 24);
        check(badClassification.Invalid == 11 && !badClassification.Measured &&
            !badClassification.Samples[Cost::Prepare], "incomplete or reversed classification updates no stage");
        KmonRecordTotals split, extra;
        split.Add(timed, 8, 24);
        timed.Cpu->After = 100;
        extra.Add(timed, 8, 24);
        timed.Cpu->Before.reset();
        extra.Add(timed, 8, 24);
        split.Merge(extra);
        check(!split.Invalid && split.Elapsed[Cost::Prepare] == 24 &&
            split.PrepareUs == std::array<uint64_t, Cost::Parts>{6, 6, 0, 9, 3} &&
            split.Measured == 2 && split.Unavailable == 1 && split.ThreadTicks == 23 && split.BracketUs == 60 &&
            mcpjson::ValidateDocument(timed.Json()) && mcpjson::ValidateDocument(split.Json()),
            "merged wall costs partition preparation and missing CPU differs from zero");
        for (size_t i = 0; i < Cost::WatchWrite; ++i)
        {
            auto incomplete = timed;
            incomplete.Boundaries[i].reset();
            split.Add(incomplete, 8, 24);
            incomplete.Boundaries[i] = 17;
            split.Add(incomplete, 8, 24);
        }
        timed.Cpu = Cost::ThreadSample{9, 27, 100, 123, 12, 12, 12};
        split.Add(timed, 8, 24);
        timed.Cpu = Cost::ThreadSample{7, 23, 100, 123, 12, 12, 12};
        split.Add(timed, 8, 24);
        timed.Cpu = Cost::ThreadSample{7, 27, 100, 99, 12, 12, 12};
        split.Add(timed, 8, 24);
        check(split.Invalid == 11 && split.Samples[Cost::Prepare] == 3 && split.Measured == 2 &&
            split.Unavailable == 1 && split.PrepareUs[Cost::DisplayPolicy] == 9 && split.ThreadTicks == 23,
            "no partial timings for invalid CPU brackets or preparation order");
    }
    {
        using Tail = KmonDiagnosticTail;
        KmonDiagnosticGaps gaps;
        Tail quiet;
        quiet.Begin = 17;
        quiet.End[Tail::Accounting] = 18;
        quiet.DueMs = 5000;
        quiet.CheckedMs = 4999;
        gaps.Add(17, &quiet, 20, 22);
        check(!quiet.Emits() && !gaps.Invalid && gaps.Elapsed[Tail::Accounting] == 1 &&
            gaps.Elapsed[Tail::Caller] == 2 && gaps.Elapsed[Tail::Entry] == 2 &&
            gaps.Samples[Tail::StatusJson] == 0, "ordinary gap includes caller and entry without a status");
        Tail due = quiet;
        due.CheckedMs = due.DueMs;
        for (size_t j = 0; j < Tail::Caller; ++j) { due.End[j] = 18 + j; }
        gaps.Add(17, &due, 24, 24);
        check(due.Emits() && !gaps.Invalid && gaps.Samples[Tail::Entry] == 2 && gaps.Maximum[Tail::Entry] == 2 &&
            gaps.Samples[Tail::SnapshotLock] == 1 && gaps.Elapsed[Tail::StatusRecord] == 1,
            "exact deadline emits and zero-duration caller and entry count");
        due.CheckedMs = 0; due.Final = true;
        check(due.Emits() && due.Ordered(17, 24) && mcpjson::ValidateDocument(due.Json(0)),
            "final status before deadline is complete");
        gaps.Add(17, nullptr, 24, 24);
        gaps.Add(16, &due, 24, 24);
        gaps.Add(17, &due, 23, 24);
        gaps.Add(17, &due, 25, 24);
        quiet.End[Tail::SnapshotCopy] = 18;
        gaps.Add(17, &quiet, 20, 22);
        for (size_t j = 0; j < Tail::Caller; ++j)
        {
            auto broken = due;
            broken.End[j].reset();
            gaps.Add(17, &broken, 24, 24);
            broken.End[j] = 16;
            gaps.Add(17, &broken, 24, 24);
        }
        check(gaps.Invalid == 5 + 2 * Tail::Caller && gaps.Samples[Tail::Accounting] == 2 &&
            mcpjson::ValidateDocument(gaps.Json()), "missing, spurious and reversed clocks contribute no gap costs");
    }
    {
        struct Entry
        {
            unsigned Value;
            explicit Entry(unsigned value) : Value(value) {}
            Entry(Entry&& other) : Value(other.Value)
            {
                if (Value == 99) { throw Value; }
            }
        };
        KmonWorkQueue<Entry> queue(3);
        const auto append = [&](unsigned last, size_t limit, auto observe)
        {
            std::vector<Entry> items;
            items.reserve(2);
            items.emplace_back(2);
            items.emplace_back(last);
            return queue.TryPushBatchObserved(std::move(items), limit, observe);
        };
        unsigned observedBatches = 0;
        size_t priorDepth = 0;
        const auto observe = [&](size_t depth) noexcept { ++observedBatches; priorDepth = depth; };
        check(queue.Push(Entry(1)) && !append(3, 2, observe) &&
            queue.TryPushBatchObserved({}, 3, observe) && !observedBatches &&
            queue.Size() == 1 && queue.Peak() == 1 && !queue.Loss(), "refusal and empty batch are silent");
        bool threw = false;
        try { append(99, 3, observe); }
        catch (unsigned value) { threw = value == 99; }
        check(threw && !observedBatches && queue.Size() == 1 && queue.Peak() == 1 && !queue.Loss(),
            "failed second move rolls back queue depth without an observation");
        const bool committed = append(3, 3, observe);
        const auto result = queue.Drain(3);
        check(committed && observedBatches == 1 && priorDepth == 1 && result.size() == 3 &&
            result[0].Value == 1 && result[1].Value == 2 && result[2].Value == 3 &&
            queue.Peak() == 3 && !queue.Loss(), "retry commits once and preserves earlier FIFO entries");
    }
    {
        // The hook fires with the mutex held, so the producer cannot pass
        // the threshold until the consumer has entered its actual wait.
        using Millis = std::chrono::milliseconds;
        KmonWorkQueue<unsigned> signals(32);
        std::atomic<bool> registered{false};
        const auto onWait = [&]() noexcept { registered.store(true); };
        check(signals.WaitForDepth(1, Millis(1), onWait) == 0 && registered.load(),
            "bounded wait without a producer returns the observed empty depth");
        check(signals.Push(4) && signals.WaitForDepth(2, Millis(1), onWait) == 1,
            "timeout preserves a nonempty subthreshold queue");
        registered.store(false);
        check(signals.WaitForDepth(1, Millis(1), onWait) == 1 && !registered.load(),
            "insertion before waiter registration cannot lose a wakeup");
        for (unsigned variant = 0; variant < 3; ++variant)
        {
            signals.Reset();
            registered.store(false);
            unsigned offset = variant == 1 ? 30 : 31;
            for (unsigned i = 0; i < offset; ++i) { signals.Push(i); }
            size_t returnedDepth = 0;
            const auto waitStart = std::chrono::steady_clock::now();
            std::thread waiter([&] { returnedDepth = signals.WaitForDepth(32, Millis(15000), onWait); });
            while (!registered.load() && std::chrono::steady_clock::now() - waitStart < Millis(5000))
            {
                std::this_thread::yield();
            }
            const bool waiting = registered.load();
            const auto sameKey = [](unsigned a, unsigned b) { return a == b; };
            const bool pushed = variant == 0 ? signals.Push(31) :
                variant == 1 ? signals.TryPushBatch({30, 31}, 32) :
                signals.PushLatest(0, sameKey) && signals.TryPushLatest(31, sameKey, 32);
            waiter.join();
            check(waiting && pushed && returnedDepth == 32 &&
                std::chrono::steady_clock::now() - waitStart < Millis(10000),
                "each insertion path wakes the registered consumer before timeout");
            const auto ordered = signals.Drain(32);
            bool intact = ordered.size() == 32 && !signals.Loss() && signals.Replacements() == (variant == 2 ? 1u : 0u);
            for (size_t i = 0; i < ordered.size(); ++i) { intact = intact && i == ordered[i]; }
            check(intact, "wait and coalescing preserve FIFO order");
        }
    }
    CheckCaptureSpaceWaits(check);
    CheckDiagnosticSpaceWaits(check);
    const auto emptyDrains = timing.DrainJson(7);
    {
        KmonDiagnosticCursor drainCursor;
        KmonWorkQueue<unsigned> eventQueue(KmonDiagnosticCapacity);
        unsigned removedValue = 0;
        const auto observeRemoval = [&](size_t before) noexcept { drainCursor.Removed(before, 0); };
        check(!eventQueue.PopObserved(&removedValue, observeRemoval) && !drainCursor.Pops, "empty pop has no ordinal");
        for (unsigned index = 0; index < 385; ++index) { eventQueue.Push(index); }
        KmonDiagnosticWait pendingWait;
        const auto firstDepth = eventQueue.ObserveDepth([&](size_t depth) noexcept { pendingWait.Start(drainCursor, depth); });
        check(firstDepth == 385 && eventQueue.PopObserved(&removedValue, observeRemoval) && removedValue == 0 &&
            drainCursor.Pops == 1 && !drainCursor.Crossings, "385 to 384 cannot release the writer");
        check(eventQueue.PopObserved(&removedValue, observeRemoval) && removedValue == 1 &&
            drainCursor.ReliefPop == 2 && drainCursor.Crossings == 1, "384 to 383 releases at tick zero");
        eventQueue.ObserveDepth([&](size_t depth) noexcept { pendingWait.Resume(drainCursor, depth, 0); });
        check(pendingWait.Valid(0, 0, 0, 385, false) && !pendingWait.Valid(0, 0, 0, 385, true),
            "equal clocks permit ordinal proof but never substitute for a stop");
        KmonDiagnosticWait laterWait;
        eventQueue.Push(385);
        eventQueue.ObserveDepth([&](size_t depth) noexcept { laterWait.Start(drainCursor, depth); });
        laterWait.Resume(drainCursor, 383, 1);
        check(!laterWait.Valid(0, 1, 0, 384, false), "an older relief cannot release a later wait");
        check(eventQueue.PopObserved(&removedValue, [&](size_t before) noexcept { drainCursor.Removed(before, 2); }) &&
            drainCursor.Crossings == 2 && drainCursor.ReliefPop == 3, "refill produces a distinct last crossing");
        eventQueue.ObserveDepth([&](size_t depth) noexcept { pendingWait.Resume(drainCursor, depth, 7); });
        check(pendingWait.Valid(0, 8, 6, 385, false) && !pendingWait.Valid(0, 8, 8, 385, false) &&
            !pendingWait.Valid(0, 6, 6, 385, false) && !pendingWait.Valid(3, 8, 1, 385, false),
            "sleep, relief and resumed clock constraints");
        KmonPageReporting waiting;
        waiting.HashStart = waiting.HashEnd = waiting.EventStart = waiting.Ready = waiting.WaitStart = 0;
        waiting.Waits = 2; waiting.WaitPeak = 385; waiting.WaitUs = 6;
        waiting.PushStart = waiting.PushEnd = 8;
        waiting.Accepted = true; waiting.Depth = 383; waiting.Consumer = pendingWait;
        KmonPageReportingStats waitStats;
        waitStats.Record(waiting, 0, 9, false);
        waiting.Consumer.End.ReliefPop = 0;
        waitStats.Record(waiting, 0, 9, true);
        waiting.Consumer.Resumed.reset(); waiting.StopObserved = true;
        waitStats.Record(waiting, 0, 9, true);
        check(waitStats.Refilled == 1 && waitStats.WaitInvalid == 1 && waitStats.WaitStopped == 1 &&
            waitStats.ToRelief.Samples == 1 && waitStats.ToRelief.MaximumMs == 2 && waitStats.ResumeDelay.MaximumMs == 5 &&
            waitStats.Total.Samples == 2, "only resolved producer waits get a latency, independent of file outcome");

        KmonDiagnosticBatch exampleDrain;
        exampleDrain.Start = 0; exampleDrain.Prepared = 1; exampleDrain.FirstCheckUs = 2; exampleDrain.End = 17;
        exampleDrain.ExitCheckUs = 16; exampleDrain.BudgetMs = 2;
        exampleDrain.Add({1, 2, 3, 7, 385, 2, {2, 2}, {}, {}}, true);
        exampleDrain.Add({2, 9, 11, 16, 384, 8, {8, 9}, {}, {}}, true);
        exampleDrain.EmptyLock = KmonDiagnosticPopLock{16, 17};
        KmonDiagnosticDrainStats drainStats;
        drainStats.Record(exampleDrain, {});
        check(drainStats.Gap.Samples == 0 && drainStats.Setup.MaximumMs == 1 &&
            drainStats.ToFirstPop.MaximumMs == 2 && drainStats.Events == 2 && drainStats.Crossings == 1 &&
            drainStats.RecordUs == 9 && drainStats.Duration.MaximumMs == 17 && drainStats.Empty == 1 &&
            exampleDrain.Trace.size() == 2, "separate setup, first pop, recording, and consumer elapsed clocks");
        KmonDiagnosticBatch noBudget;
        noBudget.Start = noBudget.Prepared = noBudget.FirstCheckUs = noBudget.End = 22;
        check(!noBudget.AllowPop(22) && noBudget.Reason == KmonDiagnosticBatch::Exit::Budget &&
            noBudget.ExitCheckUs == 22, "zero allowance stops before even the first removal");
        drainStats.Record(noBudget, exampleDrain.End);
        check(drainStats.Budget == 1 && drainStats.Gap.MaximumMs == 5 && drainStats.ToFirstPop.Samples == 1 &&
            !drainStats.Invalid && drainStats.Duration.Samples == 2, "zero budget has no first pop");
        check(drainStats.FirstBudget == 1 && drainStats.ToFirstCheck.Samples == 2 &&
            drainStats.ToFirstCheck.MaximumMs == 1, "only zero-pop budget exits spent the first check");
        auto late = exampleDrain;
        late.EmptyLock = KmonDiagnosticPopLock{17, 16};
        check(!late.Ordered({}), "empty acquisition precedes its request");
        late = exampleDrain;
        late.EmptyLock = KmonDiagnosticPopLock{16, 18};
        check(!late.Ordered({}), "empty acquisition follows drain end");
        late = exampleDrain;
        late.Add({3, 16, 16, 16, 383, 16, {16, 17}, {}, {}}, true);
        check(!late.Ordered({}), "removal before lock acquisition");
        late = exampleDrain;
        late.FirstCheckUs = 3;
        check(!late.Ordered({}), "cannot remove a record before the first check");
        late = exampleDrain;
        late.BudgetMs = 0;
        check(!late.Ordered({}), "cannot pop with the first budget exhausted");
        late = exampleDrain;
        late.ExitCheckUs = 1;
        check(!late.Ordered({}), "first check cannot follow the exit check");
        late.ExitCheckUs = 15;
        check(!late.Ordered({}), "exit check must follow recording");
        late = noBudget;
        late.End = 23;
        late.ExitCheckUs = 23;
        check(!late.Ordered({}), "no-pop exit must carry the same check down to the microsecond");

        // The earlier uptime counter advanced 32 ms during a 19,550 us
        // drain. Replay that interval and the exact 25 ms boundary.
        for (const uint64_t originUs : {uint64_t{0}, uint64_t{763}, UINT64_MAX - 25000})
        {
            KmonDiagnosticBatch timedDrain;
            timedDrain.Start = timedDrain.Prepared = originUs;
            timedDrain.End = originUs + 25000;
            timedDrain.BudgetMs = 25;
            check(timedDrain.AllowPop(originUs + 19550), "19,550 us leaves time in the diagnostic slice");
            timedDrain.Add({1, originUs + 19551, originUs + 19551, originUs + 24999, 2, originUs + 19550,
                {originUs + 19550, originUs + 19551}, {}, {}}, true);
            check(timedDrain.AllowPop(originUs + 24999), "last microsecond permits a cooperative attempt");
            timedDrain.Add({2, originUs + 25000, originUs + 25000, originUs + 25000, 1, originUs + 24999,
                {originUs + 24999, originUs + 25000}, {}, {}}, true);
            check(!timedDrain.AllowPop(originUs + 25000) && timedDrain.Ordered({}) &&
                timedDrain.Reason == KmonDiagnosticBatch::Exit::Budget, "no admission at equality");
            auto badTiming = timedDrain;
            badTiming.Add({3, timedDrain.End, timedDrain.End, timedDrain.End, 1, timedDrain.End, {}, {}, {}}, false);
            check(!badTiming.Ordered({}), "a late second check cannot use the first pop's allowance");
        }
        check(KmonDiagnosticElapsedMs(99, 98) == UINT64_MAX &&
            KmonDiagnosticElapsedMs(0, UINT64_MAX) < UINT64_MAX,
            "fail closed on reversed clocks and never multiply the unlimited allowance");
        drainStats.Record(noBudget, 23);
        noBudget.Reason = KmonDiagnosticBatch::Exit::Limit;
        drainStats.Record(noBudget, 20);
        exampleDrain.Add({3, 15, 16, 17, 383, 15, {}, {}, {}}, false);
        drainStats.Record(exampleDrain, {});
        check(drainStats.Invalid == 3 && drainStats.Duration.Samples == 2,
            "overlapping drain or record and false capacity exit cannot add samples");
    }
    const auto emptyPages = timing.PageJson(7);
    timing.SetPageWait(0);
    check(timing.PageWait().has_value() && timing.PageJson(7).find(L"\"active_wait_since_us\":\"0\"") != std::wstring::npos,
        "active reporting wait is observable even at tick zero");
    timing.Finish(KmonPublicationFamily::Page, stamp, 40, 80, true, {true, false, true, 50, 0, {}, {}}, &page);
    check(timing.PageJson(7) != emptyPages && timing.PageJson(7).find(L"\"writer_shutdown\":\"1\"") != std::wstring::npos,
        "writer-only drain is visible");
    std::atomic<bool> done{false};
    std::atomic<bool> valid{true};
    std::atomic<bool> readerReady{false}, observedMiddle{false};
    std::thread reader([&]
    {
        while (!done.load())
        {
            if (!mcpjson::ValidateDocument(timing.Json({}, 1000)) ||
                !mcpjson::ValidateDocument(timing.SweepJson(7)) ||
                !mcpjson::ValidateDocument(timing.PageJson(7)) ||
                !mcpjson::ValidateDocument(timing.DrainJson(7)) ||
                !mcpjson::ValidateDocument(timing.ArtifactJson(7)) ||
                !mcpjson::ValidateDocument(timing.CollectionJson(L"synthetic:overlap", 1000))) { valid.store(false); }
            readerReady.store(true);
            KmonDiagnosticTail sampledTail;
            const auto observedCopy = timing.StatusSnapshot(sampledTail);
            const auto attempts = observedCopy->Snapshot(KmonPublicationFamily::Irp).Attempts;
            if (!mcpjson::ValidateDocument(observedCopy->PageJson(7)) ||
                observedCopy->Snapshot(KmonPublicationFamily::Irp).Attempts != attempts) { valid.store(false); }
            if (attempts > 0 && attempts < 200) { observedMiddle.store(true); }
            std::this_thread::yield();
        }
    });
    const auto observed = [](const std::atomic<bool>& signal)
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (!signal.load() && std::chrono::steady_clock::now() < deadline) { std::this_thread::yield(); }
        return signal.load();
    };
    const bool started = observed(readerReady);
    for (unsigned i = 0; i < 100; ++i)
    {
        timing.Finish(KmonPublicationFamily::Irp, stamp, 40, 100, false, {true, true, true, 50, 90, {}, {}});
        KmonDiagnosticBatch liveDrain;
        liveDrain.BudgetMs = 10; liveDrain.ExitCheckUs = 0;
        timing.RecordDrain(liveDrain);
        timing.SetPageWait(50);
        timing.Finish(KmonPublicationFamily::Page, stamp, 40, 80, false, {true, false, true, 50, 0, {}, {}}, &page);
        timing.PageReceipt(false, true);
        timing.Finish(KmonPublicationFamily::Image, stamp, 40, 80, false, {true, true, true, 50, 70, {}, {}}, nullptr, &image);
    }
    const bool overlapped = observed(observedMiddle);
    KmonDiagnosticTail heldTail;
    const auto heldSnapshot = timing.StatusSnapshot(heldTail);
    const auto reports = [](const KmonPublicationTimings& view)
    {
        return std::array<std::wstring, 6>{view.Json({}, 1000), view.PageJson(7), view.ArtifactJson(7),
            view.SweepJson(7), view.DrainJson(7), view.CollectionJson(L"synthetic:overlap", 1000)};
    };
    const auto halfwayReports = reports(*heldSnapshot);
    check(halfwayReports == reports(timing) && heldSnapshot->PageReceiptsFinished() == 100 &&
        heldTail.End[KmonDiagnosticTail::StatusBuild] <= heldTail.End[KmonDiagnosticTail::SnapshotLock] &&
        heldTail.End[KmonDiagnosticTail::SnapshotLock] <= heldTail.End[KmonDiagnosticTail::SnapshotCopy] &&
        heldTail.End[KmonDiagnosticTail::StatusBuild].has_value(), "one coherent copy feeds every publication report");
    for (unsigned i = 100; i < 200; ++i)
    {
        timing.Finish(KmonPublicationFamily::Irp, stamp, 40, 100, false, {true, true, true, 50, 90, {}, {}});
        KmonDiagnosticBatch liveDrain;
        liveDrain.BudgetMs = 10; liveDrain.ExitCheckUs = 0;
        timing.RecordDrain(liveDrain);
        timing.SetPageWait(50);
        timing.Finish(KmonPublicationFamily::Page, stamp, 40, 80, false, {true, false, true, 50, 0, {}, {}}, &page);
        timing.PageReceipt(false, true);
        timing.Finish(KmonPublicationFamily::Image, stamp, 40, 80, false, {true, true, true, 50, 70, {}, {}}, nullptr, &image);
    }
    done.store(true); reader.join();
    check(started && overlapped && valid.load() && timing.Snapshot(KmonPublicationFamily::Irp).Complete == 200,
        "observed reader overlap cannot tear histogram state");
    check(timing.DrainJson(7).find(L"\"drain_calls\":\"200\"") != std::wstring::npos, "drain summary after concurrent snapshots");
    check(timing.PageReceiptsFinished() == 200 && !timing.PageWait(), "concurrent snapshots retain finished reporting");
    timing.Reset();
    check(heldSnapshot->PageReceiptsFinished() == 100 && halfwayReports == reports(*heldSnapshot) &&
        heldSnapshot->Snapshot(KmonPublicationFamily::Irp).Attempts == 100 &&
        reports(timing) != halfwayReports, "live writes and reset cannot alter an outstanding status copy");
    check(timing.SweepJson(7) == emptySweeps && !timing.SweepPending(), "session reset clears sweep timings");
    check(timing.ArtifactJson(7) == emptyArtifacts, "session reset clears artifact and closure clocks");
    check(timing.DrainJson(7) == emptyDrains, "reset both event phases and previous batch");
    check(timing.PageJson(7) == emptyPages, "session reset clears both page populations");
    check(!timing.PageWait() && !timing.PageReceiptsFinished(), "session reset clears reporting state");
    check(timing.Snapshot(KmonPublicationFamily::Irp).Attempts == 0, "session reset clears histograms");
    std::cout << "[publication.scheduler] checks=" << checks << " failed=" << failures << "\n";
    return failures == 0;
}

inline std::wstring PublicationSchedulingFixturesJson()
{
    std::wstring scenarios;
    for (unsigned scenario = 0; scenario < 3; ++scenario)
    {
        KmonPublicationPicker picker;
        std::array<PublicationQueueProbe, 4> queues;
        std::wstring operations;
        const auto add = [&](const std::wstring& row) { if (!operations.empty()) { operations += L","; } operations += row; };
        const auto push = [&](size_t family, uint64_t now)
        {
            const bool admitted = queues[family].Items.size() < 12;
            if (admitted) { queues[family].Push(now); }
            add(L"{\"op\":\"push\",\"family\":" + std::to_wstring(family) + L",\"now\":" + std::to_wstring(now) +
                L",\"admitted\":" + (admitted ? L"true" : L"false") + L"}");
        };
        for (size_t i = 0; i < 4; ++i) { for (unsigned item = 0; item < 8; ++item) { push(i, i * 20 + item); } }
        for (unsigned turn = 0; turn < 240; ++turn)
        {
            const uint64_t now = 1000 + turn;
            if (scenario != 0)
            {
                push(turn % 4, now);
                if (turn % 2 == 0) { push(0, now); }
                if (scenario == 2 && turn % 9 == 0)
                {
                    const auto family = (turn / 9) % 4;
                    queues[family].Items.clear();
                    add(L"{\"op\":\"clear\",\"family\":" + std::to_wstring(family) + L"}");
                    push(family, now);
                }
            }
            const auto ready = picker.PendingForPick(now, queues[0], queues[1], queues[2], queues[3]);
            const auto selected = picker.Pick(ready);
            if (selected != KmonPublicationFamily::None) { queues[static_cast<size_t>(selected)].Items.pop_front(); }
            add(L"{\"op\":\"select\",\"family\":" + std::to_wstring(static_cast<size_t>(selected)) +
                L",\"loans\":" + std::to_wstring(picker.DebtLoans()) + L"}");
        }
        if (!scenarios.empty()) { scenarios += L","; }
        scenarios += L"{\"name\":" + mcpjson::Quote(scenario == 0 ? L"fixed" : scenario == 1 ? L"growing" : L"clear_reuse") +
            L",\"operations\":[" + operations + L"]}";
    }
    std::wstring collections;
    for (const std::wstring name : {L"complete", L"partial_job", L"failed", L"unknown", L"rejected", L"pending", L"open", L"closing",
        L"empty", L"invalid_acquisition", L"invalid_closure", L"late_admission", L"duplicate_closure", L"sweep_loss", L"irp_unavailable", L"optional_irp",
        L"journal_only", L"failed_closure", L"auxiliary_only"})
    {
        KmonPublicationTimings timing;
        timing.StartCollection(0);
        if (name != L"empty")
        {
            timing.Admission(KmonPublicationFamily::Image, true);
            if (name != L"pending")
            {
                KmonAcquisitionWindow origin{10, 20, true};
                if (name == L"unknown") { origin = {}; }
                if (name == L"invalid_acquisition") { origin = {25, 20, true}; }
                const KmonPublicationStamp stamp{origin, 30, true};
                timing.Begin(KmonPublicationFamily::Image, stamp, 32, false, 0);
                timing.Finish(KmonPublicationFamily::Image, stamp, 32, 36, false,
                    (name == L"failed" || name == L"auxiliary_only") ? KmonPublicationResult{} :
                    name == L"journal_only" ? KmonPublicationResult{false, true, false, 0, 35, {}, {}} :
                    name == L"partial_job" ? KmonPublicationResult{true, false, false, 33, 0, {}, {}} : KmonPublicationResult{true, true, true, 33, 35, {}, {}});
                if (name == L"complete")
                {
                    // Dispatch order is not acquisition order, and tick zero is valid.
                    timing.Admission(KmonPublicationFamily::Page, true);
                    timing.Finish(KmonPublicationFamily::Page, {{0, 5, true}, 31, true}, 36, 38, true, {true, false, true, 37, 0, {}, {}});
                }
            }
        }
        if (name == L"rejected") { timing.Admission(KmonPublicationFamily::Image, false); }
        if (name == L"closing") { timing.BeginClose(KmonCollectionClosePhase::SweepFlush, 40); }
        else if (name != L"open")
        {
            for (size_t i = 0; i < KmonCollectionClosePhases; ++i)
            {
                const auto phase = static_cast<KmonCollectionClosePhase>(i);
                const uint64_t start = 40 + 10 * i;
                const bool required = name != L"optional_irp" || i != 2;
                timing.BeginClose(phase, start, required);
                auto result = KmonPublicationResult{i != 0, i >= 2, true, start + 2, start + 4, {}, {}};
                if (!required || name == L"failed" || name == L"journal_only" || name == L"failed_closure" || name == L"auxiliary_only") { result = {}; }
                if (name == L"invalid_closure" && i == 3) { result.JournalMs = start - 1; }
                timing.FinishClose(phase, start + 6, result);
            }
            timing.FinishCollection(100, {name == L"sweep_loss" ? 1ull : 0ull, 0, name == L"irp_unavailable" ? 1ull : 0ull,
                name == L"auxiliary_only" ? 1ull : 0ull});
            if (name == L"late_admission") { timing.Admission(KmonPublicationFamily::Page, true); }
            if (name == L"duplicate_closure") { timing.FinishCollection(200); }
        }
        if (!collections.empty()) { collections += L","; }
        collections += L"{\"name\":" + mcpjson::Quote(name) + L",\"report\":" + timing.CollectionJson(L"synthetic:collection", 300) + L"}";
    }
    KmonPublicationPicker sweepPicker;
    std::wstring actions;
    for (size_t i = 0; i < 1024; ++i)
    {
        const size_t mask = (i * 13 + i / 16) % 16, oldest = i / 3 % 4;
        const bool before = i % 3 != 0, stopping = i % 7 == 0, pressure = i % 5 == 0;
        std::array<PublicationQueueProbe, 4> queues;
        for (size_t family = 0; family < 4; ++family)
        {
            if (mask & (size_t{1} << family)) { queues[family].Push(family == oldest ? 1ull : family + 10); }
        }
        const auto pending = sweepPicker.PendingForPick(1000, queues[0], queues[1], queues[2], queues[3]);
        const auto next = before ? sweepPicker.BeforeSweep(pending, stopping, pressure) : sweepPicker.Pick(pending);
        if (i) { actions += L","; }
        actions += L"[" + std::to_wstring(mask) + L"," + std::to_wstring(oldest) + L"," +
            std::to_wstring(before) + L"," + std::to_wstring(stopping) + L"," + std::to_wstring(pressure) + L"," +
            std::to_wstring(static_cast<size_t>(next)) + L"," + std::to_wstring(sweepPicker.DebtLoans()) + L"]";
    }
    return L"{\"schema\":\"kn.publication_picker_test.v1\",\"scenarios\":[" + scenarios + L"],\"collections\":[" + collections +
        L"],\"sweep_actions\":[" + actions + L"]}";
}
