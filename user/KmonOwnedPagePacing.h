#pragma once

#include "ObservationPublicationClock.h"
#include <array>
#include <condition_variable>
#include <mutex>

// Only the owned 1,024-page workload has two diagnostic entries per page
// and exactly 22 other entries. Count every pop, including non-page work.
// A completed batch can release reads. A queue depth sample cannot.
class KmonOwnedPagePacing
{
public:
    static constexpr size_t Initial = 192, ReducedInitial = 128, Lead = 96, Pages = 1024;
    static constexpr size_t Events = 2 * Pages + 22;
    struct Release { uint64_t Pops = 0, At = 0; };
    struct Admission
    {
        uint64_t Start = 0, Before = 0, Finish = 0, After = 0;
        size_t FilesBefore = 0, FilesAfter = 0;
    };
    enum class Feedback { None, Observe, Apply };
    static constexpr size_t Window = 32, RecentWindow = 8;
    static_assert(RecentWindow < Window);
    enum class FlushRule { Original, MeasureRecent, ApplyRecent };
    static constexpr uint64_t FlushBudgetUs = 1'000'000, MinAhead = 16, MaxAhead = 112;
    static_assert(Lead < ReducedInitial && MaxAhead < ReducedInitial && ReducedInitial < Initial);
    enum class Fill { Standard, Reduced };
    enum class Depth { Reduced, Minimum };
    static_assert(MinAhead < Lead);
    struct Update { uint64_t Posted = 0, Limit = 0, RecentLimit = 0; };

    explicit KmonOwnedPagePacing(bool paced) : Paced(paced) {}
    explicit KmonOwnedPagePacing(Feedback policy) : Paced(true), Policy(policy) {}

    explicit KmonOwnedPagePacing(Fill fill)
        : Paced(true), Policy(Feedback::Apply), FirstBatch(fill == Fill::Reduced ? ReducedInitial : Initial) {}

    explicit KmonOwnedPagePacing(FlushRule rule)
        : Paced(true), Policy(Feedback::Apply), FirstBatch(ReducedInitial), Rule(rule) {}

    explicit KmonOwnedPagePacing(Depth depth)
        : Paced(true), Policy(Feedback::Apply), FirstBatch(depth == Depth::Minimum ? MinAhead : ReducedInitial),
          Rule(FlushRule::ApplyRecent) {}

    size_t InitialPages() const noexcept { return FirstBatch; }
    size_t PermitCount() const noexcept { return Pages - FirstBatch; }

    // The caller joins the writer before inspecting or destroying the gate.
    // Only this fixture's writer publishes feedback, never a parallel session.
    template<class F>
    void RunWriter(F writer)
    {
        struct Restore
        {
            KmonOwnedPagePacing* Previous;
            ~Restore() { ActiveWriter = Previous; }
        } restore{ActiveWriter};
        ActiveWriter = this;
        writer();
    }

    static KmonOwnedPagePacing* ForWriter() noexcept { return ActiveWriter; }

    // Publish after successful close, without a queue or capture lock. A
    // failed publication cannot supply a sample or keep a reader waiting.
    void PageClosed(bool written, uint64_t begin, uint64_t end)
    {
        bool wake = false;
        {
            std::lock_guard<std::mutex> lock(Mutex);
            if (Closed || Policy == Feedback::None) { return; }
            if (!written || begin < LastEnd || end < begin || Files == Pages)
            {
                Closed = true;
                Invalid = true;
            }
            else
            {
                LastEnd = end;
                // Both comparison arms maintain the short window. Remove
                // its oldest sample before overwriting the shared ring.
                if (Rule != FlushRule::Original)
                {
                    if (Files >= RecentWindow) { RecentSum -= Durations[(Files - RecentWindow) % Window]; }
                    RecentSum += end - begin;
                }
                auto& old = Durations[Files % Window];
                Sum -= old;
                old = end - begin;
                Sum += old;
                ++Files;
                // Nonoverlapping intervals on one clock bound their sum.
                auto limit = Ahead(Window, Sum);
                const auto recent = Ahead(RecentWindow, RecentSum);
                if (Rule == FlushRule::ApplyRecent && recent < limit) { limit = recent; }
                Updates[Files - 1] = {ObservationPublicationNowUs(), limit, recent};
            }
            wake = Waiting && (Closed || Policy == Feedback::Apply);
        }
        if (wake) { Changed.notify_one(); }
    }

    // The consumer calls this after the event stage has returned and
    // released the queue mutex. Retain only advances of the pop cursor.
    bool Publish(uint64_t pops)
    {
        {
            std::lock_guard<std::mutex> lock(Mutex);
            if (Closed || pops < Removed || pops > Events) { return false; }
            if (pops == Removed) { return true; }
            Removed = pops;
            Releases[ReleaseCount++] = {pops, ObservationPublicationNowUs()};
        }
        Changed.notify_one();
        return true;
    }

    // Sole producer. The ordinary queue-space check still runs first.
    bool Admit(uint64_t completed)
    {
        std::unique_lock<std::mutex> lock(Mutex);
        if (Closed || completed != Admitted || completed >= Pages) { return false; }
        if (completed >= FirstBatch)
        {
            auto& item = Admissions[Admitted - FirstBatch];
            item.Start = ObservationPublicationNowUs();
            item.Before = Removed;
            // A shallow queue can issue permits before the first drain.
            // Only pages beyond the lead require completed removals.
            const uint64_t required = completed < Lead ? 0 : 2 * (completed + 1 - Lead);
            item.FilesBefore = Files;
            const auto ready = [&]
            {
                if (Paced && Removed < required) { return false; }
                if (Policy != Feedback::Apply) { return true; }
                const auto limit = Files ? Updates[Files - 1].Limit : MaxAhead;
                return completed + 1 <= Files + limit;
            };
            if (!ready())
            {
                Waiting = true;
                Changed.wait(lock, [&] { return Closed || ready(); });
                Waiting = false;
                if (Closed) { return false; }
            }
            item.Finish = ObservationPublicationNowUs();
            item.After = Removed;
            item.FilesAfter = Files;
        }
        ++Admitted;
        return true;
    }

    void Close()
    {
        {
            std::lock_guard<std::mutex> lock(Mutex);
            Closed = true;
        }
        Changed.notify_all();
    }

    bool BlockedForTest()
    {
        std::lock_guard<std::mutex> lock(Mutex);
        return Waiting;
    }

    // The fixture reads these after joining the capture thread.
    std::array<Release, Events> Releases{};
    std::array<Admission, Pages - MinAhead> Admissions{};
    size_t ReleaseCount = 0, Admitted = 0;
    std::array<Update, Pages> Updates{};
    size_t Files = 0;
    bool Invalid = false;

private:
    uint64_t Ahead(size_t window, uint64_t total) const noexcept
    {
        if (Files < window || !total) { return MaxAhead; }
        const uint64_t limit = FlushBudgetUs * window / total;
        return limit > MaxAhead ? MaxAhead : limit < MinAhead ? MinAhead : limit;
    }

    static inline thread_local KmonOwnedPagePacing* ActiveWriter = nullptr;
    const bool Paced;
    const Feedback Policy = Feedback::None;
    const size_t FirstBatch = Initial;
    const FlushRule Rule = FlushRule::Original;
    std::array<uint64_t, Window> Durations{};
    uint64_t Sum = 0, RecentSum = 0, LastEnd = 0;
    std::mutex Mutex;
    std::condition_variable Changed;
    uint64_t Removed = 0;
    bool Waiting = false, Closed = false;
};
