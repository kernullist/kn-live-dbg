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
    static constexpr size_t Initial = 192, Lead = 96, Pages = 1024;
    static constexpr size_t Events = 2 * Pages + 22;
    struct Release { uint64_t Pops = 0, At = 0; };
    struct Admission { uint64_t Start = 0, Before = 0, Finish = 0, After = 0; };

    explicit KmonOwnedPagePacing(bool paced) : Paced(paced) {}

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
        if (completed >= Initial)
        {
            auto& item = Admissions[Admitted - Initial];
            item.Start = ObservationPublicationNowUs();
            item.Before = Removed;
            const uint64_t required = 2 * (completed + 1 - Lead);
            if (Paced && Removed < required)
            {
                Waiting = true;
                Changed.wait(lock, [&] { return Closed || Removed >= required; });
                Waiting = false;
                if (Closed) { return false; }
            }
            item.Finish = ObservationPublicationNowUs();
            item.After = Removed;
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
    std::array<Admission, Pages - Initial> Admissions{};
    size_t ReleaseCount = 0, Admitted = 0;

private:
    const bool Paced;
    std::mutex Mutex;
    std::condition_variable Changed;
    uint64_t Removed = 0;
    bool Waiting = false, Closed = false;
};
