#pragma once

#include <Windows.h>
#include <atomic>
#include "ObservationPublicationClock.h"

// Owned pressure fixture only. The consumer owns the Windows profile.
// Join the optional observer before closing it on the enabling thread.
class KmonOwnedDispatch
{
public:
    struct Reading
    {
        uint64_t Start = 0, End = 0;
        DWORD Status = 0, Switches = 0;
    };

    KmonOwnedDispatch(bool requested, bool shared) noexcept : Shared(shared)
    {
        if (requested)
        {
            Enable = EnableThreadProfiling(GetCurrentThread(), THREAD_PROFILING_FLAG_DISPATCH, 0, &Profile);
            if (Enable) { Profile = nullptr; }
        }
    }
    KmonOwnedDispatch(const KmonOwnedDispatch&) = delete;
    KmonOwnedDispatch& operator=(const KmonOwnedDispatch&) = delete;
    ~KmonOwnedDispatch() { Close(); }

    bool Active() const noexcept { return Profile != nullptr; }
    DWORD EnableStatus() const noexcept { return Enable; }

    Reading Read() noexcept
    {
        Reading r;
        PERFORMANCE_DATA data{};
        data.Size = sizeof(data);
        data.Version = PERFORMANCE_DATA_VERSION;
        // Do not serialize the consumer behind a descheduled observer.
        const bool busy = Shared && ReadingNow.test_and_set(std::memory_order_acquire);
        r.Start = ObservationPublicationNowUs();
        if (busy) { r.Status = ERROR_BUSY; }
        else if (!Profile) { r.Status = ERROR_INVALID_HANDLE; }
        else { r.Status = ReadThreadProfilingData(Profile, READ_THREAD_PROFILING_FLAG_DISPATCHING, &data); }
        r.End = ObservationPublicationNowUs();
        if (Shared && !busy) { ReadingNow.clear(std::memory_order_release); }
        if (!r.Status) { r.Switches = data.ContextSwitchCount; }
        return r;
    }

    // On error keep the handle for one cleanup retry during unwinding.
    bool Close() noexcept
    {
        if (Profile && DisableThreadProfiling(Profile)) { return false; }
        Profile = nullptr;
        return true;
    }

private:
    friend struct KmonOwnedDispatchTest;
    const bool Shared;
    HANDLE Profile = nullptr;
    DWORD Enable = ERROR_NOT_SUPPORTED;
    std::atomic_flag ReadingNow = ATOMIC_FLAG_INIT;
};
