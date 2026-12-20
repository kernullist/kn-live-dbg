#pragma once

#include <Windows.h>
#include "ObservationPublicationClock.h"

// Only the caller running the owned load fixture can change its own level.
struct KmonOwnedPriorityApi
{
    static bool NormalProcess() noexcept { return GetPriorityClass(GetCurrentProcess()) == NORMAL_PRIORITY_CLASS; }
    static int Read() noexcept { return GetThreadPriority(GetCurrentThread()); }
    static bool Set(int value) noexcept { return SetThreadPriority(GetCurrentThread(), value) != FALSE; }
};

// Construct and destroy on the consumer's stack. A failed readback after
// Set still requires restoration, including on an exception in the rotation.
template<class Api = KmonOwnedPriorityApi>
class KmonOwnedPriority
{
    bool Armed = false;
    int Target = THREAD_PRIORITY_NORMAL;

    bool Restore() noexcept
    {
        if (!Api::Set(Before)) { return false; }
        Restored = Api::Read();
        if (Restored != Before) { return false; }
        Armed = false;
        return true;
    }

public:
    int Before = 0, Applied = 0, AtReturn = 0, Restored = 0;
    uint64_t ApplyBegin = 0, ApplyEnd = 0, RestoreBegin = 0, RestoreEnd = 0;

    KmonOwnedPriority() = default;
    KmonOwnedPriority(const KmonOwnedPriority&) = delete;
    KmonOwnedPriority& operator=(const KmonOwnedPriority&) = delete;
    ~KmonOwnedPriority() { if (Armed) { Restore(); } }

    bool Start(bool above) noexcept
    {
        if (Armed || !Api::NormalProcess()) { return false; }
        ApplyBegin = ObservationPublicationNowUs();
        Before = Api::Read();
        if (Before != THREAD_PRIORITY_NORMAL) { return false; }
        Target = above ? THREAD_PRIORITY_ABOVE_NORMAL : THREAD_PRIORITY_NORMAL;
        if (!Api::Set(Target)) { return false; }
        Armed = true;
        Applied = Api::Read();
        ApplyEnd = ObservationPublicationNowUs();
        return Applied == Target;
    }

    bool Finish() noexcept
    {
        if (!Armed) { return false; }
        RestoreBegin = ObservationPublicationNowUs();
        AtReturn = Api::Read();
        const bool restored = Restore();
        RestoreEnd = ObservationPublicationNowUs();
        return restored && AtReturn == Target && Api::NormalProcess();
    }
};
