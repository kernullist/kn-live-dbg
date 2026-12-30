#pragma once

#include <Windows.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <string>

// Only failures before the capture writer takes ownership. A ticket can
// be abandoned after admission. A denied request never holds a ticket.
enum class ImageReadDrop : size_t
{
    BeforeTicketException,
    RetentionDenied,
    EstimateLimit,
    SliceInputsUnavailable,
    PayloadLimit,
    ArchiveFailed,
    QueueRejected,
    AfterTicketException,
    Count
};

struct ImageReadDropReport
{
    std::array<uint64_t, static_cast<size_t>(ImageReadDrop::Count)> Counts{};
    uint64_t MaxRejectedEstimate = 0;
    uint64_t MaxRejectedPayload = 0;

    uint64_t Total() const noexcept
    {
        uint64_t total = 0;
        for (const auto count : Counts)
        {
            total += count;
        }
        return total;
    }

    std::wstring Json() const;
};

class ImageReadDropCounters
{
public:
    ImageReadDropCounters() = default;
    ImageReadDropCounters(const ImageReadDropCounters&) = delete;
    ImageReadDropCounters& operator=(const ImageReadDropCounters&) = delete;

    void Reset() noexcept
    {
        AcquireSRWLockExclusive(&Lock);
        Report = {};
        ReleaseSRWLockExclusive(&Lock);
    }

    void Record(ImageReadDrop reason, uint64_t bytes = 0) noexcept
    {
        AcquireSRWLockExclusive(&Lock);
        ++Report.Counts[static_cast<size_t>(reason)];
        if (reason == ImageReadDrop::EstimateLimit)
        {
            Report.MaxRejectedEstimate = (std::max)(Report.MaxRejectedEstimate, bytes);
        }
        else if (reason == ImageReadDrop::PayloadLimit)
        {
            Report.MaxRejectedPayload = (std::max)(Report.MaxRejectedPayload, bytes);
        }
        ReleaseSRWLockExclusive(&Lock);
    }

    ImageReadDropReport Snapshot() const noexcept
    {
        AcquireSRWLockShared(&Lock);
        const auto copy = Report;
        ReleaseSRWLockShared(&Lock);
        return copy;
    }

private:
    mutable SRWLOCK Lock = SRWLOCK_INIT;
    ImageReadDropReport Report;
};
