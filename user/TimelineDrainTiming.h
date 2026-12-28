#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

// One controller observation window. Times are monotonic microseconds.
// All updates, including arm and fence, run under the timeline store mutex.
struct TimelineDrainTiming
{
    struct Distribution
    {
        // Inclusive upper bounds 0, 1, 4, 16, ... 4^12, then overflow.
        std::array<uint64_t, 15> Bins{};
        uint64_t Count = 0, Total = 0, Max = 0;

        void Add(uint64_t value, bool& valid) noexcept
        {
            if (Count == UINT64_MAX || value > UINT64_MAX - Total)
            {
                valid = false;
                return;
            }
            std::size_t index = 0;
            if (value)
            {
                index = 1;
                for (uint64_t limit = 1; index < Bins.size() - 1 && value > limit; limit *= 4) { ++index; }
            }
            ++Bins[index];
            ++Count;
            Total += value;
            if (value > Max) { Max = value; }
        }
    };

    Distribution Wait, Read, FailedRead, Publish, Gaps;
    uint64_t Start = 0, Duration = 0, BeforeArm = 0;
    uint64_t First = 0, Last = 0, ValidReplies = 0, Empty = 0;
    uint64_t LongestStart = 0, LongestFailures = 0, LongestInvalid = 0;
    bool Valid = true;

    void Begin(uint64_t now) noexcept { Start = now; }

    // Charge each attempt to its publication boundary. Report the whole
    // latency even if the caller was queued or executing when we armed.
    void Observe(uint64_t queued, uint64_t entered, uint64_t returned, uint64_t published,
        bool success, bool usable, uint64_t rows) noexcept
    {
        if (queued > entered || entered > returned || returned > published ||
            published < Start || published - Start < Previous || (usable && !success))
        {
            Valid = false;
            return;
        }
        Previous = published - Start;
        BeforeArm += queued < Start;
        Wait.Add(entered - queued, Valid);
        (success ? Read : FailedRead).Add(returned - entered, Valid);
        Publish.Add(published - returned, Valid);
        if (!success) { ++Failures; }
        else if (!usable) { ++Invalid; }
        else
        {
            Gap(Previous);
            if (!ValidReplies) { First = Previous; }
            ++ValidReplies;
            Empty += rows == 0;
            Last = Previous;
        }
    }

    void Finish(uint64_t now) noexcept
    {
        if (now < Start || now - Start < Previous) { Valid = false; return; }
        Duration = now - Start;
        Gap(Duration); // With no valid reply this covers the entire window.
    }

private:
    uint64_t Previous = 0, Failures = 0, Invalid = 0;

    void Gap(uint64_t end) noexcept
    {
        const auto length = end - Last;
        if (!Gaps.Count || length > Gaps.Max)
        {
            LongestStart = Last;
            LongestFailures = Failures;
            LongestInvalid = Invalid;
        }
        Gaps.Add(length, Valid);
        Failures = Invalid = 0;
    }
};
