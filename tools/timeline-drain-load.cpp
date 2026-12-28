// Link with matching controller objects, excluding main. No device is opened.
#include "../user/DeviceClient.h"
#include "../user/TimelineStore.h"
#include "../user/TimelineDrainTiming.h"

#include <cstdio>
#include <future>
#include <numeric>
#include <stdexcept>

namespace
{
    void Check(bool condition)
    {
        if (!condition) { throw std::runtime_error("drain timing mismatch"); }
    }

    constexpr unsigned Attempts = 100000;

    void Trial(bool changing)
    {
        TimelineStore source(1024);
        TimelineStore::DrainWatch watch;
        std::mutex io;
        uint64_t position = 0, next = 1;
        const auto arm = source.BeginLive(watch);
        const auto reader = [&](std::vector<TimelineLiveEvent>* rows, TimelineLiveStatus* status)
        {
            // Both producers use the controller's serial read boundary.
            const auto i = position++;
            if (changing && i % 5 == 0) { return false; }
            if (changing && i % 5 == 1) { return true; } // Invalid zero next sequence.
            if (changing && i % 10 == 2)
            {
                TimelineLiveEvent row{};
                row.Type = KNDBG_TIMELINE_EVENT_PROCESS_CREATE;
                row.ProcessId = static_cast<uint32_t>(500 + i);
                row.Timestamp100ns = 133700000000000000ull + i;
                row.Sequence = next++;
                row.ImagePath = L"owned-timing-fixture.exe";
                rows->push_back(std::move(row));
            }
            status->NextSequence = next;
            return true;
        };
        const auto produce = [&](unsigned count)
        {
            for (unsigned i = 0; i < count; ++i)
            {
                TimelineStore::LiveDrain batch(source);
                TimelineLiveStatus status{};
                if (batch.Read(io, status, reader)) { batch.Ingest(); }
            }
        };
        if (changing)
        {
            auto worker = std::async(std::launch::async, produce, Attempts / 2);
            produce(Attempts / 2);
            worker.get();
        }
        else { produce(Attempts); }
        const auto fence = source.EndLive(watch);
        Check(fence.Timing && position == Attempts);
        const auto& t = *fence.Timing;
        const auto& a = fence.Admission;
        const uint64_t failures = changing ? Attempts / 5 : 0;
        const uint64_t valid = Attempts - 2 * failures;
        const uint64_t rows = changing ? Attempts / 10 : 0;
        Check(arm.Assigned() == 0 && fence.Assigned() == rows && a.Rows == rows &&
            !a.Pending && !a.Abandoned && a.Failures == failures && a.Invalid == failures &&
            a.Samples == Attempts - failures && !a.Regressions);
        Check(t.Valid && !t.BeforeArm && t.ValidReplies == valid && t.Empty == valid - rows &&
            t.Wait.Count == Attempts && t.Read.Count == a.Samples && t.FailedRead.Count == failures &&
            t.Publish.Count == Attempts && t.Gaps.Count == valid + 1 && t.Gaps.Total == t.Duration &&
            t.First <= t.Last && t.Last <= t.Duration && t.LongestStart + t.Gaps.Max <= t.Duration);
        for (auto group : {&t.Wait, &t.Read, &t.FailedRead, &t.Publish, &t.Gaps})
        {
            Check(std::accumulate(group->Bins.begin(), group->Bins.end(), uint64_t{}) == group->Count &&
                group->Max <= group->Total && group->Max <= t.Duration);
        }
        produce(1);
        Check(t.Wait.Count == Attempts && !source.EndLive(watch).Timing);
        std::printf("%s calls=%llu valid=%llu rows=%llu window_us=%llu wait_max=%llu read_max=%llu "
            "publish_max=%llu gap_max=%llu\n", changing ? "mixed" : "empty", t.Wait.Count, valid, rows,
            t.Duration, t.Wait.Max, t.Read.Max, t.Publish.Max, t.Gaps.Max);
    }
}

int main()
{
    try
    {
        Trial(false);
        Trial(true);
        return 0;
    }
    catch (const std::exception& error)
    {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
}
