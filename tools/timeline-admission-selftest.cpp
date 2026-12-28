// Standalone, single-threaded test only. Never link the replacement
// allocator into the controller or a shared test executable.
#include "../user/DeviceClient.h"
#include "../user/TimelineStore.h"

#include <cstdio>
#include <cstdlib>
#include <new>
#include <stdexcept>

namespace
{
    bool Measuring = false;
    size_t Calls = 0, FailAt = 0;
}

void* operator new(size_t bytes)
{
    if (Measuring && ++Calls == FailAt) { throw std::bad_alloc(); }
    if (void* memory = std::malloc(bytes ? bytes : 1)) { return memory; }
    throw std::bad_alloc();
}

void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, size_t) noexcept { std::free(memory); }

namespace
{
    void Check(bool condition, const char* reason)
    {
        if (!condition) { throw std::runtime_error(reason); }
    }

    struct Probe
    {
        explicit Probe(size_t failAt)
        {
            FailAt = failAt;
            Calls = 0;
            Measuring = true;
        }
        ~Probe() { Measuring = false; }
    };

    constexpr unsigned Count = 3;
    using Batch = TimelineStore::LiveDrain;

    bool Reply(std::vector<TimelineLiveEvent>* rows, TimelineLiveStatus* status)
    {
        for (uint32_t index = 0; index < Count; ++index)
        {
            TimelineLiveEvent event{};
            event.Type = KNDBG_TIMELINE_EVENT_PROCESS_CREATE;
            event.ProcessId = 500 + index;
            event.Timestamp100ns = 133700000000000000ull + index;
            event.Sequence = index + 1;
            event.ImagePath = L"owned-admission-fixture.exe";
            rows->push_back(event);
        }
        *status = {0, 0, 0, 0, Count + 1};
        return true;
    }

    unsigned Trial(size_t failAt)
    {
        TimelineStore source(1024);
        std::mutex io;
        TimelineLiveStatus status{};
        bool failed = false;
        {
            Batch batch(source);
            Check(batch.Read(io, status, Reply), "read");
            try
            {
                const Probe probe(failAt);
                batch.Ingest();
            }
            catch (const std::bad_alloc&) { failed = true; }
            const auto before = source.LiveTail();
            Check(before.Admission.Abandoned == 0 && before.Assigned() <= Count &&
                before.Admission.Pending == Count - before.Assigned(), "pending suffix");
        }
        Check(!failAt || Calls >= failAt, "allocation point not reached");
        const auto tail = source.LiveTail();
        const auto committed = static_cast<unsigned>(tail.Assigned());
        Check(failed == (committed < Count) && tail.Counts[TimelineStore::RingCreate] == committed &&
            tail.Admission.Samples == 1 && tail.Admission.Rows == Count && !tail.Admission.Failures &&
            !tail.Admission.Pending && tail.Admission.Abandoned == Count - committed &&
            !tail.Admission.Duplicates[TimelineStore::RingCreate], "abandoned suffix");
        const auto prefix = source.ReadLivePage({}, Count, &tail);
        Check(prefix.Rows.size() == committed, "retained prefix");
        Batch retry(source);
        Check(retry.Read(io, status, Reply) && retry.Ingest().Added == Count - committed, "retry");
        const auto done = source.LiveTail();
        Check(done.Assigned() == Count && done.Admission.Rows == 2 * Count && !done.Admission.Pending &&
            done.Admission.Abandoned == Count - committed &&
            done.Admission.Duplicates[TimelineStore::RingCreate] == committed, "retry reconciliation");
        const auto all = source.ReadLivePage({}, Count, &done);
        Check(all.Rows.size() == Count, "retry size");
        for (unsigned i = 0; i < Count; ++i)
        {
            Check(all.Rows[i].EventId == i + 1 && all.Rows[i].ProcessId == 500 + i, "retry identity");
        }
        return committed;
    }
}

int main()
{
    try
    {
        Trial(0); // Warm any one-time library state before counting.
        Check(Trial(0) == Count, "baseline");
        const size_t points = Calls;
        size_t byPrefix[Count + 1]{};
        for (size_t i = 1; i <= points; ++i) { ++byPrefix[Trial(i)]; }
        Check(byPrefix[0] && byPrefix[1] && byPrefix[2], "missing partial commits");
        std::printf("allocations=%zu prefixes=%zu,%zu,%zu complete=%zu\n",
            points, byPrefix[0], byPrefix[1], byPrefix[2], byPrefix[3]);
        return 0;
    }
    catch (const std::exception& error)
    {
        std::fprintf(stderr, "allocation=%zu failure=%s\n", FailAt, error.what());
        return 1;
    }
}
