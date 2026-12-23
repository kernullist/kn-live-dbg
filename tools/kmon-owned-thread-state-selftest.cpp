// Windows x64. This executable observes only threads which it owns.
#include "../user/KmonOwnedThreadState.h"
#include "../user/KmonOwnedFlushObserver.h"
#include "../user/KmonOwnedDispatch.h"
#include <cstdio>
#include <future>
#include <thread>
#include <vector>

struct KmonOwnedThreadStateTest
{
    using Probe = KmonOwnedThreadState;
    using Process = SYSTEM_PROCESS_INFORMATION;
    using Thread = SYSTEM_THREAD_INFORMATION;
    static inline uint64_t Inside = 0;

    static NTSTATUS NTAPI TooSmall(SYSTEM_INFORMATION_CLASS, PVOID buffer, ULONG capacity, PULONG used)
    {
        Inside = ObservationPublicationNowUs();
        std::memset(buffer, 0x5a, capacity);
        *used = capacity + 1;
        return static_cast<NTSTATUS>(0xc0000004u);
    }

    static NTSTATUS NTAPI Owned(SYSTEM_INFORMATION_CLASS, PVOID buffer, ULONG capacity, PULONG used)
    {
        Inside = ObservationPublicationNowUs();
        Process process{};
        Thread thread{};
        process.UniqueProcessId = ULongToHandle(GetCurrentProcessId());
        process.NumberOfThreads = 1;
        thread.ClientId.UniqueProcess = process.UniqueProcessId;
        thread.ClientId.UniqueThread = ULongToHandle(GetCurrentThreadId());
        thread.ThreadState = 5;
        *used = sizeof(process) + sizeof(thread);
        if (capacity < *used) { return static_cast<NTSTATUS>(0xc0000004u); }
        std::memcpy(buffer, &process, sizeof(process));
        std::memcpy(static_cast<BYTE*>(buffer) + sizeof(process), &thread, sizeof(thread));
        return 0;
    }

    static bool Records()
    {
        Probe probe;
        const auto processId = ULongToHandle(GetCurrentProcessId());
        const auto threadId = ULongToHandle(GetCurrentThreadId());
        constexpr size_t Stride = sizeof(Process) + 2 * sizeof(Thread);
        std::vector<BYTE> data(sizeof(Process) + Stride);
        Process head{}, target{};
        head.NextEntryOffset = sizeof(Process);
        target.UniqueProcessId = processId;
        target.NumberOfThreads = 2;
        Thread other{}, current{};
        other.ClientId.UniqueProcess = current.ClientId.UniqueProcess = processId;
        other.ThreadState = 2;
        current.ClientId.UniqueThread = threadId;
        current.ThreadState = 5;
        const auto read = [&](size_t size)
        {
            std::memcpy(data.data(), &head, sizeof(head));
            auto cursor = data.data() + sizeof(head);
            std::memcpy(cursor, &target, sizeof(target));
            std::memcpy(cursor + sizeof(target), &other, sizeof(other));
            std::memcpy(cursor + sizeof(target) + sizeof(other), &current, sizeof(current));
            return probe.Decode(data.data(), size);
        };
        const size_t size = data.size();
        const auto hit = read(size);
        if (hit.Status || hit.State != 5) { return false; }
        for (size_t n = 0; n < size; ++n)
        {
            if (read(n).Status == ERROR_SUCCESS) { return false; }
        }
        current.ThreadState = 0;
        if (read(size).Status || read(size).State) { return false; }
        current.ThreadState = 0xfffffffful;
        if (read(size).Status || read(size).State != 0xfffffffful) { return false; }
        for (ULONG invalid : {1ul, static_cast<ULONG>(sizeof(Process) - 1), 0xfffffffful})
        {
            head.NextEntryOffset = invalid;
            if (read(size).Status != ERROR_INVALID_DATA) { return false; }
        }
        head.NextEntryOffset = sizeof(Process);
        target.NumberOfThreads = 0xfffffffful;
        if (read(size).Status != ERROR_INVALID_DATA) { return false; }
        target.NumberOfThreads = 1;
        if (read(size).Status != ERROR_NOT_FOUND) { return false; }
        target.NumberOfThreads = 2;
        target.UniqueProcessId = nullptr;
        if (read(size).Status != ERROR_NOT_FOUND) { return false; }
        target.UniqueProcessId = processId;
        current.ClientId.UniqueProcess = nullptr;
        if (read(size).Status != ERROR_INVALID_DATA) { return false; }
        current.ClientId.UniqueProcess = processId;
        other.ClientId.UniqueThread = threadId;
        if (read(size).Status != ERROR_INVALID_DATA) { return false; }
        Probe::Timing timing;
        auto timed = [&](DWORD status, ULONG state, bool called)
        {
            const auto begin = ObservationPublicationNowUs();
            const auto result = probe.Sample(timing);
            const auto end = ObservationPublicationNowUs();
            if (result.Status != status || result.State != state || timing.Attempted != called) { return false; }
            if (!called) { return !(timing.Request || timing.Response || timing.Clear || timing.Cleared); }
            return begin <= timing.Request && timing.Request <= Inside && Inside <= timing.Response &&
                timing.Response <= timing.Clear && timing.Clear <= timing.Cleared && timing.Cleared <= end;
        };
        probe.Query = Owned;
        if (!timed(ERROR_SUCCESS, 5, true)) { return false; }
        for (size_t i = 0; i < sizeof(Process) + sizeof(Thread); ++i) { if (probe.Buffer[i]) { return false; } }
        probe.Query = nullptr;
        if (!timed(ERROR_PROC_NOT_FOUND, 0, false)) { return false; }
        probe.Query = TooSmall;
        if (!timed(ERROR_INSUFFICIENT_BUFFER, 0, true)) { return false; }
        for (size_t i = 0; i < Probe::Capacity; ++i) { if (probe.Buffer[i]) { return false; } }
        probe.Buffer.reset();
        return timed(ERROR_NOT_ENOUGH_MEMORY, 0, false);
    }

    static bool Live()
    {
        Probe self;
        bool running = false;
        for (unsigned i = 0; i < 8 && !running; ++i)
        {
            const auto r = self.Sample();
            if (r.Status) { std::printf("state query failed %lu\n", r.Status); return false; }
            running = r.State == 2;
        }
        const HANDLE gate = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!gate) { return false; }
        std::promise<std::unique_ptr<Probe>> published;
        auto future = published.get_future();
        DWORD outcome = WAIT_FAILED;
        std::thread worker([&]
        {
            published.set_value(std::make_unique<Probe>());
            outcome = WaitForSingleObject(gate, 30000);
        });
        auto parked = future.get();
        bool waiting = false;
        const auto limit = GetTickCount64() + 10000;
        while (!waiting && GetTickCount64() < limit)
        {
            const auto r = parked->Sample();
            if (r.Status) { break; }
            waiting = r.State == 5;
            if (!waiting) { std::this_thread::yield(); }
        }
        const BOOL signalled = SetEvent(gate);
        worker.join();
        const BOOL closed = CloseHandle(gate);
        std::printf("running=%d waiting=%d joined=%d closed=%d\n",
            running, waiting, outcome == WAIT_OBJECT_0, closed != FALSE);
        return running && waiting && signalled && outcome == WAIT_OBJECT_0 && closed;
    }
};

struct KmonOwnedDispatchTest
{
    static bool Live()
    {
        KmonOwnedDispatch disabled(false, false);
        if (disabled.Active() || disabled.Read().Status != ERROR_INVALID_HANDLE || !disabled.Close()) { return false; }
        KmonOwnedDispatch counter(true, true);
        if (!counter.Active() || counter.EnableStatus()) { return false; }
        counter.ReadingNow.test_and_set();
        const auto busy = counter.Read();
        const auto stillBusy = counter.Read();
        counter.ReadingNow.clear();
        if (busy.Status != ERROR_BUSY || stillBusy.Status != ERROR_BUSY || busy.Switches ||
            stillBusy.Switches || busy.End < busy.Start) { return false; }

        // The profiler targets this thread. Release it only after observing
        // its wait and reading it twice while it cannot be dispatched.
        KmonOwnedThreadState state;
        const auto gate = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!gate) { return false; }
        std::atomic<bool> armed{false};
        bool parked = false, signalled = false;
        KmonOwnedDispatch::Reading a{}, b{};
        std::thread observer([&]
        {
            // Thread creation can itself block the owner. Do not count
            // a wait until the consumer has returned from that call.
            while (!armed.load(std::memory_order_acquire)) { std::this_thread::yield(); }
            const auto until = GetTickCount64() + 10000;
            while (GetTickCount64() < until)
            {
                const auto s = state.Sample();
                if (s.Status) { break; }
                if (s.State == 5)
                {
                    parked = true;
                    a = counter.Read();
                    // The observer may switch. The target remains blocked.
                    std::this_thread::yield();
                    b = counter.Read();
                    break;
                }
                std::this_thread::yield();
            }
            signalled = SetEvent(gate) != FALSE;
        });
        const auto first = counter.Read();
        armed.store(true, std::memory_order_release);
        const DWORD result = WaitForSingleObject(gate, 30000);
        observer.join();
        const auto last = counter.Read();
        const BOOL closed = CloseHandle(gate);
        const bool stopped = counter.Close() && !counter.Active() && counter.Close();
        std::printf("dispatch parked=%d readings=%lu,%lu,%lu,%lu status=%lu,%lu,%lu,%lu closed=%d\n",
            parked, first.Switches, a.Switches, b.Switches, last.Switches,
            first.Status, a.Status, b.Status, last.Status, stopped);
        return parked && signalled && result == WAIT_OBJECT_0 && closed && stopped &&
            !first.Status && !a.Status && !b.Status && !last.Status &&
            first.End <= a.Start && a.Start <= a.End && a.End <= b.Start && b.Start <= b.End &&
            b.End <= last.Start && first.Switches <= a.Switches && a.Switches == b.Switches &&
            b.Switches <= last.Switches && last.Switches > first.Switches;
    }
};

static bool FlushObserverLifetime()
{
    // Exercise both exits from the writer after an observer was launched.
    // Complete can only be set after join and successful handle close.
    struct Interrupted {};
    for (const bool interrupt : {false, true})
    {
        auto observer = std::make_unique<KmonOwnedFlushObserver>();
        if (observer->Complete()) { return false; }
        unsigned calls = 0;
        bool caught = false;
        try
        {
            observer->Run([&]
            {
                ++calls;
                if (interrupt) { throw Interrupted{}; }
            });
        }
        catch (const Interrupted&) { caught = true; }
        if (calls != 1 || caught != interrupt || !observer->Complete()) { return false; }
    }
    std::puts("writer observer returned and unwound after join");
    return true;
}

int main()
{
    if (!KmonOwnedThreadStateTest::Records()) { return 1; }
    std::puts("record bounds, self identity, failure and buffer clearing passed");
    if (!KmonOwnedThreadStateTest::Live()) { return 2; }
    if (!KmonOwnedDispatchTest::Live()) { return 3; }
    return FlushObserverLifetime() ? 0 : 4;
}
