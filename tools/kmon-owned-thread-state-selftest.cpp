// Windows x64. This executable observes only threads which it owns.
#include "../user/KmonOwnedThreadState.h"
#include <cstdio>
#include <future>
#include <thread>
#include <vector>

struct KmonOwnedThreadStateTest
{
    using Probe = KmonOwnedThreadState;
    using Process = SYSTEM_PROCESS_INFORMATION;
    using Thread = SYSTEM_THREAD_INFORMATION;

    static NTSTATUS NTAPI TooSmall(SYSTEM_INFORMATION_CLASS, PVOID buffer, ULONG capacity, PULONG used)
    {
        std::memset(buffer, 0x5a, capacity);
        *used = capacity + 1;
        return static_cast<NTSTATUS>(0xc0000004u);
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
        probe.Query = nullptr;
        if (probe.Sample().Status != ERROR_PROC_NOT_FOUND) { return false; }
        probe.Query = TooSmall;
        if (probe.Sample().Status != ERROR_INSUFFICIENT_BUFFER) { return false; }
        for (size_t i = 0; i < Probe::Capacity; ++i) { if (probe.Buffer[i]) { return false; } }
        probe.Buffer.reset();
        return probe.Sample().Status == ERROR_NOT_ENOUGH_MEMORY;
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

int main()
{
    if (!KmonOwnedThreadStateTest::Records()) { return 1; }
    std::puts("record bounds, self identity, failure and buffer clearing passed");
    return KmonOwnedThreadStateTest::Live() ? 0 : 2;
}
