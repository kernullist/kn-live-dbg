#pragma once

#include <Windows.h>
#include <winternl.h>
#include <cstring>
#include <memory>
#include <new>
#include "ObservationPublicationClock.h"

// Owned pressure self-test only. Construct on the consumer and join
// the observer before that thread can exit or its ID can be reused.
class KmonOwnedThreadState
{
public:
    struct Result
    {
        DWORD Status;
        ULONG State = 0;
    };

    struct Timing
    {
        uint64_t Request = 0, Response = 0, Clear = 0, Cleared = 0;
        bool Attempted = false;
    };

    KmonOwnedThreadState() noexcept
    {
        if (const auto module = GetModuleHandleW(L"ntdll.dll"))
        {
            const auto address = GetProcAddress(module, "NtQuerySystemInformation");
            static_assert(sizeof(Query) == sizeof(address));
            std::memcpy(&Query, &address, sizeof(Query));
        }
    }

    Result Sample(Timing& timing) noexcept
    {
        timing = {};
        if (!Query) { return {ERROR_PROC_NOT_FOUND}; }
        if (!Buffer) { return {ERROR_NOT_ENOUGH_MEMORY}; }
        ULONG used = 0;
        timing.Attempted = true;
        timing.Request = ObservationPublicationNowUs();
        const auto status = Query(SystemProcessInformation, Buffer.get(), Capacity, &used);
        timing.Response = ObservationPublicationNowUs();
        const bool fits = used && used <= Capacity;
        const auto result = status < 0 ?
            (used > Capacity ? Result{ERROR_INSUFFICIENT_BUFFER} : Result{ERROR_GEN_FAILURE}) :
            fits ? Decode(Buffer.get(), used) : Result{ERROR_INVALID_DATA};
        // SystemProcessInformation is a system-wide transient buffer.
        // Retain only the owned state, status and monotonic timing.
        timing.Clear = ObservationPublicationNowUs();
        SecureZeroMemory(Buffer.get(), status >= 0 && fits ? used : Capacity);
        timing.Cleared = ObservationPublicationNowUs();
        return result;
    }

    Result Sample() noexcept
    {
        Timing ignored;
        return Sample(ignored);
    }

private:
    friend struct KmonOwnedThreadStateTest;
    static constexpr ULONG Capacity = 4 * 1024 * 1024;
    const DWORD Owner = GetCurrentProcessId();
    const DWORD Consumer = GetCurrentThreadId();
    decltype(&NtQuerySystemInformation) Query = nullptr;
    std::unique_ptr<BYTE[]> Buffer{new (std::nothrow) BYTE[Capacity]};

    Result Decode(const BYTE* data, size_t size) const noexcept
    {
        using Process = SYSTEM_PROCESS_INFORMATION;
        using Thread = SYSTEM_THREAD_INFORMATION;
        while (size >= sizeof(Process))
        {
            Process process{};
            std::memcpy(&process, data, sizeof(process));
            const size_t step = process.NextEntryOffset;
            const size_t span = step ? step : size;
            if (span < sizeof(Process) || span > size ||
                (step && (step % alignof(Process) || size - step < sizeof(Process))) ||
                process.NumberOfThreads > (span - sizeof(Process)) / sizeof(Thread))
            {
                return {ERROR_INVALID_DATA};
            }
            if (reinterpret_cast<ULONG_PTR>(process.UniqueProcessId) == Owner)
            {
                Result found{ERROR_NOT_FOUND};
                for (size_t i = 0; i < process.NumberOfThreads; ++i)
                {
                    Thread thread{};
                    std::memcpy(&thread, data + sizeof(Process) + i * sizeof(Thread), sizeof(thread));
                    if (reinterpret_cast<ULONG_PTR>(thread.ClientId.UniqueThread) != Consumer) { continue; }
                    if (thread.ClientId.UniqueProcess != process.UniqueProcessId || found.Status == ERROR_SUCCESS)
                    {
                        return {ERROR_INVALID_DATA};
                    }
                    found = {ERROR_SUCCESS, thread.ThreadState};
                }
                return found;
            }
            if (!step) { return {ERROR_NOT_FOUND}; }
            data += step;
            size -= step;
        }
        return {ERROR_INVALID_DATA};
    }
};
