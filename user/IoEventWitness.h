#pragma once

#include "WaitMutexObservation.h"
#include <atomic>

namespace io_event
{
    constexpr size_t MaxEvents = 8;

    inline void Pointer(const void* value)
    {
        if (value) { std::cout << '"' << reinterpret_cast<ULONG_PTR>(value) << '"'; }
        else { std::cout << "null"; }
    }

    struct Probe
    {
        std::optional<ULONGLONG> begin, end;
        DWORD result = WAIT_FAILED, error = 0;
    };

    inline Probe Read(HANDLE event)
    {
        Probe p;
        p.begin = wait_mutex::Counter();
        p.result = WaitForSingleObject(event, 0);
        p.error = p.result == WAIT_FAILED ? GetLastError() : ERROR_SUCCESS;
        p.end = wait_mutex::Counter();
        return p;
    }

    inline void WriteProbe(const std::optional<Probe>& p)
    {
        if (!p) { std::cout << "null"; return; }
        std::cout << "{\"begin_qpc\":"; wait_mutex::WriteTick(p->begin);
        std::cout << ",\"end_qpc\":"; wait_mutex::WriteTick(p->end);
        std::cout << ",\"wait_result\":" << p->result << ",\"win32\":" << p->error << '}';
    }

    // Each original is an unnamed manual-reset event created for one owned request.
    // The sampler has SYNCHRONIZE access only. All aliases live past the worker join.
    class Witness
    {
        struct Slot
        {
            HANDLE operationEvent = nullptr, waitInput = nullptr, aliasValue = nullptr;
            wait_mutex::Handle alias;
            DWORD duplicateError = 0, closeError = 0;
            std::array<std::optional<bool>, MaxEvents> comparisons{};
            std::array<std::optional<DWORD>, MaxEvents> comparisonErrors{};
            std::optional<Probe> before, firstClear, lastClear, firstSignal, failed, after;
            bool regressed = false;
        };
        std::array<Slot, MaxEvents> slots{};
        size_t count = 0;
        wait_mutex::Handle stop, worker;
        std::atomic<bool> stopping{false};
        std::atomic<bool> waitStarted{false};
        void (*onClearSweep)();
        DWORD workerId = 0, setupError = 0, sweeps = 0, workerError = 0;

        static DWORD WINAPI Run(void* context)
        {
            auto& w = *static_cast<Witness*>(context);
            bool reportedClear = false;
            while (!w.stopping.load() && w.sweeps < 8192)
            {
                const DWORD status = WaitForSingleObject(w.stop.get(), 5);
                if (status == WAIT_OBJECT_0 || w.stopping.load()) { break; }
                if (status != WAIT_TIMEOUT) { w.workerError = GetLastError(); break; }
                if (w.onClearSweep && !w.waitStarted.load()) { continue; }
                ++w.sweeps;
                bool allClear = w.onClearSweep && !reportedClear;
                for (size_t i = 0; i < w.count; ++i)
                {
                    auto& s = w.slots[i];
                    if (!s.alias) { allClear = false; continue; }
                    const auto p = Read(s.alias.get());
                    if (p.result != WAIT_TIMEOUT || !p.begin || !p.end) { allClear = false; }
                    if (p.result == WAIT_TIMEOUT)
                    {
                        s.regressed |= s.firstSignal.has_value();
                        if (!s.firstClear) { s.firstClear = p; }
                        s.lastClear = p;
                    }
                    else if (p.result == WAIT_OBJECT_0) { if (!s.firstSignal) { s.firstSignal = p; } }
                    else if (!s.failed) { s.failed = p; }
                }
                if (allClear) { w.onClearSweep(); reportedClear = true; }
            }
            return 0;
        }

        void Join()
        {
            if (!worker) { return; }
            stopping.store(true);
            SetEvent(stop.get());
            WaitForSingleObject(worker.get(), INFINITE);
            worker.reset();
        }

    public:
        std::optional<ULONGLONG> begin, end;

        Witness(const HANDLE* waitInputs, const HANDLE* operations, size_t length, void (*onClear)() = nullptr)
            : count(length), onClearSweep(onClear)
        {
            if (!count || count > slots.size()) { count = 0; setupError = ERROR_INVALID_PARAMETER; return; }
            for (size_t i = 0; i < count; ++i)
            {
                auto& s = slots[i];
                s.operationEvent = operations[i];
                s.waitInput = waitInputs[i];
                HANDLE copy = nullptr;
                if (!DuplicateHandle(GetCurrentProcess(), s.operationEvent, GetCurrentProcess(), &copy, SYNCHRONIZE, FALSE, 0))
                { s.duplicateError = GetLastError(); continue; }
                s.alias.reset(copy);
                s.aliasValue = copy;
                for (size_t j = 0; j < count; ++j)
                {
                    s.comparisons[j] = wait_mutex::CompareHandles(copy, waitInputs[j], s.comparisonErrors[j]);
                }
                s.before = Read(copy);
            }
            stop.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
            if (stop) { worker.reset(CreateThread(nullptr, 0, Run, this, 0, &workerId)); }
            if (!worker) { setupError = GetLastError(); workerId = 0; }
        }
        ~Witness() { Join(); }

        void Begin()
        {
            begin = wait_mutex::Counter();
            if (onClearSweep) { waitStarted.store(true); }
        }

        void Finish()
        {
            Join();
            for (size_t i = 0; i < count; ++i)
            {
                auto& s = slots[i];
                if (!s.alias) { continue; }
                s.after = Read(s.alias.get());
                if (CloseHandle(s.alias.get())) { (void)s.alias.release(); }
                else { s.closeError = GetLastError(); }
            }
        }

        void Write() const
        {
            std::cout << ",\"event_witness\":{\"wait_begin_qpc\":"; wait_mutex::WriteTick(begin);
            std::cout << ",\"wait_return_qpc\":"; wait_mutex::WriteTick(end);
            std::cout << ",\"observer_tid\":" << workerId << ",\"setup_win32\":" << setupError
                      << ",\"worker_win32\":" << workerError << ",\"sweeps\":" << sweeps << ",\"slots\":[";
            for (size_t i = 0; i < count; ++i)
            {
                if (i) { std::cout << ','; }
                const auto& s = slots[i];
                std::cout << "{\"operation_event\":"; Pointer(s.operationEvent);
                std::cout << ",\"wait_input\":"; Pointer(s.waitInput);
                std::cout << ",\"witness_handle\":"; Pointer(s.aliasValue);
                std::cout << ",\"duplicate_win32\":" << s.duplicateError << ",\"close_win32\":" << s.closeError << ",\"same_as_wait_inputs\":[";
                for (size_t j = 0; j < count; ++j)
                {
                    if (j) { std::cout << ','; }
                    const auto result = s.comparisons[j];
                    std::cout << (!result ? "null" : *result ? "true" : "false");
                }
                std::cout << "],\"comparison_win32\":[";
                for (size_t j = 0; j < count; ++j)
                {
                    if (j) { std::cout << ','; }
                    if (s.comparisonErrors[j]) { std::cout << *s.comparisonErrors[j]; }
                    else { std::cout << "null"; }
                }
                std::cout << "],\"before\":"; WriteProbe(s.before);
                std::cout << ",\"first_clear\":"; WriteProbe(s.firstClear);
                std::cout << ",\"last_clear\":"; WriteProbe(s.lastClear);
                std::cout << ",\"first_signal\":"; WriteProbe(s.firstSignal);
                std::cout << ",\"failed_probe\":"; WriteProbe(s.failed);
                std::cout << ",\"after\":"; WriteProbe(s.after);
                std::cout << ",\"signal_regressed\":" << (s.regressed ? "true" : "false") << '}';
            }
            std::cout << "]}";
        }
    };
}
