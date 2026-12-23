#pragma once

#include "KmonOwnedThreadState.h"
#include "McpJson.h"
#include <array>
#include <atomic>
#include <thread>

// Private mixed-load fixture only. The writer owns both its handle and
// the probe's thread identity until the observer has stopped.
class KmonOwnedFlushObserver
{
    struct Pending
    {
        uint64_t Begin = 0, End = 0;
        DWORD Error = ERROR_SUCCESS;
        BOOL Value = FALSE;

        void Read(HANDLE writer) noexcept
        {
            Begin = ObservationPublicationNowUs();
            if (!GetThreadIOPendingFlag(writer, &Value))
            {
                Error = GetLastError();
                if (!Error) { Error = ERROR_GEN_FAILURE; }
            }
            End = ObservationPublicationNowUs();
        }

        std::wstring Json() const
        {
            return L"{\"begin_us\":" + Number(Begin) + L",\"end_us\":" + Number(End) +
                L",\"io_win32\":" + Number(Error) + L",\"io_pending\":" +
                (Error ? L"null" : Value ? L"true" : L"false") + L"}";
        }
    };

    struct View
    {
        Pending Before, After;
        uint64_t Begin = 0, End = 0;
        KmonOwnedThreadState::Result State{};

        void Read(HANDLE writer, KmonOwnedThreadState& probe) noexcept
        {
            Before.Read(writer);
            Begin = ObservationPublicationNowUs();
            State = probe.Sample();
            End = ObservationPublicationNowUs();
            After.Read(writer);
        }

        std::wstring Json() const
        {
            return L"{\"before_io\":" + Before.Json() + L",\"state_begin_us\":" + Number(Begin) +
                L",\"state_end_us\":" + Number(End) + L",\"state_win32\":" + Number(State.Status) +
                L",\"writer_state\":" + (State.Status ? L"null" : Number(State.State)) +
                L",\"after_io\":" + After.Json() + L"}";
        }
    };

    static std::wstring Number(uint64_t n) { return mcpjson::Quote(std::to_wstring(n)); }

    std::array<View, 2048> Views{};
    size_t Count = 0;
    uint64_t Start = 0, Enter = 0, Leave = 0, Joined = 0;

public:
    // One use per trial. A setup failure must not strand a producer on
    // the bounded page queue. Drain normally and fail the test after join.
    template<class Action> void Run(Action action)
    {
        Start = ObservationPublicationNowUs();
        HANDLE writer = nullptr;
        if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
            &writer, THREAD_QUERY_INFORMATION, FALSE, 0))
        {
            action();
            return;
        }
        KmonOwnedThreadState probe;
        std::atomic<bool> stop{false};
        std::thread observer;
        try
        {
            observer = std::thread([&]() noexcept
            {
                while (!stop.load() && Count < Views.size())
                {
                    Views[Count++].Read(writer, probe);
                    Sleep(5);
                }
            });
        }
        catch (...)
        {
            CloseHandle(writer);
            action();
            return;
        }
        const auto finish = [&]
        {
            Leave = ObservationPublicationNowUs();
            stop.store(true);
            observer.join();
            if (CloseHandle(writer)) { Joined = ObservationPublicationNowUs(); }
        };
        Enter = ObservationPublicationNowUs();
        try { action(); }
        catch (...) { finish(); throw; }
        finish();
    }

    bool Complete() const noexcept { return Joined != 0; }

    std::wstring Json() const
    {
        auto result = L"{\"schema\":\"kn.writer_flush_samples.v1\",\"start_us\":" + Number(Start) +
            L",\"writer_enter_us\":" + Number(Enter) + L",\"writer_leave_us\":" + Number(Leave) +
            L",\"observer_joined_us\":" + Number(Joined) + L",\"sample_count\":" + Number(Count) +
            L",\"capped\":" + (Count == Views.size() ? L"true" : L"false") + L",\"views\":[";
        for (size_t i = 0; i < Count; ++i)
        {
            if (i) { result += L","; }
            result += Views[i].Json();
        }
        return result + L"]}";
    }
};
