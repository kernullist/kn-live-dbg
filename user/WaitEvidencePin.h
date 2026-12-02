#pragma once

#include <Windows.h>
#include <cstdint>
#include <iostream>
#include <memory>
#include <optional>
#include <string>

namespace wait_source
{
    struct Close { void operator()(void* h) const { CloseHandle(h); } };
    using Handle = std::unique_ptr<void, Close>;

    struct Signal { DWORD result, error; ULONGLONG tick; };
    struct Pin
    {
        Handle handle;
        DWORD requested = 0, id = 0, pid = 0, error = 0;
        ULONGLONG created = 0;
        const char* failure = nullptr;
        std::optional<Signal> initial, before, after;
    };

    inline std::optional<Signal> Sample(const Pin& pin)
    {
        if (pin.failure || !pin.handle) { return {}; }
        const DWORD result = WaitForSingleObject(pin.handle.get(), 0);
        const DWORD error = result == WAIT_FAILED ? GetLastError() : ERROR_SUCCESS;
        return Signal{result, error, GetTickCount64()};
    }

    inline Pin OpenPin(DWORD id, bool thread)
    {
        Pin p;
        p.requested = id;
        p.handle.reset(thread ? OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, id) :
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, id));
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!p.handle) { p.failure = "open"; }
        else if (!(p.id = thread ? GetThreadId(p.handle.get()) : GetProcessId(p.handle.get()))) { p.failure = "id"; }
        else if (!(p.pid = thread ? GetProcessIdOfThread(p.handle.get()) : p.id)) { p.failure = "owner"; }
        else if (!(thread ? GetThreadTimes(p.handle.get(), &created, &exited, &kernel, &user) :
                            GetProcessTimes(p.handle.get(), &created, &exited, &kernel, &user))) { p.failure = "times"; }
        if (p.failure) { p.error = GetLastError(); }
        else { p.created = (static_cast<ULONGLONG>(created.dwHighDateTime) << 32) | created.dwLowDateTime; }
        p.initial = Sample(p);
        return p;
    }

    inline bool Bound(const Pin& p, DWORD pid, uint64_t created, const std::optional<Signal>& signal)
    {
        return !p.failure && p.id == p.requested && p.pid == pid && p.created == created &&
            signal && signal->result == WAIT_TIMEOUT;
    }

    inline void WriteSignal(const std::optional<Signal>& s)
    {
        if (!s) { std::cout << "null"; return; }
        std::cout << "{\"tick\":" << s->tick << ",\"result\":" << s->result << ",\"error\":"
                  << (s->result == WAIT_FAILED ? std::to_string(s->error) : "null") << '}';
    }

    inline void WritePin(const Pin& p)
    {
        std::cout << "{\"requested\":" << p.requested << ",\"id\":" << p.id << ",\"pid\":" << p.pid
                  << ",\"created\":\"" << p.created << "\",\"failure\":";
        if (p.failure) { std::cout << '"' << p.failure << '"'; }
        else { std::cout << "null"; }
        std::cout << ",\"error\":" << (p.failure ? std::to_string(p.error) : "null") << ",\"initial\":";
        WriteSignal(p.initial);
        std::cout << ",\"before\":";
        WriteSignal(p.before);
        std::cout << ",\"after\":";
        WriteSignal(p.after);
        std::cout << '}';
    }
}
