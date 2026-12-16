#pragma once

#include "KmonCaptureScheduling.h"
#include <chrono>
#include <condition_variable>

// One consumer (the analysis worker), two preparation queues. A notice is
// only a hint. It cannot authorize a read or bypass the stage rotation.
class KmonAnalysisIdle
{
public:
    static constexpr unsigned Metadata = 1, Content = 2;
    enum class Action { Stop, Finish, Offer, WaitForDue, WaitForNotice, WaitForEnd };

    static Action Decide(uint64_t now, uint64_t end, uint64_t due, bool enabled, bool pending, bool stop)
    {
        if (stop) { return Action::Stop; }
        if (now >= end) { return Action::Finish; }
        if (!enabled || due >= end) { return Action::WaitForEnd; }
        if (!pending) { return Action::WaitForNotice; }
        return now >= due ? Action::Offer : Action::WaitForDue;
    }

    // Called with the publishing queue locked. Nothing below calls back
    // into either queue or the scheduler with Mutex held.
    void Notify(bool content)
    {
        std::lock_guard<std::mutex> lock(Mutex);
        if (Closed) { return; }
        const unsigned bit = content ? Content : Metadata;
        ++(content ? Counters.ContentSignals : Counters.MetadataSignals);
        if (Mask & bit) { ++Counters.Coalesced; return; }
        if (!Mask) { First = GetTickCount64(); }
        Mask |= bit;
        Changed.notify_one();
    }

    void RequestStop()
    {
        std::lock_guard<std::mutex> lock(Mutex);
        Closed = true;
        Changed.notify_all();
    }

    // Session owner has joined both publishers and the consumer.
    void Reset()
    {
        std::lock_guard<std::mutex> lock(Mutex);
        First = Mask = 0;
        Closed = false;
        Counters = {};
    }

    struct Snapshot
    {
        uint64_t Windows = 0, Suppressed = 0, Completed = 0, Interrupted = 0;
        uint64_t MetadataSignals = 0, ContentSignals = 0, Coalesced = 0;
        uint64_t Claims = 0, Stale = 0, Late = 0, Cancelled = 0;
        uint64_t Turns = 0, Faults = 0, Overruns = 0;
        bool Waiting = false;
        KmonLatencyHistogram Wait, SignalToClaim, Service;
    };

    Snapshot Read() const
    {
        std::lock_guard<std::mutex> lock(Mutex);
        return Counters;
    }

    template<class Ready, class Execute>
    void Window(uint32_t delay, uint64_t due, bool healthy, Ready ready, Execute execute)
    {
        const auto start = GetTickCount64();
        const auto end = start + delay;
        auto waitingSince = start;
        uint64_t waiting = 0;
        std::unique_lock<std::mutex> lock(Mutex);
        auto& s = Counters;
        ++s.Windows;
        if (!healthy) { ++s.Suppressed; }
        bool enabled = healthy;
        for (;;)
        {
            const auto now = GetTickCount64();
            const auto action = Decide(now, end, due, enabled, Mask != 0, Closed);
            if (action == Action::Stop || action == Action::Finish)
            {
                ++(action == Action::Stop ? s.Interrupted : s.Completed);
                s.Wait.Add(waiting + (now - waitingSince));
                return;
            }
            if (action == Action::Offer)
            {
                const auto hint = Mask;
                Mask = 0;
                ++s.Claims;
                s.SignalToClaim.Add(now - First);
                waiting += now - waitingSince;
                lock.unlock();
                const bool current = ready(hint);
                lock.lock();
                const auto begin = GetTickCount64();
                if (Closed) { ++s.Cancelled; }
                else if (!current) { ++s.Stale; }
                else if (begin >= end) { ++s.Late; }
                else
                {
                    ++s.Turns;
                    enabled = false; // Any arrivals during service stay latched.
                    lock.unlock();
                    const bool returned = execute(end);
                    const auto finish = GetTickCount64();
                    lock.lock();
                    s.Service.Add(finish - begin);
                    if (!returned) { ++s.Faults; }
                    if (finish > end) { ++s.Overruns; }
                }
                waitingSince = GetTickCount64();
                continue;
            }
            // All waits share the original end. Recheck after an early
            // wake or a spurious notification. Failed ordinary turns and
            // completed extra turns can only be interrupted by stop.
            s.Waiting = true;
            const auto until = action == Action::WaitForDue ? due : end;
            Changed.wait_for(lock, std::chrono::milliseconds(until - now), [&]
            { return Closed || (action == Action::WaitForNotice && Mask); });
            s.Waiting = false;
        }
    }

    std::wstring Json() const
    {
        const auto s = Read();
        const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
        const auto h = [&](const KmonLatencyHistogram& x)
        {
            return L"{\"samples\":" + n(x.Samples) + L",\"max_ms\":" + n(x.MaximumMs) +
                L",\"p95_upper_ms\":" + n(x.UpperPercentile(95)) + L"}";
        };
        return L"{\"schema\":\"kn.analysis_idle.v1\",\"clock_domain\":\"GetTickCount64_ms\","
            L"\"maximum_extra_turns_per_window\":\"1\",\"hard_deadline_enforced\":false,\"windows\":" + n(s.Windows) +
            L",\"suppressed\":" + n(s.Suppressed) + L",\"completed\":" + n(s.Completed) +
            L",\"interrupted\":" + n(s.Interrupted) + L",\"metadata_signals\":" + n(s.MetadataSignals) +
            L",\"content_signals\":" + n(s.ContentSignals) + L",\"coalesced\":" + n(s.Coalesced) +
            L",\"claims\":" + n(s.Claims) + L",\"stale\":" + n(s.Stale) + L",\"late\":" + n(s.Late) +
            L",\"cancelled\":" + n(s.Cancelled) + L",\"turns\":" + n(s.Turns) + L",\"faults\":" + n(s.Faults) +
            L",\"overruns\":" + n(s.Overruns) + L",\"waiting\":" + (s.Waiting ? L"true" : L"false") +
            L",\"wait\":" + h(s.Wait) + L",\"signal_to_claim\":" + h(s.SignalToClaim) +
            L",\"service\":" + h(s.Service) + L"}";
    }

private:
    mutable std::mutex Mutex;
    std::condition_variable Changed;
    bool Closed = false;
    unsigned Mask = 0;
    uint64_t First = 0;
    Snapshot Counters;
};
