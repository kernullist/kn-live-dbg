// Windows x64. Exercise the same admission and wait paths as the single
// publication writer, without opening a driver or creating any captures.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "../user/KmonPublicationScheduling.h"
#include <cstdio>
#include <thread>

namespace
{
    using Family = KmonPublicationFamily;
    using Clock = std::chrono::steady_clock;
    using Timings = KmonPublicationTimings;
    using namespace std::chrono_literals;

    bool Registered(Timings& t)
    {
        const auto until = Clock::now() + 5s;
        do
        {
            if (t.WriterWaits().Waiting) { return true; }
            std::this_thread::yield();
        } while (Clock::now() < until);
        return false;
    }

    bool BeforeRegistration()
    {
        Timings t;
        std::atomic<bool> stopping{false};
        auto token = t.WriterToken();
        for (size_t i = 0; i != KmonPublicationFamilies; ++i)
        {
            // A rejected admission must not consume an idle turn.
            { KmonPublicationAdmission reject{t, static_cast<Family>(i)}; }
            if (token != t.WriterToken()) { return false; }
            { KmonPublicationAdmission admit{t, static_cast<Family>(i), true}; }
            t.WaitForWriterChange(token, 0ms);
            token = t.WriterToken();
        }
        // A burst between the scan and the wait results in one retry.
        t.Admission(Family::Image, true);
        t.Admission(Family::Page, true);
        t.WaitForWriterChange(token, 0ms);
        token = t.WriterToken();
        t.WaitForWriterChange(token, 0ms);
        t.StopWriter(stopping);
        t.WaitForWriterChange(token, 0ms);
        const auto s = t.WriterWaits();
        return stopping.load() && !s.Waiting && s.Notified == 0 &&
            s.TimedOut == 1 && s.BeforeWait == KmonPublicationFamilies + 2;
    }

    bool RegisteredChange(size_t event)
    {
        Timings target, other;
        std::atomic<bool> stopping{false};
        const auto token = target.WriterToken();
        // A predicate can observe the changed token at the timeout even
        // without a notify. Require return well before the fallback, after
        // independently observing registration under the writer's lock.
        const auto started = Clock::now();
        Clock::time_point returned;
        std::thread writer([&]
        {
            target.WaitForWriterChange(token, 10s);
            returned = Clock::now();
        });
        const bool registered = Registered(target);
        other.Admission(Family::Page, true);
        target.Admission(Family::Page, false);
        const bool isolated = target.WriterToken() == token && target.WriterWaits().Waiting;
        if (event < KmonPublicationFamilies) { target.Admission(static_cast<Family>(event), true); }
        else if (event == KmonPublicationFamilies) { target.StopWriter(stopping); }
        else { target.Reset(); }
        writer.join();
        const auto s = target.WriterWaits();
        return registered && isolated && returned - started < 8s &&
            !s.Waiting && !s.BeforeWait && !s.TimedOut &&
            stopping.load() == (event == KmonPublicationFamilies) && target.WriterToken() != token &&
            s.Notified == (event > KmonPublicationFamilies ? 0u : 1u);
    }

    bool ProducerRace()
    {
        Timings t;
        const auto token = t.WriterToken();
        std::thread writer([&] { t.WaitForWriterChange(token, 10s); });
        const bool registered = Registered(t);
        std::atomic<bool> start{false};
        std::array<std::thread, KmonPublicationFamilies> threads;
        for (size_t i = 0; i != threads.size(); ++i)
        {
            threads[i] = std::thread([&, i]
            {
                while (!start.load()) { std::this_thread::yield(); }
                for (size_t n = 0; n != 128; ++n)
                { t.Admission(static_cast<Family>(i), n % 2 == 0); }
            });
        }
        start.store(true);
        for (auto& producer : threads) { producer.join(); }
        writer.join();
        const auto s = t.WriterWaits();
        if (!registered || s.Waiting || s.BeforeWait || s.TimedOut || s.Notified != 1 ||
            t.WriterToken() - token != 64 * threads.size()) { return false; }
        t.WaitForWriterChange(t.WriterToken(), 0ms);
        return t.WriterWaits().TimedOut == 1;
    }
}

int main()
{
    for (int i = 0; i < 32; ++i)
    {
        if (!BeforeRegistration()) { return 1; }
        for (size_t action = 0; action != KmonPublicationFamilies + 2; ++action)
        {
            if (!RegisteredChange(action)) { return 2; }
        }
        if (!ProducerRace()) { return 3; }
    }
    std::puts("32 rounds passed: empty scan, timeout, four families, stop, reset, isolation and concurrent admissions");
    return 0;
}
