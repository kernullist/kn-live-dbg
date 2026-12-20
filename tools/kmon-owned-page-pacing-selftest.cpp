// Standalone x64 checks for the owned producer and consumer. No driver.
#include "../user/KmonOwnedPagePacing.h"
#include <atomic>
#include <chrono>
#include <cstdio>
#include <memory>
#include <thread>

namespace
{
    using Gate = KmonOwnedPagePacing;

    bool Fill(Gate& gate)
    {
        for (size_t i = 0; i < Gate::Initial; ++i)
        {
            if (!gate.Admit(i)) { return false; }
        }
        return true;
    }

    bool Overlap(bool cancel)
    {
        const auto gate = std::make_unique<Gate>(true);
        if (!Fill(*gate) || !gate->Publish(192)) { return false; }
        std::atomic<bool> done{false};
        bool admitted = false;
        std::thread reader([&] { admitted = gate->Admit(192); done.store(true); });
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        const auto observed = [&]
        {
            while (!done.load() && std::chrono::steady_clock::now() < until)
            {
                if (gate->BlockedForTest()) { return true; }
                std::this_thread::yield();
            }
            return false;
        };
        bool ok = observed() && gate->Publish(193) && observed() && !done.load();
        if (cancel) { gate->Close(); }
        else { ok = ok && gate->Publish(194); }
        while (!done.load() && std::chrono::steady_clock::now() < until) { std::this_thread::yield(); }
        ok = ok && done.load();
        gate->Close();
        reader.join();
        const auto& row = gate->Admissions[0];
        return ok && !gate->BlockedForTest() && admitted == !cancel && !gate->Admit(gate->Admitted) &&
            !gate->Publish(195) && row.Before == 192 && (cancel || (row.After == 194 && row.Start <= row.Finish));
    }

    bool Limits()
    {
        const auto gate = std::make_unique<Gate>(Gate::Feedback::Observe);
        for (size_t i = 0; i < 32; ++i) { gate->PageClosed(true, 1, 1); }
        if (gate->Updates[31].Limit != 112) { return false; }
        gate->PageClosed(true, 1, 2'000'001);
        if (gate->Updates[32].Limit != 16) { return false; }
        for (uint64_t i = 0; i < 32; ++i)
        {
            const auto at = 2'000'001 + i * 12'500;
            gate->PageClosed(true, at, at + 12'500);
        }
        if (gate->Updates[63].Limit != 16 || gate->Updates[64].Limit != 80) { return false; }
        gate->PageClosed(true, 2'400'001, 2'412'502);
        if (gate->Updates[65].Limit != 79) { return false; }
        // A fixed reader records the tight limit but only waits on the drain.
        if (!Fill(*gate) || !gate->Publish(194) || !gate->Admit(192) || gate->Admissions[0].FilesAfter != 66)
        { return false; }
        gate->PageClosed(true, 2'412'501, 2'412'510);
        return gate->Invalid && gate->Files == 66 && !gate->Admit(193);
    }

    bool WriterScope()
    {
        const auto outer = std::make_unique<Gate>(Gate::Feedback::Observe);
        const auto inner = std::make_unique<Gate>(Gate::Feedback::Apply);
        if (Gate::ForWriter()) { return false; }
        bool ok = false;
        outer->RunWriter([&]
        {
            bool isolated = false;
            std::thread other([&] { isolated = !Gate::ForWriter(); });
            other.join();
            try
            {
                inner->RunWriter([&]
                {
                    if (Gate::ForWriter() == inner.get()) { throw 1; }
                });
            }
            catch (int) { ok = isolated && Gate::ForWriter() == outer.get(); }
        });
        return ok && !Gate::ForWriter();
    }

    enum class Finish { Release, Cancel, Fail, Tighten };

    bool WriterOverlap(Finish how)
    {
        const auto gate = std::make_unique<Gate>(Gate::Feedback::Apply);
        const bool tighten = how == Finish::Tighten;
        if (!Fill(*gate) || !gate->Publish(tighten ? 192 : 194)) { return false; }
        uint64_t cursor = 1;
        const auto post = [&](uint64_t us)
        {
            gate->PageClosed(true, cursor, cursor + us);
            cursor += us;
        };
        for (size_t i = 0; i < 96; ++i) { post(tighten ? 1 : 31'250); }
        std::atomic<bool> done{false};
        bool admitted = false;
        std::thread reader([&] { admitted = gate->Admit(192); done.store(true); });
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (!done.load() && !gate->BlockedForTest() && std::chrono::steady_clock::now() < until)
        { std::this_thread::yield(); }
        bool ok = gate->BlockedForTest();
        if (tighten)
        {
            // A new close tightens the limit while the reader lacks drain
            // credit. Obtaining that credit alone must no longer suffice.
            post(2'000'000);
            ok = ok && gate->Publish(194);
        }
        const size_t target = tighten ? 177 : 161;
        const uint64_t duration = tighten ? 62'500 : 31'250;
        while (gate->Files + 1 < target) { post(duration); }
        ok = ok && !done.load() && gate->BlockedForTest();
        if (how == Finish::Cancel) { gate->Close(); }
        else if (how == Finish::Fail) { gate->PageClosed(false, 0, 0); }
        else { post(duration); }
        while (!done.load() && std::chrono::steady_clock::now() < until) { std::this_thread::yield(); }
        ok = ok && done.load();
        gate->Close();
        reader.join();
        const auto& item = gate->Admissions[0];
        return ok && !gate->BlockedForTest() && gate->Invalid == (how == Finish::Fail) &&
            admitted == (how == Finish::Release || tighten) && item.FilesBefore == 96 &&
            (!admitted || (item.FilesAfter == target && item.After == 194));
    }

    bool DepthBoundary(Finish how)
    {
        // The first 16 pages can fill the queue without a writer. The next
        // permit can precede a drain, but still obeys the latest flush cap.
        const auto gate = std::make_unique<Gate>(Gate::Depth::Minimum);
        if (gate->InitialPages() != 16 || gate->PermitCount() != 1008) { return false; }
        for (size_t i = 0; i < 16; ++i) { if (!gate->Admit(i)) { return false; } }
        for (uint64_t i = 0; i < 8; ++i) { gate->PageClosed(true, i * 100'000, (i + 1) * 100'000); }
        if (gate->Updates[7].Limit != 16) { return false; }
        for (size_t i = 16; i < 24; ++i) { if (!gate->Admit(i)) { return false; } }
        if (gate->Admissions[0].After || gate->Admissions[7].FilesAfter != 8) { return false; }
        std::atomic<bool> done{false};
        bool ok = true, granted = false;
        const auto checkPermit = [&](size_t i, auto release, bool succeed)
        {
            done.store(false);
            std::thread reader([&] { granted = gate->Admit(i); done.store(true); });
            const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            while (!done.load() && !gate->BlockedForTest() && std::chrono::steady_clock::now() < until)
            { std::this_thread::yield(); }
            ok = ok && gate->BlockedForTest();
            release();
            while (!done.load() && std::chrono::steady_clock::now() < until) { std::this_thread::yield(); }
            if (!done.load()) { ok = false; gate->Close(); }
            reader.join();
            return ok && granted == succeed && !gate->BlockedForTest();
        };
        if (!checkPermit(24, [&]
        {
            if (how == Finish::Cancel) { gate->Close(); }
            else { gate->PageClosed(how != Finish::Fail, 800'000, 900'000); }
        }, how == Finish::Release)) { return false; }
        if (how != Finish::Release)
        {
            return gate->Admitted == 24 && !gate->Admit(24) && gate->Invalid == (how == Finish::Fail);
        }
        if (gate->Admissions[8].FilesAfter != 9) { return false; }
        for (size_t i = 25; i < 96; ++i)
        {
            gate->PageClosed(true, 900'000, 900'000);
            if (!gate->Admit(i)) { return false; }
        }
        gate->PageClosed(true, 900'000, 900'000);
        if (gate->Admissions[79].After || !gate->Publish(1) ||
            !checkPermit(96, [&] { ok = ok && gate->Publish(2); }, true)) { return false; }
        if (gate->Admissions[80].Before != 1 || gate->Admissions[80].After != 2) { return false; }
        for (size_t i = 97; i < Gate::Pages; ++i)
        {
            gate->PageClosed(true, 900'000, 900'000);
            if (!gate->Publish(2 * (i + 1 - Gate::Lead)) || !gate->Admit(i)) { return false; }
        }
        return gate->Admitted == 1024 && gate->Admissions.back().After == 1856 && !gate->Admit(1024);
    }

    bool RecentWindow()
    {
        using Rule = Gate::FlushRule;
        for (const auto rule : {Rule::MeasureRecent, Rule::ApplyRecent})
        {
            const auto gate = std::make_unique<Gate>(rule);
            uint64_t t = 0;
            const auto post = [&](uint64_t duration)
            {
                gate->PageClosed(true, t, t + duration);
                t += duration;
            };
            // The eighth sample completes the short window. The oldest
            // sample falls out at nine, before the long window is full.
            post(100'000);
            for (size_t i = 1; i < 9; ++i) { post(0); }
            if (gate->Updates[6].RecentLimit != 112 || gate->Updates[7].RecentLimit != 80 ||
                gate->Updates[7].Limit != (rule == Rule::ApplyRecent ? 80u : 112u) ||
                gate->Updates[8].RecentLimit != 112) { return false; }
            while (gate->Files < 756) { post(0); }
            post(56'625);
            for (size_t i = 0; i < 23; ++i) { post(0); }
            for (const auto us : {43'493u, 348u, 49'966u, 388u, 27'749u, 580u, 55'412u, 482u}) { post(us); }
            const auto& update = gate->Updates[787];
            if (update.RecentLimit != 44 || update.Limit != (rule == Rule::ApplyRecent ? 44u : 112u))
            { return false; }
            post(2'000'000);
            for (size_t i = 0; i < 8; ++i) { post(0); }
            // The short window has recovered. The long one still binds.
            if (gate->Updates[788].RecentLimit != 16 || gate->Updates[796].RecentLimit != 112 ||
                gate->Updates[796].Limit != 16 || gate->Invalid) { return false; }
        }
        return true;
    }

    bool RecentOverlap(Finish how)
    {
        const bool control = how == Finish::Release;
        const auto gate = std::make_unique<Gate>(control ? Gate::FlushRule::MeasureRecent : Gate::FlushRule::ApplyRecent);
        for (size_t i = 0; i < 128; ++i) { if (!gate->Admit(i)) { return false; } }
        for (size_t i = 0; i < 17; ++i) { gate->PageClosed(true, 0, 0); }
        if (!gate->Publish(65)) { return false; }
        std::atomic<bool> done{false};
        bool admitted = false;
        std::thread reader([&] { admitted = gate->Admit(128); done.store(true); });
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (!done.load() && !gate->BlockedForTest() && std::chrono::steady_clock::now() < until)
        { std::this_thread::yield(); }
        bool ok = gate->BlockedForTest();
        gate->PageClosed(true, 0, 100'000);
        ok = ok && gate->Publish(66);
        if (!control)
        {
            for (size_t i = 0; i < 7; ++i) { gate->PageClosed(true, 100'000, 100'000); }
            ok = ok && !done.load() && gate->BlockedForTest();
            if (how == Finish::Cancel) { gate->Close(); }
            else if (how == Finish::Fail) { gate->PageClosed(false, 0, 0); }
            else { gate->PageClosed(true, 100'000, 100'000); }
        }
        while (!done.load() && std::chrono::steady_clock::now() < until) { std::this_thread::yield(); }
        ok = ok && done.load();
        gate->Close();
        reader.join();
        const auto& first = gate->Admissions[0];
        return ok && gate->Invalid == (how == Finish::Fail) && !gate->BlockedForTest() &&
            admitted == (control || how == Finish::Tighten) && gate->Admitted == (admitted ? 129u : 128u) &&
            first.Before == 65 && first.FilesBefore == 17 && !gate->Admit(gate->Admitted) &&
            (!admitted || (first.After == 66 && first.FilesAfter == (control ? 18u : 26u)));
    }

    bool FirstPermit(bool reduced, bool cancel)
    {
        const auto gate = std::make_unique<Gate>(reduced ? Gate::Fill::Reduced : Gate::Fill::Standard);
        const size_t initial = reduced ? 128 : 192;
        const size_t need = reduced ? 66 : 194;
        const size_t closes = reduced ? 17 : 81;
        if (gate->InitialPages() != initial || gate->PermitCount() != 1024 - initial) { return false; }
        for (size_t i = 0; i < initial; ++i)
        {
            if (!gate->Admit(i)) { return false; }
        }
        for (size_t i = 1; i < closes; ++i) { gate->PageClosed(true, i, i + 1); }
        if (!gate->Publish(need - 1)) { return false; }
        std::atomic<bool> done{false};
        bool granted = false;
        std::thread reader([&] { granted = gate->Admit(initial); done.store(true); });
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (!done.load() && !gate->BlockedForTest() && std::chrono::steady_clock::now() < until)
        { std::this_thread::yield(); }
        bool ok = gate->BlockedForTest() && gate->Publish(need) && gate->BlockedForTest() && !done.load();
        if (cancel) { gate->Close(); }
        else { gate->PageClosed(true, closes, closes + 1); }
        while (!done.load() && std::chrono::steady_clock::now() < until) { std::this_thread::yield(); }
        if (!done.load()) { ok = false; gate->Close(); }
        reader.join();
        const auto& first = gate->Admissions[0];
        if (!ok || granted == cancel || first.Before != need - 1 || first.FilesBefore != closes - 1) { return false; }
        if (cancel) { return gate->Admitted == initial && !gate->Admit(initial); }
        if (first.After != need || first.FilesAfter != closes) { return false; }
        for (size_t n = initial + 2; n <= 1024; ++n)
        {
            gate->PageClosed(true, n, n + 1);
            if (!gate->Publish(2 * (n - 96)) || !gate->Admit(n - 1)) { return false; }
        }
        const auto& last = gate->Admissions[gate->PermitCount() - 1];
        return last.After == 1856 && last.FilesAfter == 912 && gate->Admitted == 1024 && !gate->Admit(1024);
    }

    enum class Restore { Release, Cancel, Fail, Reorder, Tighten, Drain };

    bool RestoreWriter(Restore how)
    {
        const auto gate = std::make_unique<Gate>(Gate::Ordinary::Pages32);
        const uint64_t credit = 2 * (226 - Gate::Lead);
        const bool drain = how == Restore::Drain;
        if (gate->ArmShortRequest(0, 64) || gate->ArmShortRequest(41, 0) ||
            !gate->Publish(drain ? credit - 4 : credit)) { return false; }
        for (size_t i = 0; i < 128; ++i) { if (!gate->Admit(i)) { return false; } }
        for (size_t i = 1; i <= 192; ++i)
        {
            if (i == 129 && (!gate->ArmShortRequest(41, 64) || gate->ArmShortRequest(42, 64))) { return false; }
            // Page 192 closes at the last short offset, but for another id.
            const bool part = i > 128 && i < 192;
            gate->PageClosed(true, 0, 0, part ? 41 : 40, (i > 128 ? i - 129 : i - 1) * 4096);
            if (gate->RestoredAt || (i > 96 && !gate->Admit(i + 31))) { return false; }
        }
        std::atomic<bool> done{false};
        bool first = false, second = false;
        std::thread reader([&]
        {
            first = gate->Admit(224);
            second = first && gate->Admit(225);
            done.store(true);
        });
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (!done.load() && !gate->BlockedForTest() && std::chrono::steady_clock::now() < until)
        { std::this_thread::yield(); }
        bool ok = gate->BlockedForTest() && gate->Publish(drain ? credit - 3 : credit + 1) &&
            gate->BlockedForTest();
        const bool tighten = how == Restore::Tighten;
        const bool invalid = how == Restore::Fail || how == Restore::Reorder;
        if (how == Restore::Cancel || !ok) { gate->Close(); }
        else
        {
            const uint64_t end = tighten ? 500'000 : 0;
            gate->PageClosed(how != Restore::Fail, 0, end, 41, (how == Restore::Reorder ? 62 : 63) * 4096);
            if (drain) { ok = ok && gate->BlockedForTest() && gate->Publish(credit); }
            if (tighten)
            {
                for (size_t i = 0; i < 8; ++i)
                {
                    ok = ok && gate->BlockedForTest() && !done.load();
                    gate->PageClosed(true, end, end, 40, (64 + i) * 4096);
                }
            }
        }
        while (!done.load() && std::chrono::steady_clock::now() < until) { std::this_thread::yield(); }
        if (!done.load()) { ok = false; gate->Close(); }
        reader.join();
        if (!ok || gate->Invalid != invalid || gate->BlockedForTest() || gate->CompletedHolds) { return false; }
        if (invalid || how == Restore::Cancel)
        {
            return !first && !second && !gate->RestoredAt && gate->Files == 192 && !gate->Admit(224);
        }
        const auto& a = gate->Admissions[224 - 128];
        const auto& b = gate->Admissions[225 - 128];
        const size_t expected = tighten ? 201 : 193;
        return first && second && gate->RestoredAt == 193 && gate->Files == expected &&
            gate->Admissions[223 - 128].GrantedCeiling == 32 && a.FilesBefore == 192 &&
            a.FilesAfter == expected && b.FilesAfter == expected && a.GrantedCeiling == 112 &&
            b.GrantedCeiling == 112 && gate->Updates[192].Posted <= a.Finish && a.After >= credit;
    }

    bool OrdinaryWriter(Finish how, Gate::Ordinary mode, size_t ceiling)
    {
        const auto gate = std::make_unique<Gate>(mode);
        const size_t target = 160 + ceiling;
        const size_t credit = 2 * (target - Gate::Lead);
        if (gate->InitialPages() != 128 || gate->ReadCeiling() != ceiling || !gate->Publish(credit)) { return false; }
        for (size_t i = 0; i < 128; ++i) { if (!gate->Admit(i)) { return false; } }
        for (size_t closed = 1; closed < 160; ++closed)
        {
            gate->PageClosed(true, 0, 0);
            if (closed + ceiling > 128 && !gate->Admit(closed + ceiling - 1)) { return false; }
        }
        std::atomic<bool> done{false};
        bool granted = false;
        std::thread reader([&] { granted = gate->Admit(target - 1); done.store(true); });
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (!done.load() && !gate->BlockedForTest() && std::chrono::steady_clock::now() < until)
        { std::this_thread::yield(); }
        bool ok = gate->BlockedForTest() && gate->Publish(credit + 1) && gate->BlockedForTest();
        const bool tighten = how == Finish::Tighten;
        const uint64_t elapsed = tighten ? 500'000 : 0;
        if (how == Finish::Cancel || !ok) { gate->Close(); }
        else
        {
            gate->PageClosed(how != Finish::Fail, 0, elapsed);
            if (tighten)
            {
                // A single slow flush binds the short window for eight
                // closes and the long window for 32. Neither cap overrides it.
                const size_t more = ceiling == 32 ? 8 : 32;
                for (size_t i = 0; i < more; ++i)
                {
                    ok = ok && gate->BlockedForTest() && !done.load();
                    gate->PageClosed(true, elapsed, elapsed);
                }
            }
        }
        while (!done.load() && std::chrono::steady_clock::now() < until) { std::this_thread::yield(); }
        if (!done.load()) { ok = false; gate->Close(); }
        reader.join();
        const bool released = how == Finish::Release || tighten;
        if (!ok || granted != released || gate->Invalid != (how == Finish::Fail) ||
            gate->BlockedForTest() || gate->HoldingForTest() || gate->CompletedHolds) { return false; }
        if (!released) { return gate->Files == 159 && !gate->Admit(target - 1); }
        const auto& permit = gate->Admissions[target - 1 - 128];
        const size_t expected = tighten ? (ceiling == 32 ? 168 : 192) : 160;
        if (permit.FilesBefore != 159 || permit.FilesAfter != expected || gate->Files != expected ||
            gate->Updates[expected - 1].Posted > permit.Finish || !gate->Publish(Gate::Events)) { return false; }
        // Cross every location used by the paused trials without a hold.
        for (size_t i = expected; i < Gate::Pages; ++i)
        {
            if (i >= target && !gate->Admit(i)) { return false; }
            gate->PageClosed(true, elapsed, elapsed);
        }
        return gate->Files == Gate::Pages && gate->Admitted == Gate::Pages && !gate->Invalid &&
            !gate->CompletedHolds && !gate->Holds.front().Page;
    }

    bool HeldWriter(Finish how, Gate::Hold mode, size_t ceiling)
    {
        // The last read at this ceiling needs close 160. The drain
        // credit is already sufficient, even before its extra advance.
        const size_t target = 160 + ceiling;
        const size_t credit = 2 * (target - Gate::Lead);
        const auto gate = std::make_unique<Gate>(mode);
        if (gate->InitialPages() != 128 || gate->ReadCeiling() != ceiling || !gate->Publish(credit)) { return false; }
        for (size_t i = 0; i < 128; ++i) { if (!gate->Admit(i)) { return false; } }
        for (size_t closed = 1; closed <= 159; ++closed)
        {
            gate->PageClosed(true, 0, 0);
            if (closed + ceiling > 128 && !gate->Admit(closed + ceiling - 1)) { return false; }
        }
        std::atomic<bool> done{false};
        bool granted = false;
        std::thread reader([&] { granted = gate->Admit(target - 1); done = true; });
        const auto observe = [&](auto predicate)
        {
            const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
            while (!done.load() && std::chrono::steady_clock::now() < end)
            {
                if (predicate()) { return true; }
                std::this_thread::yield();
            }
            return false;
        };
        bool ok = observe([&] { return gate->BlockedForTest(); });
        std::thread writer([&] { gate->PageClosed(how != Finish::Fail, 0, 0); });
        if (how != Finish::Fail)
        {
            ok = ok && observe([&] { return gate->HoldingForTest(); }) && gate->Publish(credit + 1) &&
                gate->BlockedForTest() && gate->HoldingForTest() && !done.load();
        }
        if (how == Finish::Cancel || !ok) { gate->Close(); }
        const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (!done.load() && std::chrono::steady_clock::now() < end) { std::this_thread::yield(); }
        ok = ok && done.load();
        gate->Close();
        reader.join();
        writer.join();
        const bool released = how == Finish::Release;
        const auto& pause = gate->Holds.front();
        if (!ok || gate->Invalid != (how == Finish::Fail) || gate->BlockedForTest() || gate->HoldingForTest() ||
            granted != released || gate->Files != (released ? 160u : 159u) ||
            gate->CompletedHolds != (released ? 1u : 0u)) { return false; }
        if (!released) { return !pause.Return && pause.Page == (how == Finish::Cancel ? 160u : 0u); }
        const auto& permit = gate->Admissions[target - 1 - 128];
        return pause.Page == 160 && pause.Return >= pause.Begin + 400000 &&
            pause.Return <= gate->Updates[159].Posted && gate->Updates[159].Posted <= permit.Finish &&
            permit.FilesBefore == 159 && permit.FilesAfter == 160;
    }

    bool Complete(bool paced)
    {
        const auto gate = std::make_unique<Gate>(paced);
        if (gate->Admit(1) || !Fill(*gate) || gate->Admit(191)) { return false; }
        for (size_t i = Gate::Initial; i < Gate::Pages; ++i)
        {
            const auto required = 2 * (i + 1 - Gate::Lead);
            if (paced && (!gate->Publish(required) || !gate->Publish(required) || gate->Publish(required - 1)))
            { return false; }
            if (!gate->Admit(i)) { return false; }
            const auto& item = gate->Admissions[i - Gate::Initial];
            if (item.Before != item.After || item.Before != (paced ? required : 0)) { return false; }
        }
        return !gate->Admit(Gate::Pages) && !gate->Publish(Gate::Events + 1) &&
            gate->ReleaseCount == (paced ? Gate::Pages - Gate::Initial : 0);
    }
}

int main()
{
    for (auto how : {Restore::Release, Restore::Cancel, Restore::Fail, Restore::Reorder, Restore::Tighten, Restore::Drain})
    {
        if (!RestoreWriter(how)) { return 10; }
    }
    for (auto how : {Finish::Release, Finish::Cancel, Finish::Fail, Finish::Tighten})
    {
        if (!OrdinaryWriter(how, Gate::Ordinary::Pages32, 32) ||
            !OrdinaryWriter(how, Gate::Ordinary::Standard, 112)) { return 9; }
    }
    for (auto how : {Finish::Cancel, Finish::Fail, Finish::Release})
    {
        if (!HeldWriter(how, Gate::Hold::Limited, 16) || !HeldWriter(how, Gate::Hold::Pages32, 32) ||
            !HeldWriter(how, Gate::Hold::Pages48, 48) || !HeldWriter(how, Gate::Hold::Standard, 112)) { return 8; }
    }
    if (!RecentWindow()) { return 5; }
    if (!Complete(false) || !Complete(true) || !Limits() || !WriterScope()) { return 1; }
    for (size_t i = 0; i < 32; ++i)
    {
        if (!DepthBoundary(Finish::Release) || !DepthBoundary(Finish::Cancel) ||
            !DepthBoundary(Finish::Fail)) { return 7; }
        if (!FirstPermit(true, false) || !FirstPermit(true, true) ||
            !FirstPermit(false, false) || !FirstPermit(false, true)) { return 4; }
        if (!RecentOverlap(Finish::Release) || !RecentOverlap(Finish::Tighten) ||
            !RecentOverlap(Finish::Cancel) || !RecentOverlap(Finish::Fail)) { return 6; }
        if (!Overlap(false) || !Overlap(true)) { return 2; }
        if (!WriterOverlap(Finish::Release) || !WriterOverlap(Finish::Cancel) ||
            !WriterOverlap(Finish::Fail) || !WriterOverlap(Finish::Tighten)) { return 3; }
    }
    std::puts("restore on short close with failure, cancellation, order, drain and flush checks, ordinary 32/112 release, cancellation, failure and tightening, writer hold release, cancellation and failure at 16/32/48/112, all initial fills including 16, single and dual windows, isolation and 32 rounds of release, cancellation, failure and tightening passed");
    return 0;
}
