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
    if (!Complete(false) || !Complete(true)) { return 1; }
    for (size_t i = 0; i < 32; ++i)
    {
        if (!Overlap(false) || !Overlap(true)) { return 2; }
    }
    std::puts("paced and unpaced boundaries, 32 releases and 32 cancellations passed");
    return 0;
}
