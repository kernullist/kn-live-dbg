#include "../user/McpOperation.h"
#include <atomic>
#include <iostream>
#include <stdexcept>
#include <thread>

namespace
{
    unsigned Checks = 0;
    unsigned Failures = 0;

    void Check(bool ok, const char* name)
    {
        ++Checks;
        if (!ok)
        {
            ++Failures;
            std::cerr << "FAIL " << name << "\n";
        }
    }

    std::wstring Id(unsigned number)
    {
        wchar_t value[33] = {};
        swprintf_s(value, L"%032x", number);
        return value;
    }

    void Emit(const McpOperationLedger& ledger, unsigned number)
    {
        McpOperationSnapshot snapshot;
        Check(ledger.Get(Id(number), &snapshot), "emitted-record-exists");
        std::cout << mcpjson::WideToUtf8(McpOperationJson(snapshot)) << "\n";
    }
}

int main()
{
    McpOperationLedger ledger;
    Check(!ledger.Begin(L"x", L"fixture", 1) && !ledger.Begin(Id(1), L"", 1) &&
        !ledger.Begin(Id(1), std::wstring(513, L'x'), 1), "reject-invalid-admission");
    Check(ledger.Begin(Id(1), L"fixture.cancel", 10), "admit-queued");
    Emit(ledger, 1);
    Check(!ledger.Begin(Id(1), L"fixture.duplicate", 11), "duplicate-id-never-readmitted");
    Check(!ledger.Complete(Id(1), false, false, 12), "never-complete-undispatched");
    Check(ledger.CancelQueued(Id(1), 20) && !ledger.Start(Id(1), 21), "cancel-before-dispatch");
    Emit(ledger, 1);

    Check(ledger.Begin(Id(2), L"fixture.late", 30) && ledger.Start(Id(2), 31), "start-operation");
    Emit(ledger, 2);
    Check(!ledger.CancelQueued(Id(2), 32) && !ledger.Start(Id(2), 32), "running-cannot-be-cancelled-or-started-again");
    ledger.WaitEnded(Id(2));
    Emit(ledger, 2);
    Check(ledger.Complete(Id(2), false, false, 40), "late-success");
    ledger.WaitEnded(Id(2));
    Check(!ledger.Complete(Id(2), true, true, 41), "duplicate-completion-ignored");
    Emit(ledger, 2);

    Check(ledger.Begin(Id(3), L"fixture.failed", 50) && ledger.Start(Id(3), 51) &&
        ledger.Complete(Id(3), true, false, 60), "reported-engine-failure");
    Emit(ledger, 3);
    Check(ledger.Begin(Id(4), L"fixture.exception", 70) && ledger.Start(Id(4), 71) &&
        ledger.Complete(Id(4), true, true, 80), "exception-remains-unknown-after-engine-finished");
    Emit(ledger, 4);

    McpOperationLedger observed;
    Check(observed.Begin(Id(1001), L"fixture.query", 1, 5), "observe-requested-charge");
    Emit(observed, 1001);
    Check(observed.CancelQueued(Id(1001), 2), "observe-cancelled-charge");
    Emit(observed, 1001);
    Check(observed.Begin(Id(1002), L"fixture.late", 3, 1) && observed.Start(Id(1002), 4), "observe-late-charge");
    observed.WaitEnded(Id(1002));
    Emit(observed, 1002);
    Check(observed.Complete(Id(1002), true, false, 5, { 42, 0, McpBudgetLimit::PayloadBytes, true }) &&
        !observed.Complete(Id(1002), false, false, 6, { 0, 20 }), "observe-retains-first-settlement");
    Emit(observed, 1002);
    Check(observed.Begin(Id(1003), L"fixture.status", 7, 0) && observed.Start(Id(1003), 8) &&
        observed.Complete(Id(1003), false, false, 9, { 0, 17 }), "observe-zero-requested-with-payload");
    Emit(observed, 1003);
    const McpObserveSettlement interrupted{ 1, 0, McpBudgetLimit::None, false, true };
    Check(observed.Begin(Id(1004), L"fixture.stop", 10, 2) && observed.Start(Id(1004), 11),
        "observe-dispatched-stop");
    observed.WaitEnded(Id(1004));
    Check(observed.Complete(Id(1004), true, false, 12, interrupted) &&
        !observed.Complete(Id(1004), false, false, 13, { 2, 42 }), "observe-stop-wins-once");
    Emit(observed, 1004);
    Check(observed.Begin(Id(1005), L"fixture.unknown", 14, 2) && observed.Start(Id(1005), 15) &&
        observed.Complete(Id(1005), true, true, 16, interrupted), "uncertain-return-wins-over-stop");
    Emit(observed, 1005);

    // Keep an old running job while recycling every finished record. A
    // timeout must not make the old job eligible for eviction.
    Check(ledger.Begin(Id(5), L"fixture.active", 90) && ledger.Start(Id(5), 91), "retention-active-admitted");
    ledger.WaitEnded(Id(5));
    bool retentionOk = true;
    for (unsigned index = 6; index < 800; ++index)
    {
        retentionOk = ledger.Begin(Id(index), L"fixture.retention", 100 + index) &&
            ledger.CancelQueued(Id(index), 100 + index) && retentionOk;
    }
    McpOperationSnapshot snapshot;
    Check(retentionOk && ledger.Get(Id(5), &snapshot) && snapshot.State == L"unknown_outcome" &&
        !snapshot.Finished && !ledger.Get(Id(1), &snapshot) && ledger.Get(Id(799), &snapshot),
        "bounded-retention-preserves-active-and-replaces-oldest-finished");
    Check(ledger.Complete(Id(5), true, false, 1000), "old-active-job-can-still-complete");

    ledger.Reset();
    Check(!ledger.Get(Id(799), &snapshot), "restart-forgets-previous-metadata");
    bool fullOk = true;
    for (unsigned index = 0; index < McpOperationLedger::Capacity; ++index)
    {
        fullOk = ledger.Begin(Id(index), L"fixture.capacity", 1) && fullOk;
    }
    Check(fullOk && !ledger.Begin(Id(900), L"fixture.rejected", 2), "all-active-capacity-denies-new-work");
    Check(ledger.CancelQueued(Id(100), 3) && ledger.Begin(Id(900), L"fixture.new", 4) &&
        !ledger.Get(Id(100), &snapshot) && ledger.Get(Id(0), &snapshot), "only-finished-slot-can-be-reused");

    bool failSave = true;
    ledger.Reset([&](const McpOperationSnapshot&)
    {
        if (failSave) { throw std::runtime_error("owned storage failure"); }
        return true;
    });
    Check(!ledger.Begin(Id(77), L"fixture.storage", 1) && !ledger.Get(Id(77), &snapshot), "unsaved-admission-is-removed");
    failSave = false;
    Check(ledger.Begin(Id(77), L"fixture.storage", 2), "failed-admission-did-not-reserve-id");
    failSave = true;
    Check(!ledger.CancelQueued(Id(77), 3) && !ledger.Start(Id(77), 4) && ledger.Get(Id(77), &snapshot) &&
        snapshot.State == L"queued" && !snapshot.Finished && !snapshot.Dispatched, "unsaved-transitions-keep-queued-state");
    failSave = false;
    Check(ledger.Start(Id(77), 5), "saved-dispatch-is-visible");
    failSave = true;
    Check(!ledger.Complete(Id(77), false, false, 6) && ledger.Get(Id(77), &snapshot) && !snapshot.Finished &&
        snapshot.State == L"running", "unsaved-completion-keeps-last-confirmed-phase");

    // Release both transitions together. Either ordering must preserve the
    // engine's final failure; waiter timeout cannot downgrade it afterwards.
    bool racesOk = true;
    for (unsigned iteration = 0; iteration < 128; ++iteration)
    {
        ledger.Reset();
        racesOk = ledger.Begin(Id(1), L"fixture.race", 1) && ledger.Start(Id(1), 2) && racesOk;
        std::atomic<bool> start{false};
        std::thread waiter([&]()
        {
            while (!start.load())
            {
                std::this_thread::yield();
            }
            ledger.WaitEnded(Id(1));
        });
        std::thread engine([&]()
        {
            while (!start.load())
            {
                std::this_thread::yield();
            }
            ledger.Complete(Id(1), true, false, 3);
        });
        start.store(true);
        waiter.join();
        engine.join();
        racesOk = ledger.Get(Id(1), &snapshot) && snapshot.Finished && snapshot.State == L"failed" && racesOk;
    }
    Check(racesOk, "completion-versus-timeout-race-preserves-final-state");
    std::cerr << "mcp operation controls: " << Checks << " checks, " << Failures << " failures\n";
    return Failures == 0 ? 0 : 1;
}
