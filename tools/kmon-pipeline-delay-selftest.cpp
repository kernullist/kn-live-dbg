// Standalone x64 tests of the live peak accumulators. No driver.
#define NOMINMAX
#include "../user/KmonAnalysisIdle.h"
#include "../user/KmonPublicationScheduling.h"
#include <cstdio>
#include <thread>

namespace
{
    using Idle = KmonAnalysisIdle;
    using Peak = KmonPageDelayPeak;

    KmonPageIo Page(uint64_t queued, uint64_t start)
    {
        KmonPageIo p;
        p.Source = L"fixture";
        p.ReadStart = p.ReadEnd = p.Queued = queued;
        p.Dispatched = p.WriteStart = p.WriteEnd = p.FlushStart = start;
        p.FlushEnd = p.Closed = p.Returned = start + 5;
        p.WriteOk = p.FlushOk = p.CloseOk = true;
        p.Outcome = KmonPageWriteOutcome::Published;
        return p;
    }

    bool Overlap()
    {
        KmonPageFlushHistory history;
        Peak p;
        if (p.Json() != L"null") { return false; }
        auto failed = Page(1, 10);
        failed.FlushOk = false;
        failed.Outcome = KmonPageWriteOutcome::Flush;
        history.Record(failed, false, p);
        auto retained = Page(2, 20);
        retained.ReadStart.reset();
        retained.ReadEnd.reset();
        retained.Source = nullptr;
        history.Record(retained, true, p);
        if (p.Attempt) { return false; }
        history.Record(Page(12, 26), true, p);
        if (p.Attempt != 3 || p.EarlierCount != 2 || p.EarlierUs != 8 || p.Flush != 5) { return false; }
        history.Record(Page(22, 36), true, p);
        if (p.Attempt != 3) { return false; }
        auto bad = Page(39, 50);
        bad.FlushEnd = 49;
        history.Record(bad, false, p);
        if (p.History != Peak::Coverage::Complete) { return false; }
        history.Record(Page(38, 70), true, p);
        return p.Attempt == 6 && p.History == Peak::Coverage::Invalid &&
            p.Json().find(L"\"earlier_flush_us\":null") != std::wstring::npos;
    }

    bool Eviction()
    {
        for (uint64_t queued : {14ull, 15ull})
        {
            KmonPageFlushHistory history;
            Peak p;
            for (uint64_t i = 1; i <= 513; ++i) { history.Record(Page(i * 10, i * 10), true, p); }
            history.Record(Page(queued, 5140), true, p);
            if (p.Attempt != 514) { return false; }
            if (queued == 14)
            {
                if (p.History != Peak::Coverage::Evicted ||
                    p.Json().find(L"\"earlier_flushes\":null") == std::wstring::npos) { return false; }
            }
            else if (p.History != Peak::Coverage::Complete || p.EarlierCount != 512 || p.EarlierUs != 2560)
            { return false; }
        }
        KmonPageFlushHistory bad;
        Peak p;
        bad.Record(Page(0, 0), true, p);
        bad.Record(Page(0, 4), true, p);
        return p.History == Peak::Coverage::Invalid;
    }

    bool Snapshot()
    {
        KmonPublicationTimings stats;
        KmonPublicationResult result{};
        result.Complete = true;
        const auto add = [&](KmonPageIo io, bool shutdown)
        {
            stats.Finish(KmonPublicationFamily::Page, {}, 0, 1, shutdown, result, &io);
        };
        add(Page(0, 1), false);
        KmonDiagnosticTail tail{};
        const auto copy = stats.StatusSnapshot(tail);
        const auto before = copy->PageDelayJson(9);
        auto retiring = Page(2, 7);
        retiring.CaptureShutdown = true;
        add(retiring, false);
        add(Page(4, 20), true);
        const auto after = stats.PageDelayJson(9);
        if (copy->PageDelayJson(9) != before || before.find(L"\"page_attempt\":\"1\"") == std::wstring::npos ||
            after.find(L"\"page_attempt\":\"3\"") == std::wstring::npos ||
            after.find(L"\"eligible_reads\":\"2\"") == std::wstring::npos ||
            after.find(L"\"earlier_flush_us\":\"7\"") == std::wstring::npos) { return false; }
        stats.Reset();
        add(Page(0, 1), false);
        return stats.PageDelayJson(9) == before;
    }

    bool Waits()
    {
        Idle::WaitStats stats{};
        Idle::WaitSample w{Idle::Action::WaitForDue, 100, 0, 1, 0};
        w.EnterUs = 110;
        w.NoticeWakeUs = w.ReturnUs = 1100;
        w.Outcome = Idle::Wake::Timeout;
        stats.Add(w);
        if (stats.Worst || stats.PeakJson().find(L"\"worst_late_return\":null") == std::wstring::npos) { return false; }
        w.NoticeWakeUs = 1190;
        w.ReturnUs = 1200;
        w.Outcome = Idle::Wake::Writer;
        w.First = {Idle::Post::Writer, 1191, 1193};
        stats.Add(w);
        const auto late = stats.PeakJson();
        if (late.find(L"\"post_at_wake\":null") == std::wstring::npos ||
            late.find(L"\"no_post_lag_us\":\"90\"") == std::wstring::npos ||
            late.find(L"\"relock_lag_us\":\"10\"") == std::wstring::npos) { return false; }
        w.ObservedAtWake = true;
        w.First = {Idle::Post::Writer, 1120, 1125};
        stats.Add(w);
        if (stats.WorstIndex != 2) { return false; }
        w.ReturnUs = 1201;
        stats.Add(w);
        const auto posted = stats.PeakJson();
        if (stats.WorstIndex != 4 || posted.find(L"\"before_notify_lag_us\":\"25\"") == std::wstring::npos ||
            posted.find(L"\"after_notify_lag_us\":\"65\"") == std::wstring::npos) { return false; }
        Idle::WaitSample expired{Idle::Action::WaitForEnd, 100, 0, 1, 0};
        expired.EnterUs = expired.ReturnUs = 1300;
        stats.Add(expired);
        const auto skipped = stats.PeakJson();
        return stats.WorstIndex == 5 && skipped.find(L"\"wake_us\":null") != std::wstring::npos &&
               skipped.find(L"\"skipped_lag_us\":\"200\"") != std::wstring::npos;
    }

    bool StopAndReset()
    {
        Idle idle;
        std::wstring before, during, after;
        idle.Json(nullptr, &before);
        std::thread worker([&]
        {
            idle.Window(15000, 0, true, [](const Idle::Notice&) { return false; }, [](uint64_t) { return true; });
        });
        const auto until = GetTickCount64() + 5000;
        while (!idle.Read().Waiting && GetTickCount64() < until) { std::this_thread::yield(); }
        const bool observed = idle.Read().Waiting;
        idle.Json(nullptr, &during);
        idle.RequestStop();
        worker.join();
        const auto s = idle.Read();
        idle.Json(nullptr, &after);
        if (!observed || during != before || s.Blocking.Stops != 1 || after == before) { return false; }
        idle.Reset();
        idle.Json(nullptr, &after);
        return after == before;
    }
}

int main()
{
    if (!Overlap()) { return 1; }
    if (!Eviction()) { return 2; }
    if (!Snapshot()) { return 3; }
    if (!Waits()) { return 4; }
    for (int i = 0; i < 32; ++i) { if (!StopAndReset()) { return 5; } }
    std::puts("flush history, wait partitions, snapshots and 32 observed stops and resets passed");
}
