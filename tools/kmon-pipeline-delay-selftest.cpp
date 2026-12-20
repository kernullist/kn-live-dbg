// Standalone x64 tests of the live peak accumulators. No driver.
#define NOMINMAX
#include "../user/KmonAnalysisIdle.h"
#include "../user/KmonAnalysisWork.h"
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

    bool PollWork()
    {
        using Work = KmonAnalysisWork;
        using Stage = Work::Stage;
        using Outcome = Work::Outcome;
        Work stats;
        const auto before = stats.Json();
        Work::Poll live(100, false);
        live.Handler(Stage::Ti, 100);
        live.Handler(Stage::Events, 104);
        live.Record = 111;
        if (stats.Json() != before) { return false; }
        stats.Finish(live, Outcome::Returned);
        const auto& g = stats.Ordinary;
        if (g.Recorded != 1 || g.Dispatch.Ordinal != 1 || g.Dispatch.Delay ||
            g.Dispatch.Sample.First != Stage::Ti || g.Drain.Delay != 4 || g.Record.Delay != 11) { return false; }
        Work::Poll tie(200, false);
        tie.Handler(Stage::Events, 204);
        tie.Record = 211;
        stats.Finish(tie, Outcome::Returned);
        if (g.Dispatch.Ordinal != 2 || g.Dispatch.Delay != 4 || g.Drain.Ordinal != 1 ||
            g.Record.Ordinal != 1 || !g.Record.Sample.Record || *g.Record.Sample.Record != 111) { return false; }
        Work::Poll extra(300, true);
        stats.Finish(extra, Outcome::Returned);
        extra.Handler(Stage::Live, 305);
        stats.Finish(extra, Outcome::Returned);
        extra.Handler(Stage::Events, 320);
        stats.Finish(extra, Outcome::Returned);
        if (stats.Idle.NoDispatch != 1 || stats.Idle.NoDrain != 1 || stats.Idle.NoRecord != 1 ||
            stats.Idle.Record.Ordinal || stats.Idle.Dispatch.Ordinal != 4 || stats.Idle.Drain.Ordinal != 5) { return false; }
        extra.Record = 319;
        stats.Finish(extra, Outcome::Returned);
        extra.Record = 1000;
        stats.Finish(extra, Outcome::Stopped);
        stats.Finish(extra, Outcome::Faulted);
        if (stats.Idle.Invalid != 1 || stats.Idle.Record.Ordinal || stats.Idle.Stopped != 1 ||
            stats.Idle.Faulted != 1 || stats.Count != 8 || !mcpjson::ValidateDocument(stats.Json())) { return false; }
        Work::Poll bad(90, false);
        bad.Handler(Stage::Images, 89);
        stats.Finish(bad, Outcome::Returned);
        Work::Poll orphan(90, false);
        orphan.Record = 91;
        stats.Finish(orphan, Outcome::Returned);
        if (g.Invalid != 2 || g.Recorded != 2 || g.Record.Ordinal != 1) { return false; }
        stats = {};
        return stats.Json() == before;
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

    bool Progress()
    {
        Idle::ResumeStats resume;
        Idle::WaitSample r{Idle::Action::WaitForDue, 100, 0, 1, 0};
        r.EnterUs = 150;
        r.NoticeWakeUs = 999;
        r.ReturnUs = 1050;
        r.Outcome = Idle::Wake::Writer;
        r.ObservedAtWake = true;
        r.First = {Idle::Post::Writer, 800, 850};
        resume.Returned(r, false);
        const auto pending = resume;
        resume.Poll(true, 1200);
        resume.Poll(false, 4000);
        if (!pending.Pending || resume.Pending || resume.Posted.Ordinary || resume.Posted.Extra != 1 ||
            resume.Posted.Worst.Ordinal != 1 || !resume.Posted.Worst.Extra ||
            resume.Posted.Worst.NotifyUs != 850 || resume.Posted.MaxDelay != 150 ||
            resume.Json().find(L"\"poll_lag_us\":\"100\"") == std::wstring::npos) { return false; }
        resume.Returned(r, false);
        resume.Poll(false, 1200); // A tied maximum leaves the first ordinal in place.
        if (resume.Posted.Worst.Ordinal != 1 || resume.Posted.Ordinary != 1) { return false; }
        r.ObservedAtWake = false;
        r.NoticeWakeUs = 1110;
        r.First = {Idle::Post::Writer, 1111, 1112};
        r.ReturnUs = 1120;
        resume.Returned(r, false);
        resume.End(false);
        resume.Returned(r, false);
        resume.Poll(false, 1120);
        if (resume.Unposted.Worst.Ordinal != 4 || resume.Unposted.Worst.NotifyUs ||
            resume.Unposted.Worst.WakeUs != 1110 || resume.Unposted.Again != 1 ||
            resume.Unposted.MaxDelay != 0 || resume.Unposted.Ordinary != 1) { return false; }
        resume.Returned(r, false);
        resume.Poll(true, 1119);
        if (resume.Unposted.Invalid != 1 || resume.Unposted.Extra) { return false; }
        Idle::WaitSample end{Idle::Action::WaitForEnd, 100, 0, 1, 0};
        end.EnterUs = end.ReturnUs = 1100;
        resume.Returned(end, false);
        resume.Poll(false, 1100);
        if (resume.Expired.Ordinary != 1 || resume.Expired.Worst.Ordinal) { return false; }
        resume.Returned(end, false);
        resume.Poll(false, 1220);
        if (resume.Expired.Worst.WakeUs || resume.Expired.Worst.Ordinal != 7) { return false; }
        end.Outcome = Idle::Wake::Timeout;
        end.EnterUs = 500;
        end.EndWakeUs = 1222;
        end.ReturnUs = 1234;
        resume.Returned(end, false);
        resume.Poll(false, 1500);
        return resume.Count == 8 && resume.Unposted.Worst.Ordinal == 8 &&
            resume.Unposted.Worst.WakeUs == 1222 && resume.Unposted.MaxDelay == 266;
    }

    bool PredicateTrace(const Idle::WaitTrace& trace, bool stopped)
    {
        if (trace.Count != 1 || trace.Overflow) { return false; }
        const auto& sample = trace.Samples[0];
        if (!sample.PredicateChecks || sample.EnterUs > sample.GateRequestUs ||
            sample.GateRequestUs > sample.GateAcquiredUs || sample.GateAcquiredUs > sample.FirstCheckUs ||
            sample.FirstCheckUs > sample.LastCheckUs || sample.LastCheckUs > sample.NoticeWakeUs ||
            sample.NoticeWakeUs > sample.ReturnUs) { return false; }
        // Stop can win before the first check without publishing a post.
        if (stopped) { return sample.Outcome == Idle::Wake::Stop && !sample.ObservedAtWake; }
        const auto& post = sample.First;
        if (post.Kind != Idle::Post::Writer || !sample.ObservedAtWake ||
            post.NotifyUs > post.NotifyReturnUs || post.NotifyReturnUs > sample.LastCheckUs) { return false; }
        return sample.PostedAtEntry ?
            sample.PredicateChecks == 1 && sample.FirstCheckUs == sample.LastCheckUs &&
                post.NotifyReturnUs <= sample.GateAcquiredUs :
            sample.PredicateChecks >= 2 && sample.FirstCheckUs <= post.NotifyUs;
    }

    bool StopAfterReturn(bool poll, bool phases)
    {
        Idle idle;
        Idle::WaitTrace trace;
        trace.MeasureGate = trace.MeasurePredicate = phases;
        bool pending = false;
        std::thread worker([&]
        {
            idle.Window(15000, 0, true, [](const Idle::Notice&) { return true; }, [&](uint64_t)
            {
                // This callback runs outside the state lock. Stop on each
                // side of poll entry without assuming a wake latency.
                const auto s = idle.Read().Resume;
                pending = s.Count == 1 && s.Pending && s.Pending->ObservedAtWake &&
                    s.Json().find(L"\"pending_wait_ordinal\":\"1\"") != std::wstring::npos;
                if (poll) { idle.ObservePoll(true, ObservationPublicationNowUs()); }
                idle.RequestStop();
                idle.ObservePoll(true, ObservationPublicationNowUs());
                return true;
            }, phases ? &trace : nullptr);
        });
        const auto until = GetTickCount64() + 5000;
        while (!idle.Read().Waiting && GetTickCount64() < until) { std::this_thread::yield(); }
        const auto waiting = idle.Read().Waiting;
        if (waiting) { idle.NotifyPageWait(1); }
        else { idle.RequestStop(); }
        worker.join();
        idle.RequestStop();
        const auto after = idle.Read().Resume;
        const auto& g = after.Posted;
        return (!phases || PredicateTrace(trace, false)) && waiting && pending && !after.Pending && after.Count == 1 && g.Returns == 1 &&
            g.Extra == (poll ? 1u : 0u) && g.Stopped == (poll ? 0u : 1u) && !g.Invalid;
    }

    bool StopAndReset(bool phases)
    {
        Idle idle;
        Idle::WaitTrace trace;
        trace.MeasureGate = trace.MeasurePredicate = phases;
        std::wstring before, during, after;
        std::wstring original, observedResume;
        idle.Json(nullptr, &before, &original);
        std::thread worker([&]
        {
            idle.Window(15000, 0, true, [](const Idle::Notice&) { return false; }, [](uint64_t) { return true; },
                phases ? &trace : nullptr);
        });
        const auto until = GetTickCount64() + 5000;
        while (!idle.Read().Waiting && GetTickCount64() < until) { std::this_thread::yield(); }
        const bool observed = idle.Read().Waiting;
        idle.Json(nullptr, &during);
        idle.RequestStop();
        worker.join();
        const auto s = idle.Read();
        idle.Json(nullptr, &after, &observedResume);
        if (s.Resume.Pending || s.Resume.Count != 1 || s.Resume.Unposted.Stopped != 1 ||
            observedResume == original) { return false; }
        if (!observed || during != before || s.Blocking.Stops != 1 || after == before) { return false; }
        idle.Reset();
        idle.Json(nullptr, &after, &observedResume);
        return (!phases || PredicateTrace(trace, true)) && after == before && observedResume == original;
    }
}

int main()
{
    if (!Overlap()) { return 1; }
    if (!Eviction()) { return 2; }
    if (!Snapshot()) { return 3; }
    if (!Waits()) { return 4; }
    if (!Progress()) { return 6; }
    if (!PollWork()) { return 8; }
    for (int i = 0; i < 32; ++i)
    {
        for (const bool phases : {false, true})
        {
            if (!StopAndReset(phases)) { return 5; }
            if (!StopAfterReturn(true, phases) || !StopAfterReturn(false, phases)) { return 7; }
        }
    }
    std::puts("flush history, wait partitions, resume attribution, poll work, snapshots, predicate probes on and off and 32 rounds of wait, stop before and after poll, and reset passed");
}
