#pragma once
#include "../user/KmonAnalysisScheduling.h"
#include "../user/KmonAnalysisIdle.h"
#include <iostream>
#include <stdexcept>
#include <thread>

inline std::wstring AnalysisSchedulingFixturesJson()
{
    std::wstring rows;
    for (const std::wstring name : {L"fixed", L"growing", L"churn", L"blocked", L"not_due", L"slow", L"fault",
        L"stop", L"reentrant", L"backward", L"last_stage_overrun", L"depletion"})
    {
        KmonAnalysisScheduling scheduler;
        std::array<KmonAnalysisPending, KmonAnalysisStages> pending{};
        uint64_t now = name == L"backward" ? 1000 : 0;
        bool stopping = false, special = false;
        std::wstring turns;
        for (unsigned turn = 0; turn < 36; ++turn)
        {
            stopping = false;
            for (size_t i = 0; i < pending.size(); ++i)
            {
                auto& p = pending[i];
                p = {name == L"growing" ? uint64_t(turn + 1) : 1, KmonAnalysisDependency::None, 100};
                if (name == L"churn" && (turn + i) % 4 == 0) { p.Count = 0; p.Dependency = KmonAnalysisDependency::Empty; }
                if (name == L"blocked" && i == 0 && turn < 18) { p.Dependency = KmonAnalysisDependency::LiveBindingAbsent; }
                if (name == L"not_due" && i == 8 && turn % 3 != 2) { p.Dependency = KmonAnalysisDependency::NotDue; }
            }
            const auto begin = now;
            const auto before = scheduler.Json(now);
            std::wstring availability, trace;
            for (size_t i = 0; i < pending.size(); ++i)
            {
                if (i) { availability += L","; }
                availability += pending[i].Ready() ? L"true" : L"false";
            }
            bool threw = false;
            try
            {
                scheduler.Run([&]() { return now; }, [&]() { return pending; },
                    [&](KmonAnalysisStage stage, uint64_t allowance)
                    {
                        const auto i = static_cast<size_t>(stage);
                        const auto started = now;
                        if (name == L"reentrant" && !special)
                        {
                            special = true;
                            scheduler.Run([&]() { return now; }, [&]() { return pending; },
                                [](KmonAnalysisStage, uint64_t) { throw std::runtime_error("reentrant dispatch"); }, []() { return false; });
                        }
                        if (name == L"backward" && !special) { --now; special = true; }
                        else { now += name == L"slow" && i == 0 ? 350 : name == L"last_stage_overrun" ? (i == 8 ? 300 : 1) : 100; }
                        if (!trace.empty()) { trace += L","; }
                        trace += L"{\"stage\":" + std::to_wstring(i) + L",\"allowance\":" + std::to_wstring(allowance) +
                            L",\"begin\":" + std::to_wstring(started) + L",\"end\":" + std::to_wstring(now) + L"}";
                        if (name == L"stop") { stopping = true; }
                        if (name == L"depletion") { pending[i].Count = 0; pending[i].Dependency = KmonAnalysisDependency::Empty; }
                        if (name == L"fault" && !special) { special = true; throw std::runtime_error("owned stage fault"); }
                    }, [&]() { return stopping; });
            }
            catch (const std::runtime_error&) { threw = true; }
            if (!turns.empty()) { turns += L","; }
            turns += L"{\"begin\":" + std::to_wstring(begin) + L",\"end\":" + std::to_wstring(now) +
                L",\"ready\":[" + availability + L"],\"before\":" + before + L",\"threw\":" +
                std::wstring(threw ? L"true" : L"false") + L",\"trace\":[" + trace + L"]}";
        }
        if (!rows.empty()) { rows += L","; }
        rows += L"{\"name\":" + mcpjson::Quote(name) + L",\"turns\":[" + turns + L"],\"final\":" + scheduler.Json(now) + L"}";
    }
    return L"{\"schema\":\"kn.analysis_scheduler_fixtures.v1\",\"synthetic_clock\":true,\"scenarios\":[" + rows + L"]}";
}

inline bool KmonAnalysisSchedulingSelfTest()
{
    size_t checks = 0, failures = 0;
    const auto check = [&](bool ok, const char* why)
    { ++checks; if (!ok) { ++failures; std::cerr << "[analysis.scheduler] FAIL " << why << "\n"; } };
    KmonAnalysisScheduling scheduler;
    std::array<KmonAnalysisPending, KmonAnalysisStages> pending{};
    uint64_t now = 0;
    size_t expected = 0, dispatched = 0;
    for (auto& item : pending) { item = {1, KmonAnalysisDependency::None, 1000}; }
    for (unsigned turn = 0; turn < 60; ++turn)
    {
        const auto begin = now;
        scheduler.Run([&]() { return now; }, [&]() { return pending; }, [&](KmonAnalysisStage stage, uint64_t slice)
        {
            check(static_cast<size_t>(stage) == expected, "continuous readiness preserves rotation across turns");
            check(slice > 0 && slice <= 100 && slice <= 250 - (now - begin), "allowance includes elapsed turn and stage cap");
            expected = (expected + 1) % KmonAnalysisStages; ++dispatched; now += 100;
        }, []() { return false; });
        check(now - begin == 300, "native overrun is not reported as a hard deadline");
    }
    check(dispatched == 180 && expected == 0, "all nine stages get finite revisit under continuous arrivals");
    check(mcpjson::ValidateDocument(scheduler.Json(now)), "diagnostics are valid JSON");
    scheduler.Reset();
    for (auto& item : pending) { item = {}; }
    scheduler.Run([&]() { return now; }, [&]() { return pending; }, [&](KmonAnalysisStage, uint64_t) { check(false, "empty dispatch"); }, []() { return false; });
    check(scheduler.Json(now).find(L"\"dispatches\":\"1\"") == std::wstring::npos, "reset clears histories and empty work never dispatches");
    scheduler.Reset();
    pending[0] = {1, KmonAnalysisDependency::None, 25};
    pending[1] = pending[0];
    now = 10;
    const auto boundary = [&]
    {
        scheduler.Run([&] { return now; }, [&] { return pending; },
            [&](KmonAnalysisStage, uint64_t) { now += 250; }, [] { return false; });
    };
    boundary();
    check(scheduler.Json(now).find(L"\"ready_since_ms\":\"10\",\"awaiting_first\":true") != std::wstring::npos,
        "first ready observation survives a deferral");
    pending[1].Dependency = KmonAnalysisDependency::NotDue;
    boundary();
    const auto changed = scheduler.Json(now);
    check(changed.find(L"\"closed_unserved\":\"1\"") != std::wstring::npos &&
        changed.find(L"\"redispatch\":{\"samples\":\"1\",\"max_ms\":\"250\"") != std::wstring::npos,
        "lost readiness and continuously ready revisits use distinct counters");
    now = 1;
    boundary();
    const auto reversed = scheduler.Json(now);
    check(reversed.find(L"\"clock_interruptions\":\"1\"") != std::wstring::npos &&
        reversed.find(L"\"first_dispatch\":{\"samples\":\"2\",\"max_ms\":\"0\"") != std::wstring::npos &&
        reversed.find(L"\"invalid_clocks\":\"1\"") != std::wstring::npos,
        "clock reversal across boundaries starts a fresh readiness episode");
    scheduler.Reset();
    check(scheduler.Json(0).find(L"\"episodes\":\"1\"") == std::wstring::npos, "reset clears readiness history");
    scheduler.Reset();
    pending = {};
    pending[0] = {1, KmonAnalysisDependency::None, 25};
    pending[1] = pending[0];
    now = 100;
    size_t selections = 0;
    const auto capped = [&](uint64_t end)
    {
        scheduler.Run([&] { return now; }, [&] { now += 4; return pending; },
            [&](KmonAnalysisStage stage, uint64_t allowance)
            {
                const bool first = selections++ == 0;
                check(stage == (first ? KmonAnalysisStage::References : KmonAnalysisStage::Layout),
                    "a shortened idle turn still advances the same cursor");
                check(allowance == (first ? 6u : 25u), "absolute deadline includes time to sample readiness");
                now += first ? 8 : 1;
                if (!first) { pending = {}; }
            }, [] { return false; }, end);
    };
    capped(110);
    check(selections == 1, "overrun cannot start a second idle callback");
    capped(now);
    check(selections == 1, "expired idle deadline consumes no work");
    capped(UINT64_MAX);
    const auto limited = scheduler.Json(now);
    check(selections == 2 && limited.find(L"\"deadline_limited_turns\":\"2\"") != std::wstring::npos &&
        limited.find(L"\"exhausted_turns\":\"2\"") != std::wstring::npos &&
        limited.find(L"\"turn_overruns\":\"2\"") != std::wstring::npos, "shortened budget accounting and normal recovery");

    using Idle = KmonAnalysisIdle;
    using Action = Idle::Action;
    for (uint64_t tick : {9ull, 10ull, 49ull, 50ull, 51ull})
    {
        for (uint64_t due : {0ull, 10ull, 50ull, 100ull})
        {
            for (unsigned bits = 0; bits != 32; ++bits)
            {
                const unsigned mask = bits & 7;
                const bool healthy = (bits & 8) != 0, stop = (bits & 16) != 0;
                const auto decision = Idle::Decide(tick, 50, due, healthy, mask, stop);
                const auto expectedAction = stop ? Action::Stop : tick >= 50 ? Action::Finish :
                    !healthy ? Action::WaitForEnd :
                    ((mask & Idle::Pressure) || (mask && due <= tick)) ? Action::Offer :
                    mask && due < 50 ? Action::WaitForDue : Action::WaitForNotice;
                check(decision == expectedAction, "writer eligibility, file due, end, fault and stop fences");
            }
        }
    }
    Idle idle;
    idle.Notify(false); idle.Notify(true); idle.Notify(false);
    const auto never = [&](uint64_t) { check(false, "unexpected idle turn"); return false; };
    idle.Window(20, 0, false, [](const Idle::Notice&) { return true; }, never);
    idle.Window(20, UINT64_MAX, true, [](const Idle::Notice&) { return true; }, never);
    check(!idle.Read().Claims && idle.Read().Suppressed == 1, "fault delay and future due retain hints");
    idle.Window(250, 0, true, [&](const Idle::Notice& notice)
    {
        check(notice.Mask == (Idle::Metadata | Idle::Content), "coalesced notices cover both queues");
        return true;
    }, [&](uint64_t)
    {
        idle.Notify(false); // Would deadlock under the wait mutex.
        return false;
    });
    auto snap = idle.Read();
    check(snap.Turns == 1 && snap.Faults == 1 && snap.Claims == 1 && snap.Completed == 3 &&
        snap.Coalesced == 1 && snap.Service.Samples == 1, "second publication cannot grant another turn");
    idle.Window(1000, 0, true, [&](const Idle::Notice& notice)
    {
        check(notice.Mask == Idle::Metadata, "notice during extra work survives into next window");
        idle.RequestStop();
        return true;
    }, never);
    snap = idle.Read();
    check(snap.Cancelled == 1 && snap.Interrupted == 1 && snap.Turns == 1, "stop during recheck precedes dispatch");
    idle.Reset();
    idle.Window(20, 0, true, [](const Idle::Notice&) { return true; }, never);
    check(idle.Read().Completed == 1 && !idle.Read().Claims && mcpjson::ValidateDocument(idle.Json()),
        "new session has no stale notices");
    // A second writer episode replaces an unclaimed pressure notice.
    // File hints stay independent and all three share one admission.
    idle.Reset();
    idle.NotifyPageWait(8);
    idle.Notify(false);
    idle.NotifyPageWait(9);
    idle.Notify(true);
    idle.Window(1000, 0, true, [&](const Idle::Notice& notice)
    {
        check(notice.Mask == (Idle::Pressure | Idle::Metadata | Idle::Content) &&
            notice.WaitCrossings == 9 && notice.RaisedUs <= ObservationPublicationNowUs(),
            "newest pressure notice and both file hints");
        return true;
    }, [&](uint64_t)
    {
        idle.NotifyPageWait(10);
        idle.RequestStop();
        return true;
    });
    snap = idle.Read();
    check(snap.PageSignals == 3 && snap.PageReplaced == 1 && snap.PageClaims == 1 &&
        snap.Claims == 1 && snap.Turns == 1 && !snap.PageOnlyTurns && snap.Interrupted == 1,
        "combined demand consumes one opportunity");
    idle.NotifyPageWait(11);
    check(idle.Read().PageSignals == 3, "ignore pressure after stop");
    idle.Reset();
    idle.NotifyPageWait(20);
    idle.Window(10, 0, false, [](const Idle::Notice&) { return true; }, never);
    check(!idle.Read().PageClaims && idle.Read().PageSignals == 1, "no pressure bypass of suppression");
    idle.Window(1000, UINT64_MAX, true, [&](const Idle::Notice& notice)
    {
        check(notice.Mask == Idle::Pressure && notice.WaitCrossings == 20, "exact claimed pressure generation");
        idle.RequestStop();
        return true;
    }, never);
    check(idle.Read().Cancelled == 1 && !idle.Read().PageOnlyTurns, "stop wins during pressure recheck");
    idle.Reset();
    check(!idle.Read().PageSignals && !idle.Read().Claims && !idle.Read().PageClaims &&
        !idle.Read().PageReplaced, "reset clears all pressure state");
    idle.Notify(true);
    idle.Notify(false);
    idle.NotifyPageWait(21);
    idle.Window(50, UINT64_MAX, true, [&](const Idle::Notice& notice)
    {
        check(notice.Mask == Idle::Pressure && notice.HeldFileHints == (Idle::Metadata | Idle::Content),
            "early stale writer does not consume file notices");
        return false;
    }, never);
    idle.Window(1000, 0, true, [&](const Idle::Notice& notice)
    {
        check(notice.Mask == (Idle::Metadata | Idle::Content) && !notice.HeldFileHints &&
            !notice.WaitCrossings && !notice.RaisedUs, "both file notices retained after stale writer");
        idle.RequestStop();
        return true;
    }, never);
    snap = idle.Read();
    check(snap.Claims == 2 && snap.Stale == 1 && snap.Cancelled == 1 && !snap.Turns,
        "stale early claim preserves the opportunity");

    // Wait until the consumer releases its mutex inside the due wait.
    idle.Reset();
    idle.Notify(false);
    Idle::WaitTrace waits;
    Idle::Notice early{};
    const auto due = GetTickCount64() + 20000;
    std::thread consumer([&]
    {
        idle.Window(30000, due, true, [&](const Idle::Notice& notice)
        {
            early = notice;
            return true;
        }, [&](uint64_t)
        {
            idle.RequestStop();
            return true;
        }, &waits);
    });
    while (!idle.Read().Waiting && GetTickCount64() + 10000 < due) { std::this_thread::yield(); }
    if (idle.Read().Waiting) { idle.NotifyPageWait(22); }
    else { idle.RequestStop(); }
    consumer.join();
    snap = idle.Read();
    check(!waits.Overflow && waits.Count == 1 && waits.Samples[0].Reason == Action::WaitForDue &&
        waits.Samples[0].Outcome == Idle::Wake::Writer && snap.Blocking.WriterInterrupts == 1 &&
        snap.PageOnlyTurns == 1 && snap.Interrupted == 1 && early.Mask == Idle::Pressure &&
        early.HeldFileHints == Idle::Metadata && early.WaitCrossings == 22 && early.ClaimedMs < due,
        "arrival interrupts a real due wait before the image is eligible");
    const auto& interrupted = waits.Samples[0];
    check(interrupted.ObservedAtWake && interrupted.First.Kind == Idle::Post::Writer &&
        interrupted.First.Crossings == 22 && interrupted.EnterUs <= early.RaisedUs &&
        interrupted.First.PostedUs == early.RaisedUs && early.RaisedUs <= interrupted.First.NotifyUs &&
        interrupted.First.NotifyUs <= interrupted.NoticeWakeUs && interrupted.NoticeWakeUs <= interrupted.ReturnUs,
        "writer post matches the claim and precedes the due wake");
    idle.Reset();
    check(!idle.Read().Blocking.WriterInterrupts, "writer wake statistics reset");

    // Observe registration under the state lock. Posts are allowed to
    // beat entry into the condition variable. No sleep controls the order.
    for (unsigned trial = 0; trial != 48; ++trial)
    {
        idle.Reset();
        const auto source = trial % 4;
        const bool file = source == 0, writer = source == 1, fill = source == 2;
        Idle::WaitTrace trace;
        std::thread waiting([&]
        {
            idle.Window(20000, file ? 0 : UINT64_MAX, true, [](const Idle::Notice&) { return true; },
                [&](uint64_t) { idle.RequestStop(); return true; }, &trace, false, 17);
        });
        const auto started = GetTickCount64();
        while (!idle.Read().Waiting && GetTickCount64() - started < 10000) { std::this_thread::yield(); }
        const bool blocked = idle.Read().Waiting;
        idle.NotifyFill(16, ObservationPublicationNowUs());
        idle.Notify(false); // held until a later window unless already due
        if (writer) { idle.NotifyPageWait(33); }
        else if (fill) { idle.NotifyFill(17, ObservationPublicationNowUs()); }
        else if (!file) { idle.RequestStop(); }
        waiting.join();
        snap = idle.Read();
        const auto& request = trace.Samples[0];
        const auto kind = file ? Idle::Post::File : writer ? Idle::Post::Writer :
            fill ? Idle::Post::Fill : Idle::Post::None;
        const bool posted = kind != Idle::Post::None;
        check(blocked && trace.Count == 1 && !trace.Overflow && snap.Interrupted == 1 &&
            snap.Turns == (posted ? 1ull : 0ull) && snap.PageClaims == (writer ? 1ull : 0ull) &&
            request.Reason == Action::WaitForNotice && request.First.Kind == kind &&
            request.Outcome == (fill ? Idle::Wake::FillReady : posted ? Idle::Wake::Notice : Idle::Wake::Stop) &&
            request.ObservedAtWake == posted && request.EnterUs <= request.NoticeWakeUs &&
            request.NoticeWakeUs <= request.ReturnUs && (!posted || (request.EnterUs <= request.First.PostedUs &&
            request.First.PostedUs <= request.First.NotifyUs && request.First.NotifyUs <= request.NoticeWakeUs)) &&
            (!fill || (trace.ObservedFill && trace.ObservedFill->PostedUs == request.First.PostedUs)),
            "only the first eligible publication wakes a registered waiter, including after reset");
    }
    // Observe registration before racing stop, writer pressure or a
    // file with either kind of deferred local turn.
    for (unsigned trial = 0; trial < 72; ++trial)
    {
        idle.Reset();
        const bool backlog = trial >= 48;
        const auto timing = trial < 24 ? Idle::FillTiming::Midpoint : Idle::FillTiming::BacklogAndFillMidpoint;
        idle.NotifyFill(31, ObservationPublicationNowUs());
        Idle::WaitTrace trace;
        const bool stop = trial % 3 == 0, writer = trial % 3 == 1;
        const unsigned expectedMask = stop ? 0 : writer ? Idle::Pressure : Idle::Content;
        unsigned claimed = 0;
        std::thread waiting([&]
        {
            idle.Window(20000, 0, true, [&](const Idle::Notice& notice)
            {
                claimed = notice.Mask;
                return true;
            }, [&](uint64_t) { idle.RequestStop(); return true; }, &trace, backlog, 31, timing);
        });
        const auto started = GetTickCount64();
        while (!idle.Read().Waiting && GetTickCount64() - started < 5000) { std::this_thread::yield(); }
        const auto armed = idle.Read();
        if (stop || !armed.Waiting) { idle.RequestStop(); }
        else if (writer) { idle.NotifyPageWait(12); }
        else { idle.Notify(true); }
        waiting.join();
        const auto result = idle.Read();
        const auto& request = trace.Samples[0];
        check(armed.Waiting && armed.FillWindows == unsigned(!backlog) && armed.BacklogWindows == unsigned(backlog) &&
            !armed.Turns && trace.Count == 1 && !trace.Overflow &&
            request.Reason == Action::WaitForNotice && request.UntilMs == trace.StartMs + 10000 &&
            request.Outcome == (stop ? Idle::Wake::Stop : Idle::Wake::Notice) &&
            request.First.Kind == (stop ? Idle::Post::None : writer ? Idle::Post::Writer : Idle::Post::File) &&
            !trace.BacklogTurn && !result.BacklogTurns && !result.FillTurns && !result.Blocking.FillWakes &&
            result.Interrupted == 1 && result.Claims == result.Turns && result.Turns == (stop ? 0ull : 1ull) &&
            claimed == expectedMask, "a local hold never masks stop, writer pressure or a file");
    }
    // Retry a stale claim without extending the window. The legacy
    // midpoint comparison still serves entry backlog immediately.
    for (unsigned trial = 0; trial < 5; ++trial)
    {
        idle.Reset();
        const bool immediate = trial == 0, backlog = trial == 2 || trial == 4;
        const auto timing = immediate ? Idle::FillTiming::Immediate :
            trial < 3 ? Idle::FillTiming::Midpoint : Idle::FillTiming::BacklogAndFillMidpoint;
        idle.NotifyFill(14, ObservationPublicationNowUs());
        idle.NotifyPageWait(9);
        Idle::WaitTrace trace;
        uint64_t deadline = 0;
        idle.Window(200, UINT64_MAX, true, [](const Idle::Notice&) { return false; }, [&](uint64_t end)
        {
            deadline = end;
            idle.RequestStop();
            return true;
        }, &trace, backlog, 14, timing);
        const auto result = idle.Read();
        const auto& first = trace.Samples[0];
        const bool held = trial == 1 || trial >= 3;
        check(result.Stale == 1 && result.Turns == 1 && result.Interrupted == 1 &&
            result.BacklogTurns == unsigned(backlog) && result.FillTurns == unsigned(!backlog) &&
            trace.BacklogTurn && !trace.Overflow && deadline == trace.StartMs + 200 &&
            (held ? trace.Count && first.UntilMs == trace.StartMs + 100 && first.Outcome == Idle::Wake::Timeout &&
                trace.BacklogMs >= trace.StartMs + 100 && !result.Blocking.FillWakes : !trace.Count),
            "stale claim preserves local eligibility and the selected start time");
    }
    // Once the extra turn is spent (or suppressed), both producers
    // can post while the consumer waits only for stop or the original end.
    for (unsigned trial = 0; trial != 32; ++trial)
    {
        const bool enabled = (trial & 1) != 0;
        idle.Reset();
        if (enabled) { idle.Notify(false); }
        Idle::WaitTrace trace;
        std::thread waiting([&]
        {
            idle.Window(20000, 0, enabled, [](const Idle::Notice&) { return true; },
                [](uint64_t) { return true; }, &trace);
        });
        const auto started = GetTickCount64();
        while (!idle.Read().Waiting && GetTickCount64() - started < 10000) { std::this_thread::yield(); }
        const bool blocked = idle.Read().Waiting;
        if (trial & 2)
        {
            idle.Notify(true);
            idle.Notify(false);
            idle.NotifyPageWait(51);
            idle.NotifyPageWait(52);
        }
        const auto beforeStop = idle.Read();
        idle.RequestStop();
        waiting.join();
        snap = idle.Read();
        const auto& end = trace.Samples[0];
        const auto& counts = snap.Blocking;
        const auto expectedTurns = enabled ? 1ull : 0ull;
        const bool met = blocked && beforeStop.Waiting && !beforeStop.Blocking.ForEnd &&
            !trace.Overflow && trace.Count == 1 && end.Reason == Action::WaitForEnd &&
            end.Outcome == Idle::Wake::Stop && end.First.Kind == Idle::Post::None &&
            !end.ObservedAtWake && !end.NoticeWakeUs && end.EnterUs <= end.EndWakeUs && end.EndWakeUs <= end.ReturnUs &&
            counts.ForEnd == 1 && counts.Stops == 1 && counts.EndWaitUs.Samples == 1 &&
            counts.EndRelockUs.Samples == 1 && counts.EndWaitUs.MaximumMs == end.EndWakeUs - end.EnterUs &&
            counts.EndRelockUs.MaximumMs == end.ReturnUs - end.EndWakeUs && !snap.Waiting &&
            snap.Interrupted == 1 && snap.Turns == expectedTurns && snap.Claims == expectedTurns &&
            snap.PageSignals == ((trial & 2) ? 2ull : 0ull) && !snap.PageClaims;
        check(met, "stop wins during the handoff or the wait, with no partial counters or second service");
        if (!met) { break; }
    }
    idle.Reset();
    check(!idle.Read().Blocking.EndWaitUs.Samples && !idle.Read().Blocking.EndRelockUs.Samples,
        "stop-only measurements reset with the session");
    Idle::WaitStats measured{};
    Idle::WaitSample expired{Action::WaitForEnd, 100, 7, 8, 0};
    expired.EnterUs = expired.ReturnUs = 1200;
    measured.Add(expired);
    check(measured.Expired == 1 && !measured.EndWaitUs.Samples && !measured.EndRelockUs.Samples,
        "a skipped end request has no wake or relock");
    auto delayed = expired;
    delayed.EnterUs = 150;
    delayed.EndWakeUs = 1125;
    delayed.ReturnUs = 1180;
    delayed.Outcome = Idle::Wake::Timeout;
    measured.Add(delayed);
    check(measured.EndWaitUs.MaximumMs == 975 && measured.EndRelockUs.MaximumMs == 55 &&
        measured.BlockedUs.MaximumMs == 1030 && measured.ReturnLagUs.MaximumMs == 100,
        "end wait and relock partition only attempted calls");
    std::cout << "[analysis.scheduler] checks=" << checks << " failed=" << failures << "\n";
    return failures == 0;
}
