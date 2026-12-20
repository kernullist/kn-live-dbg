#pragma once

#include "KmonCaptureScheduling.h"
#include "ObservationPublicationClock.h"
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <optional>

// One consumer, two preparation queues and diagnostic producers. A notice is
// only a hint. It cannot authorize a read or bypass the stage rotation.
class KmonAnalysisIdle
{
public:
    static constexpr unsigned Metadata = 1, Content = 2, Pressure = 4;
    struct Notice
    {
        unsigned Mask;
        uint64_t WaitCrossings, RaisedUs;
        uint64_t ClaimedMs = 0;
        unsigned HeldFileHints = 0;
    };
    // Only owned comparisons reserve the idle turn. The live worker
    // serves entry backlog and new crossings immediately.
    enum class FillTiming { Immediate, Midpoint, BacklogAndFillMidpoint };
    enum class Action { Stop, Finish, Offer, WaitForDue, WaitForNotice, WaitForEnd };

    static Action Decide(uint64_t now, uint64_t end, uint64_t due, bool enabled, unsigned pending, bool stop)
    {
        if (stop) { return Action::Stop; }
        if (now >= end) { return Action::Finish; }
        if (!enabled) { return Action::WaitForEnd; }
        // The image sweep deadline only governs preparation hints.
        if (pending & Pressure) { return Action::Offer; }
        if (!pending || due >= end) { return Action::WaitForNotice; }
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
        if (!(Mask & (Metadata | Content))) { FirstFile = GetTickCount64(); }
        Mask |= bit;
        if (WatchFile) { Publish(Post::File, ObservationPublicationNowUs()); }
    }

    // The sole consumer can reuse an unclaimed metadata hint after a
    // diagnostic callback ran out of time. Never synthesize a new signal.
    bool MetadataPending() const
    {
        std::lock_guard<std::mutex> lock(Mutex);
        return !Closed && (Mask & Metadata) != 0;
    }

    // Called only after releasing the diagnostic queue and timing locks.
    // A newer pressure episode supersedes an unclaimed hint. A crossing
    // below the throttle makes the prior hint stale even after a refill.
    void NotifyPageWait(uint64_t crossings)
    {
        std::lock_guard<std::mutex> lock(Mutex);
        if (Closed) { return; }
        ++Counters.PageSignals;
        if (Mask & Pressure) { ++Counters.PageReplaced; }
        else { FirstPage = GetTickCount64(); }
        WaitCrossings = crossings;
        RaisedUs = ObservationPublicationNowUs();
        Mask |= Pressure;
        if (WatchWriter) { Publish(Post::Writer, RaisedUs, crossings); }
    }

    // Sent after releasing the diagnostic queue. A delayed publisher
    // cannot replace a newer crossing. Pop counts reset only after join.
    void NotifyFill(uint64_t pops, uint64_t insertedUs)
    {
        std::lock_guard<std::mutex> lock(Mutex);
        if (Closed || (LatestFill && LatestFill->Pops >= pops)) { return; }
        LatestFill = Fill{pops, insertedUs, ObservationPublicationNowUs()};
        if (WatchFill && *WatchFill == pops) { Publish(Post::Fill, LatestFill->PostedUs); }
    }

    void RequestStop()
    {
        std::lock_guard<std::mutex> lock(Mutex);
        {
            std::lock_guard<std::mutex> gate(WaitMutex);
            Closed = true;
            Counters.Resume.End(true);
        }
        Changed.notify_all();
    }

    // Session owner has joined both publishers and the consumer.
    void Reset()
    {
        std::lock_guard<std::mutex> lock(Mutex);
        FirstFile = FirstPage = Mask = 0;
        WaitCrossings = RaisedUs = 0;
        LatestFill.reset();
        std::lock_guard<std::mutex> gate(WaitMutex);
        Closed = WatchFile = WatchWriter = MeasureGate = MeasureRelease = false;
        WatchFill.reset();
        FirstPost = {};
        Counters = {};
    }

    struct Fill
    {
        uint64_t Pops, InsertedUs, PostedUs;
    };
    enum class Wake { Timeout, Notice, Writer, Stop, Expired, FillReady };
    enum class Post { None, File, Writer, Fill };
    struct Publication
    {
        Post Kind = Post::None;
        uint64_t PostedUs = 0, NotifyUs = 0, Crossings = 0, NotifyReturnUs = 0;
        uint64_t GateReleasedUs = 0;
    };
    struct WaitSample
    {
        Action Reason;
        uint64_t DecidedUs, DecidedMs, UntilMs, ClaimsBefore;
        uint64_t EnterUs = 0, ReturnUs = 0, ReturnMs = 0;
        Wake Outcome = Wake::Expired;
        uint64_t EndWakeUs = 0, NoticeWakeUs = 0;
        Publication First{};
        bool ObservedAtWake = false;
        uint64_t GateRequestUs = 0, GateAcquiredUs = 0;
        bool PostedAtEntry = false;
        uint64_t PredicateChecks = 0, FirstCheckUs = 0, LastCheckUs = 0;

        // Carry the remaining duration into the steady clock once. A
        // scheduling gap between decision and entry spends that duration.
        uint64_t DeadlineUs() const { return DecidedUs + (UntilMs - DecidedMs) * 1000; }
        bool Expired() const { return EnterUs >= DeadlineUs(); }
        uint64_t LagUs() const { return ReturnUs > DeadlineUs() ? ReturnUs - DeadlineUs() : 0; }
    };

    // Single consumer, owned fixture only. Never allocate or invoke a
    // callback under the idle mutex. Reject a truncated trace on export.
    struct WaitTrace
    {
        uint64_t StartMs = 0, BacklogMs = 0;
        bool BacklogTurn = false, MeasureGate = false, MeasureRelease = false, MeasurePredicate = false;
        std::optional<Fill> ObservedFill;
        uint64_t FillSeenUs = 0;
        std::array<WaitSample, 32> Samples{};
        size_t Count = 0;
        bool Overflow = false;
        void Add(const WaitSample& sample)
        {
            if (Count == Samples.size()) { Overflow = true; return; }
            Samples[Count++] = sample;
        }
    };

    // Partition only the part of a request after its steady deadline.
    // A post first seen during relock did not wake the predicate wait.
    struct WaitLag
    {
        uint64_t Late = 0, TotalUs = 0, MaximumUs = 0;
        uint64_t SkippedUs = 0, NoPostUs = 0, BeforeNotifyUs = 0, AfterNotifyUs = 0, RelockUs = 0;

        void Add(const WaitSample& sample)
        {
            const auto lag = sample.LagUs();
            if (!lag) { return; }
            ++Late;
            TotalUs += lag;
            MaximumUs = (std::max)(MaximumUs, lag);
            if (sample.Outcome == Wake::Expired)
            {
                SkippedUs += lag;
                return;
            }
            const auto due = sample.DeadlineUs();
            const auto wake = sample.Reason == Action::WaitForEnd ? sample.EndWakeUs : sample.NoticeWakeUs;
            RelockUs += sample.ReturnUs - (std::max)(due, wake);
            if (wake <= due) { return; }
            if (!sample.ObservedAtWake)
            {
                NoPostUs += wake - due;
                return;
            }
            const auto split = (std::max)(due, sample.First.NotifyUs);
            BeforeNotifyUs += split - due;
            AfterNotifyUs += wake - split;
        }

        std::wstring Json(uint64_t requests) const
        {
            const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
            return L"{\"requests\":" + n(requests) + L",\"late_returns\":" + n(Late) +
                L",\"total_lag_us\":" + n(TotalUs) + L",\"max_lag_us\":" + n(MaximumUs) +
                L",\"skipped_lag_us\":" + n(SkippedUs) + L",\"no_post_lag_us\":" + n(NoPostUs) +
                L",\"before_notify_lag_us\":" + n(BeforeNotifyUs) +
                L",\"after_notify_lag_us\":" + n(AfterNotifyUs) + L",\"relock_lag_us\":" + n(RelockUs) + L"}";
        }
    };

    struct WaitStats
    {
        uint64_t ForDue = 0, ForNotice = 0, ForEnd = 0;
        uint64_t Timeouts = 0, Notices = 0, WriterInterrupts = 0, FillWakes = 0, Stops = 0, Expired = 0;
        KmonLatencyHistogram BlockedUs, ReturnLagUs, EndWaitUs, EndRelockUs;
        WaitLag DueLag, NoticeLag, EndLag;
        std::optional<WaitSample> Worst;
        uint64_t WorstIndex = 0;

        void Add(const WaitSample& sample)
        {
            if (sample.Reason == Action::WaitForDue) { ++ForDue; DueLag.Add(sample); }
            else if (sample.Reason == Action::WaitForNotice) { ++ForNotice; NoticeLag.Add(sample); }
            else { ++ForEnd; EndLag.Add(sample); }
            switch (sample.Outcome)
            {
            case Wake::Timeout: ++Timeouts; break;
            case Wake::Notice: ++Notices; break;
            case Wake::Writer: ++WriterInterrupts; break;
            case Wake::FillReady: ++FillWakes; break;
            case Wake::Stop: ++Stops; break;
            case Wake::Expired: ++Expired; break;
            }
            if (sample.Outcome != Wake::Expired) { BlockedUs.Add(sample.ReturnUs - sample.EnterUs); }
            if (sample.Reason == Action::WaitForEnd && sample.Outcome != Wake::Expired)
            {
                EndWaitUs.Add(sample.EndWakeUs - sample.EnterUs);
                EndRelockUs.Add(sample.ReturnUs - sample.EndWakeUs);
            }
            // Retain the first strictly largest late return, including an
            // expired entry. A post during relock cannot explain the wake.
            if (sample.LagUs() && (!Worst || sample.LagUs() > Worst->LagUs()))
            {
                Worst = sample;
                WorstIndex = ForDue + ForNotice + ForEnd;
            }
            ReturnLagUs.Add(sample.LagUs());
        }

        std::wstring PeakJson() const
        {
            const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
            std::wstring peak = L"null";
            if (Worst)
            {
                const auto& sample = *Worst;
                const auto action = sample.Reason == Action::WaitForDue ? L"due" :
                    sample.Reason == Action::WaitForNotice ? L"notice" : L"end";
                const auto wake = sample.Outcome == Wake::Timeout ? L"timeout" :
                    sample.Outcome == Wake::Notice ? L"notice" : sample.Outcome == Wake::Writer ? L"writer" :
                    sample.Outcome == Wake::FillReady ? L"fill" : sample.Outcome == Wake::Stop ? L"stop" : L"expired";
                const auto woke = sample.Reason == Action::WaitForEnd ? sample.EndWakeUs : sample.NoticeWakeUs;
                const auto post = sample.First.Kind == Post::Writer ? L"writer" :
                    sample.First.Kind == Post::Fill ? L"fill" : L"file";
                WaitLag lag;
                lag.Add(sample);
                peak = L"{\"wait_ordinal\":" + n(WorstIndex) + L",\"reason\":" + mcpjson::Quote(action) +
                    L",\"wake\":" + mcpjson::Quote(wake) + L",\"deadline_us\":" + n(sample.DeadlineUs()) +
                    L",\"entry_us\":" + n(sample.EnterUs) + L",\"return_us\":" + n(sample.ReturnUs) +
                    L",\"wake_us\":" + (sample.Outcome == Wake::Expired ? L"null" : n(woke)) +
                    L",\"post_at_wake\":" + (sample.ObservedAtWake ? mcpjson::Quote(post) : L"null") +
                    L",\"notify_us\":" + (sample.ObservedAtWake ? n(sample.First.NotifyUs) : L"null") +
                    L",\"return_lag_us\":" + n(lag.TotalUs) + L",\"skipped_lag_us\":" + n(lag.SkippedUs) +
                    L",\"no_post_lag_us\":" + n(lag.NoPostUs) + L",\"before_notify_lag_us\":" + n(lag.BeforeNotifyUs) +
                    L",\"after_notify_lag_us\":" + n(lag.AfterNotifyUs) + L",\"relock_lag_us\":" + n(lag.RelockUs) + L"}";
            }
            return L"{\"schema\":\"kn.analysis_wait_peak.v1\",\"clock_domain\":\"collector_steady_us\",\"requests\":" +
                n(ForDue + ForNotice + ForEnd) + L",\"late_returns\":" + n(DueLag.Late + NoticeLag.Late + EndLag.Late) +
                L",\"worst_late_return\":" + peak + L"}";
        }

        std::wstring LagJson() const
        {
            return L"{\"schema\":\"kn.analysis_wait_lag.v1\",\"clock_domain\":\"collector_steady_us\",\"notice\":" +
                NoticeLag.Json(ForNotice) + L",\"due\":" + DueLag.Json(ForDue) + L",\"end\":" + EndLag.Json(ForEnd) + L"}";
        }

        std::wstring Json() const
        {
            const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
            return L"{\"schema\":\"kn.analysis_waits.v4\",\"for_due\":" + n(ForDue) +
                L",\"for_notice\":" + n(ForNotice) + L",\"for_end\":" + n(ForEnd) +
                L",\"timeouts\":" + n(Timeouts) + L",\"notices\":" + n(Notices) +
                L",\"fill_wakes\":" + n(FillWakes) +
                L",\"writer_interrupts\":" + n(WriterInterrupts) + L",\"stops\":" + n(Stops) + L",\"expired_at_entry\":" + n(Expired) +
                L",\"blocked_us\":" + KmonHistogramUs(BlockedUs) +
                L",\"return_lag_us\":" + KmonHistogramUs(ReturnLagUs) +
                L",\"end_wait_us\":" + KmonHistogramUs(EndWaitUs) +
                L",\"end_relock_us\":" + KmonHistogramUs(EndRelockUs) + L"}";
        }
    };

    // One consumer. Only the most recent return can lead directly to
    // another poll. An intervening wait or stop resolves it without one.
    struct ResumeStats
    {
        struct Peak
        {
            uint64_t Ordinal = 0, Deadline = 0, Return = 0, Poll = 0;
            std::optional<uint64_t> WakeUs, NotifyUs;
            bool Extra = false;
        };
        struct Group
        {
            uint64_t Returns = 0, Again = 0, Stopped = 0, Invalid = 0;
            uint64_t Ordinary = 0, Extra = 0, MaxDelay = 0;
            Peak Worst;
        };
        Group Posted, Unposted, Expired;
        uint64_t Count = 0;
        std::optional<WaitSample> Pending;

        Group& Current() noexcept
        {
            return Pending->Outcome == Wake::Expired ? Expired : Pending->ObservedAtWake ? Posted : Unposted;
        }

        void End(bool stopped) noexcept
        {
            if (!Pending) { return; }
            auto& g = Current();
            ++(stopped ? g.Stopped : g.Again);
            Pending.reset();
        }

        void Returned(const WaitSample& sample, bool closed) noexcept
        {
            ++Count;
            Pending = sample;
            ++Current().Returns;
            if (closed) { End(true); }
        }

        void Poll(bool extra, uint64_t at) noexcept
        {
            if (!Pending) { return; }
            auto& g = Current();
            const auto& w = *Pending;
            if (at < w.ReturnUs) { ++g.Invalid; }
            else
            {
                ++(extra ? g.Extra : g.Ordinary);
                g.MaxDelay = (std::max)(g.MaxDelay, at - w.ReturnUs);
                const auto due = w.DeadlineUs();
                auto& p = g.Worst;
                if (at > due && at - due > p.Poll - p.Deadline)
                {
                    p = {};
                    p.Ordinal = Count;
                    p.Deadline = due;
                    p.Return = w.ReturnUs;
                    p.Poll = at;
                    p.Extra = extra;
                    if (w.Outcome != Wake::Expired)
                    {
                        p.WakeUs = w.Reason == Action::WaitForEnd ? w.EndWakeUs : w.NoticeWakeUs;
                        if (w.ObservedAtWake) { p.NotifyUs = w.First.NotifyUs; }
                    }
                }
            }
            Pending.reset();
        }

        std::wstring Json() const
        {
            const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
            const auto tick = [&](const std::optional<uint64_t>& x) { return x ? n(*x) : L"null"; };
            const auto group = [&](const Group& g)
            {
                const auto& p = g.Worst;
                std::wstring peak = L"null";
                if (p.Ordinal)
                {
                    peak = L"{\"wait_ordinal\":" + n(p.Ordinal) + L",\"poll_kind\":" +
                        mcpjson::Quote(p.Extra ? L"idle" : L"ordinary") + L",\"deadline_us\":" + n(p.Deadline) +
                        L",\"notify_us\":" + tick(p.NotifyUs) + L",\"wake_us\":" + tick(p.WakeUs) +
                        L",\"return_us\":" + n(p.Return) + L",\"poll_entry_us\":" + n(p.Poll) +
                        L",\"return_to_poll_us\":" + n(p.Poll - p.Return) +
                        L",\"poll_lag_us\":" + n(p.Poll - p.Deadline) + L"}";
                }
                return L"{\"wait_returns\":" + n(g.Returns) + L",\"wait_again\":" + n(g.Again) +
                    L",\"stopped_before_poll\":" + n(g.Stopped) + L",\"poll_timing_errors\":" + n(g.Invalid) +
                    L",\"ordinary_polls\":" + n(g.Ordinary) + L",\"idle_polls\":" + n(g.Extra) +
                    L",\"max_return_to_poll_us\":" + (g.Ordinary || g.Extra ? n(g.MaxDelay) : L"null") +
                    L",\"worst_late_poll\":" + peak + L"}";
            };
            return L"{\"schema\":\"kn.analysis_resume.v1\",\"clock_domain\":\"collector_steady_us\",\"requests\":" +
                n(Count) + L",\"pending_wait_ordinal\":" + (Pending ? n(Count) : L"null") +
                L",\"posted_at_wake\":" + group(Posted) + L",\"no_post_at_wake\":" + group(Unposted) +
                L",\"expired_at_entry\":" + group(Expired) + L"}";
        }
    };

    struct Snapshot
    {
        uint64_t Windows = 0, Suppressed = 0, Completed = 0, Interrupted = 0;
        uint64_t MetadataSignals = 0, ContentSignals = 0, Coalesced = 0;
        uint64_t Claims = 0, Stale = 0, Late = 0, Cancelled = 0;
        uint64_t PageSignals = 0, PageReplaced = 0, PageClaims = 0, PageOnlyTurns = 0;
        uint64_t BacklogWindows = 0, BacklogTurns = 0, FillWindows = 0, FillTurns = 0;
        uint64_t Turns = 0, Faults = 0, Overruns = 0;
        bool Waiting = false;
        KmonLatencyHistogram Wait, SignalToClaim, Service;
        WaitStats Blocking;
        ResumeStats Resume;
    };

    // Called at the worker's ordinary or in-window poll boundary.
    // No scheduler or producer callback runs with this mutex held.
    void ObservePoll(bool extra, uint64_t at)
    {
        std::lock_guard<std::mutex> lock(Mutex);
        Counters.Resume.Poll(extra, at);
    }

    Snapshot Read() const
    {
        std::lock_guard<std::mutex> lock(Mutex);
        return Counters;
    }

    template<class Ready, class Execute>
    void Window(uint32_t delay, uint64_t due, bool healthy, Ready ready, Execute execute,
        WaitTrace* trace = nullptr, bool backlog = false, std::optional<uint64_t> fillAfterPops = {},
        FillTiming timing = FillTiming::Immediate)
    {
        const auto start = GetTickCount64();
        const auto end = start + delay;
        const auto localDue = timing == FillTiming::Immediate ? start : start + delay / 2;
        const bool holdEntry = backlog && timing == FillTiming::BacklogAndFillMidpoint;
        auto waitingSince = start;
        uint64_t waiting = 0;
        std::unique_lock<std::mutex> lock(Mutex);
        auto& s = Counters;
        if (trace) { trace->StartMs = start; trace->BacklogTurn = false; trace->ObservedFill.reset(); }
        const auto priorClaims = s.Claims;
        ++s.Windows;
        if (!healthy) { ++s.Suppressed; }
        else if (backlog) { ++s.BacklogWindows; }
        bool enabled = healthy;
        bool filled = false;
        // Watch only a queue below its fill threshold at the entry sample.
        // No pop may separate that observation from the insertion.
        const auto fillReady = [&]
        {
            return enabled && !backlog && fillAfterPops && LatestFill && LatestFill->Pops == *fillAfterPops;
        };
        const auto serve = [&](uint64_t begin)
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
        };
        for (;;)
        {
            const auto decidedUs = ObservationPublicationNowUs();
            const auto now = GetTickCount64();
            const auto action = Decide(now, end, due, enabled, Mask, Closed);
            if (!filled && fillReady())
            {
                filled = true;
                ++s.FillWindows;
                if (trace) { trace->ObservedFill = LatestFill; trace->FillSeenUs = decidedUs; }
            }
            if (action == Action::Stop || action == Action::Finish)
            {
                ++(action == Action::Stop ? s.Interrupted : s.Completed);
                s.Wait.Add(waiting + (now - waitingSince));
                return;
            }
            if (action == Action::Offer)
            {
                // Take pressure immediately. Keep file hints, including their
                // original latency, until a claim at or after the sweep time.
                const unsigned claimed = now < due ? Pressure : Mask;
                Mask &= ~claimed;
                const Notice hint{claimed, WaitCrossings, RaisedUs, now, Mask};
                const auto first = claimed == Pressure ? FirstPage : !(claimed & Pressure) ?
                    FirstFile : (std::min)(FirstFile, FirstPage);
                if (claimed & Pressure) { ++s.PageClaims; FirstPage = WaitCrossings = RaisedUs = 0; }
                if (claimed & (Metadata | Content)) { FirstFile = 0; }
                ++s.Claims;
                s.SignalToClaim.Add(now - first);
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
                    if (hint.Mask == Pressure) { ++s.PageOnlyTurns; }
                    serve(begin);
                }
                waitingSince = GetTickCount64();
                continue;
            }
            // Unfinished work at entry or a fresh threshold crossing.
            // Prefer writer claims and any file due within this window.
            // Reuse only an otherwise idle turn, without consuming a hint.
            const bool holdLocal = (filled || holdEntry) && now < localDue && action == Action::WaitForNotice;
            if ((backlog || filled) && !holdLocal && action == Action::WaitForNotice)
            {
                ++(filled ? s.FillTurns : s.BacklogTurns);
                if (trace) { trace->BacklogTurn = true; trace->BacklogMs = now; }
                waiting += now - waitingSince;
                serve(now);
                waitingSince = GetTickCount64();
                continue;
            }
            // All waits share the original end. Recheck after an early
            // wake or a spurious notification. Failed ordinary turns and
            // completed extra turns can only be interrupted by stop.
            // While holding local work, keep file and writer notices armed. The
            // observed crossing is not a new post and must not wake us again.
            const auto until = action == Action::WaitForDue ? due : holdLocal ? localDue : end;
            s.Resume.End(false);
            WaitSample sample{action, decidedUs, now, until, s.Claims - priorClaims};
            // An absolute steady deadline also covers a deschedule between
            // the entry sample and the condition variable implementation.
            using Deadline = std::chrono::time_point<std::chrono::steady_clock, std::chrono::microseconds>;
            const Deadline deadline{std::chrono::microseconds(sample.DeadlineUs())};
            sample.EnterUs = ObservationPublicationNowUs();
            if (!sample.Expired())
            {
                s.Waiting = true;
                // Arm exactly the predicates that can change this decision.
                // Stop and the first matching post survive the unlock gap.
                WatchWriter = action != Action::WaitForEnd;
                WatchFile = action == Action::WaitForNotice && due < end;
                if (action == Action::WaitForNotice && !backlog && !filled) { WatchFill = fillAfterPops; }
                FirstPost = {};
                // Only the owned wake study takes extra clock readings. The consumer
                // sets this under Mutex before unlocking and clears it after relock.
                MeasureGate = trace && trace->MeasureGate;
                MeasureRelease = MeasureGate && trace->MeasureRelease;
                lock.unlock();
                bool signalled;
                {
                    if (MeasureGate) { sample.GateRequestUs = ObservationPublicationNowUs(); }
                    std::unique_lock<std::mutex> gate(WaitMutex);
                    if (MeasureGate)
                    {
                        sample.GateAcquiredUs = ObservationPublicationNowUs();
                        sample.PostedAtEntry = FirstPost.Kind != Post::None;
                    }
                    signalled = Changed.wait_until(gate, deadline, [&]
                    {
                        // Only the owned phase study samples the predicate. The
                        // interval includes any wait and reacquisition of WaitMutex.
                        if (trace && trace->MeasurePredicate)
                        {
                            sample.LastCheckUs = ObservationPublicationNowUs();
                            if (++sample.PredicateChecks == 1) { sample.FirstCheckUs = sample.LastCheckUs; }
                        }
                        return Closed || FirstPost.Kind != Post::None;
                    });
                    const auto wake = ObservationPublicationNowUs();
                    if (action == Action::WaitForEnd) { sample.EndWakeUs = wake; }
                    else
                    {
                        sample.NoticeWakeUs = wake;
                        sample.ObservedAtWake = FirstPost.Kind != Post::None;
                    }
                }
                lock.lock();
                sample.ReturnUs = ObservationPublicationNowUs();
                sample.First = FirstPost;
                WatchFile = WatchWriter = MeasureGate = MeasureRelease = false;
                WatchFill.reset();
                // As before, recheck under the state lock. A writer or file
                // can win during relock, even after the gate timed out.
                if (action != Action::WaitForEnd)
                {
                    signalled = Closed || (Mask & Pressure) ||
                        (action == Action::WaitForNotice && ((due < end && Mask) || (!filled && fillReady())));
                }
                s.Waiting = false;
                sample.Outcome = !signalled ? Wake::Timeout : Closed ? Wake::Stop :
                    action == Action::WaitForDue ? Wake::Writer :
                    (Mask & Pressure) || (due < end && Mask) ? Wake::Notice : Wake::FillReady;
            }
            else { sample.ReturnUs = sample.EnterUs; }
            sample.ReturnMs = GetTickCount64();
            s.Blocking.Add(sample);
            s.Resume.Returned(sample, Closed);
            if (trace) { trace->Add(sample); }
        }
    }

    std::wstring Json(std::wstring* waitLag = nullptr, std::wstring* waitPeak = nullptr,
        std::wstring* resume = nullptr) const
    {
        const auto s = Read();
        if (waitLag) { *waitLag = s.Blocking.LagJson(); }
        if (waitPeak) { *waitPeak = s.Blocking.PeakJson(); }
        if (resume) { *resume = s.Resume.Json(); }
        const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
        const auto h = [&](const KmonLatencyHistogram& x)
        {
            return L"{\"samples\":" + n(x.Samples) + L",\"max_ms\":" + n(x.MaximumMs) +
                L",\"p95_upper_ms\":" + n(x.UpperPercentile(95)) + L"}";
        };
        return L"{\"schema\":\"kn.analysis_idle.v4\",\"clock_domain\":\"GetTickCount64_ms\","
            L"\"backlog_policy\":\"ordinary_return\","
            L"\"maximum_extra_turns_per_window\":\"1\",\"hard_deadline_enforced\":false,\"windows\":" + n(s.Windows) +
            L",\"suppressed\":" + n(s.Suppressed) + L",\"completed\":" + n(s.Completed) +
            L",\"interrupted\":" + n(s.Interrupted) + L",\"metadata_signals\":" + n(s.MetadataSignals) +
            L",\"content_signals\":" + n(s.ContentSignals) + L",\"coalesced\":" + n(s.Coalesced) +
            L",\"claims\":" + n(s.Claims) + L",\"stale\":" + n(s.Stale) + L",\"late\":" + n(s.Late) +
            L",\"backlog_windows\":" + n(s.BacklogWindows) + L",\"backlog_turns\":" + n(s.BacklogTurns) +
            L",\"fill_windows\":" + n(s.FillWindows) + L",\"fill_turns\":" + n(s.FillTurns) +
            L",\"cancelled\":" + n(s.Cancelled) + L",\"turns\":" + n(s.Turns) + L",\"faults\":" + n(s.Faults) +
            L",\"overruns\":" + n(s.Overruns) + L",\"waiting\":" + (s.Waiting ? L"true" : L"false") +
            L",\"wait\":" + h(s.Wait) + L",\"signal_to_claim\":" + h(s.SignalToClaim) +
            L",\"page_pressure\":{\"signals\":" + n(s.PageSignals) + L",\"replaced\":" + n(s.PageReplaced) +
            L",\"claims\":" + n(s.PageClaims) + L",\"page_only_turns\":" + n(s.PageOnlyTurns) + L"}" +
            L",\"service\":" + h(s.Service) + L",\"blocking_waits\":" + s.Blocking.Json() + L"}";
    }

private:
    mutable std::mutex Mutex;
    // One consumer. Only it arms/disarms under Mutex, outside the wait.
    // Publishers hold Mutex then WaitMutex to change the predicate.
    // The consumer always releases WaitMutex before taking Mutex again.
    bool WatchFile = false, WatchWriter = false, MeasureGate = false, MeasureRelease = false;
    std::optional<uint64_t> WatchFill;
    std::mutex WaitMutex;
    std::condition_variable Changed;
    Publication FirstPost;

    void Publish(Post kind, uint64_t postedUs, uint64_t crossings = 0)
    {
        if (FirstPost.Kind != Post::None) { return; }
        {
            std::lock_guard<std::mutex> gate(WaitMutex);
            FirstPost = {kind, postedUs, ObservationPublicationNowUs(), crossings};
            Changed.notify_one();
            if (MeasureGate) { FirstPost.NotifyReturnUs = ObservationPublicationNowUs(); }
        }
        // The consumer may already have read Kind under WaitMutex. It copies
        // this separate field only after regaining Mutex, still held here.
        if (MeasureRelease) { FirstPost.GateReleasedUs = ObservationPublicationNowUs(); }
    }

    bool Closed = false;
    unsigned Mask = 0;
    uint64_t FirstFile = 0, FirstPage = 0, WaitCrossings = 0, RaisedUs = 0;
    std::optional<Fill> LatestFill;
    Snapshot Counters;
};
