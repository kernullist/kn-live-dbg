#include "../user/ImageReferencePreparation.h"
#include "../user/KmonAnalysisIdle.h"
#include "../user/McpJson.h"
#include "../user/ContentHash.h"
#include <chrono>
#include <future>
#include <iostream>
#include <mutex>
#include <thread>

namespace
{
    using Engine = ImageReferencePreparation;
    bool Wait(const std::function<bool()>& ready)
    {
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        for (;;)
        {
            if (ready()) { return true; }
            if (std::chrono::steady_clock::now() >= until) { return false; }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
    std::wstring Text(const std::wstring& json, const wchar_t* key)
    { std::wstring value; mcpjson::GetString(json, key, &value); return value; }
    Engine::Request Work(uint32_t pid, uint64_t address, uint64_t first = 0)
    {
        Engine::Request request;
        request.Identity.BootId = L"synthetic:preparation-core"; request.Identity.ProcessId = pid; request.Identity.CreateTime = 1;
        request.Key = std::to_wstring(pid) + L":" + std::to_wstring(address);
        request.Path = L"synthetic:unopened.exe"; request.Base = address; request.Episode = address; request.FirstSeen = first;
        return request;
    }
}

#if defined(KN_PREPARATION_TEST)
namespace
{
    std::atomic<bool> ObserveContentChecks{false};
    std::atomic<unsigned> IdleWorkers{0}, BusyChecks{0}, LeaseChecks{0}, InvalidChecks{0};
    std::atomic<bool> HoldWorkers{false};
    thread_local bool HoldSubmit = false;
    std::atomic<bool> Parked{false}, Proceed{false}, TimedOut{false};
}

void PreparationContentCheckForTest(size_t worker, size_t running, size_t ready, uint64_t delay) noexcept
{
    if (!ObserveContentChecks) { return; }
    if (worker >= Engine::WorkerCount || delay > Engine::ContentReadyLifetimeMs) { ++InvalidChecks; }
    else if (running)
    {
        if (delay > 100) { ++InvalidChecks; }
        ++BusyChecks;
    }
    else if (ready) { ++LeaseChecks; }
    else
    {
        if (delay != Engine::ContentReadyLifetimeMs) { ++InvalidChecks; }
        IdleWorkers.fetch_or(1u << worker);
    }
}

void PreparationBeforeWaitForTest() noexcept
{
    if (HoldWorkers && !Wait([] { return !HoldWorkers.load(); })) { TimedOut = true; }
}

void PreparationSubmitReleasedForTest() noexcept
{
    if (!HoldSubmit) { return; }
    Parked = true;
    if (!Wait([] { return Proceed.load(); })) { TimedOut = true; }
}
#endif

int wmain(int argc, wchar_t** argv)
{
    unsigned checks = 0, failures = 0;
    const auto check = [&](bool ok, const char* name)
    { ++checks; if (!ok) { ++failures; std::cerr << "[reference.prepare] FAIL " << name << '\n'; } return ok; };
    std::wstring capacity, resultBound, native, admissions, dispatch, fixed, content, expired;
    std::wstring heldWorkers, cancelledWorker, expiredWithQueue, stoppedSubmit, freshDispatch;
    try
    {
        {
            using Idle = KmonAnalysisIdle;
            using Reason = Idle::Action;
            using Wake = Idle::Wake;
            // Deliberately offset clocks. Time spent getting to the wait
            // reduces its remaining allowance, even across an exact tie.
            Idle::WaitSample delayed{Reason::WaitForDue, 8000, 1100, 1125, 0};
            delayed.EnterUs = 32000;
            check(delayed.DeadlineUs() == 33000 && !delayed.Expired() &&
                delayed.DeadlineUs() - delayed.EnterUs == 1000, "preemption-spends-remaining-wait");
            delayed.EnterUs = 33000;
            check(delayed.Expired(), "exact-deadline-never-starts-another-wait");
            delayed.EnterUs = delayed.ReturnUs = 71000;
            Idle::WaitStats totals;
            totals.Add(delayed);
            check(delayed.Expired() && totals.Expired == 1 && totals.ReturnLagUs.MaximumMs == 38000 &&
                !totals.BlockedUs.Samples, "expired-request-only-charged-to-return-lag");
            delayed.EnterUs = delayed.ReturnUs = 33000;
            totals.Add(delayed);
            check(totals.ForDue == 2 && totals.DueLag.Late == 1 && totals.DueLag.SkippedUs == 38000 &&
                totals.DueLag.TotalUs == 38000 && !totals.DueLag.NoPostUs && !totals.DueLag.RelockUs,
                "expired-tie-has-no-lag-or-gate");
            const auto record = [&](uint64_t notifyUs, uint64_t gateUs, uint64_t backUs, bool seen)
            {
                Idle::WaitSample sample{Reason::WaitForNotice, 8000, 1100, 1125, 0};
                sample.EnterUs = 8500;
                sample.First = {Idle::Post::File, notifyUs - 1, notifyUs};
                sample.ObservedAtWake = seen;
                sample.NoticeWakeUs = gateUs;
                sample.ReturnUs = backUs;
                sample.Outcome = Wake::Notice;
                totals.Add(sample);
            };
            record(32000, 32990, 33000, true); // Returned exactly at the deadline.
            record(32999, 33017, 33025, true);
            record(33019, 33047, 33058, true);
            record(33012, 33004, 33060, false); // Post only seen after the wait lock was released.
            record(32970, 32990, 33007, true);  // Only reacquisition crossed the deadline.
            const auto& notices = totals.NoticeLag;
            check(totals.ForNotice == 5 && notices.Late == 4 && notices.TotalUs == 150 && notices.MaximumUs == 60 &&
                !notices.SkippedUs && notices.NoPostUs == 4 && notices.BeforeNotifyUs == 19 &&
                notices.AfterNotifyUs == 45 && notices.RelockUs == 82, "charge-only-the-overdue-suffix-by-observed-post");
            Idle::WaitSample stop{Reason::WaitForEnd, 8000, 1100, 1125, 0};
            stop.EnterUs = 12000;
            stop.EndWakeUs = 33042;
            stop.ReturnUs = 33049;
            stop.Outcome = Wake::Stop;
            totals.Add(stop);
            check(totals.EndLag.TotalUs == 49 && totals.EndLag.NoPostUs == 42 && totals.EndLag.RelockUs == 7 &&
                mcpjson::ValidateDocument(totals.LagJson()), "stop-only-wait-partitions-late-return");
            Idle::WaitTrace bounded;
            for (size_t i = 0; i < bounded.Samples.size(); ++i) { bounded.Add(delayed); }
            check(!bounded.Overflow, "exact-trace-capacity");
            bounded.Add(delayed);
            check(bounded.Overflow && bounded.Count == bounded.Samples.size(), "no-silent-trace-truncation");

            Idle idle;
            Idle::WaitTrace observed;
            const auto run = [&](uint64_t due, bool healthy)
            {
                idle.Window(60000, due, healthy, [](const Idle::Notice& hint) { return hint.Mask == Idle::Metadata; },
                    [](uint64_t) { return true; }, &observed);
            };
            std::thread consumer(run, 0, true);
            const bool waiting = Wait([&] { return idle.Read().Waiting; });
            idle.Notify(false);
            const bool resumed = Wait([&]
            {
                const auto s = idle.Read();
                return s.Waiting && s.Service.Samples == 1 && s.Blocking.Notices == 1;
            });
            idle.RequestStop();
            consumer.join();
            const auto stopped = idle.Read();
            check(waiting && resumed && observed.Count == 2 && !observed.Overflow &&
                observed.Samples[0].Reason == Reason::WaitForNotice && observed.Samples[0].Outcome == Wake::Notice &&
                observed.Samples[1].Reason == Reason::WaitForEnd && observed.Samples[1].Outcome == Wake::Stop &&
                observed.Samples[1].ClaimsBefore == 1 && observed.Samples[0].ReturnUs <= observed.Samples[1].DecidedUs &&
                observed.Samples[0].UntilMs == observed.Samples[1].UntilMs && stopped.Interrupted == 1 &&
                stopped.Blocking.Stops == 1 && stopped.Blocking.BlockedUs.Samples == 2,
                "notified-turn-reuses-deadline-then-stop-interrupts-final-wait");
            idle.Reset();
            const auto clear = idle.Read().Blocking;
            check(!clear.ForEnd && !clear.ForNotice && clear.LagJson() == Idle::WaitStats{}.LagJson(),
                "reset-clears-all-wait-lag");
            observed = {};
            idle.Notify(true);
            const auto due = GetTickCount64() + 30000;
            std::thread pending(run, due, true);
            const bool beforeDue = Wait([&] { return idle.Read().Waiting; });
            idle.RequestStop();
            pending.join();
            check(beforeDue && observed.Count == 1 && observed.Samples[0].Reason == Reason::WaitForDue &&
                observed.Samples[0].UntilMs == due && observed.Samples[0].Outcome == Wake::Stop &&
                !idle.Read().Claims && !idle.Read().Blocking.Notices, "stop-during-due-wait-releases-consumer");
            idle.Reset();
            observed = {};
            idle.Notify(false);
            std::thread suppressed(run, 0, false);
            const bool held = Wait([&] { return idle.Read().Waiting; });
            idle.RequestStop();
            suppressed.join();
            check(held && observed.Count == 1 && observed.Samples[0].Reason == Reason::WaitForEnd &&
                observed.Samples[0].Outcome == Wake::Stop && !idle.Read().Turns && idle.Read().Suppressed == 1,
                "failed-boundary-suppresses-notice-without-suppressing-stop");
        }
#if defined(KN_PREPARATION_TEST)
        {
            // Observe the actual registration under the queue lock. Keep
            // ticket 1 running until the other worker has parked again.
            std::atomic<bool> entered{false}, release{false};
            Engine engine(Engine::Kind::Content, [&](const auto& request, const auto& stop, auto&, auto&)
            {
                if (request.Base == 1)
                {
                    entered = true;
                    if (!Wait([&] { return release.load() || stop.load(); })) { TimedOut = true; }
                }
                return Engine::Outcome::Unavailable;
            });
            ObserveContentChecks = true;
            engine.Start();
            const auto parked = [&]
            {
                return Wait([&] { return Text(engine.Json(), L"worker_waiters") == L"2"; });
            };
            check(parked() && IdleWorkers == 3 && InvalidChecks.exchange(0) == 0, "empty content pool uses full lease interval");
            const auto first = engine.Submit(Work(500, 1));
            check(first.Id == 1 && Wait([&] { return entered.load(); }), "submission wakes parked content worker");
            const auto second = engine.Submit(Work(500, 2));
            check(second.Id == 2 && Wait([&]
            {
                return BusyChecks && engine.IsReady(second.Id) && Text(engine.Json(), L"worker_waiters") == L"1";
            }) && !InvalidChecks, "busy peer keeps bounded expiry recheck");
            check(engine.Take(second.Id) != nullptr, "second ticket finishes first");
            release = true;
            check(parked() && LeaseChecks && engine.Take(first.Id) && !InvalidChecks && !TimedOut,
                "ready content lease retains expiry and pickup");
            engine.Reset();
            IdleWorkers = 0;
            engine.Start();
            check(parked() && IdleWorkers == 3 && !InvalidChecks, "reset registers both idle workers");
            engine.RequestStop();
            engine.Join();
            ObserveContentChecks = false;
            check(Text(engine.Json(), L"worker_waiters") == L"0", "stop interrupts full content wait");
        }
        for (auto kind : {Engine::Kind::Metadata, Engine::Kind::Content})
        {
            Engine engine(kind, [](const auto&, const auto&, auto&, auto&) { return Engine::Outcome::Unavailable; });
            check(engine.WorkerDeliveryForTest().empty() && engine.FinishWorkerActivityForTest().empty() &&
                engine.EnableWorkerDeliveryForTest(true) &&
                !engine.EnableWorkerDeliveryForTest(), "delivery tracing requires one explicit opt-in");
            struct ReleaseWorkers { ~ReleaseWorkers() { HoldWorkers = false; } } release;
            HoldWorkers = true;
            const auto first = engine.Submit(Work(500, 1));
            check(first.Id == 1 && Text(engine.Json(), L"worker_waiters") == L"0", "queued before registration");
            HoldWorkers = false;
            const auto consume = [&](uint64_t id)
            {
                return Wait([&] { return engine.IsReady(id); }) && engine.Take(id) &&
                    Wait([&] { return Text(engine.Json(), L"worker_waiters") == L"2"; });
            };
            check(consume(1) && !TimedOut, "no registered worker needed for initial predicate");
            for (uint64_t id = 2; id <= 4; ++id)
            {
                check(engine.WorkerDeliveryForTest().empty() && engine.FinishWorkerActivityForTest().empty(),
                    "reject partial delivery trace");
                check(engine.Submit(Work(500, id)).Id == id && consume(id), "two registered workers before submit");
            }
            const auto activity = engine.FinishWorkerActivityForTest();
            check(!activity.empty() && mcpjson::ValidateDocument(activity) && activity == engine.FinishWorkerActivityForTest() &&
                activity.find(L"synthetic") == std::wstring::npos && Text(activity, L"period_ms") == L"2" &&
                Text(activity, L"capacity") == L"1024" && !Text(activity, L"round_count").empty(),
                "bounded worker counters and idempotent observer close");
            const auto trace = engine.WorkerDeliveryForTest();
            const auto count = [&](const std::wstring& token)
            {
                size_t hits = 0;
                for (size_t i = trace.find(token); i != std::wstring::npos; i = trace.find(token, i + token.size()))
                { ++hits; }
                return hits;
            };
            check(mcpjson::ValidateDocument(trace) && count(L"\"waiter_mask\":\"0\"") == 1 &&
                count(L"\"last_false_us\":null") == 1 && count(L"\"waiter_mask\":\"3\"") == 3 &&
                trace.find(L"synthetic") == std::wstring::npos, "bounded delivery distinguishes initial and registered waits");
            check(engine.Submit(Work(500, 5)).Id == 5 && consume(5) && engine.WorkerDeliveryForTest().empty() &&
                engine.FinishWorkerActivityForTest().empty(),
                "fifth admission invalidates fixture instead of truncating");
            engine.Reset();
            check(engine.EnableWorkerDeliveryForTest(true) && engine.Submit(Work(502, 1)).Id == 1 && consume(1),
                "new observer after reset");
            engine.RequestStop();
            engine.Join();
            engine.Join();
            check(engine.FinishWorkerActivityForTest().empty(), "incomplete run joins observer and both workers");
            engine.Reset();
            engine.Start();
            check(!engine.EnableWorkerDeliveryForTest() && engine.WorkerDeliveryForTest().empty(),
                "reset clears tracing and live workers refuse opt-in");
        }
#endif
        {
            std::atomic<unsigned> running{0};
            Engine engine([&](const auto&, const auto& stop, auto&, auto&)
            { ++running; while (!stop.load()) { std::this_thread::yield(); } return Engine::Outcome::Cancelled; });
            for (unsigned i = 0; i < 64; ++i)
            {
                check(engine.Submit(Work(100 + i / 8, 0x1000 + i * 4096)).Status == Engine::Admission::Queued, "bounded admission");
                if (i == 7) { check(engine.Submit(Work(100, 0x100000)).Status == Engine::Admission::SubjectLimit, "inflight counts toward subject quota"); }
            }
            check(Wait([&] { return running.load() == 2; }), "observed actual workers before shutdown");
            unsigned started = 0, queued = 0;
            for (uint64_t id = 1; id <= 64; ++id)
            {
                const auto t = engine.InspectDeliveryForTest(id);
                if (t.Id == id && t.Episode == id * 4096 && t.QueuedUs && !t.FinishedUs && !t.ReadyUs && !t.TakenUs)
                {
                    if (!t.StartedUs) { ++queued; }
                    else if (t.StartedUs >= t.QueuedUs) { ++started; }
                }
            }
            check(started == 2 && queued == 62 && !engine.InspectDeliveryForTest(65).Id,
                "held workers expose only synchronized timestamps for their own tickets");
            check(engine.Submit(Work(999, 0x1000)).Status == Engine::Admission::GlobalLimit, "global includes queued and running");
            auto invalid = Work(999, 0x2000); invalid.FirstSeen = UINT64_MAX;
            check(engine.Submit(invalid).Status == Engine::Admission::Invalid, "future discovery rejected");
            invalid.FirstSeen = 0; invalid.Path.push_back(L'\0'); invalid.Path += L"different-file.exe";
            check(engine.Submit(invalid).Status == Engine::Admission::Invalid, "Win32 NUL truncation cannot change the requested path scope");
            engine.RequestStop(); engine.Join();
            check(!engine.InspectDeliveryForTest(1).Id, "cancelled entry cannot supply a prior interval");
            capacity = engine.Json();
            check(Text(capacity, L"resident") == L"0" && Text(capacity, L"cancelled_queued") == L"62" &&
                engine.Submit(Work(999, 0x3000)).Status == Engine::Admission::Stopping, "join closes every admitted owner and rejects restart");
            engine.Reset();
            check(Text(engine.Json(), L"resident") == L"0" && Text(engine.Json(), L"admitted") == L"0", "owner reset opens a fresh ledger");
        }
        {
            Engine engine([](const auto&, const auto&, auto&, auto&) { return Engine::Outcome::Unavailable; });
            for (unsigned i = 0; i < 10; ++i) { check(engine.Submit(Work(200 + i, 0x1000 + i * 4096)).Status == Engine::Admission::Queued, "result-bound input"); }
            check(Wait([&] { return Text(engine.Json(), L"ready") == L"4"; }), "four completion slots reached");
            check(Text(engine.Json(), L"running") == L"0" && Text(engine.Json(), L"queued") == L"6", "ready backlog stops new parser work");
            unsigned published = 0;
            for (uint64_t id = 1; id <= 10; ++id)
            {
                const auto t = engine.InspectDeliveryForTest(id);
                if (t.Id == id && t.StartedUs && t.StartedUs <= t.FinishedUs &&
                    t.FinishedUs <= t.ReadyUs && !t.TakenUs) { ++published; }
            }
            check(published == 4 && !engine.LastDeliveryForTest().Id, "inspection leaves all ready slots occupied");
            auto first = engine.Take();
            check(first != nullptr && Wait([&] { return Text(engine.Json(), L"ready") == L"4"; }), "consumption releases exactly one completion slot");
            if (!first) { throw std::runtime_error("missing result"); }
            const auto transfer = engine.LastDeliveryForTest();
            check(engine.InspectDeliveryForTest(first->Id).TakenUs == transfer.TakenUs &&
                !engine.InspectDeliveryForTest(11).Id && !engine.InspectDeliveryForTest(0).Id,
                "last transfer only matches its ticket");
            check(transfer.Id == first->Id && transfer.Episode == first->Work.Episode &&
                transfer.QueuedUs <= transfer.StartedUs && transfer.StartedUs <= transfer.FinishedUs &&
                transfer.FinishedUs <= transfer.ReadyUs && transfer.ReadyUs <= transfer.TakenUs &&
                transfer.TakenUs == first->Transit.TakenUs && transfer.TakenUs != 0,
                "ticket, episode and ordering at failed transfer before disposition");
            engine.Disposition(*first, true);
            engine.Abandon(10); // Still queued after at most five starts.
            engine.Abandon(first->Id == 1 ? 2 : 1); // One of the initial four ready results.
            check(Wait([&] { return Text(engine.Json(), L"ready") == L"4"; }), "ready abandonment releases capacity");
            resultBound = engine.Json();
            check(Text(resultBound, L"cancelled_queued") == L"1" && Text(resultBound, L"discarded_ready") == L"1", "queued and ready abandonment distinguished");
        }
        {
            // Both workers must be inside the actual condition wait before
            // the consumer returns two output slots. Keep the next loaders
            // in flight so one worker cannot satisfy both assertions.
            std::atomic<unsigned> entered{0};
            Engine engine([&](const auto& work, const auto& stop, auto&, auto&)
            {
                if (work.Base <= 4) { return Engine::Outcome::Unavailable; }
                ++entered;
                while (!stop.load()) { std::this_thread::sleep_for(std::chrono::milliseconds(1)); }
                return Engine::Outcome::Cancelled;
            });
            const auto parked = [&]
            {
                const auto snapshot = engine.Json();
                return Text(snapshot, L"ready") == L"4" && Text(snapshot, L"worker_waiters") == L"2";
            };
            for (unsigned i = 1; i <= 4; ++i)
            { check(engine.Submit(Work(420, i)).Id == i, "initial dispatch"); }
            if (!check(Wait(parked), "workers parked with four results")) { throw std::runtime_error("park"); }
            for (unsigned i = 5; i <= 7; ++i)
            { check(engine.Submit(Work(420, i)).Id == i, "queue behind full slots"); }
            check(parked() && !entered.load() && !engine.Take(8), "full slots preserve queued work");
            auto first = engine.Take(2);
            auto second = engine.Take(4);
            if (!check(first && second && first->Id == 2 && second->Id == 4 &&
                Wait([&] { return entered.load() == 2; }), "two takes restart two distinct workers"))
            { throw std::runtime_error("concurrent slot release"); }
            heldWorkers = engine.Json();
            engine.Abandon(5);
            check(Wait([&] { return entered.load() == 3; }) && !engine.Contains(5) && engine.Contains(7),
                "cancelled running request frees capacity for the last ticket");
            cancelledWorker = engine.Json();
            engine.RequestStop();
            engine.Join();
            check(Text(engine.Json(), L"resident") == L"0" && Text(engine.Json(), L"worker_waiters") == L"0",
                "stop releases all waiters and pending owners");
            engine.Reset();
            check(engine.Submit(Work(420, 1)).Id == 1 && Wait([&] { return engine.IsReady(1); }) &&
                engine.Take(1) && Wait([&] { return Text(engine.Json(), L"worker_waiters") == L"2"; }),
                "reset, cold dispatch and silent last transfer");
            engine.RequestStop();
            engine.Join();
            check(Text(engine.Json(), L"worker_waiters") == L"0", "stop wakes both parked workers");
        }
        {
            // No explicit take, abandon or new submission can wake this
            // backlog. Let the normal content lease expiry release slots.
            Engine engine(Engine::Kind::Content, [](const auto&, const auto&, auto&, auto&)
            { return Engine::Outcome::Unavailable; });
            for (unsigned i = 1; i <= 6; ++i)
            { check(engine.Submit(Work(421, i)).Id == i, "expiry backlog admission"); }
            check(Wait([&]
            {
                const auto snapshot = engine.Json();
                return Text(snapshot, L"ready") == L"4" && Text(snapshot, L"queued") == L"2" &&
                    Text(snapshot, L"worker_waiters") == L"2";
            }), "both parked before content expiry");
            check(Wait([&]
            {
                const auto snapshot = engine.Json();
                return Text(snapshot, L"expired_ready") == L"4" && Text(snapshot, L"ready") == L"2" &&
                    Text(snapshot, L"queued") == L"0";
            }), "two replacement tickets published after expiry");
            expiredWithQueue = engine.Json();
        }
        {
            std::atomic<unsigned> entered{0}; std::atomic<bool> release{false};
            std::mutex orderMutex; std::vector<std::pair<uint32_t, uint64_t>> order;
            Engine engine([&](const auto& work, const auto& stop, auto&, auto&)
            {
                if (work.Identity.ProcessId < 100)
                {
                    ++entered;
                    while (!stop.load() && !(work.Identity.ProcessId == 90 && release.load())) { std::this_thread::yield(); }
                    return stop.load() ? Engine::Outcome::Cancelled : Engine::Outcome::Unavailable;
                }
                std::lock_guard<std::mutex> lock(orderMutex);
                order.emplace_back(work.Identity.ProcessId, work.Base);
                return Engine::Outcome::Unavailable;
            });
            check(engine.Submit(Work(90, 0x1000)).Status == Engine::Admission::Queued &&
                engine.Submit(Work(91, 0x2000)).Status == Engine::Admission::Queued && Wait([&] { return entered.load() == 2; }), "two dispatch gates observed");
            const auto now = GetTickCount64();
            const auto origin = now > 1000 ? now - 1000 : 0;
            for (unsigned i = 0; i < 20; ++i)
            {
                const uint32_t pid = 100 + i % 4;
                const uint64_t address = 0x10000 + i * 4096, queued = origin + i;
                check(engine.Submit(Work(pid, address, origin), queued).Status == Engine::Admission::Queued, "fixed FIFO cohort admitted");
                if (!admissions.empty()) { admissions += L","; }
                admissions += L"{\"pid\":" + std::to_wstring(pid) + L",\"base\":" + std::to_wstring(address) + L",\"queued\":" + std::to_wstring(queued) + L"}";
            }
            release.store(true);
            unsigned consumed = 0;
            check(Wait([&]
            {
                while (auto value = engine.Take()) { engine.Disposition(*value, true); ++consumed; }
                return consumed == 21;
            }), "single free worker completes all admitted subjects");
            fixed = engine.Json();
            engine.RequestStop(); engine.Join();
            check(Text(engine.Json(), L"debt_loans") == Text(fixed, L"debt_loans"), "shutdown preserves dispatch history");
            check(order.size() == 20, "each cohort item dispatched exactly once");
            for (const auto& value : order)
            {
                if (!dispatch.empty()) { dispatch += L","; }
                dispatch += L"{\"pid\":" + std::to_wstring(value.first) + L",\"base\":" + std::to_wstring(value.second) + L"}";
            }
        }
        {
            wchar_t executable[32768]{};
            check(GetModuleFileNameW(nullptr, executable, 32768) != 0, "owned native reference path");
            Engine engine;
            auto request = Work(100, 0x140000000ull); request.Path = executable;
            check(engine.Submit(request).Status == Engine::Admission::Queued, "native preparation admitted");
            std::unique_ptr<Engine::Result> ready;
            check(Wait([&] { ready = engine.Take(); return ready != nullptr; }), "native preparation completion observed");
            check(ready && ready->Status == Engine::Outcome::Prepared && ready->Value &&
                ready->Value->Reference.HasFileIdentity && !ready->Value->Sweep.Ranges.empty(), "native metadata and unobserved executable ranges");
            if (ready) { engine.Disposition(*ready, true); }
            native = engine.Json();
            std::atomic<bool> cancelled{true}; executable_image::DiskPeMetadata metadata; metadata.SizeOfImage = 1;
            check(!executable_image::ReadDiskPeMetadataCancelable(executable, &metadata, nullptr, cancelled) && metadata.SizeOfImage == 0,
                "cancelled native parser cannot return stale caller metadata");
            check(executable_image::ReadDiskPeMetadata(executable, &metadata, nullptr) && metadata.SizeOfImage != 0,
                "cancellation scope does not contaminate later ordinary parsing");
            using Identity = executable_image::DiskIdentityResult;
            const auto compare = [&](HANDLE file, Identity expected, const char* label)
            {
                check(executable_image::CompareDiskFileIdentity(file, metadata) == expected &&
                    executable_image::DiskFileIdentityMatches(file, metadata) == (expected == Identity::Same), label);
            };
            compare(INVALID_HANDLE_VALUE, Identity::Unavailable, "no open file is not a mismatch");
            const auto file = CreateFileW(executable, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
            if (file == INVALID_HANDLE_VALUE) { throw std::runtime_error("identity fixture open"); }
            compare(file, Identity::Same, "original metadata matches the running fixture");
            metadata.HasFileIdentity = false;
            compare(file, Identity::Unavailable, "no recorded identity is not a mismatch");
            metadata.HasFileIdentity = true;
            metadata.FileIdentity.nFileSizeLow ^= 1;
            compare(file, Identity::Different, "a different recorded size invalidates the reference");
            metadata.FileIdentity.nFileSizeLow ^= 1;
            check(metadata.HasFileBasicIdentity, "owned file has extended identity");
            metadata.FileBasicIdentity.ChangeTime.QuadPart ^= 1;
            compare(file, Identity::Different, "different extended change time invalidates the reference");
            metadata.HasFileBasicIdentity = false;
            compare(file, Identity::Same, "unrecorded extended fields are not compared");
            check(CloseHandle(file) != FALSE, "identity fixture closed");
        }
        {
            wchar_t executable[32768]{}, directory[MAX_PATH]{}, path[MAX_PATH]{};
            if (!GetModuleFileNameW(nullptr, executable, 32768) || !GetTempPathW(MAX_PATH, directory) ||
                !GetTempFileNameW(directory, L"knc", 0, path)) { throw std::runtime_error("owned content fixture"); }
            struct Cleanup { const wchar_t* Path; ~Cleanup() { DeleteFileW(Path); } } cleanup{path};
            if (!CopyFileW(executable, path, FALSE)) { throw std::runtime_error("owned executable copy"); }
            const auto writable = [&]
            {
                const auto file = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    nullptr, OPEN_EXISTING, 0, nullptr);
                if (file == INVALID_HANDLE_VALUE) { return false; }
                CloseHandle(file); return true;
            };
            const auto idle = std::make_shared<KmonAnalysisIdle>();
            Engine engine(Engine::Kind::Content, Engine::Loader{}, idle);
            check(engine.IdleForHandoff(), "new content pool has no work");
            uint64_t staleCount = 0;
            const auto stale = [&]
            {
                idle->Window(200, 0, true, [&](const KmonAnalysisIdle::Notice& hint)
                {
                    check(hint.Mask == KmonAnalysisIdle::Content, "only content published");
                    return engine.HasReady();
                }, [](uint64_t) { return false; });
                ++staleCount;
                check(!engine.HasReady() && idle->Read().Stale == staleCount && !idle->Read().Turns,
                    "no extra work after take or expiry");
            };
            auto work = Work(404, 0x140000000ull); work.Path = path;
#if defined(KN_PREPARATION_TEST)
            // Hold the producer after unlocking but before Submit returns.
            // Abandonment must release the temporary file while its producer
            // is still parked, even if no consumer takes ownership.
            {
                Engine race(Engine::Kind::Content);
                race.Start();
                const auto registered = [&] { return Text(race.Json(), L"worker_waiters") == L"2"; };
                check(Wait(registered), "workers registered before first submission");
                auto producer = std::async(std::launch::async, [&]
                {
                    HoldSubmit = true;
                    return race.Submit(work);
                });
                struct Release
                {
                    ~Release() { Proceed = true; }
                } release;
                if (!check(Wait([] { return Parked.load(); }), "submit released queue lock"))
                { throw std::runtime_error("producer did not reach pause"); }
                auto peer = Work(405, 0x150000000ull);
                peer.Path = executable;
                const auto other = race.Submit(peer);
                check(other.Id == 2 && Wait([&] { return race.IsReady(1) && race.IsReady(2) && registered(); }) &&
                    !writable(), "both results ready while first producer parked");
                race.Abandon(1);
                check(!race.Contains(1) && writable(), "abandon closes file before submit returns");
                auto taken = race.Take(2);
                check(taken && taken->Status == Engine::Outcome::Prepared && taken->Id == other.Id,
                    "peer transfer before original submit returns");
                taken.reset();
                race.RequestStop();
                race.Join();
                stoppedSubmit = race.Json();
                Proceed = true;
                const auto ticket = producer.get();
                check(!TimedOut && ticket.Status == Engine::Admission::Queued && ticket.Id == 1 &&
                    Text(stoppedSubmit, L"resident") == L"0" && Text(stoppedSubmit, L"discarded_ready") == L"1" &&
                    Text(stoppedSubmit, L"worker_waiters") == L"0", "submit returning after stop preserves ticket");
                race.Reset();
                freshDispatch = race.Json();
            }
#endif
            const auto first = engine.Submit(work);
            check(first.Status == Engine::Admission::Queued && Wait([&] { return engine.IsReady(first.Id); }), "native content ready");
            check(!engine.IdleForHandoff(), "active lease reserves the pool against early admission");
            check(!engine.Take(first.Id + 1) && engine.Contains(first.Id) && !writable(), "exact-ticket take preserves neighbor and source lease");
            check(!engine.LastDeliveryForTest().Id, "wrong ticket and ready-only result never transfer");
            auto result = engine.Take(first.Id);
            ExecutableSweepReference snapshot;
            if (result && result->Value && result->Value->Content) { result->Value->Content->Capture(&snapshot); }
            check(result && result->Status == Engine::Outcome::Prepared && snapshot.Artifact &&
                snapshot.Artifact->Sha256 == ContentHash::Bytes(snapshot.Artifact->Bytes) && result->Value->Content->Unchanged(),
                "content worker retains and hashes actual source with final fence");
            if (result) { engine.Disposition(*result, true); }
            result.reset();
            check(writable() && snapshot.Artifact && !snapshot.Artifact->Bytes.empty(), "consumer release closes handles while immutable bytes survive");
            {
                const auto file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
                const std::unique_ptr<void, decltype(&CloseHandle)> owner(file == INVALID_HANDLE_VALUE ? nullptr : file, &CloseHandle);
                std::atomic<bool> cancel{true};
                std::wstring failure = path;
                ReferenceArtifact cancelled, ordinary, capped;
                check(owner && !cancelled.OpenHandleCancelable(file, &failure, cancel) &&
                    GetLastError() == ERROR_OPERATION_ABORTED && !cancelled.Snapshot() &&
                    failure == L"stage=input_check status=cancelled win32=995", "cancelled retention preserves its cause");
                check(!cancelled.OpenHandleCancelable(file, nullptr, cancel) && GetLastError() == ERROR_OPERATION_ABORTED,
                    "cancellation without diagnostics");
                check(!ordinary.OpenHandle(nullptr, &failure) && failure == L"stage=input_check status=invalid_handle" &&
                    !ordinary.OpenHandle(INVALID_HANDLE_VALUE, &failure) && failure == L"stage=input_check status=invalid_handle",
                    "invalid inputs do not report stale system errors");
                check(ordinary.OpenHandle(file, &failure) && failure.empty() && ordinary.Snapshot(),
                    "successful retention clears the previous failure");
                const auto retained = ordinary.Snapshot();
                check(!ordinary.OpenHandle(file, &failure) && failure == L"stage=input_check status=already_open" &&
                    ordinary.Snapshot() == retained, "a second open preserves the first lease");
                LARGE_INTEGER size{};
                check(GetFileSizeEx(file, &size) && size.QuadPart > 1 && !capped.OpenHandle(file, &failure, 1) &&
                    !capped.Snapshot() && failure == L"stage=read status=size_limit_exceeded file_bytes=" +
                        std::to_wstring(size.QuadPart) + L" limit_bytes=1 read_bytes=0", "report the effective caller limit");
            }
            {
                const auto file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    nullptr, OPEN_EXISTING, 0, nullptr);
                const std::unique_ptr<void, decltype(&CloseHandle)> owner(file == INVALID_HANDLE_VALUE ? nullptr : file, &CloseHandle);
                ReferenceArtifact blocked;
                std::wstring failure = path;
                check(owner && !blocked.OpenHandle(file, &failure) && GetLastError() == ERROR_SHARING_VIOLATION &&
                    failure == L"stage=lease_open status=reopen_failed win32=32" && !blocked.Snapshot(),
                    "incompatible writer keeps the reopen error without the path");
            }
            stale();
            const auto aging = engine.Submit(work);
            check(Wait([&] { return engine.IsReady(aging.Id); }) && !writable(), "unconsumed content owns bounded ready lease");
            check(Wait(writable) && !engine.Contains(aging.Id), "idle dispatcher expiry closes file without consumer query or stop");
            expired = engine.Json();
            check(engine.IdleForHandoff(), "expired content no longer blocks early admission");
            stale();
            check(engine.LastDeliveryForTest().Id == first.Id, "expiry cannot overwrite last transferred ticket");
            const auto large = CreateFileW(path, GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
            LARGE_INTEGER end{}; end.QuadPart = ReferenceArtifactMaxBytes + 1;
            const bool enlarged = large != INVALID_HANDLE_VALUE && SetFilePointerEx(large, end, nullptr, FILE_BEGIN) && SetEndOfFile(large);
            if (large != INVALID_HANDLE_VALUE) { CloseHandle(large); }
            check(enlarged, "owned oversized reference control");
            const auto oversize = engine.Submit(work);
            check(Wait([&] { return engine.IsReady(oversize.Id); }), "oversized content attempt completes");
            result = engine.Take(oversize.Id); snapshot = {};
            if (result && result->Value && result->Value->Content) { result->Value->Content->Capture(&snapshot); }
            check(result && result->Status == Engine::Outcome::Prepared && !snapshot.Artifact &&
                snapshot.CaptureStatus == L"retention_unavailable" && !writable() &&
                snapshot.Failure == L"stage=read status=size_limit_exceeded file_bytes=67108865 limit_bytes=67108864 read_bytes=0",
                "oversized file preserves the unretained lease and bounded failure");
            if (result) { engine.Disposition(*result, true); }
            result.reset(); content = engine.Json();
            engine.RequestStop(); engine.Join();
            check(!engine.IdleForHandoff(), "closed pool cannot take early work");
            engine.Reset();
            check(engine.IdleForHandoff(), "reset opens a fresh pool");
            check(engine.LastDeliveryForTest().Id == 0 && Text(engine.Json(), L"phase") == L"content" && Text(engine.Json(), L"resident") == L"0", "content mode survives owner reset");
            {
                const auto file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                    TRUNCATE_EXISTING, 0, nullptr);
                check(file != INVALID_HANDLE_VALUE && CloseHandle(file), "empty reference fixture");
                ExecutableReferenceLease empty;
                std::atomic<bool> stop{false};
                check(empty.Open(path, stop), "empty file still opens for comparison");
                empty.Capture(&snapshot);
                check(!snapshot.Artifact && snapshot.CaptureStatus == L"retention_unavailable" &&
                    snapshot.Failure == L"stage=read status=empty_file file_bytes=0 limit_bytes=67108864 read_bytes=0",
                    "zero measured bytes differ from a missing size");
            }
            check(DeleteFileW(path) != FALSE, "all owned content handles released before fixture cleanup");
        }
        {
            Engine engine([](const auto&, const auto&, auto&, auto&) -> Engine::Outcome { throw std::runtime_error("controlled loader fault"); });
            auto work = Work(42, 0x1000);
            const auto original = engine.Submit(work);
            std::unique_ptr<Engine::Result> result;
            check(Wait([&] { result = engine.Take(); return result != nullptr; }) && result->Status == Engine::Outcome::Fault,
                "loader exception is a failed result, not thread termination");
            work.Identity.CreateTime = 2;
            const auto reused = engine.Submit(work);
            check(reused.Status == Engine::Admission::Queued && reused.Id != original.Id &&
                Wait([&] { result = engine.Take(); return result != nullptr; }) && result->Work.Identity.CreateTime == 2 &&
                result->Status == Engine::Outcome::Fault, "later process generation keeps its own request after worker fault");
        }
    }
    catch (...) { check(false, "unexpected fixture exception"); }
    if (argc == 2 && std::wstring(argv[1]) == L"--json")
    {
        std::wcout << L"{\"schema\":\"kn.image_preparation_core.v1\",\"passed\":" << (failures == 0 ? L"true" : L"false") <<
            L",\"checks\":" << checks << L",\"initial_turns\":2,\"admissions\":[" << admissions << L"],\"dispatch\":[" << dispatch <<
            L"],\"stopped_submit\":" << (stoppedSubmit.empty() ? L"null" : stoppedSubmit) <<
            L",\"fresh_dispatch\":" << (freshDispatch.empty() ? L"null" : freshDispatch) <<
            L",\"held_workers\":" << (heldWorkers.empty() ? L"null" : heldWorkers) <<
            L",\"cancelled_worker\":" << (cancelledWorker.empty() ? L"null" : cancelledWorker) <<
            L",\"expired_with_queue\":" << (expiredWithQueue.empty() ? L"null" : expiredWithQueue) <<
            L",\"fixed\":" << (fixed.empty() ? L"null" : fixed) << L",\"capacity\":" << (capacity.empty() ? L"null" : capacity) <<
            L",\"result_bound\":" << (resultBound.empty() ? L"null" : resultBound) << L",\"native\":" << (native.empty() ? L"null" : native) <<
            L",\"content\":" << (content.empty() ? L"null" : content) << L",\"expired\":" << (expired.empty() ? L"null" : expired) << L"}\n";
    }
    std::cerr << "[reference.prepare] checks=" << checks << " failed=" << failures << '\n';
    return failures == 0 ? 0 : 1;
}
