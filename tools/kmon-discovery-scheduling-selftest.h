#pragma once
#include "../user/KmonDiscoveryScheduling.h"
#include <iostream>
#include <stdexcept>

inline std::wstring DriverPassFixturesJson()
{
    using Call = KmonDriverPassTiming::Call;
    using Dispatch = KmonDiscoveryDispatch;
    std::wstring rows;
    for (const std::wstring name : {L"all", L"short", L"no_calls", L"inventory_failed", L"directory_failed",
        L"partial", L"cancel", L"fault", L"rollback", L"bad_order", L"retry", L"reset"})
    {
        KmonDiscoveryScheduling scheduler;
        std::array<KmonDiscoveryConfig, KmonDiscoveryGroups> config{};
        config[static_cast<size_t>(KmonDiscoveryGroup::Mapper)] = {true, 0};
        scheduler.Request(KmonDiscoveryGroup::Mapper, 0);
        uint64_t now = 100;
        const auto clock = [&]()
        {
            return now;
        };
        bool threw = false;
        unsigned operations = 0;
        for (unsigned run = 0; run < (name == L"retry" ? 2u : 1u); ++run)
        {
            bool stopped = false;
            const auto execute = [&](KmonDiscoveryStep step)
            {
                if (step.Phase != KmonDiscoveryPhase::UnbackedDrivers)
                {
                    return Dispatch::Returned;
                }
                stopped = true;
                now += 2;
                if (name == L"no_calls" || run)
                {
                    return Dispatch::Returned;
                }
                const auto measure = [&](Call call, uint64_t duration, bool result)
                {
                    return scheduler.MeasureDriverCall(call, clock, [&]()
                    {
                        ++operations;
                        now += duration;
                        if (name == L"rollback")
                        {
                            now = 101;
                        }
                        if (name == L"fault" && call == Call::Directory)
                        {
                            throw std::runtime_error("driver fixture");
                        }
                        if (call == Call::Backrefs || call == Call::TypeList)
                        {
                            scheduler.NoteDriverInventory(name != L"partial" ? KmonDriverMetadata::Retained :
                                (call == Call::Backrefs ? KmonDriverMetadata::Changed : KmonDriverMetadata::Sequence));
                        }
                        return result;
                    });
                };
                if (!measure(name == L"bad_order" ? Call::Directory : Call::Modules, 0, name != L"inventory_failed"))
                {
                    return Dispatch::Returned;
                }
                now += 3;
                if (!measure(Call::Directory, 320, name != L"directory_failed"))
                {
                    return Dispatch::Returned;
                }
                if (name == L"cancel" || name == L"retry")
                {
                    return Dispatch::Cancelled;
                }
                measure(Call::Backrefs, 9, name != L"partial");
                if (name != L"short")
                {
                    measure(Call::TypeList, 5, true);
                }
                now += 4;
                return Dispatch::Returned;
            };
            try
            {
                scheduler.Run(clock, [&]()
                {
                    return config;
                }, execute, []()
                {
                }, [&]()
                {
                    return stopped;
                });
            }
            catch (const std::runtime_error&)
            {
                threw = true;
            }
        }
        if (name == L"reset")
        {
            scheduler.Reset();
        }
        if (!rows.empty())
        {
            rows += L",";
        }
        rows += L"{\"name\":" + mcpjson::Quote(name) + L",\"operations\":" + std::to_wstring(operations) +
            L",\"threw\":" + (threw ? L"true" : L"false") + L",\"final\":" + scheduler.Json(now) + L"}";
    }
    return L"[" + rows + L"]";
}

inline std::wstring DiscoverySchedulingFixturesJson()
{
    std::wstring scenarios;
    for (const std::wstring name : {L"fixed", L"flood", L"churn", L"blocked", L"slow", L"head_fault", L"midcycle_request",
        L"yield_fault", L"stop", L"reentrant", L"backward_between", L"backward_inside", L"last_phase_overrun", L"depletion", L"cancel", L"continued", L"continued_slow",
        L"periodic", L"periodic_spike", L"periodic_cancel", L"periodic_alone", L"periodic_busy", L"driver_cancel",
        L"periodic_cpu", L"periodic_cpu_stall", L"periodic_cpu_yield",
        L"periodic_callbacks", L"periodic_callbacks_stall", L"periodic_callbacks_yield"})
    {
        const bool periodic = name.rfind(L"periodic", 0) == 0;
        KmonDiscoveryScheduling scheduler;
        std::array<KmonDiscoveryConfig, KmonDiscoveryGroups> config{};
        uint64_t now = name == L"backward_inside" ? 1000 : 0;
        bool special = false, stopping = false;
        std::wstring turns;
        const bool callbacks = name.rfind(L"periodic_callbacks", 0) == 0;
        for (unsigned turn = 0; turn < (callbacks ? 480u : periodic ? 240u : 160u); ++turn)
        {
            stopping = false;
            for (size_t i = 0; i < config.size(); ++i)
            {
                config[i] = {true, name == L"flood" ? 4000ull :
                    (name == L"midcycle_request" || name == L"last_phase_overrun" || name == L"depletion") ? 100000ull : 0ull};
                if (name == L"churn") { config[i].Enabled = (turn + i) % 5 < 3; }
                if (name == L"blocked" && i == 2 && turn < 12) { config[i].Enabled = false; }
                if (name == L"midcycle_request") { config[i].Enabled = i == 2; }
                if (periodic)
                {
                    const bool candidate = i == static_cast<size_t>(KmonDiscoveryGroup::Hidden);
                    config[i].Enabled = candidate || name != L"periodic_alone";
                    config[i].IntervalMs = candidate ? 5000 : 0;
                }
            }
            if (name == L"backward_between" && turn == 4) { now -= 20; }
            std::wstring beforeRequests, trace, enabled;
            const auto request = [&](size_t group, uint64_t due, std::wstring& list)
            {
                scheduler.Request(static_cast<KmonDiscoveryGroup>(group), due);
                if (!list.empty()) { list += L","; }
                list += L"[" + std::to_wstring(group) + L"," + std::to_wstring(due) + L"]";
            };
            if (name == L"flood") { request(2, now, beforeRequests); request(2, now + 100, beforeRequests); }
            if (name == L"midcycle_request" && turn == 0) { request(2, now, beforeRequests); }
            if ((name == L"last_phase_overrun" || name == L"depletion") && turn == 0)
            { for (size_t i = 0; i < config.size(); ++i) { request(i, now, beforeRequests); } }
            for (const auto& c : config) { if (!enabled.empty()) { enabled += L","; } enabled += c.Enabled ? L"true" : L"false"; }
            const auto begin = now;
            bool threw = false;
            try
            {
                scheduler.Run([&]() { return now; }, [&]() { return config; }, [&](KmonDiscoveryStep step)
                {
                    const auto group = static_cast<size_t>(step.Group), phase = static_cast<size_t>(step.Phase);
                    const auto started = now;
                    std::wstring requests;
                    if (name == L"midcycle_request" && !special)
                    { special = true; request(group, now + 10, requests); request(group, now + 100, requests); }
                    if (name == L"reentrant" && !special)
                    {
                        special = true;
                        scheduler.Run([&]() { return now; }, [&]() { return config; },
                            [](KmonDiscoveryStep) -> KmonDiscoveryDispatch { throw std::runtime_error("recursive dispatch"); }, []() {}, []() { return false; });
                    }
                    const bool candidate = step.Group == KmonDiscoveryGroup::Hidden;
                    const bool driverStop = name == L"driver_cancel" && step.Phase == KmonDiscoveryPhase::UnbackedDrivers;
                    const bool cancelled = !special && (name == L"cancel" || (name == L"periodic_cancel" && candidate) || driverStop);
                    bool continued = (name == L"continued" || name == L"continued_slow") && phase == 18 && turn < 30;
                    std::wstring sections;
                    if (cancelled)
                    {
                        special = true;
                        if (driverStop)
                        {
                            now += 3200;
                            request(group, now, requests);
                            stopping = true;
                        }
                    }
                    else if (name == L"backward_inside" && !special) { --now; special = true; }
                    else if (periodic)
                    {
                        if (candidate)
                        {
                            now += started - step.CycleDue >= 10000 ? 0 : 5000;
                        }
                        else if ((name.rfind(L"periodic_cpu", 0) == 0 && step.Phase == KmonDiscoveryPhase::CpuIntegrity) ||
                            (callbacks && step.Phase == KmonDiscoveryPhase::HookCallbacks))
                        {
                            bool head = false;
                            std::wstring order;
                            unsigned boundaries = 0;
                            const bool slowYield = name == L"periodic_cpu_yield" || name == L"periodic_callbacks_yield";
                            const auto prepare = [&](bool first)
                            {
                                head = first;
                                now += 37;
                                return true;
                            };
                            const auto execute = [&](auto section)
                            {
                                const auto index = static_cast<unsigned>(section);
                                if (!order.empty())
                                {
                                    order += L",";
                                }
                                order += std::to_wstring(index);
                                if (!special && ((name == L"periodic_cpu_stall" && index == 4) ||
                                    (name == L"periodic_callbacks_stall" && index == 0)))
                                {
                                    now += 25000;
                                    special = true;
                                }
                                else
                                {
                                    constexpr unsigned measured[] = {7828, 3359, 2906, 3000, 3125, 0, 4000, 2890};
                                    static_assert(std::size(measured) == static_cast<unsigned>(KmonCallbackSection::Count));
                                    now += slowYield ? 900 : callbacks ? measured[index] : 2000;
                                }
                                return true;
                            };
                            const auto boundary = [&]()
                            {
                                ++boundaries;
                                now += slowYield ? 1000 : 51;
                            };
                            const auto stop = [&]()
                            {
                                return stopping;
                            };
                            const auto tick = [&]()
                            {
                                return now;
                            };
                            const auto result = callbacks ?
                                scheduler.RunCallbackSections(prepare, execute, boundary, stop, tick) :
                                scheduler.RunCpuSections(prepare, execute, boundary, stop, tick);
                            continued = result == KmonDiscoveryDispatch::Continued;
                            if (!continued && result != KmonDiscoveryDispatch::Returned)
                            {
                                throw std::runtime_error("unexpected section cancellation");
                            }
                            sections = L",\"sections\":[" + order + L"],\"boundaries\":" + std::to_wstring(boundaries) +
                                L",\"head\":" + (head ? L"true" : L"false");
                        }
                        else if (name == L"periodic_spike" && !special && step.Phase == KmonDiscoveryPhase::CpuIntegrity)
                        {
                            special = true;
                            now += 25000;
                        }
                        else
                        {
                            now += name == L"periodic_busy" ? 6000 : 4000;
                        }
                    }
                    else { now += (name == L"slow" && phase == 2) || (name == L"last_phase_overrun" && phase == 13) || (name == L"continued_slow" && continued) ? 350 :
                        name == L"last_phase_overrun" ? 1 : (name == L"depletion" || name == L"continued" || name == L"continued_slow") ? 10 : 100; }
                    const bool fault = name == L"head_fault" && phase == 2;
                    if (!trace.empty()) { trace += L","; }
                    trace += L"{\"group\":" + std::to_wstring(group) + L",\"phase\":" + std::to_wstring(phase) +
                        L",\"first\":" + std::wstring(step.First ? L"true" : L"false") + L",\"begin\":" + std::to_wstring(started) +
                        L",\"due\":" + std::to_wstring(step.CycleDue) + L",\"dispatch\":" + std::to_wstring(step.Dispatched) +
                        L",\"end\":" + std::to_wstring(now) + sections + L",\"fault\":" + (fault ? L"true" : L"false") +
                        L",\"cancelled\":" + (cancelled ? L"true" : L"false") + L",\"continued\":" + (continued ? L"true" : L"false") + L",\"requests\":[" + requests + L"]}";
                    if (name == L"stop") { stopping = true; }
                    if (fault) { throw std::runtime_error("owned repeated head fault"); }
                    return cancelled ? KmonDiscoveryDispatch::Cancelled : continued ? KmonDiscoveryDispatch::Continued : KmonDiscoveryDispatch::Returned;
                }, [&]()
                {
                    if (name == L"yield_fault" && !special) { special = true; throw std::runtime_error("owned analysis yield fault"); }
                    // Analysis service consumes the enclosing discovery budget.
                    if (name == L"flood") { now += 50; }
                }, [&]() { return stopping; });
            }
            catch (const std::runtime_error&) { threw = true; }
            if (!turns.empty()) { turns += L","; }
            turns += L"{\"begin\":" + std::to_wstring(begin) + L",\"end\":" + std::to_wstring(now) +
                L",\"enabled\":[" + enabled + L"],\"requests\":[" + beforeRequests + L"],\"threw\":" +
                std::wstring(threw ? L"true" : L"false") + L",\"trace\":[" + trace + L"]}";
            now += name == L"periodic_alone" ? 100 : 10;
        }
        if (!scenarios.empty()) { scenarios += L","; }
        scenarios += L"{\"name\":" + mcpjson::Quote(name) + L",\"snapshot_ms\":" + std::to_wstring(now) +
            L",\"turns\":[" + turns + L"],\"final\":" + scheduler.Json(now) + L"}";
    }
    return L"{\"schema\":\"kn.discovery_scheduler_fixtures.v1\",\"synthetic_clock\":true,\"scenarios\":[" + scenarios +
        L"],\"driver_passes\":" + DriverPassFixturesJson() + L"}";
}

inline bool KmonDiscoverySchedulingSelfTest()
{
    size_t checks = 0, failures = 0;
    const auto check = [&](bool ok, const char* why)
    { ++checks; if (!ok) { ++failures; std::cerr << "[discovery.scheduler] FAIL " << why << "\n"; } };
    KmonDiscoveryScheduling scheduler;
    std::array<KmonDiscoveryConfig, KmonDiscoveryGroups> config{};
    for (auto& c : config) { c = {true, 0}; }
    std::array<uint64_t, KmonDiscoveryPhases> seen{};
    std::array<size_t, KmonDiscoveryGroups> next{};
    uint64_t now = 0;
    for (unsigned turn = 0; turn < 180; ++turn)
    {
        scheduler.Run([&]() { return now; }, [&]() { return config; }, [&](KmonDiscoveryStep step)
        {
            const auto group = static_cast<size_t>(step.Group), phase = static_cast<size_t>(step.Phase);
            const auto& d = KmonDiscoveryDefinitions[group];
            check(phase == d.First + next[group] && step.First == (next[group] == 0), "each group resumes its original phase order");
            next[group] = (next[group] + 1) % d.Count;
            ++seen[phase]; now += 100;
            return KmonDiscoveryDispatch::Returned;
        }, [&]() { now += 50; }, []() { return false; });
        now += 10;
    }
    check(std::all_of(seen.begin(), seen.end(), [](uint64_t n) { return n != 0; }), "long group tails and independent groups all make progress");
    check(mcpjson::ValidateDocument(scheduler.Json(now)), "private diagnostics valid");
    scheduler.Request(KmonDiscoveryGroup::Threads, now);
    check(scheduler.HasRequest(KmonDiscoveryGroup::Threads), "request retained");
    scheduler.Reset();
    check(!scheduler.HasRequest(KmonDiscoveryGroup::Threads), "new session removes prior request");
    // Interrupt a resumed pass at each boundary. Only an ordinal may
    // survive. A fault or unavailable source must discard it.
    enum class Interrupt { Entry, Bind, Scan, Yield, NoBinding, BindFault, ScanFault, YieldFault, Reset, SourceChanged };
    const auto interrupt = [&](Interrupt mode, bool callbacks)
    {
        KmonDiscoveryScheduling test;
        std::array<KmonDiscoveryConfig, KmonDiscoveryGroups> sources{};
        sources[1] = {true, 5000};
        const auto source = callbacks ? KmonDiscoveryGroup::Mapper : KmonDiscoveryGroup::KernelPages;
        sources[static_cast<size_t>(source)] = {true, 8000};
        test.Request(source, 0);
        uint64_t tick = 0;
        bool stop = false;
        unsigned entered = 0, sections = 0, yields = 0;
        const auto clock = [&]()
        {
            return tick;
        };
        const auto stopping = [&]()
        {
            return stop;
        };
        const auto execute = [&](KmonDiscoveryStep step)
        {
            if (step.Phase == KmonDiscoveryPhase::Hidden)
            {
                return KmonDiscoveryDispatch::Returned;
            }
            const auto selected = callbacks ? KmonDiscoveryPhase::HookCallbacks : KmonDiscoveryPhase::CpuIntegrity;
            if (step.Phase != selected)
            {
                stop = step.Phase > selected;
                return KmonDiscoveryDispatch::Returned;
            }
            const bool resume = sections != 0;
            if (resume && mode == Interrupt::Entry)
            {
                stop = true;
            }
            const auto prepare = [&](bool first)
            {
                ++entered;
                check(first == !resume, "section binding head marker");
                if (resume && mode == Interrupt::BindFault)
                {
                    throw std::runtime_error("owned bind fault");
                }
                stop = resume && mode == Interrupt::Bind;
                return !resume || mode != Interrupt::NoBinding;
            };
            const auto run = [&](auto section)
            {
                check(static_cast<unsigned>(section) == sections, "resume visits next section");
                ++sections;
                if (resume && mode == Interrupt::ScanFault)
                {
                    throw std::runtime_error("owned section fault");
                }
                stop = resume && mode == Interrupt::Scan;
                tick += 1000;
                return !resume || mode != Interrupt::SourceChanged;
            };
            const auto boundary = [&]()
            {
                ++yields;
                if (mode == Interrupt::YieldFault)
                {
                    throw std::runtime_error("owned boundary fault");
                }
                stop = mode == Interrupt::Yield;
            };
            return callbacks ? test.RunCallbackSections(prepare, run, boundary, stopping, clock) :
                test.RunCpuSections(prepare, run, boundary, stopping, clock);
        };
        const auto turn = [&]()
        {
            test.Run(clock, [&]()
            {
                return sources;
            }, execute, []()
            {
            }, stopping);
        };
        const auto cursor = [&](unsigned value)
        {
            const std::wstring key = callbacks ? L"\"callback_next_section\":\"" : L"\"cpu_next_section\":\"";
            return test.Json(tick).find(key + std::to_wstring(value) + L"\"") != std::wstring::npos;
        };
        turn();
        check(entered == 1 && sections == 1 && !yields && cursor(1), "scanner yields exactly at candidate due");
        if (mode != Interrupt::Reset)
        {
            bool threw = false;
            try
            {
                turn();
            }
            catch (const std::runtime_error&)
            {
                threw = true;
            }
            const bool fault = mode == Interrupt::BindFault || mode == Interrupt::ScanFault || mode == Interrupt::YieldFault;
            const bool scan = mode == Interrupt::Scan || mode == Interrupt::ScanFault || mode == Interrupt::SourceChanged;
            const bool boundary = mode == Interrupt::Yield || mode == Interrupt::YieldFault;
            const bool expired = fault || mode == Interrupt::NoBinding || mode == Interrupt::SourceChanged;
            check(threw == fault && cursor(expired ? 0 : boundary ? 2 : 1),
                "exception and lost binding discard continuation, cancellation preserves it");
            check(entered == (mode == Interrupt::Entry ? 1u : 2u) && sections == (scan || boundary ? 2u : 1u) &&
                yields == (boundary ? 1u : 0u), "no work beyond the stop or fault boundary");
        }
        test.Reset();
        check(cursor(0), "continuation never crosses sessions");
    };
    for (auto mode : {Interrupt::Entry, Interrupt::Bind, Interrupt::Scan, Interrupt::Yield,
        Interrupt::NoBinding, Interrupt::BindFault, Interrupt::ScanFault, Interrupt::YieldFault, Interrupt::Reset})
    {
        interrupt(mode, false);
        interrupt(mode, true);
    }
    interrupt(Interrupt::SourceChanged, true);
    unsigned analysis = 0, discovery = 0, errors = 0;
    check(!KmonRunWorkerBoundaries([]() { throw std::runtime_error("owned analysis failure"); }, [&]() { ++discovery; },
        [&](KmonWorkerBoundary boundary, const char*) { check(boundary == KmonWorkerBoundary::Analysis, "analysis failure provenance"); ++errors; }) &&
        discovery == 1 && errors == 1, "persistent analysis failure cannot prevent discovery service");
    check(!KmonRunWorkerBoundaries([&]() { ++analysis; }, []() { throw 1; },
        [&](KmonWorkerBoundary boundary, const char*) { check(boundary == KmonWorkerBoundary::Discovery, "discovery failure provenance"); ++errors; }) &&
        analysis == 1 && errors == 2, "unknown discovery exception is isolated and reported");
    check(KmonRunWorkerBoundaries([&]() { ++analysis; }, [&]() { ++discovery; }, [](KmonWorkerBoundary, const char*) {}) &&
        analysis == 2 && discovery == 2, "normal worker boundaries both finish");
    std::cout << "[discovery.scheduler] checks=" << checks << " failed=" << failures << "\n";
    return failures == 0;
}
