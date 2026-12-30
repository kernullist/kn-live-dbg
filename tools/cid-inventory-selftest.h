#pragma once

#include "../user/HiddenProcessInventory.h"

#include <initializer_list>
#include <iostream>
#include <stdexcept>

namespace cid_tests
{
    using Setup = ProcessCidSetup;
    using Outcome = ProcessCidOutcome;

    void Require(bool ok)
    {
        if (!ok)
        {
            throw std::logic_error("CID fixture invariant failed");
        }
    }

    struct Memory
    {
        size_t Calls = 0;
        bool Fail = false;

        bool ReadMemory(uint64_t address, uint32_t length, std::vector<uint8_t>* bytes, std::wstring* error)
        {
            ++Calls;
            Require(address == 200 + Calls && length == 4 * Calls);
            if (Fail)
            {
                *error = L"unavailable";
                return false;
            }
            bytes->assign(length, 42);
            return true;
        }
    };

    void Observe(ProcessCidAttempt& attempt, Outcome outcome)
    {
        const bool finalCheck = outcome == Outcome::FinalCheckUnavailable || outcome == Outcome::FinalChanged;
        const bool unavailable = outcome == Outcome::SnapshotCheckUnavailable || outcome == Outcome::FinalCheckUnavailable;
        const bool changed = outcome == Outcome::SnapshotChanged || outcome == Outcome::FinalChanged;
        if (unavailable || changed || outcome == Outcome::Complete)
        {
            unsigned int reads = 0;
            unsigned int comparisons = 0;
            const bool matched = CheckProcessCidSnapshot(attempt, finalCheck || outcome == Outcome::Complete, [&]()
            {
                ++reads;
                return !unavailable;
            }, [&]()
            {
                ++comparisons;
                return !changed;
            });
            Require(reads == 1 && comparisons == (unavailable ? 0u : 1u));
            Require(matched == (outcome == Outcome::Complete));
            if (!matched)
            {
                Require(attempt.Outcome == outcome);
            }
        }
        attempt.Outcome = outcome;
        if (outcome >= Outcome::SlotOverflow && outcome <= Outcome::EntryChanged)
        {
            attempt.Counts = ProcessCidCounts{5, 2, 2, 1, true};
        }
        else if (outcome == Outcome::MembershipIncomplete)
        {
            attempt.Counts.emplace();
        }
        else if (finalCheck || outcome == Outcome::Complete)
        {
            attempt.Counts = ProcessCidCounts{6, 3, 3, 0, true};
        }
    }

    void Emit(Setup setup, std::initializer_list<Outcome> outcomes, const wchar_t* before = nullptr,
        const wchar_t* after = nullptr, size_t stopAfter = 0)
    {
        HiddenProcessReadLog log({}, 9, true);
        Memory memory;
        bool started = false;
        size_t polls = 0;
        bool signalled = false;
        const size_t expected = stopAfter ? stopAfter : outcomes.size();
        auto stop = [&]()
        {
            if (started && stopAfter)
            {
                // Signal once at the retry boundary. Publication must
                // still withhold the result after the signal disappears.
                if (polls == stopAfter && !signalled)
                {
                    signalled = true;
                    return after;
                }
                return static_cast<const wchar_t*>(nullptr);
            }
            return started ? after : before;
        };
        const bool published = process_inventory::CollectSupplement(log, ProcessInventoryKind::Cid, stop, [&]()
        {
            started = true;
            auto& receipt = log.Inventories.back();
            auto& observation = receipt.Cid.emplace();
            observation.Setup = setup;
            ProcessCidReader reader(memory, observation);
            const ProcessInventoryMemory routed(reader);
            const auto read = [&](bool fail)
            {
                const auto call = static_cast<uint32_t>(memory.Calls + 1);
                std::vector<uint8_t> bytes;
                std::wstring error;
                memory.Fail = fail;
                const bool ok = routed.ReadMemory(200 + call, 4 * call, &bytes, &error);
                Require(ok == !fail);
                Require(ok ? bytes == std::vector<uint8_t>(4 * call, 42) : error == L"unavailable");
            };
            if (setup == Setup::TypeMetadata || setup == Setup::Ready)
            {
                read(false);
                read(setup == Setup::TypeMetadata);
            }
            size_t hints = 0;
            bool complete = false;
            for (const auto outcome : outcomes)
            {
                if (!observation.CanBegin([&]()
                {
                    ++polls;
                    return process_inventory::Halted(receipt, stop);
                }))
                {
                    break;
                }
                auto& attempt = observation.Begin();
                read(outcome == Outcome::SnapshotUnavailable || outcome == Outcome::SnapshotCheckUnavailable ||
                    outcome == Outcome::EntryCheckUnavailable || outcome == Outcome::FinalCheckUnavailable);
                Observe(attempt, outcome);
                hints = attempt.Counts ? static_cast<size_t>(attempt.Counts->Processes - attempt.Counts->SystemSeen) : 0;
                complete = outcome == Outcome::Complete;
            }
            Require(observation.Count == expected);
            Require(observation.CanBegin({}) == (expected < ProcessCidObservation::Limit));
            if (expected == ProcessCidObservation::Limit)
            {
                Require(!observation.CanBegin([&]()
                {
                    ++polls;
                    return false;
                }));
            }
            return process_inventory::SupplementResult{complete || hints != 0, complete, hints};
        });
        Require(started == !before);
        Require(polls == (stopAfter ? stopAfter : (expected ? expected - 1 : 0)));
        Require(signalled == (stopAfter != 0));
        Require(memory.Calls == expected + ((setup == Setup::Ready || setup == Setup::TypeMetadata) ? 2 : 0));
        Require(published == (!before && !after && outcomes.size() && *(outcomes.end() - 1) == Outcome::Complete));
        std::wcout << BuildHiddenProcessInventoryJson(log, false) << L"\n"
            << BuildHiddenProcessInventoryJson(log, true) << L"\n";
    }

    void WriteCases()
    {
        Emit(Setup::DirectoryLayout, {}, L"deadline");
        for (auto setup : {Setup::DirectoryLayout, Setup::TableLayout, Setup::ProcessLayout,
                 Setup::TypeLayout, Setup::EntryGeometry, Setup::TypeMetadata})
        {
            Emit(setup, {});
        }
        Emit(Setup::Ready, {Outcome::AnchorUnavailable});
        Emit(Setup::Ready, {Outcome::SnapshotUnavailable, Outcome::SnapshotCheckUnavailable, Outcome::SnapshotChanged});
        Emit(Setup::Ready, {Outcome::NoSlots, Outcome::SlotOverflow, Outcome::PointerDecode});
        Emit(Setup::Ready, {Outcome::ObjectType, Outcome::ProcessIdentity, Outcome::ThreadIdentity});
        Emit(Setup::Ready, {Outcome::EntryCheckUnavailable, Outcome::EntryChanged, Outcome::MembershipIncomplete});
        Emit(Setup::Ready, {Outcome::FinalCheckUnavailable, Outcome::FinalChanged, Outcome::Complete});
        Emit(Setup::Ready, {Outcome::FinalChanged, Outcome::FinalChanged, Outcome::FinalCheckUnavailable});
        Emit(Setup::Ready, {Outcome::EntryChanged, Outcome::AnchorUnavailable});
        Emit(Setup::Ready, {Outcome::ThreadIdentity, Outcome::FinalChanged, Outcome::NoSlots});
        Emit(Setup::Ready, {Outcome::Complete}, nullptr, L"source_changed");
        Emit(Setup::Ready, {Outcome::EntryCheckUnavailable}, nullptr, L"call_limit");
        Emit(Setup::Ready, {Outcome::Complete});
        for (const auto* reason : {L"call_limit", L"byte_limit", L"cancelled", L"deadline", L"source_changed",
                 L"receipt_limit"})
        {
            Emit(Setup::Ready, {Outcome::EntryCheckUnavailable, Outcome::Complete}, nullptr, reason, 1);
            Emit(Setup::Ready, {Outcome::SnapshotChanged, Outcome::ProcessIdentity, Outcome::Complete}, nullptr, reason, 2);
        }
        Emit(static_cast<Setup>(999), {static_cast<Outcome>(999)});
    }
}
