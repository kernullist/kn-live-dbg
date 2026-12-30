#pragma once

#include "ProcessInventoryMemory.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>

// These records describe collector progress only. They contain no slot,
// process or object identifiers and confer no membership or lifetime.
enum class ProcessCidSetup
{
    DirectoryLayout,
    TableLayout,
    ProcessLayout,
    TypeLayout,
    EntryGeometry,
    TypeMetadata,
    Ready
};

enum class ProcessCidOutcome
{
    AnchorUnavailable,
    SnapshotUnavailable,
    SnapshotCheckUnavailable,
    SnapshotChanged,
    NoSlots,
    SlotOverflow,
    PointerDecode,
    ObjectType,
    ProcessIdentity,
    ThreadIdentity,
    EntryCheckUnavailable,
    EntryChanged,
    FinalCheckUnavailable,
    FinalChanged,
    MembershipIncomplete,
    Complete
};

struct ProcessCidReads
{
    uint64_t Requests = 0;
    uint64_t RequestedBytes = 0;
    uint64_t Failed = 0;
};

struct ProcessCidCounts
{
    uint64_t NonemptyVisited = 0;
    uint64_t Processes = 0;
    uint64_t Threads = 0;
    uint64_t Unclassified = 0;
    bool SystemSeen = false;
};

struct ProcessCidAttempt
{
    ProcessCidOutcome Outcome = ProcessCidOutcome::AnchorUnavailable;
    ProcessCidReads Reads;
    std::optional<ProcessCidCounts> Counts;
};

// Compare only a successful second observation. An unavailable read
// cannot establish a change.
template<class Observe, class Matches>
bool CheckProcessCidSnapshot(ProcessCidAttempt& attempt, bool finalCheck, Observe observe, Matches matches)
{
    if (!observe())
    {
        attempt.Outcome = finalCheck ? ProcessCidOutcome::FinalCheckUnavailable : ProcessCidOutcome::SnapshotCheckUnavailable;
        return false;
    }
    if (!matches())
    {
        attempt.Outcome = finalCheck ? ProcessCidOutcome::FinalChanged : ProcessCidOutcome::SnapshotChanged;
        return false;
    }
    return true;
}

struct ProcessCidObservation
{
    static constexpr std::size_t Limit = 3;
    ProcessCidSetup Setup = ProcessCidSetup::DirectoryLayout;
    ProcessCidReads SetupReads;
    std::array<ProcessCidAttempt, Limit> Attempts{};
    size_t Count = 0;

    bool CanBegin(const std::function<bool()>& retryStopped) const
    {
        // The collector owns admission of the first attempt. Do not
        // discard the last result for a retry after a terminal stop.
        return Count < Limit && (!Count || !retryStopped || !retryStopped());
    }

    ProcessCidAttempt& Begin()
    {
        auto& attempt = Attempts.at(Count);
        ++Count;
        return attempt;
    }
};

// Count calls at the reader boundary, including denials before device
// admission. The existing supplementary ledger owns actual device costs.
class ProcessCidReader final
{
public:
    ProcessCidReader(ProcessInventoryMemory memory, ProcessCidObservation& observation)
        : Memory(memory), Observation(observation)
    {
    }

    bool ReadMemory(uint64_t address, uint32_t length, std::vector<uint8_t>* bytes, std::wstring* error)
    {
        auto& reads = Observation.Count ? Observation.Attempts.at(Observation.Count - 1).Reads : Observation.SetupReads;
        ++reads.Requests;
        reads.RequestedBytes += length;
        const bool ok = Memory.ReadMemory(address, length, bytes, error);
        if (!ok)
        {
            ++reads.Failed;
        }
        return ok;
    }

private:
    ProcessInventoryMemory Memory;
    ProcessCidObservation& Observation;
};
