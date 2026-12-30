#pragma once

#include "ExecutableImage.h"
#include "ObservationModel.h"
#include "ReferenceArtifact.h"
#include "ObservationReadRouting.h"

#include <functional>
#include <array>
#include <map>

using ObservationReader = std::function<bool(uint64_t, size_t, std::vector<uint8_t>*)>;

inline bool ObservationAnchorsMatch(const std::vector<ObservationAnchor>& anchors, const ObservationReader& reader)
{
    if (anchors.size() > 8)
    {
        return false;
    }
    for (const auto& anchor : anchors)
    {
        std::vector<uint8_t> bytes;
        if (anchor.Bytes.empty() || anchor.Bytes.size() > 4096 || anchor.Address > UINT64_MAX - anchor.Bytes.size() ||
            !reader || !reader(anchor.Address, anchor.Bytes.size(), &bytes) || bytes != anchor.Bytes)
        {
            return false;
        }
    }
    return true;
}

struct ExecutablePageResult
{
    uint32_t Rva = 0;
    CodeOwnership Ownership = CodeOwnership::OwnedUnverified;
    ObservationCoverage Coverage;
    std::vector<uint8_t> Expected;
    std::vector<uint8_t> Observed;
    std::vector<ObservationRange> Changes;
    uint32_t Rel32ValidatedBytes = 0;
    uint64_t RelocationBase = 0;
    bool SecondaryImageView = false;
};

struct ExecutableSweep
{
    size_t NextRange = 0;
    uint64_t Cycle = 1;
    uint64_t LastCompleteMs = 0;
    uint64_t CompletedCycles = 0;
    uint64_t Rel32ValidatedBytes = 0;
    uint64_t LastCompleteRel32ValidatedBytes = 0;
    ObservationCoverage LastCompleteCoverage;
    ObservationCoverage Coverage;
    std::vector<ObservationRange> Ranges;
    std::map<uint32_t, CodeOwnership> Pages;
    uint64_t RelocationBase = 0;
    bool SecondaryImageView = false;

    bool Initialize(const executable_image::DiskPeMetadata& metadata);
};

struct ExecutableSweepReference
{
    std::shared_ptr<const RetainedReferenceArtifact> Artifact;
    std::wstring CaptureStatus = L"not_attempted";
    std::wstring Failure;
    bool ContentRechecked = false;
    bool ContentStable = false;
    executable_image::DynamicRelocationStatus DynamicRelocation = executable_image::DynamicRelocationStatus::NotChecked;
};

// A single comparison owns this lease. Preparation may happen on a dedicated
// worker; ownership transfers without sharing its mutable file cursor. Ready
// leases must be bounded and expired by the scheduler, never cached per image.
class ExecutableReferenceLease
{
public:
    ~ExecutableReferenceLease();
    bool Open(const std::wstring& path, const std::atomic<bool>& stop);
    HANDLE Handle() const { return File; }
    const std::wstring& Path() const { return RequestedPath; }
    void Capture(ExecutableSweepReference* output) const;
    bool HasSnapshot() const { return Retained.Snapshot() != nullptr; }
    bool Unchanged() { return Retained.Unchanged(); }
    uint64_t RetainedBytes() const;
private:
    HANDLE File = INVALID_HANDLE_VALUE;
    std::wstring RequestedPath, Failure;
    ReferenceArtifact Retained;
};

// The executed schedule and auxiliary inputs of one slice, never a whole-sweep
// atomic snapshot. Replay consumes this count instead of running a wall clock.
struct ExecutableSliceTrace
{
    uint32_t StartRange = 0;
    uint32_t PageCount = 0;
    uint64_t PreviousRelocationBase = 0;
    bool PreviousSecondary = false;
    bool Entered = false;
    bool SecondaryNeeded = false;
    bool SecondaryOpened = false;
    uint32_t SecondaryOpenError = 0;
    uint64_t SecondaryViewBase = 0;
    uint64_t RelocationBase = 0;
    std::wstring RejectionReason;
    ObservationRoutedReadSet SecondaryReads;
};

// Collector scheduling diagnostics, deliberately outside the replay recipe.
// Final identity/content fences still run after a cooperative page budget.
struct ExecutableSweepTiming
{
    uint64_t StartedMs = 0, FinishedMs = 0;
    // Reference open/retention, identity/secondary qualification, comparison,
    // and final identity/content checks respectively. No target wall clocks.
    std::array<uint64_t, 4> StageMs{};
    uint32_t StagesEntered = 0;
    uint32_t Pages = 0;
    bool MinimumProgressOverBudget = false;
    bool InvalidBudgetClock = false;
};

bool QualifyExecutableReference(
    const executable_image::DiskPeMetadata& metadata,
    uint64_t imageBase,
    const ObservationReader& reader,
    std::wstring* reason,
    uint64_t* qualifiedHeaderBase = nullptr);

// Reads reference bytes with base relocations applied, including non-code metadata.
bool ReadNormalizedImageRange(const std::wstring& path,
    const executable_image::DiskPeMetadata& metadata, uint64_t imageBase,
    uint32_t rva, uint32_t size, std::vector<uint8_t>* bytes);

ExecutablePageResult CompareExecutableRange(
    const std::wstring& path,
    const executable_image::DiskPeMetadata& metadata,
    uint64_t imageBase,
    uint32_t rva,
    uint32_t size,
    const ObservationReader& reader);

std::vector<ExecutablePageResult> AdvanceExecutableSweep(
    const std::wstring& path,
    const executable_image::DiskPeMetadata& metadata,
    uint64_t imageBase,
    const ObservationReader& reader,
    size_t pageBudget,
    uint64_t nowMs,
    ExecutableSweep* sweep,
    uint64_t budgetMs = 0,
    ExecutableSweepReference* capturedReference = nullptr,
    ExecutableSliceTrace* trace = nullptr,
    ExecutableSweepTiming* timing = nullptr,
    uint64_t budgetStartedMs = 0,
    ExecutableReferenceLease* prepared = nullptr);

// Uses an already retained reference and original parser inputs. It never maps
// a fresh secondary view or consults a target process.
std::vector<ExecutablePageResult> ReplayExecutableSlice(
    const std::wstring& referencePath, const executable_image::DiskPeMetadata& metadata,
    uint64_t imageBase, const ObservationReader& target, const ObservationReader& secondary,
    const ExecutableSliceTrace& recorded, ExecutableSliceTrace* reproduced);

bool ExecutableImageVerifierSelfTest();
