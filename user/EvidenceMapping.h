#pragma once

#include "ExecutableRegionCatalog.h"
#include <Windows.h>

struct EvidenceBundle;
struct SnapshotFileRead;

// One completed VirtualQueryEx on the verifier's already-open process handle.
// The allocation and the reference bytes are separate observations.
struct CatalogAllocationSample
{
    uint32_t ProcessId = 0, State = 0;
    uint64_t ProcessCreated = 0, QueryAddress = 0, RegionBase = 0, RegionBytes = 0;
    uint64_t AllocationBase = 0, BeginMs = 0, EndMs = 0;

    uint64_t AllocationBaseForRead(const ObservationContext& reference, uint64_t page) const;
};

CatalogAllocationSample CaptureCatalogAllocation(HANDLE process, uint64_t address, const MEMORY_BASIC_INFORMATION& region,
    uint64_t beginMs, uint64_t endMs);

// Retained while the analysis thread validates the rest of this capture. A
// later catalog lookup could refer to a different observation or generation.
struct CapturedCatalogPage
{
    ExecutableRegionObservation Page;
    std::wstring CaptureId;
    uint64_t Address = 0;
    CatalogAllocationSample Allocation;
};

struct IssuedEvidenceMapping
{
    std::wstring Facts, ReceiptJson;
    CatalogAllocationSample Allocation;
};

CapturedCatalogPage CaptureCatalogPage(const ExecutableRegionRecord& record, const std::wstring& captureId, uint64_t address,
    const CatalogAllocationSample& allocation = {});
CapturedCatalogPage FinishCatalogPageRead(ExecutableRegionCatalog& catalog, const ExecutableRegionObservation& read,
    uint64_t generation, const std::wstring& captureId, uint64_t address, const CatalogAllocationSample& allocation);
IssuedEvidenceMapping IssueEvidenceMapping(const CapturedCatalogPage& sample, const EvidenceBundle& bundle);

std::wstring EvidenceMappingPath(const std::wstring& directory, const std::wstring& bundlePath);
std::wstring EvidenceAllocationPath(const std::wstring& directory, const std::wstring& bundlePath);
struct AllocationPublication
{
    size_t Budget = 0, Bytes = 0;
    const wchar_t* Status = L"mapping_receipt_unavailable";
};
const wchar_t* SaveEvidenceMapping(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& originalHash, const EvidenceBundle& bundle, const IssuedEvidenceMapping& issued, size_t budget, size_t& written,
    AllocationPublication* allocation = nullptr);

struct EvidenceAllocationReceipt
{
    std::wstring Status = L"receipt_unavailable", ReceiptSha256, Statement;
    CatalogAllocationSample Sample;
};

struct EvidenceMappingReceipt
{
    std::wstring Status = L"receipt_unavailable", ReceiptSha256, Statement;
    bool KeyConflict = false;
    size_t PageSpanIndex = SIZE_MAX;
    EvidenceAllocationReceipt Allocation;
};

EvidenceMappingReceipt ReadEvidenceMapping(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& originalHash, const EvidenceBundle& bundle);
EvidenceMappingReceipt ReadEvidenceMapping(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& originalHash, const EvidenceBundle& bundle, SnapshotFileRead* observation);
EvidenceAllocationReceipt ReadEvidenceAllocation(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& originalHash, const EvidenceBundle& bundle, const EvidenceMappingReceipt& mapping);
EvidenceAllocationReceipt ReadEvidenceAllocation(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& originalHash, const EvidenceBundle& bundle, const EvidenceMappingReceipt& mapping,
    SnapshotFileRead* observation);
bool CatalogAssignmentsConflict(const EvidenceBundle& a, const EvidenceBundle& b);
const wchar_t* CompareEvidenceMappings(const EvidenceBundle& a, const EvidenceMappingReceipt& left,
    const EvidenceBundle& b, const EvidenceMappingReceipt& right, bool* comparableRange = nullptr);
bool AllocationQueryCoversEvidencePage(const EvidenceBundle& endpoint, const EvidenceMappingReceipt& page,
    const EvidenceBundle& intermediate, const EvidenceMappingReceipt& query);
