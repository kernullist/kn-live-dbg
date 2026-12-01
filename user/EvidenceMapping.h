#pragma once

#include "ExecutableRegionCatalog.h"

struct EvidenceBundle;

// Retained while the analysis thread validates the rest of this capture. A
// later catalog lookup could refer to a different observation or generation.
struct CapturedCatalogPage
{
    ExecutableRegionObservation Page;
    std::wstring CaptureId;
    uint64_t Address = 0;
};

struct IssuedEvidenceMapping
{
    std::wstring Facts, ReceiptJson;
};

CapturedCatalogPage CaptureCatalogPage(const ExecutableRegionRecord& record, const std::wstring& captureId, uint64_t address);
IssuedEvidenceMapping IssueEvidenceMapping(const CapturedCatalogPage& sample, const EvidenceBundle& bundle);

std::wstring EvidenceMappingPath(const std::wstring& directory, const std::wstring& bundlePath);
const wchar_t* SaveEvidenceMapping(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& originalHash, const EvidenceBundle& bundle, const IssuedEvidenceMapping& issued, size_t budget, size_t& written);

struct EvidenceMappingReceipt
{
    std::wstring Status = L"receipt_unavailable", ReceiptSha256, Statement;
    bool KeyConflict = false;
    size_t PageSpanIndex = SIZE_MAX;
};

EvidenceMappingReceipt ReadEvidenceMapping(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& originalHash, const EvidenceBundle& bundle);
bool CatalogAssignmentsConflict(const EvidenceBundle& a, const EvidenceBundle& b);
const wchar_t* CompareEvidenceMappings(const EvidenceBundle& a, const EvidenceMappingReceipt& left,
    const EvidenceBundle& b, const EvidenceMappingReceipt& right, bool* comparableRange = nullptr);
