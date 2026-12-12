#pragma once

#include "PendingIrpBinding.h"
#include "ExecutableImage.h"
#include "ObservationReadRouting.h"

// Inputs that do not come from parser byte reads. They are collector-declared,
// not independently authenticated by offline replay.
struct PendingIrpCaptureContext
{
    ObservationSourceCapabilities Source;
    bool ReferenceStable = false;
    bool FinalCancelled = false;
    bool FinalSourceSame = false;
    uint64_t ReferenceBytes = 0; // Zero means retention was unavailable.
};

// Stable recorded-state signatures exclude scan times, pagination and operation
// IDs. They bind the source contract and all three exact schema packages.
IrpRetentionRequest PendingIrpRetentionRequest(const PendingIrpSchemaBinding& binding,
    const PendingIrpScanResult& result, const PendingIrpCaptureContext& context) noexcept;

std::wstring PendingIrpCaptureJson(const PendingIrpSchemaBinding& binding,
    const executable_image::DiskPeMetadata& metadata, const std::vector<PendingIrpThreadInput>& threads,
    const PendingIrpScanOptions& options, const PendingIrpScanResult& result, const ObservationRoutedReadSet& reads,
    const std::wstring& before, const std::wstring& after, const PendingIrpCaptureContext& context);

struct PendingIrpReplay
{
    std::wstring Status = L"unavailable", Issue, CaptureSha256;
    // capture_sha256 always identifies the physical file; evidence pointers
    // inside a publication address its unchanged original capture instead.
    std::wstring OriginalCaptureSha256, ClaimPublicationSha256, RecordedClaimSha256;
    std::wstring RecordedClaimRegistry, RecordedClaimPolicy;
    std::wstring OriginalClaimStatus = L"not_recorded";
    std::wstring ReferenceStatus = L"not_checked";
    bool SummaryMatched = false;
    bool QualifiedObservation = false;
    size_t SuppliedThreads = 0;
    std::wstring ClaimAssessmentJson;
    PendingIrpScanResult Recomputed;
};

inline constexpr const wchar_t* PendingIrpClaimPublicationSchema = L"kn.irp_claim_publication.v1";
struct PendingIrpClaimPublication
{
    std::vector<uint8_t> Bytes;
    std::wstring Sha256, ReportSha256, Issue;
};

// The writer invokes this after publishing the retained reference. It evaluates
// only the original bounded reads and fixed sibling reference, never a target.
// Failure leaves Bytes empty so the caller can retain the legacy raw capture.
PendingIrpClaimPublication BuildPendingIrpClaimPublication(const std::vector<uint8_t>& capture,
    const std::wstring& artifactDirectory, size_t maximumBytes);

// Opens only the bounded capture and its fixed content-addressed sibling image.
// No live source, symbol lookup, PDB parser, or source initialization is used.
PendingIrpReplay ReplayPendingIrpCapture(const std::wstring& path, bool currentClaims = false);
std::wstring PendingIrpReplayJson(const PendingIrpReplay& replay);

class SchemaArtifact;
// Strict publication replay. The caller owns both read leases. A null reference
// never causes a sibling lookup. Only a reproduced report yields a witness.
struct PendingIrpPublicationWitness
{
    std::wstring RawReplaySha256, RecordedReport;
};
PendingIrpReplay ReplayPinnedIrpPublication(SchemaArtifact& publication, SchemaArtifact* reference,
    PendingIrpPublicationWitness& witness);
