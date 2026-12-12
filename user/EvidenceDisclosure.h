#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

struct ImageRecipeReplay;
struct PendingIrpReplay;
enum class DisclosureFamily { Image, Irp };
struct DisclosureFactsIdentity
{
    std::wstring Id;
    DisclosureFamily Family = DisclosureFamily::Image;
    bool RecordedIrpClaims = false;
};

// A closed vocabulary: no source-controlled text, addresses, identities,
// artifact hashes, instructions, paths or byte sequences leave this projection.
struct MinimizedImageFacts
{
    std::wstring Id, Scope;
    uint64_t Extent = 0, Compared = 0, Excluded = 0, Unreadable = 0, Unobserved = 0, Changed = 0;
    bool ChangedKnown = false, ReferenceQualified = false;
};
std::wstring MinimizedImageFactsJson(const MinimizedImageFacts& facts);
bool ParseMinimizedImageFacts(const std::wstring& json, MinimizedImageFacts* facts);
bool ProjectImageDisclosure(const ImageRecipeReplay& replay, const std::wstring& id, MinimizedImageFacts* facts);
struct MinimizedIrpClaimCounts
{
    uint64_t Possible = 0, Emitted = 0, Omitted = 0;
    uint64_t Supported = 0, Contradicted = 0, Unfulfilled = 0, NotApplicable = 0;
};
struct MinimizedIrpFacts
{
    std::wstring Id;
    uint64_t Supplied = 0, Visited = 0, Inspected = 0, Requests = 0, Unstable = 0;
    bool Reference = false, Qualified = false, Complete = false;
    std::optional<MinimizedIrpClaimCounts> Claims;
};
std::wstring ProjectIrpDisclosure(const PendingIrpReplay& replay, const std::wstring& originalReport, const std::wstring& id);
bool ParseMinimizedIrpFacts(const std::wstring& json, MinimizedIrpFacts* facts);
std::wstring MinimizedIrpFactsJson(const MinimizedIrpFacts& facts);
bool ParseDisclosureFacts(const std::wstring& json, DisclosureFactsIdentity* identity);
const wchar_t* DisclosureExplanationInstructions(DisclosureFamily family);
std::wstring DisclosureTextSha256(const std::wstring& text);
std::wstring NewDisclosureId();

class EvidenceDisclosureLease;
struct EvidenceDisclosurePackage
{
    std::wstring Status = L"unavailable", Issue, Root, TemporaryDirectory;
    std::wstring Id, Facts, FactsSha256, Manifest, ManifestSha256;
    // Keeps the validated private root and exact immutable files pinned during review/send.
    std::shared_ptr<EvidenceDisclosureLease> Lease;
};
EvidenceDisclosurePackage PrepareImageDisclosure(const std::wstring& source, const std::wstring& newRoot,
    bool efs = true, const std::function<void(const wchar_t*)>& observer = {});
EvidenceDisclosurePackage PrepareIrpDisclosure(const std::wstring& source, const std::wstring& newRoot,
    bool efs = true, const std::function<void(const wchar_t*)>& observer = {});
EvidenceDisclosurePackage LoadEvidenceDisclosure(const std::wstring& root, bool residentOnly = false);
std::wstring EvidenceDisclosurePackageJson(const EvidenceDisclosurePackage& package);
// A null proposal lists the policy's hypotheses. An invalid proposal produces no report.
std::wstring InvestigateDisclosure(const EvidenceDisclosurePackage& package, const std::wstring* proposal, bool* allVerified);

struct DisclosureClaimOptions
{
    std::wstring Prompt, Evidence, Support, Refute;
};
// Both alternatives cite the same reviewed witnesses. The model sees only
// their typed values and cannot supply a different source, ID or command.
bool BuildDisclosureClaimOptions(const EvidenceDisclosurePackage& package, const std::wstring& name,
    DisclosureClaimOptions& options);

class SchemaArtifact;
struct DisclosureHypothesis
{
    std::wstring Name, Verdict;
    std::vector<std::wstring> Pointers;
    std::wstring Missing;
};

// Only the original-policy replay populates this state. A saved receipt
// is compared as a whole and is never a source of verdicts or witnesses.
struct DisclosureFollowup
{
    std::wstring Investigation, Observation, FactPrefix;
    std::vector<DisclosureHypothesis> Updates;
};

// Null approval previews the exact local operation. A matching approval
// permits one pinned original-policy replay, returning a separate receipt.
std::wstring FollowIrpDisclosure(const EvidenceDisclosurePackage& package, const std::wstring* proposal,
    SchemaArtifact& publication, SchemaArtifact* reference, const std::wstring* approval, DisclosureFollowup* followup = nullptr);

// A restored sweep must reproduce the original manifest after dropping only
// the missing ordinals. No observation is taken from a second sweep.
std::wstring FollowImageDisclosure(const EvidenceDisclosurePackage& package, const std::wstring* proposal,
    const std::wstring& original, const std::wstring& restored, const std::wstring& artifactRoot,
    const std::wstring* approval, DisclosureFollowup* followup = nullptr);
std::wstring ImageFollowupUpdate(const MinimizedImageFacts& observed, const std::wstring& reviewHash,
    const std::wstring& proofHash, DisclosureFollowup* followup);
// Supply the computed receipt hash only after comparing the entire approved replay.
std::wstring ResolveDisclosureFollowup(const DisclosureFollowup& followup, const std::wstring& approval,
    const std::wstring& receiptHash, const std::wstring* revision, bool& verified);

// These are private local audit records. A caller must obtain exact operator
// approval before recording intent, and record intent before invoking transport.
bool SaveDisclosureTransferRecord(const EvidenceDisclosurePackage& package, const std::wstring& id,
    bool outcome, const std::wstring& json, std::wstring* error);
