#pragma once

#include <Windows.h>
#include "JournalPublicationTiming.h"
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// Physical file hashes, distinct from hashes of canonical JSON payloads.
struct EvidenceJournalMember
{
    std::wstring Path, Sha256, Schema;
    uint64_t Bytes = 0;
};

struct EvidenceJournalTransaction
{
    std::wstring Kind, Id;
    std::vector<EvidenceJournalMember> Members;
    // Every dependency must already belong to the verified committed prefix.
    std::vector<std::wstring> Requires;
};

struct EvidenceJournalRecovery
{
    std::wstring Status = L"unavailable", Issue, CollectionId, SessionSha256, HeadSha256, RetirementSha256;
    uint64_t CommittedSegments = 0, MemberReferences = 0, UniquePaths = 0;
    uint64_t LogicalBytes = 0, UniqueContentBytes = 0, ReadBytes = 0;
    uint64_t PendingFiles = 0, IndexCreated = 0, IndexReused = 0;
    bool Closed = false, CanResume = false;
    std::wstring IndexStatus = L"not_requested";
    // These roots are collection members, not evidence of successful replay.
    std::vector<std::wstring> SweepPaths;
    std::vector<std::wstring> DirectCapturePaths;
    std::vector<std::wstring> ApprovalPaths;
    std::wstring SourceReportPath;
};

struct EvidenceJournalCommit
{
    bool Committed = false, AlreadyCommitted = false, Indexed = false;
    std::wstring Issue;
    uint64_t Sequence = 0;
    std::optional<uint64_t> AcceptedUs; // New, verified segment only. Reuse has no new acceptance.
    std::optional<JournalCommitSteps> Steps; // Only a fresh segment and a freshly saved, verified index chunk.
};

struct EvidenceStoreInventory;
enum class EvidenceJournalPolicy { ImageV1, ImageAndIrpV2, ImageClaimsAndIrpV3, ImageAndIrpClaimsV4, DirectImageV1, ApprovedImageV1, ApprovedImageScopeV1, ImageSourceV1 };

// One writer owns the collection lock and immutable-file leases. Recovery uses
// the same lock: no live snapshot can be mistaken for a final committed prefix.
// The caller owns raw-file publication; the journal never deletes or replaces it.
class EvidenceJournal
{
public:
    EvidenceJournal();
    ~EvidenceJournal();
    EvidenceJournal(const EvidenceJournal&) = delete;
    EvidenceJournal& operator=(const EvidenceJournal&) = delete;
    bool Open(const std::wstring& artifactRoot, const std::wstring& collectionId, std::wstring* error,
        EvidenceJournalPolicy policy = EvidenceJournalPolicy::ImageV1,
        std::function<bool(HANDLE)> admitOutput = {});
    // A publisher may tighten admission after earlier image transactions. All
    // currently pinned files must pass before the new admission is installed.
    bool RestrictOutputs(std::function<bool(HANDLE)> admitOutput);
    EvidenceJournalCommit Commit(EvidenceJournalTransaction transaction);
    const EvidenceJournalRecovery& State() const;
private:
    friend EvidenceJournalRecovery RecoverEvidenceJournal(const std::wstring&, bool);
    friend EvidenceStoreInventory InspectEvidenceStore(const std::wstring&, bool);
    friend struct EvidenceStoreAccess;
    struct Impl;
    std::unique_ptr<Impl> Data;
};

// collectionDirectory must be <artifact-root>/collections/<collection-id>.
// /index reuses exact completed chunks, then publishes an immutable head. The
// complete journal and original files are revalidated even when chunks exist.
EvidenceJournalRecovery RecoverEvidenceJournal(const std::wstring& collectionDirectory, bool rebuildIndex = false);
std::wstring EvidenceJournalRecoveryJson(const EvidenceJournalRecovery& result);
EvidenceJournalMember EvidenceJournalJsonMember(const std::wstring& path, const std::wstring& json);
