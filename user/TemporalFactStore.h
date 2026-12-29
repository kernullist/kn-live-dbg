#pragma once

#include "EvidenceBundle.h"
#include "EvidencePublication.h"
#include "EvidenceArrival.h"
#include "EvidenceMapping.h"
#include "EvidenceEventTime.h"
#include "CaptureClockWitness.h"
#include "SnapshotFileRead.h"
#include <atomic>

struct TemporalFactQuery
{
    std::wstring Cursor;
    size_t Limit = 64;
    uint64_t MaximumGapMs = 30000, TimeBudgetMs = 1000;
    const std::atomic<bool>* Cancellation = nullptr;
    const etl_profile::CaptureClockWitness* ClockWitness = nullptr;
    bool PageContent = false;
};

struct TemporalFactPage
{
    std::wstring Status = L"unavailable", QueryDigest, NextCursor, Decisions = L"[]";
    size_t Offset = 0, TotalPairs = 0, Returned = 0, Supported = 0;
    bool ClockWitnessBound = false;
};

struct TemporalFactReceiptDirectories
{
    std::wstring Publication, Arrival, Event;
    bool EtwDeliveries = false;
    std::wstring Mapping;
    bool AllocationBases = false;
    bool InputReads = false;
};

class TemporalFactStore
{
public:
    const std::wstring& Status() const { return State; }
private:
    struct FileRead
    {
        SnapshotFileRead Read;
        std::wstring Sha256;
    };
    struct ReadSet
    {
        FileRead Bundle, Publication, Arrival, Event, Delivery, Mapping, Allocation;
    };
    struct Observation
    {
        EvidenceBundle Bundle;
        EvidencePublicationTime Publication;
        EvidenceArrivalTime Arrival;
        EvidenceEventTime Event;
        EvidenceMappingReceipt Mapping;
        std::wstring Path, Digest, Id, OriginJson, ReferenceJson;
        bool CaptureConflict = false;
        size_t InputIndex = 0;
    };
    std::wstring State = L"unavailable", Issue, Digest;
    size_t Requested = 0;
    bool PublicationTimes = false;
    bool ArrivalTimes = false;
    bool EventTimes = false;
    bool MappingGenerations = false;
    bool AllocationBases = false;
    bool EtwDeliveries = false;
    std::vector<Observation> Rows;
    // Keep the input order and unread suffix even when validation clears Rows.
    std::vector<ReadSet> Reads;
    std::wstring ReadSetJson(const ReadSet& reads) const;
    std::vector<size_t> AllocationQueries;
    void CheckCaptureConflicts();
    static bool AllocationBasesConflict(const std::vector<Observation*>& members);
    void IndexAllocationQueries();
    std::wstring MappingHistoryJson(const Observation& left, const Observation& right, bool comparableRange) const;
    friend TemporalFactStore LoadTemporalFactStoreWithReceipts(const std::vector<std::wstring>&,
        const std::atomic<bool>*, uint64_t, const TemporalFactReceiptDirectories&);
    friend TemporalFactPage QueryTemporalFacts(const TemporalFactStore&, const TemporalFactQuery&);
    friend std::wstring TemporalFactsJson(const TemporalFactStore&, const TemporalFactQuery&, const TemporalFactPage&);
};

// Exact input membership, bounded to 32 published bundles / 64 MiB. No target
// acquisition, persisted index, source bridging or current-state refresh occurs.
TemporalFactStore LoadTemporalFactStore(const std::vector<std::wstring>& paths,
    const std::atomic<bool>* cancellation = nullptr, uint64_t timeBudgetMs = 5000);
TemporalFactStore LoadTemporalFactStore(const std::vector<std::wstring>& paths,
    const std::atomic<bool>* cancellation, uint64_t timeBudgetMs, const std::wstring& receiptDirectory);
TemporalFactStore LoadTemporalFactStore(const std::vector<std::wstring>& paths,
    const std::atomic<bool>* cancellation, uint64_t timeBudgetMs, const std::wstring& receiptDirectory,
    const std::wstring& arrivalDirectory);
TemporalFactPage QueryTemporalFacts(const TemporalFactStore& store, const TemporalFactQuery& query);
TemporalFactStore LoadTemporalFactStoreWithReceipts(const std::vector<std::wstring>& paths,
    const std::atomic<bool>* cancellation, uint64_t timeBudgetMs, const TemporalFactReceiptDirectories& directories);
std::wstring TemporalFactsJson(const TemporalFactStore& store, const TemporalFactQuery& query, const TemporalFactPage& page);
