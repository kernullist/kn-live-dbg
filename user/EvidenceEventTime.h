#pragma once

#include <cstdint>
#include <string>

struct KmonHuntReceipt;
struct TiEventRecord;
struct SnapshotFileRead;

// The QPC bracket encloses both local API reads. FILETIME is a wall-clock
// reading and can step between two otherwise ordered observations.
struct KmonClockRead
{
    uint64_t FileTime = 0, TickMs = 0, Begin = 0, End = 0, Frequency = 0;
};

enum class KmonReferenceClockKind { Supplied, Queue, SurfaceStart, EtwHeader };

struct KmonReferenceClock
{
    KmonReferenceClockKind Kind = KmonReferenceClockKind::Supplied;
    KmonClockRead Surface;
    std::wstring Provider, RingEpoch;
    uint64_t EtwFileTime = 0, Generation = 0, Sequence = 0;
    uint32_t Pid = 0, Tid = 0;
    uint16_t EventId = 0, Logger = 0, Processor = 0, Flags = 0;
    uint8_t Version = 0;
};

KmonReferenceClock EtwReferenceClock(const TiEventRecord& record);

struct KmonEventClocks
{
    KmonReferenceClock Reference;
    uint64_t ReferenceFileTime = 0;
    KmonClockRead Queue, Verifier;
    std::wstring Recorder, Boot;
};

struct IssuedEventClocks
{
    KmonEventClocks Clocks;
    std::wstring ReceiptJson;
};

IssuedEventClocks IssueEventClocks(const KmonHuntReceipt& receipt, const KmonReferenceClock& reference,
    uint64_t referenceAt, const KmonClockRead& queue, const KmonClockRead& verifier);
std::wstring EvidenceEventTimePath(const std::wstring& directory, const std::wstring& bundlePath);
std::wstring EvidenceEtwDeliveryPath(const std::wstring& directory, const std::wstring& bundlePath);
struct EtwDeliveryPublication
{
    const wchar_t* Status = L"event_clock_unavailable";
    size_t Bytes = 0;
};
const wchar_t* SaveEvidenceEventTime(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& originalHash, const KmonHuntReceipt& receipt, const IssuedEventClocks& issued, size_t budget, size_t& written,
    EtwDeliveryPublication* delivery = nullptr);

struct EvidenceEtwDelivery
{
    std::wstring Status = L"receipt_unavailable", ReceiptSha256, Statement, Epoch;
    bool KeyConflict = false;
};

struct EvidenceEventTime
{
    std::wstring Status = L"receipt_unavailable", ReceiptSha256, Statement;
    KmonEventClocks Clocks;
    EvidenceEtwDelivery Delivery;
};

EvidenceEventTime ReadEvidenceEventTime(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& originalHash, const KmonHuntReceipt& receipt, SnapshotFileRead* observation = nullptr);
std::wstring EvidenceEventOrderJson(const EvidenceEventTime& left, const EvidenceEventTime& right);
EvidenceEtwDelivery ReadEvidenceEtwDelivery(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& originalHash, const EvidenceEventTime& time, SnapshotFileRead* observation = nullptr);
bool EtwDeliveryHeadersConflict(const EvidenceEventTime& left, const EvidenceEventTime& right);
std::wstring EvidenceEtwDeliveryRelationJson(const EvidenceEventTime& left, const EvidenceEventTime& right);
