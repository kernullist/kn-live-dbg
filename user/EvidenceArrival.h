#pragma once

#include <cstdint>
#include <string>

class KmonHuntIndex;
struct KmonHuntReceipt;
struct KmonHuntReference;

struct EvidenceArrivalSample
{
    std::wstring Recorder, BootId;
    uint64_t IndexEpoch = 0, Sequence = 0, TickMs = 0, BeginQpc = 0, EndQpc = 0, Frequency = 0;
};

struct IssuedEvidenceArrival : EvidenceArrivalSample
{
    std::wstring ReceiptJson;
};

// The caller holds the hunt index lock. The counter samples bound the read of
// the tick supplied to this specific admission, including historical receipts.
uint64_t ObserveEvidenceArrival(KmonHuntIndex& index, const KmonHuntReference& reference,
    KmonHuntReceipt& receipt, IssuedEvidenceArrival& sample);

std::wstring EvidenceArrivalPath(const std::wstring& directory, const std::wstring& bundlePath);
const wchar_t* SaveEvidenceArrival(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& originalHash, const KmonHuntReceipt& receipt, const IssuedEvidenceArrival& sample,
    size_t budget, size_t& written);

struct EvidenceArrivalTime
{
    EvidenceArrivalSample Sample;
    std::wstring Status = L"receipt_unavailable", ReceiptSha256, Statement;
};

struct SnapshotFileRead;
EvidenceArrivalTime ReadEvidenceArrival(const std::wstring& directory, const std::wstring& bundlePath,
    const std::wstring& originalHash, const KmonHuntReceipt& receipt, SnapshotFileRead* observation = nullptr);
std::wstring EvidenceArrivalOrderJson(const EvidenceArrivalTime& left, const EvidenceArrivalTime& right);
