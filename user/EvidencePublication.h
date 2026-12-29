#pragma once

#include "AnalystSnapshot.h"

std::wstring EvidencePublicationPath(const std::wstring& directory, const std::wstring& bundlePath);

// A receipt is separately create-new after the original rename. Failures here
// do not change the existing bundle or its collection ledger.
const wchar_t* SaveEvidencePublication(const std::wstring& directory, const std::wstring& bundlePath, const ObservationFilePublication& publication,
    size_t availableBytes, size_t& writtenBytes);

struct EvidencePublicationTime
{
    std::wstring Status = L"receipt_unavailable", ReceiptSha256, Publisher, BootId, Statement;
    uint64_t Begin = 0, End = 0, Frequency = 0;
};

struct SnapshotFileRead;
EvidencePublicationTime ReadEvidencePublication(const std::wstring& directory, const std::wstring& bundlePath, const std::wstring& bytesSha256,
    const FILE_ID_INFO& fileId, SnapshotFileRead* observation = nullptr);
std::wstring EvidencePublicationOrder(const EvidencePublicationTime& left, const EvidencePublicationTime& right);
