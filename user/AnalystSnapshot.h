#pragma once

#include "KmonHunting.h"
#include <Windows.h>
#include <functional>
#include <optional>

using AnalystCaseFilter = KmonHuntFilter;

std::vector<KmonHuntCase> FilterAnalystCases(const std::vector<KmonHuntCase>& cases, const AnalystCaseFilter& filter);
bool SaveAnalystSnapshot(const std::wstring& path, const std::wstring& json, std::wstring* error);
struct ObservationFilePublication
{
    FILE_ID_INFO FileId{};
    uint64_t BeginQpc = 0, EndQpc = 0, Frequency = 0;
    std::wstring BytesSha256;
    std::optional<uint64_t> RenamedUs; // Local timing only, independent of file identity proof.
};
// Atomic create-new export for internally generated observation schemas.
bool SaveObservationJson(const std::wstring& path, const std::wstring& json, std::wstring* error,
    const std::function<bool(HANDLE)>& admitOutput = {});
bool SaveObservationJson(const std::wstring& path, const std::wstring& json, std::wstring* error,
    const std::function<bool(HANDLE)>& admitOutput, ObservationFilePublication* publication);
struct JournalFileTiming;
bool SaveObservationJson(const std::wstring& path, const std::wstring& json, std::wstring* error,
    const std::function<bool(HANDLE)>& admitOutput, ObservationFilePublication* publication, JournalFileTiming* timing);
bool ReadAnalystSnapshot(const std::wstring& path, std::wstring* json, std::wstring* error,
    size_t maximumBytes = 32 * 1024 * 1024, size_t* bytesRead = nullptr, bool directFile = false);
// Hash the complete on-disk bytes before UTF-8 decoding, including a possible BOM.
bool ReadAnalystSnapshot(const std::wstring& path, std::wstring* json, std::wstring* error,
    size_t maximumBytes, size_t* bytesRead, bool directFile, std::wstring* byteDigest);
bool ReadAnalystSnapshot(const std::wstring& path, std::wstring* json, std::wstring* error,
    size_t maximumBytes, size_t* bytesRead, bool directFile, std::wstring* byteDigest, FILE_ID_INFO* fileId);

struct AnalystSnapshotChange
{
    std::wstring Kind;
    std::wstring Identity;
    std::wstring Before;
    std::wstring After;
};

struct AnalystSnapshotDiff
{
    std::wstring Schema;
    std::wstring BootRelation;
    uint64_t Added = 0;
    uint64_t Changed = 0;
    uint64_t NoLongerObserved = 0;
    uint64_t Unchanged = 0;
    bool CoverageChanged = false;
    std::vector<AnalystSnapshotChange> Changes;
};

bool CompareAnalystSnapshots(const std::wstring& before, const std::wstring& after,
    AnalystSnapshotDiff* result, std::wstring* error);
std::wstring AnalystSnapshotDiffJson(const AnalystSnapshotDiff& result);
