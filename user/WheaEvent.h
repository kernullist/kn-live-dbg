#pragma once

#include <Windows.h>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

struct WheaRecord;
class SchemaArtifact;
namespace etl_profile { class SavedEtlInput; }
inline constexpr size_t MaxWheaXmlBytes = 8u << 20;

struct WheaEventComparison
{
    std::wstring report;
    std::optional<bool> samePayload;
    bool dumpAvailable = false;
    bool eventAvailable = false;
    bool archived = false;
    std::wstring Hypothesis() const;
};

// Compare a separately pinned Event Viewer XML export with the completed dump record.
WheaEventComparison CompareSavedWheaEvent(const std::wstring& path, const std::wstring& pin, const WheaRecord& dump,
    SchemaArtifact* admitted = nullptr);

// Both projections come from one event handle, while the archive lease is held.
struct WheaArchive
{
    uint64_t recordId = 0, bytes = 0, fileTime = 0;
    unsigned eventId = 0, version = 0, propertyCount = 0;
    std::wstring digest;
    std::optional<DWORD> error;
    const wchar_t* failure = L"event_source_unavailable";
    std::vector<uint8_t> xml, payload;
};

WheaArchive ReadWheaArchive(const std::wstring& path, const std::wstring& pin, uint64_t recordId,
    etl_profile::SavedEtlInput* admitted = nullptr);
WheaEventComparison CompareWheaArchive(const WheaArchive& archive, const WheaRecord& dump);
