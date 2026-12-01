#pragma once

#include "SchemaArtifact.h"
#include "DeviceClient.h"
#include "SymbolArtifactCache.h"
#include "ReferenceArtifact.h"
#include "TimelineControlObservation.h"
#include "EvidencePrivacy.h"

struct TimelineImageReference
{
    SchemaArtifact File;
    uint64_t ReadBeginUtc = 0, ReadEndUtc = 0;
    std::unique_ptr<EvidencePrivacyGuard> Store;
    std::unique_ptr<SchemaArtifact> RetainedFile;
    std::shared_ptr<const TimelineReferenceRetention> Retention;

    bool Retain(const std::wstring& storeRoot, std::wstring* error);
    const wchar_t* OpenRetained(const std::wstring& path, const std::wstring& expectedHash,
        const TimelineReferenceRetention& retention);

    bool Open(const std::wstring& name)
    {
        std::filesystem::path path;
        symbol_artifacts::Directories parents;
        if (!symbol_artifacts::LocalRoot(name, &path) || !parents.Pin(path.parent_path(), false)) { return false; }
        ReadBeginUtc = TimelineControlUtc();
        const bool opened = File.Open(path.wstring(), ReferenceArtifactMaxBytes);
        ReadEndUtc = TimelineControlUtc();
        return opened;
    }
};

// The caller checks the complete batch framing before handing over a record.
inline bool DecodeTimelineDrainEvent(const uint8_t* row, size_t stride, const TimelineImageReference* reference, TimelineLiveEvent& event)
{
    const bool extended = stride != sizeof(KNDBG_TIMELINE_EVENT_RECORD);
    if (!row || (reference ? stride != sizeof(KNDBG_TIMELINE_REFERENCE_EVENT) :
        extended && stride != sizeof(KNDBG_TIMELINE_FILE_EVENT))) { return false; }
    const auto& item = *reinterpret_cast<const KNDBG_TIMELINE_EVENT_RECORD*>(row);
    if (extended && (item.Size != sizeof(item) || item.Reserved || item.ImagePathLength >= KNDBG_TIMELINE_IMAGE_PATH_CHARS))
        { return false; }
    event = {};
    event.Type = item.Type;
    event.Flags = item.Flags;
    event.ProcessId = item.ProcessId;
    event.ParentProcessId = item.ParentProcessId;
    event.ThreadId = item.ThreadId;
    event.CreatorProcessId = item.CreatorProcessId;
    event.CreatorThreadId = item.CreatorThreadId;
    event.Sequence = item.Sequence;
    event.Timestamp100ns = item.Timestamp100ns;
    event.ImageBase = item.ImageBase;
    event.ImageSize = item.ImageSize;
    event.FileObject = item.FileObject;
    const auto chars = (std::min<uint32_t>)(item.ImagePathLength, KNDBG_TIMELINE_IMAGE_PATH_CHARS - 1);
    event.ImagePath.assign(item.ImagePath, item.ImagePath + chars);
    if (extended) { event.ImageFile = reinterpret_cast<const KNDBG_TIMELINE_FILE_EVENT*>(row)->File; }
    if (reference && item.Type == KNDBG_TIMELINE_EVENT_IMAGE_LOAD && (item.Flags & KNDBG_TIMELINE_IMAGE_FLAG_FILE_ID_REQUESTED))
    {
        event.ImageStream = reinterpret_cast<const KNDBG_TIMELINE_REFERENCE_EVENT*>(row)->Stream;
        event.ReferenceSha256 = reference->File.Sha256;
        event.ReferenceBytes = reference->File.Bytes();
        event.ReferenceReadBeginUtc = reference->ReadBeginUtc;
        event.ReferenceReadEndUtc = reference->ReadEndUtc;
        event.ReferenceRetention = reference->Retention;
    }
    return true;
}
