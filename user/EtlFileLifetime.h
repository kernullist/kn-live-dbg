#pragma once
#include "EtlProfileRecord.h"
#include <optional>
#include <string>
#include <vector>

namespace etl_file_lifetime
{
    enum class Pass { Select, Boundaries, Packets, Dispatch };

    struct Record
    {
        uint32_t number = 0;
        int64_t tick = 0;
        uint16_t logger = 0, bytes = 0;
        uint8_t width = 0, version = 0, opcode = 0;
        uint32_t headerPid = 0, headerTid = 0, cpu = 0;
        uint16_t flags = 0;
        uint64_t packet = 0, object = 0; // Equality operands within this ETL only.
        std::optional<uint32_t> tid, requested, ntstatus;
        std::optional<uint64_t> offset, transferred, directoryExtra;
        std::wstring digest;

        void Capture(PEVENT_RECORD e, uint32_t ordinal);
        bool SameEvent(PEVENT_RECORD e, uint32_t ordinal) const;
        bool SameContext(PEVENT_RECORD e, uint32_t ordinal) const;
        std::wstring Json() const;
    };

    struct PacketHistory
    {
        const Record* start = nullptr;
        Record candidateEnd;
        uint32_t pending = 0, firstPending = 0, conflict = 0;
        bool seenStart = false, awaitingEnd = false, checkExtraEnd = false, clockConflict = false;

        void Opaque(PEVENT_RECORD e, uint32_t n);
        void Observe(PEVENT_RECORD e, uint32_t n, uint64_t packet, bool manifest = false);
        const wchar_t* Status() const;
        std::wstring Json(bool covered, uint32_t unplaced) const;
    private:
        void Conflict(uint32_t n);
        void ObserveClock(int64_t tick, uint32_t n);
    };

    struct DirectoryIndex
    {
        uint32_t issuer, actor, matches = 0, unplaced = 0;
        uint32_t classicNotifications = 0, manifestNotifications = 0, manifestMatches = 0, manifestUnplaced = 0;
        std::vector<std::wstring> rows;
        std::vector<std::wstring> manifestRows;
        void Observe(PEVENT_RECORD e, uint32_t ordinal);
        void ObserveManifest(PEVENT_RECORD e, uint32_t ordinal);
    };

    class Study
    {
    public:
        explicit Study(uint32_t selected, bool directory = false, bool typed = false, uint32_t manifest = 0) :
            requested(selected), directoryMode(directory), typedDirectory(typed), manifestOrdinal(manifest) {}
        Study(const Study&) = delete;
        Study& operator=(const Study&) = delete;
        void Observe(Pass pass, PEVENT_RECORD e, uint32_t n);
        void ChooseBoundaries();
        bool HasOperation() const { return decoded; }
        bool HasPacketCompletion() const;
        bool HasDirectoryCompletion() const;
        bool HasManifestCompletion() const;
        const Record& Operation() const { return operation; }
        const Record& Completion() const { return ioPacket.candidateEnd; }
        const wchar_t* Result(bool sourceCovered) const;
        std::wstring Json(bool sourceCovered) const;
    private:
        uint32_t requested, matches = 0, unplacedBoundaries = 0, unplacedPackets = 0, opaquePackets = 0;
        bool directoryMode, typedDirectory;
        uint32_t manifestOrdinal;
        Record manifestStart;
        std::optional<uint32_t> manifestInfo;
        PacketHistory manifestHistory;
        bool manifestPair = false;
        uint32_t typedNames = 0, typedPaths = 0, typedMaps = 0;
        std::optional<uint32_t> unresolvedOpcode, unresolvedVersion, competingOpcode;
        std::optional<uint32_t> infoClass, fileIndex;
        const wchar_t* patternStatus = L"not_observed";
        std::wstring patternHex;
        bool decoded = false;
        const wchar_t* selection = L"record_not_observed";
        const wchar_t* boundaries = L"not_examined";
        const wchar_t* spelling = L"not_observed";
        std::wstring pathHex;
        Record operation;
        std::vector<Record> history;
        const Record *open = nullptr, *cleanup = nullptr, *close = nullptr;
        PacketHistory ioPacket, openPacket;

        void Select(PEVENT_RECORD e, uint32_t n);
        void Boundary(PEVENT_RECORD e, uint32_t n);
        void Packets(PEVENT_RECORD e, uint32_t n);
        bool ReadOtherFileRecord(PEVENT_RECORD e, uint32_t n);
        void ObserveManifest(Pass pass, PEVENT_RECORD e, uint32_t n);
        void ReadOpenPath(PEVENT_RECORD e);
        const wchar_t* CleanupPosition(bool covered) const;
    };
}
