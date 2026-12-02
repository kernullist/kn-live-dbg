#pragma once
#include "EtlProfileRecord.h"
#include <optional>
#include <string>
#include <vector>

namespace etl_file_lifetime
{
    enum class Pass { Select, Boundaries, Packets };

    struct Record
    {
        uint32_t number = 0;
        int64_t tick = 0;
        uint16_t logger = 0, bytes = 0;
        uint8_t width = 0, version = 0, opcode = 0;
        uint64_t packet = 0, object = 0; // Equality operands within this ETL only.
        std::optional<uint32_t> tid, requested, ntstatus;
        std::optional<uint64_t> offset, transferred;
        std::wstring digest;

        void Capture(PEVENT_RECORD e, uint32_t ordinal);
        bool SameEvent(PEVENT_RECORD e, uint32_t ordinal) const;
        std::wstring Json() const;
    };

    struct PacketHistory
    {
        const Record* start = nullptr;
        Record candidateEnd;
        uint32_t pending = 0, firstPending = 0, conflict = 0;
        bool seenStart = false, awaitingEnd = false, checkExtraEnd = false, clockConflict = false;

        void Opaque(PEVENT_RECORD e, uint32_t n);
        void Observe(PEVENT_RECORD e, uint32_t n, uint64_t packet);
        const wchar_t* Status() const;
        std::wstring Json(bool covered, uint32_t unplaced) const;
    private:
        void Conflict(uint32_t n);
        void ObserveClock(int64_t tick, uint32_t n);
    };

    class Study
    {
    public:
        explicit Study(uint32_t selected) : requested(selected) {}
        Study(const Study&) = delete;
        Study& operator=(const Study&) = delete;
        void Observe(Pass pass, PEVENT_RECORD e, uint32_t n);
        void ChooseBoundaries();
        bool HasOperation() const { return decoded; }
        const wchar_t* Result(bool sourceCovered) const;
        std::wstring Json(bool sourceCovered) const;
    private:
        uint32_t requested, matches = 0, unplacedBoundaries = 0, unplacedPackets = 0, opaquePackets = 0;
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
        void ReadOpenPath(PEVENT_RECORD e);
        const wchar_t* CleanupPosition(bool covered) const;
    };
}
