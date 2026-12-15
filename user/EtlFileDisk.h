#pragma once

#include "EtlFileLifetime.h"
#include "EtlThreadEvidence.h"

namespace etl_file_lifetime
{
    // Both selectors are original ProcessTrace ordinals in one pinned ETL.
    // Keep equality operands private and distinguish the two packet lifetimes.
    class FileDisk
    {
    public:
        explicit FileDisk(uint32_t selected) : requested(selected) { threads.Prepare(); }
        FileDisk(const FileDisk&) = delete;
        FileDisk& operator=(const FileDisk&) = delete;
        void Observe(Pass pass, PEVENT_RECORD event, uint32_t n, const Study& file);
        void ChooseIssuer(const Study& file);
        const wchar_t* Result(const Study& file, bool covered) const;
        std::wstring Json(const Study& file, bool covered) const;
    private:
        uint32_t requested;
        const wchar_t* selection = L"record_not_observed";
        Record init, done, priorInit, priorEnd, nextInit, birth, death;
        uint64_t fileKey = 0, response = 0;
        uint32_t number = 0, unplaced = 0, conflict = 0;
        bool selected = false, reproduced = false, fileVerified = false, terminalVerified = false;
        etl_profile::ThreadIndex threads;
        etl_profile::ThreadPair issuer;

        void Select(PEVENT_RECORD event, uint32_t n);
        void History(PEVENT_RECORD event, uint32_t n);
        void Verify(PEVENT_RECORD event, uint32_t n, const Study& file);
        const wchar_t* Packet(const Study& file, bool covered) const;
    };
}
