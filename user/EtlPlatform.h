#pragma once

#include <Windows.h>
#include <evntcons.h>
#include <map>
#include <optional>
#include <string>

struct EtlCapabilityCoverage;

namespace etl_platform
{
    // A representative original row and, when present, the first counterexample.
    struct Row
    {
        ULONG ordinal = 0;
        USHORT logger = 0, flags = 0, bytes = 0, id = 0;
        UCHAR opcode = 0, version = 0;
        bool traceHeader = false;
        std::wstring digest;
        std::wstring Json() const;
    };

    struct Facts
    {
        Row first, issue;
        std::wstring values;
        ULONG decoded = 0, unsupported = 0, conflicting = 0;
        void Observe(const EVENT_RECORD& event, ULONG ordinal, const std::wstring& fields);
        std::wstring Json(bool attributable) const;
        bool Consistent() const { return decoded && !unsupported && !conflicting; }
    };

    class Scan
    {
    public:
        void Observe(const EVENT_RECORD& event, ULONG ordinal);
        std::wstring SourceJson(const std::wstring& digest, const TRACE_LOGFILE_HEADER& api,
            const EtlCapabilityCoverage& coverage, bool& complete) const;
        bool failed = false;
    private:
        Facts header, cpu, integrity, virtualization, boot, unplacedProcessor;
        std::map<ULONG, Facts> processors;
        std::optional<ULONG> cpuCount;
        ULONG examined = 0, skipped = 0;
    };

    struct Report
    {
        std::wstring source, digest, expected;
        bool complete = false;
        bool Matches() const { return !digest.empty() && (expected.empty() || expected == digest); }
        std::wstring Json() const;
    };
}
