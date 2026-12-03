#pragma once

#include "EtlBootEvent.h"
#include "CiSigningEvent.h"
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
        void Observe(const EVENT_RECORD& event, ULONG ordinal, const std::wstring& fields, bool matchWidth = false);
        std::wstring Json(bool attributable) const;
        bool Consistent() const { return decoded && !unsupported && !conflicting; }
    };

    struct BootTrace
    {
        Facts headers, computers;
        uint64_t bootTime = 0, traceStart = 0, traceEnd = 0;
        Row computerWidthIssue;
        void Header(const EVENT_RECORD& e, ULONG ordinal);
        void Computer(const EVENT_RECORD& e, ULONG ordinal, bool layoutQualified);
        bool HeaderMatches(const TRACE_LOGFILE_HEADER& api) const;
        bool BoundsMatch(const TRACE_LOGFILE_HEADER& api) const;
        std::wstring ComparePolicy(const CiPolicyEvent& event, const TRACE_LOGFILE_HEADER& api,
            bool covered, bool cpuConsistent, bool& matched) const;
        std::wstring CompareWhql(const WhqlEvent& event, const TRACE_LOGFILE_HEADER& api,
            bool covered, bool cpuConsistent, bool& matched) const;
        std::wstring Compare(const BootEvent& event, const TRACE_LOGFILE_HEADER& api, bool covered,
            bool cpuConsistent, bool& bound) const;
    };

    struct PinnedFile
    {
        std::wstring path, digest;
    };

    struct KernelRequest
    {
        std::optional<PinnedFile> image, pdb;
    };

    struct DriverRequest
    {
        std::wstring name;
        ULONG record = 0;
        std::optional<PinnedFile> image, catalog;
        bool verifySignature = false;
    };

    struct PlatformComparison
    {
        std::wstring json;
        bool qualified = false, pinsVerified = true;
        std::wstring validatedImageSha256;
    };

    struct ImageRecordWitness
    {
        ULONG record = 0;
        USHORT bytes = 0, logger = 0;
        UCHAR opcode = 0, version = 0;
        std::wstring digest;
        static ImageRecordWitness Capture(const EVENT_RECORD& event, ULONG ordinal);
        std::wstring Json() const;
    };

    struct PlatformOrigin
    {
        std::optional<USHORT> logger, cpuArchitecture;
        ULONG pointerBytes = 0;
        bool covered = false;
        bool cpuWidthConsistent = false;
    };

    USHORT PeMachine(const std::optional<USHORT>& arch);
    ULONG PeMachineWidth(USHORT machine);
    std::wstring PeGuidJson(const GUID& value);

    class Scan
    {
    public:
        void Observe(const EVENT_RECORD& event, ULONG ordinal);
        PlatformOrigin Origin(const TRACE_LOGFILE_HEADER& api, const EtlCapabilityCoverage& coverage) const;
        std::wstring SourceJson(const std::wstring& digest, const TRACE_LOGFILE_HEADER& api,
            const EtlCapabilityCoverage& coverage, bool& complete, const BootEvent* event = nullptr,
            const PlatformComparison* kernel = nullptr, const CiPolicyEvent* policy = nullptr, const WhqlEvent* whql = nullptr,
            const PlatformComparison* driver = nullptr, const CiEvaluation* evaluation = nullptr, const WininitArchive* wininit = nullptr,
            const BcdEvent* bcd = nullptr, const DriverLoadEvent* load = nullptr) const;
        std::optional<BootTrace> bootTrace;
        std::optional<std::map<ULONG, Facts>> processorVendors;
        bool failed = false;
    private:
        std::wstring VendorJson(const PlatformOrigin& origin, ULONG expectedCount, bool& qualified) const;
        Row vendorCpuWidthIssue;
        bool mixedCpuWidths = false;
        Facts header, cpu, integrity, virtualization, boot, unplacedProcessor;
        std::map<ULONG, Facts> processors;
        std::optional<ULONG> cpuCount;
        USHORT cpuArchitecture = 0;
        ULONG examined = 0, skipped = 0;
    };

    struct Report
    {
        std::wstring source, digest, expected;
        std::optional<EventSelection> bootSelection, policySelection, whqlSelection, evaluationSelection, bcdSelection, loadSelection;
        std::optional<PinnedFile> loadReference;
        std::optional<WininitSelection> wininitSelection;
        uint64_t vbsBootRecord = 0;
        std::optional<KernelRequest> kernelSelection;
        std::optional<DriverRequest> driverSelection;
        bool cpuVendor = false;
        bool complete = false;
        bool Matches() const { return !digest.empty() && (expected.empty() || expected == digest); }
        std::wstring Json() const;
    };
}
