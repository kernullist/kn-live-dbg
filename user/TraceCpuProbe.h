#pragma once

#include "CapabilityProbeContracts.h"
#include <Windows.h>
#include <cstdint>
#include <optional>
#include <vector>

namespace trace_cpu
{
    struct Registers { uint32_t Eax, Ebx, Ecx, Edx; };
    using ReadLeaf = Registers(*)(uint32_t);

    enum class Flag { Unknown, Absent, Advertised };
    struct Evidence
    {
        Registers Root{};
        std::optional<uint32_t> Signature, Leaf1Ecx, Leaf7Ebx, PtEcx, MaxExtended, Extended1Ecx, IbsEax;

        const wchar_t* Vendor() const;
        Flag Check(std::wstring_view feature) const;
    };

    Evidence Read(ReadLeaf read);

    struct Processor
    {
        WORD Group = 0;
        BYTE Number = 0;
        const wchar_t* Status = L"not_attempted";
        DWORD Error = ERROR_SUCCESS;
        std::optional<Evidence> Data;
    };
    void Observe(Processor& row, DWORD affinityError, PROCESSOR_NUMBER(*current)(), ReadLeaf read);

    using Groups = std::vector<KAFFINITY>;
    bool ParseGroups(const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX& record, size_t bytes, Groups& groups);
    DWORD Topology(Groups& groups);
    // Call from a disposable worker before its first hard pin. A successful
    // query can return an empty mask for a group outside the process.
    DWORD AllowedMask(WORD group, BYTE first, KAFFINITY& allowed);

    struct Probe
    {
        static constexpr auto Scope = L"trace_cpu_probe";
        static constexpr bool ProbesTarget = true;
        static constexpr auto AvailabilityScope = capability_probes::TraceCpu.AvailabilityScope;

        const wchar_t* Required = nullptr;
        const wchar_t* Status = L"not_attempted";
        DWORD Error = ERROR_SUCCESS;
        uint64_t StartedMs = 0, FinishedMs = 0;
        Groups Before, After;
        std::vector<Processor> Rows;

        static bool Covers(std::wstring_view domain, std::wstring_view operation, std::wstring_view backend)
        {
            return capability_probes::For(domain, operation, backend) == &capability_probes::TraceCpu;
        }

        void Enumerate();
        void Finish();
        bool Passed() const;
        const wchar_t* Availability(std::wstring_view feature) const;
        std::wstring StagesJson(std::wstring_view feature) const;
        std::wstring EvidenceJson(std::wstring_view feature) const;
        std::wstring Json() const;
    };

    Probe Collect(const wchar_t* required);
}

int RunTraceCpuProbe(int argc, wchar_t** argv, const std::wstring& binaryVersion);
