#include "TraceCpuProbe.h"
#include "SourceCapabilities.h"

#include <algorithm>
#include <functional>
#include <intrin.h>
#include <iostream>
#include <thread>

namespace trace_cpu
{
    using namespace capability_probes;
    static constexpr const wchar_t* Features[] = {PtMemory, IbsFetch, IbsOp};
    static constexpr size_t MaxGroups = 64;
    static constexpr size_t GroupOffset = offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Group) +
        offsetof(GROUP_RELATIONSHIP, GroupInfo);

    const wchar_t* Evidence::Vendor() const
    {
        const uint32_t words[] = {Root.Ebx, Root.Edx, Root.Ecx};
        const std::string_view id(reinterpret_cast<const char*>(words), sizeof(words));
        if (id == "GenuineIntel") { return L"GenuineIntel"; }
        if (id == "AuthenticAMD") { return L"AuthenticAMD"; }
        return L"other";
    }

    Evidence Read(ReadLeaf read)
    {
        Evidence cpu;
        cpu.Root = read(0);
        if (cpu.Root.Eax == 0 || cpu.Root.Eax >= 0x40000000u) { return cpu; }
        const auto basic = read(1);
        cpu.Signature = basic.Eax;
        cpu.Leaf1Ecx = basic.Ecx;
        const std::wstring_view vendor = cpu.Vendor();
        if (vendor == L"GenuineIntel" && cpu.Root.Eax >= 7)
        {
            cpu.Leaf7Ebx = read(7).Ebx;
            if ((*cpu.Leaf7Ebx & (1u << 25)) && cpu.Root.Eax >= 0x14)
            {
                cpu.PtEcx = read(0x14).Ecx;
            }
        }
        else if (vendor == L"AuthenticAMD")
        {
            cpu.MaxExtended = read(0x80000000u).Eax;
            if (*cpu.MaxExtended >= 0x80000001u && *cpu.MaxExtended < 0x90000000u)
            {
                cpu.Extended1Ecx = read(0x80000001u).Ecx;
                if ((*cpu.Extended1Ecx & (1u << 10)) && *cpu.MaxExtended >= 0x8000001bu)
                {
                    cpu.IbsEax = read(0x8000001bu).Eax;
                }
            }
        }
        return cpu;
    }

    Flag Evidence::Check(std::wstring_view feature) const
    {
        const std::wstring_view vendor = Vendor();
        if (!Signature || vendor == L"other") { return Flag::Unknown; }
        if (feature == PtMemory)
        {
            if (vendor != L"GenuineIntel" || !Leaf7Ebx || !(*Leaf7Ebx & (1u << 25))) { return Flag::Absent; }
            if (!PtEcx) { return Flag::Unknown; }
            // ToPA or single-range output. A trace transport alone cannot supply this contract.
            return (*PtEcx & 5u) ? Flag::Advertised : Flag::Absent;
        }
        if (feature != IbsFetch && feature != IbsOp) { return Flag::Unknown; }
        if (vendor != L"AuthenticAMD") { return Flag::Absent; }
        if (!Extended1Ecx) { return Flag::Unknown; }
        if (!(*Extended1Ecx & (1u << 10))) { return Flag::Absent; }
        if (!IbsEax || !(*IbsEax & 1u)) { return Flag::Unknown; }
        return (*IbsEax & (feature == IbsFetch ? 2u : 4u)) ? Flag::Advertised : Flag::Absent;
    }

    bool ParseGroups(const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX& record, size_t bytes, Groups& groups)
    {
        groups.clear();
        if (bytes < GroupOffset || record.Size != bytes || record.Relationship != RelationGroup) { return false; }
        const auto& info = record.Group;
        if (!info.ActiveGroupCount || info.ActiveGroupCount > info.MaximumGroupCount ||
            info.ActiveGroupCount > MaxGroups || bytes < GroupOffset + info.ActiveGroupCount * sizeof(PROCESSOR_GROUP_INFO))
        {
            return false;
        }
        Groups masks;
        for (WORD group = 0; group < info.ActiveGroupCount; ++group)
        {
            const auto& entry = info.GroupInfo[group];
            auto bits = entry.ActiveProcessorMask;
            size_t count = 0;
            while (bits) { ++count; bits &= bits - 1; }
            if (!count || count != entry.ActiveProcessorCount || count > entry.MaximumProcessorCount ||
                entry.MaximumProcessorCount > 64) { return false; }
            masks.push_back(entry.ActiveProcessorMask);
        }
        groups.swap(masks);
        return true;
    }

    DWORD Topology(Groups& groups)
    {
        DWORD length = static_cast<DWORD>(GroupOffset + MaxGroups * sizeof(PROCESSOR_GROUP_INFO));
        std::vector<BYTE> buffer(length);
        auto* record = reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buffer.data());
        if (!GetLogicalProcessorInformationEx(RelationGroup, record, &length)) { return GetLastError(); }
        return length <= buffer.size() && ParseGroups(*record, length, groups) ? ERROR_SUCCESS : ERROR_INVALID_DATA;
    }

    void Probe::Enumerate()
    {
        for (WORD group = 0; group < Before.size(); ++group)
        {
            for (BYTE cpu = 0; cpu < 64; ++cpu)
            {
                if (Before[group] & (KAFFINITY{1} << cpu))
                {
                    auto& row = Rows.emplace_back();
                    row.Group = group;
                    row.Number = cpu;
                }
            }
        }
    }

    static Registers NativeLeaf(uint32_t leaf)
    {
        int words[4]{};
        __cpuidex(words, static_cast<int>(leaf), 0);
        return {static_cast<uint32_t>(words[0]), static_cast<uint32_t>(words[1]),
            static_cast<uint32_t>(words[2]), static_cast<uint32_t>(words[3])};
    }

    static PROCESSOR_NUMBER Current()
    {
        PROCESSOR_NUMBER result{};
        GetCurrentProcessorNumberEx(&result);
        return result;
    }

    void Observe(Processor& row, DWORD affinityError, PROCESSOR_NUMBER(*current)(), ReadLeaf read)
    {
        row.Data.reset();
        row.Error = affinityError;
        if (row.Error) { row.Status = L"affinity_failed"; return; }
        const auto matches = [&](PROCESSOR_NUMBER id) { return id.Group == row.Group && id.Number == row.Number; };
        if (!matches(current())) { row.Status = L"wrong_cpu_before"; return; }
        const auto data = Read(read);
        if (!matches(current())) { row.Status = L"wrong_cpu_after"; return; }
        row.Data = data;
        row.Status = L"read";
    }

    void Probe::Finish()
    {
        if (Before.empty() || Rows.empty()) { Status = L"topology_unavailable"; return; }
        if (After.empty()) { Status = L"recheck_failed"; return; }
        if (After != Before) { Status = L"topology_changed"; return; }
        for (const auto& row : Rows)
        {
            if (!row.Data) { Status = L"incomplete"; return; }
        }
        Status = L"observed";
    }

    DWORD AllowedMask(WORD group, BYTE first, KAFFINITY& allowed)
    {
        allowed = 0;
        USHORT count = static_cast<USHORT>(MaxGroups);
        USHORT groups[MaxGroups]{};
        if (!GetProcessGroupAffinity(GetCurrentProcess(), &count, groups)) { return GetLastError(); }
        if (std::find(groups, groups + count, group) == groups + count) { return ERROR_SUCCESS; }

        // Change only the disposable worker's preferred group before reading
        // its limits. A hard group assignment can widen inherited affinity.
        GROUP_AFFINITY thread{};
        if (!GetThreadGroupAffinity(GetCurrentThread(), &thread)) { return GetLastError(); }
        if (thread.Group != group)
        {
            PROCESSOR_NUMBER ideal{group, first, 0};
            if (!SetThreadIdealProcessorEx(GetCurrentThread(), &ideal, nullptr) ||
                !GetThreadGroupAffinity(GetCurrentThread(), &thread)) { return GetLastError(); }
            if (thread.Group != group) { return ERROR_NOT_SUPPORTED; }
        }
        DWORD_PTR process = 0, system = 0;
        if (!GetProcessAffinityMask(GetCurrentProcess(), &process, &system)) { return GetLastError(); }
        allowed = thread.Mask & process & system;
        return ERROR_SUCCESS;
    }

    static void SampleGroup(std::vector<Processor>& rows, WORD group)
    {
        const auto start = std::find_if(rows.begin(), rows.end(), [group](const Processor& row) { return row.Group == group; });
        if (start == rows.end()) { return; }
        KAFFINITY allowed = 0;
        const DWORD error = AllowedMask(group, start->Number, allowed);
        for (auto it = start; it != rows.end() && it->Group == group; ++it)
        {
            auto& row = *it;
            const auto bit = KAFFINITY{1} << row.Number;
            if (error) { row.Status = L"affinity_query_failed"; row.Error = error; continue; }
            if (!(allowed & bit)) { row.Status = L"outside_affinity"; continue; }
            // This API also checks the process mask if it narrowed after the query.
            const auto previous = SetThreadAffinityMask(GetCurrentThread(), bit);
            const auto failure = previous ? ERROR_SUCCESS : GetLastError();
            Observe(row, !previous && !failure ? ERROR_GEN_FAILURE : failure, Current, NativeLeaf);
        }
    }

    Probe Collect(const wchar_t* required)
    {
        Probe result;
        result.Required = required;
        result.StartedMs = GetTickCount64();
        using Query = BOOL (WINAPI*)(HANDLE, USHORT*, USHORT*);
        const auto module = GetModuleHandleW(L"kernel32.dll");
        const auto query = module ? reinterpret_cast<Query>(GetProcAddress(module, "IsWow64Process2")) : nullptr;
        USHORT process = 0, native = 0;
        if (!query || !query(GetCurrentProcess(), &process, &native))
        {
            result.Error = query ? GetLastError() : ERROR_PROC_NOT_FOUND;
            result.Status = L"architecture_unknown";
        }
        else if (process != IMAGE_FILE_MACHINE_UNKNOWN || native != IMAGE_FILE_MACHINE_AMD64)
        {
            result.Status = L"unsupported_architecture";
        }
        else if ((result.Error = Topology(result.Before)) == ERROR_SUCCESS)
        {
            result.Enumerate();
            try
            {
                for (WORD group = 0; group < result.Before.size(); ++group)
                {
                    std::thread worker(SampleGroup, std::ref(result.Rows), group);
                    worker.join();
                }
                result.Error = Topology(result.After);
                result.Finish();
            }
            catch (const std::system_error&)
            {
                result.Status = L"worker_unavailable";
            }
        }
        else { result.Status = L"topology_unavailable"; }
        result.FinishedMs = GetTickCount64();
        return result;
    }

    struct Counts { size_t Yes = 0, No = 0, Unknown = 0; };

    static Counts Count(const Probe& probe, std::wstring_view feature)
    {
        Counts counts;
        for (const auto& row : probe.Rows)
        {
            const auto flag = row.Data ? row.Data->Check(feature) : Flag::Unknown;
            if (flag == Flag::Advertised) { ++counts.Yes; }
            else if (flag == Flag::Absent) { ++counts.No; }
            else { ++counts.Unknown; }
        }
        return counts;
    }

    const wchar_t* Probe::Availability(std::wstring_view feature) const
    {
        if (Rows.empty()) { return L"unavailable"; }
        const auto counts = Count(*this, feature);
        if (std::wstring_view(Status) != L"observed" || counts.Unknown) { return L"partial"; }
        if (!counts.Yes) { return L"not_advertised"; }
        return counts.No ? L"advertised_subset" : L"advertised_all";
    }

    bool Probe::Passed() const
    {
        if (std::wstring_view(Status) != L"observed") { return false; }
        if (Required) { return std::wstring_view(Availability(Required)) == L"advertised_all"; }
        for (auto* feature : Features)
        {
            if (std::wstring_view(Availability(feature)) == L"partial") { return false; }
        }
        return true;
    }

    std::wstring Probe::StagesJson(std::wstring_view) const
    {
        const auto* sample = Rows.empty() ? L"not_probed" :
            std::wstring_view(Status) == L"observed" ? L"passed" : L"failed";
        return L"{\"source_opened\":\"not_probed\",\"sample_read\":" + mcpjson::Quote(sample) +
            L",\"layout_qualified\":\"not_probed\",\"semantic_validation\":\"not_probed\","
            L"\"environment_regression\":\"not_performed\"}";
    }

    std::wstring Probe::EvidenceJson(std::wstring_view feature) const
    {
        const auto counts = Count(*this, feature);
        return L",\"cpuid_evidence\":{\"advertised\":" + std::to_wstring(counts.Yes) +
            L",\"not_advertised\":" + std::to_wstring(counts.No) +
            L",\"unknown\":" + std::to_wstring(counts.Unknown) + L"}";
    }

    static std::wstring Masks(const Groups& groups)
    {
        std::wstring result = L"[";
        for (const auto mask : groups)
        {
            if (result.size() > 1) { result += L','; }
            result += mcpjson::Quote(std::to_wstring(mask));
        }
        return result + L"]";
    }

    static std::wstring Value(std::optional<uint32_t> number)
    {
        return number ? std::to_wstring(*number) : L"null";
    }

    std::wstring Probe::Json() const
    {
        const auto quote = mcpjson::Quote;
        std::wostringstream out;
        out << L"{\"schema\":\"kn.trace_cpu_probe.v1\",\"status\":" << quote(Status)
            << L",\"win32_error\":" << Error << L",\"clock_domain\":\"collector_GetTickCount64\",\"started_ms\":"
            << StartedMs << L",\"finished_ms\":" << FinishedMs
            << L",\"required_on_all\":" << (Required ? quote(Required) : L"null")
            << L",\"cpuid_check_passed\":" << (Passed() ? L"true" : L"false")
            << L",\"trace_activation\":\"not_probed\",\"capture_attempted\":false,\"execution_observed\":false"
            << L",\"cpu_masks_before\":" << Masks(Before) << L",\"cpu_masks_after\":" << Masks(After)
            << L",\"trace_processors\":[";
        bool first = true;
        for (const auto& row : Rows)
        {
            if (!first) { out << L','; }
            first = false;
            out << L"{\"group\":" << row.Group << L",\"number\":" << unsigned(row.Number)
                << L",\"status\":" << quote(row.Status) << L",\"win32_error\":" << row.Error << L",\"trace_cpuid\":";
            if (!row.Data) { out << L"null}"; continue; }
            const auto& cpu = *row.Data;
            out << L"{\"vendor\":" << quote(cpu.Vendor()) << L",\"max_basic\":" << cpu.Root.Eax
                << L",\"signature\":" << Value(cpu.Signature) << L",\"leaf_1_ecx\":" << Value(cpu.Leaf1Ecx)
                << L",\"leaf_7_ebx\":" << Value(cpu.Leaf7Ebx) << L",\"leaf_14_ecx\":" << Value(cpu.PtEcx)
                << L",\"max_extended\":" << Value(cpu.MaxExtended)
                << L",\"leaf_80000001_ecx\":" << Value(cpu.Extended1Ecx)
                << L",\"leaf_8000001b_eax\":" << Value(cpu.IbsEax);
            for (auto* feature : Features)
            {
                const auto flag = cpu.Check(feature);
                out << L"," << quote(feature) << L":" << (flag == Flag::Unknown ? L"null" :
                    flag == Flag::Advertised ? L"true" : L"false");
            }
            out << L"}}";
        }
        out << L"]}";
        return out.str();
    }
}

int RunTraceCpuProbe(int argc, wchar_t** argv, const std::wstring& binaryVersion)
{
    const wchar_t* required = nullptr;
    if (argc == 5 && !_wcsicmp(argv[3], L"--require-all"))
    {
        for (auto* feature : trace_cpu::Features)
        {
            if (!_wcsicmp(argv[4], feature)) { required = feature; }
        }
    }
    if ((argc != 3 && !required) || _wcsicmp(argv[2], capability_probes::TraceCpu.Selector))
    {
        std::wcerr << L"usage: KnLiveDbg.exe " << capability_probes::Invocation(capability_probes::TraceCpu) << L"\n";
        return 1;
    }
    const auto probe = trace_cpu::Collect(required);
    if (!WriteCapabilityJson(RenderSourceCapabilities(binaryVersion, nullptr, &probe))) { return 2; }
    return probe.Passed() ? 0 : 1;
}
