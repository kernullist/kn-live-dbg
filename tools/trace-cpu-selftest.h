#pragma once

#include "../user/TraceCpuProbe.h"

namespace trace_cpu_test
{
    using namespace trace_cpu;
    using namespace capability_probes;
    static Registers Root{}, Leaf7{}, Pt{}, MaxExtended{}, Extended1{}, Ibs{};
    static std::vector<uint32_t> Leaves;
    static Registers Fixture(uint32_t leaf)
    {
        Leaves.push_back(leaf);
        switch (leaf)
        {
        case 0: return Root;
        case 1: return {0x1234, 0, 1u << 31, 0};
        case 7: return Leaf7;
        case 0x14: return Pt;
        case 0x80000000u: return MaxExtended;
        case 0x80000001u: return Extended1;
        case 0x8000001bu: return Ibs;
        default: throw std::logic_error("unexpected CPUID leaf");
        }
    }

    static PROCESSOR_NUMBER Start{}, End{};
    static int Position = 0;
    static PROCESSOR_NUMBER Current() { return Position++ == 0 ? Start : End; }

    template<class Check>
    void Run(const Check& check)
    {
        const auto flags = [](const Evidence& cpu, Flag pt, Flag fetch, Flag op)
        {
            return cpu.Check(PtMemory) == pt && cpu.Check(IbsFetch) == fetch && cpu.Check(IbsOp) == op;
        };
        constexpr auto yes = Flag::Advertised, no = Flag::Absent, unknown = Flag::Unknown;
        const Registers intel{0x14, 0x756e6547, 0x6c65746e, 0x49656e69};
        const Registers amd{0x16, 0x68747541, 0x444d4163, 0x69746e65};
        Root = intel;
        Leaf7.Ebx = 0x02000000u;
        MaxExtended.Eax = 0x8000001bu;
        Extended1.Ecx = 0x400;
        Ibs.Eax = 7;

        for (uint32_t mask = 0; mask < 16; ++mask)
        {
            Leaves.clear();
            Pt.Ecx = mask;
            const auto cpu = Read(Fixture);
            check(Leaves == std::vector<uint32_t>({0, 1, 7, 0x14}), "Intel leaf selection");
            check(flags(cpu, (mask % 2 || (mask / 4) % 2) ? yes : no, no, no), "PT memory output modes");
        }
        Leaves.clear();
        Leaf7.Ebx = ~0x02000000u;
        check(flags(Read(Fixture), no, no, no) && Leaves.back() == 7, "PT disabled with stale output bits");
        Leaf7.Ebx = 0x02000000;
        Root.Eax = 0x13;
        check(flags(Read(Fixture), unknown, no, no) && Leaves.back() == 7, "missing PT descriptor");
        Root.Eax = 6;
        check(flags(Read(Fixture), no, no, no) && Leaves.back() == 1, "missing structured feature leaf");
        Root = amd;
        for (uint32_t mask = 0; mask < 16; ++mask)
        {
            Leaves.clear();
            Ibs.Eax = mask;
            const auto cpu = Read(Fixture);
            check(Leaves == std::vector<uint32_t>({0, 1, 0x80000000u, 0x80000001u, 0x8000001bu}), "AMD leaf selection");
            check(flags(cpu, no, mask % 2 ? (mask % 4 == 3 ? yes : no) : unknown,
                mask % 2 ? (mask % 8 >= 5 ? yes : no) : unknown), "IBS validity and independent modes");
        }
        Extended1.Ecx = ~0x400u;
        check(flags(Read(Fixture), no, no, no) && Leaves.back() == 0x80000001u, "IBS disabled with stale modes");
        Extended1.Ecx = 0x400;
        MaxExtended.Eax = 0x8000001a;
        check(flags(Read(Fixture), no, unknown, unknown) && Leaves.back() == 0x80000001u, "IBS missing flags");
        MaxExtended.Eax = 0;
        check(flags(Read(Fixture), no, unknown, unknown) && Leaves.back() == 0x80000000u, "invalid extended maximum");
        Root.Ecx ^= 1;
        check(flags(Read(Fixture), unknown, unknown, unknown) && Leaves.back() == 1, "unrecognized vendor");
        Root.Eax = 0;
        check(flags(Read(Fixture), unknown, unknown, unknown) && Leaves.back() == 0, "no basic leaf");

        std::vector<BYTE> buffer(sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX) + sizeof(PROCESSOR_GROUP_INFO));
        auto& record = *reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buffer.data());
        record.Relationship = RelationGroup;
        record.Size = static_cast<DWORD>(buffer.size());
        auto& group = record.Group;
        group.ActiveGroupCount = group.MaximumGroupCount = 2;
        auto* info = group.GroupInfo;
        info[0].MaximumProcessorCount = info[1].MaximumProcessorCount = 64;
        info[0].ActiveProcessorMask = (KAFFINITY{1} << 63) | 1;
        info[0].ActiveProcessorCount = 2;
        info[1].ActiveProcessorMask = 4;
        info[1].ActiveProcessorCount = 1;
        Probe probe;
        const auto parse = [&] { return ParseGroups(record, buffer.size(), probe.Before); };
        check(!ParseGroups(record, buffer.size() - 1, probe.Before), "truncated group buffer");
        record.Relationship = RelationProcessorCore;
        check(!parse(), "unexpected record");
        record.Relationship = RelationGroup;
        group.ActiveGroupCount = group.MaximumGroupCount = 3;
        check(!parse(), "group count exceeds size");
        group.ActiveGroupCount = group.MaximumGroupCount = 2;
        info[1].ActiveProcessorCount = 2;
        check(!parse() && probe.Before.empty(), "invalid count discards partial topology");
        info[1].ActiveProcessorCount = 1;
        check(parse(), "two non-contiguous masks");
        probe.Enumerate();
        check(probe.Rows.size() == 3 && probe.Rows[0].Number == 0 && probe.Rows[1].Number == 63 &&
            probe.Rows[2].Group == 1 && probe.Rows[2].Number == 2, "sparse groups include bit 63");
        probe.After = probe.Before;
        probe.Required = PtMemory;
        Root = intel;
        Pt.Ecx = 1;
        for (auto& row : probe.Rows)
        {
            Start = End = {row.Group, row.Number, 0};
            Position = 0;
            Observe(row, 0, Current, Fixture);
        }
        probe.Finish();
        check(probe.Passed() && std::wstring_view(probe.Availability(PtMemory)) == L"advertised_all",
            "all CPUs explicitly eligible");
        auto& last = probe.Rows.back();
        Leaves.clear();
        Position = 0;
        Observe(last, ERROR_ACCESS_DENIED, Current, Fixture);
        probe.Finish();
        check(Leaves.empty() && !Position && !probe.Passed() && !last.Data && last.Error == ERROR_ACCESS_DENIED,
            "affinity denial clears stale data without a read");
        check(probe.Json().find(L"\"trace_cpuid\":null") != std::wstring::npos &&
            probe.EvidenceJson(PtMemory).find(L"\"unknown\":1") != std::wstring::npos, "preserve denominator");
        Start.Group = 0;
        Observe(last, 0, Current, Fixture);
        check(Leaves.empty() && !last.Data && std::wstring_view(last.Status) == L"wrong_cpu_before", "wrong group");
        Start = End;
        End.Number = 1;
        Position = 0;
        Observe(last, 0, Current, Fixture);
        check(!Leaves.empty() && !last.Data && std::wstring_view(last.Status) == L"wrong_cpu_after", "migrated after read");
        End = Start;
        Pt.Ecx = 8;
        Observe(last, 0, Current, Fixture);
        probe.Finish();
        check(!probe.Passed() && std::wstring_view(probe.Availability(PtMemory)) == L"advertised_subset",
            "transport-only CPU prevents all-memory selection");
        Root = amd;
        MaxExtended.Eax = 0x8000001bu;
        for (auto& row : probe.Rows) { row.Data = Read(Fixture); }
        probe.Finish();
        check(!probe.Passed() && std::wstring_view(probe.Availability(PtMemory)) == L"not_advertised", "no PT from IBS");
        probe.Required = IbsOp;
        check(probe.Passed(), "all IBS operations");
        Ibs.Eax = 6;
        last.Data = Read(Fixture);
        probe.Finish();
        check(!probe.Passed() && std::wstring_view(probe.Availability(IbsOp)) == L"partial",
            "invalid IBS flags cannot satisfy all");
        probe.Required = nullptr;
        check(!probe.Passed(), "unknown feature fails inventory");
        Ibs.Eax = 7;
        last.Data = Read(Fixture);
        probe.Required = IbsFetch;
        probe.After[1] = 8;
        probe.Finish();
        check(!probe.Passed() && std::wstring_view(probe.Status) == L"topology_changed" &&
            std::wstring_view(probe.Availability(IbsFetch)) == L"partial", "same count with replaced CPU");
        probe.After.clear();
        probe.Finish();
        check(!probe.Passed() && std::wstring_view(probe.Status) == L"recheck_failed", "failed recheck");
        Probe empty;
        empty.Finish();
        check(!empty.Passed(), "empty topology");
    }
}
