#pragma once

#include <string>
#include <string_view>

namespace capability_probes
{
    struct Contract
    {
        const wchar_t* Id;
        const wchar_t* Selector;
        const wchar_t* Arguments;
        const wchar_t* AvailabilityScope;
        const wchar_t* Observation;
    };

    inline constexpr auto LiveSelector = L"--probe";
    inline constexpr Contract OwnedRead{L"owned_read", LiveSelector, L"", L"owned_control_range_only",
        L"Reads and compares a known 32-byte range in the collector process."};
    inline constexpr Contract NativeConnection{L"native_connection", LiveSelector, L"", L"connection_contract_only",
        L"Checks the existing device connection, ABI and session. Native operations require separate evidence."};
    inline constexpr Contract SavedEtl{L"saved_etl_family", L"--probe-etl", L"<local.etl> --sha256 <digest>", L"supplied_etl_record_family",
        L"Checks the decoded layout and records of one event family in a pinned ETL."};
    inline constexpr Contract SavedDump{L"saved_dump_range", L"--probe-dump",
        L"<local.dmp> --header-sha256 <digest> [--range <hex-va> <1..4096>] [--expect-sha256 <digest>]", L"supplied_dump_virtual_range",
        L"Reads one virtual range in a header-pinned full dump. The default module list head also checks reciprocal links."};
    inline constexpr Contract SavedCrash{L"saved_crash_stop", L"--probe-crash", L"<local.dmp> --sha256 <digest>",
        L"supplied_dump_stop_and_stack_top",
        L"Compares a saved AMD64 kernel dump with the initial DbgEng stop and first stack frame. Live debugging and unwind quality are untested."};
    inline constexpr Contract TraceCpu{L"trace_cpu", L"--probe-trace-cpu", L"[--require-all <feature>]",
        L"local_cpu_advertisement_only",
        L"Checks Intel PT memory output and AMD IBS fetch and operation flags on each active logical CPU. Capture is untested."};
    inline constexpr const Contract* All[] = {&OwnedRead, &NativeConnection, &SavedEtl, &SavedDump, &SavedCrash, &TraceCpu};

    inline constexpr auto PtMemory = L"intel_pt_memory";
    inline constexpr auto IbsFetch = L"amd_ibs_fetch";
    inline constexpr auto IbsOp = L"amd_ibs_op";

    inline const Contract* For(std::wstring_view domain, std::wstring_view operation, std::wstring_view backend)
    {
        if (backend == L"native") { return &NativeConnection; }
        if (backend == L"cpuid" && domain == L"execution" &&
            (operation == PtMemory || operation == IbsFetch || operation == IbsOp)) { return &TraceCpu; }
        if (domain == L"memory" && operation == L"read_virtual")
        {
            if (backend == L"process_handle") { return &OwnedRead; }
            if (backend == L"dump") { return &SavedDump; }
        }
        if (backend == L"dbgeng_dump" && domain == L"diagnostics" && operation == L"crash_diagnosis") { return &SavedCrash; }
        if (backend == L"etl" && domain == L"io" && operation == L"disk_io") { return &SavedEtl; }
        if (backend == L"etl" && domain == L"memory" && operation == L"hard_fault") { return &SavedEtl; }
        if (backend == L"etl" && domain == L"execution" && (operation == L"cpu_profile" || operation == L"context_switch")) { return &SavedEtl; }
        return nullptr;
    }

    inline std::wstring Invocation(const Contract& contract)
    {
        auto result = std::wstring(L"--capabilities ") + contract.Selector;
        if (*contract.Arguments) { result += L' '; result += contract.Arguments; }
        return result;
    }
}
