#define _CRT_RAND_S

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <Windows.h>
#include <http.h>
#include <iphlpapi.h>
#include <sddl.h>

#include "McpServer.h"
#include "McpJson.h"
#include "McpRequestProtocol.h"
#include "McpDebuggerOutput.h"
#include "McpTiStats.h"
#include "CommandInput.h"
#include "TimelineStore.h"
#include "EvidencePrivacy.h"
#include "McpOperationJournal.h"
#include "ContentHash.h"

#include <chrono>
#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <cwctype>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#pragma comment(lib, "httpapi.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")

static std::wstring TrimCopy(const std::wstring& raw)
{
    size_t begin = 0;
    size_t end = raw.size();
    while (begin < end &&
           (raw[begin] == L' ' || raw[begin] == L'\t' ||
            raw[begin] == L'\r' || raw[begin] == L'\n'))
    {
        ++begin;
    }
    while (end > begin &&
           (raw[end - 1] == L' ' || raw[end - 1] == L'\t' ||
            raw[end - 1] == L'\r' || raw[end - 1] == L'\n'))
    {
        --end;
    }
    return raw.substr(begin, end - begin);
}

template<typename Reader>
static ULONG ReadMcpRequestBody(Reader&& read, std::string* body)
{
    constexpr size_t maxBodyBytes = 1024u * 1024u;
    body->clear();
    char chunk[8192];
    for (;;)
    {
        ULONG got = 0;
        const ULONG status = read(chunk, static_cast<ULONG>(sizeof(chunk)), &got);
        // BytesReturned is undefined at EOF; only NO_ERROR carries bytes.
        if (status == ERROR_HANDLE_EOF)
        {
            return NO_ERROR;
        }
        if (status != NO_ERROR)
        {
            return status;
        }
        if (got == 0 || got > sizeof(chunk))
        {
            return ERROR_INVALID_DATA;
        }
        if (got > maxBodyBytes - body->size())
        {
            return ERROR_FILE_TOO_LARGE;
        }
        body->append(chunk, got);
    }
}

bool McpRequestBodySelfTest()
{
    const auto check = [](size_t length, ULONG terminal, ULONG terminalBytes, ULONG expected)
    {
        size_t remaining = length;
        std::string body;
        const ULONG status = ReadMcpRequestBody([&](char* buffer, ULONG capacity, ULONG* got) -> ULONG
        {
            if (remaining == 0)
            {
                *got = terminalBytes;
                return terminal;
            }
            *got = static_cast<ULONG>((std::min)(remaining, static_cast<size_t>(capacity)));
            memset(buffer, 'x', *got);
            remaining -= *got;
            return NO_ERROR;
        }, &body);
        return status == expected && (status != NO_ERROR || body.size() == length);
    };
    return check(0, ERROR_HANDLE_EOF, MAXDWORD, NO_ERROR) &&
        check(8193, ERROR_HANDLE_EOF, MAXDWORD, NO_ERROR) &&
        check(1024u * 1024u, ERROR_HANDLE_EOF, 0, NO_ERROR) &&
        check(1024u * 1024u + 1, ERROR_HANDLE_EOF, 0, ERROR_FILE_TOO_LARGE) &&
        check(8, ERROR_CONNECTION_ABORTED, 0, ERROR_CONNECTION_ABORTED) &&
        check(8, NO_ERROR, 0, ERROR_INVALID_DATA);
}

static std::wstring FormatIpv4(const in_addr& address)
{
    const unsigned char* bytes =
        reinterpret_cast<const unsigned char*>(&address);
    wchar_t text[16] = {};
    swprintf_s(
        text,
        L"%u.%u.%u.%u",
        static_cast<unsigned int>(bytes[0]),
        static_cast<unsigned int>(bytes[1]),
        static_cast<unsigned int>(bytes[2]),
        static_cast<unsigned int>(bytes[3]));
    return text;
}

static std::wstring FormatHttpSysHost(const std::wstring& host)
{
    std::wstring formatted = host;
    do
    {
        if (host.empty() || host.front() == L'[')
        {
            break;
        }
        if (host == L"+" || host == L"*")
        {
            break;
        }
        if (host.find(L':') != std::wstring::npos)
        {
            formatted = L"[" + host + L"]";
        }
    } while (false);
    return formatted;
}

// ---------------------------------------------------------------------------
// Static tool / resource / prompt catalog and transport helpers.
// ---------------------------------------------------------------------------

namespace
{
    const wchar_t* const kProtocolVersion = mcprequest::SessionRevision;
    const wchar_t* const kServerName = L"knlivedbg";
    const wchar_t* const kServerVersion = L"0.1.0";

    struct McpToolArg
    {
        const wchar_t* Name;
        const wchar_t* Type; // "string", "boolean", or an array of strings
        bool Required;
    };

    struct McpToolDef
    {
        const wchar_t* Name;
        const wchar_t* Description;
        bool ReadOnly;
        const McpToolArg* Args;
        size_t ArgCount;
        bool Observe = false;
    };

    // Read-only tools: a strict projection of the in-tool AI capability catalog
    // (kn-live-dbg.ai-capability-plan.v1). The engine dispatch reuses the same
    // validator + executor, so these can never reach a command the planner
    // cannot. Arg names mirror the per-tool arg-key whitelist verbatim.
    const McpToolArg kArgsProcessFind[] = { {L"image", L"string", false}, {L"pid", L"string", false}, {L"eprocess", L"string", false} };
    const McpToolArg kArgsProcessDescribe[] = { {L"source", L"string", false}, {L"pid", L"string", false}, {L"eprocess", L"string", false}, {L"fields", L"array", false} };
    const McpToolArg kArgsTypeDescribe[] = { {L"source", L"string", false}, {L"address", L"string", false}, {L"type", L"string", false}, {L"fields", L"array", false} };
    const McpToolArg kArgsCallbacks[] = { {L"scope", L"string", false}, {L"module", L"string", false} };
    const McpToolArg kArgsCallbacksSet[] =
    {
        {L"action", L"string", true},
        {L"module", L"string", true},
        {L"scope", L"string", false}
    };
    const McpToolArg kArgsWfp[] = { {L"scope", L"string", false}, {L"module", L"string", false}, {L"provider", L"string", false}, {L"layer", L"string", false} };
    const McpToolArg kArgsAlpc[] = { {L"scope", L"string", false}, {L"name", L"string", false}, {L"pid", L"string", false} };
    const McpToolArg kArgsVad[] = { {L"mode", L"string", false}, {L"pid", L"string", false}, {L"image", L"string", false}, {L"eprocess", L"string", false}, {L"exec", L"boolean", false}, {L"private", L"boolean", false}, {L"wx", L"boolean", false}, {L"pe", L"boolean", false}, {L"hiddenpte", L"boolean", false}, {L"dkom", L"boolean", false}, {L"summary", L"boolean", false}, {L"limit", L"string", false} };
    const McpToolArg kArgsThreads[] = { {L"pid", L"string", false}, {L"image", L"string", false}, {L"eprocess", L"string", false}, {L"apc", L"boolean", false}, {L"stacks", L"boolean", false}, {L"limit", L"string", false} };
    const McpToolArg kArgsTokenInspect[] = { {L"pid", L"string", false}, {L"image", L"string", false}, {L"eprocess", L"string", false}, {L"limit", L"string", false} };
    const McpToolArg kArgsNmi[] = { {L"scope", L"string", false} };
    const McpToolArg kArgsMinifilterList[] = { {L"filter", L"string", false}, {L"name", L"string", false} };
    const McpToolArg kArgsMinifilterSetIrp[] =
    {
        {L"filter", L"string", true},
        {L"irp", L"string", true},
        {L"action", L"string", true},
        {L"which", L"string", false}
    };
    const McpToolArg kArgsFwtable[] = { {L"scope", L"string", false}, {L"module", L"string", false}, {L"provider", L"string", false}, {L"signature", L"string", false} };
    const McpToolArg kArgsPool[] = { {L"tag", L"string", false}, {L"min", L"string", false}, {L"max", L"string", false}, {L"addr", L"string", false}, {L"limit", L"string", false}, {L"paged", L"string", false}, {L"annotate", L"boolean", false}, {L"wx", L"boolean", false} };
    const McpToolArg kArgsAddress[] = { {L"address", L"string", false}, {L"va", L"string", false}, {L"symbol", L"string", false} };
    const McpToolArg kArgsWnfDecode[] = { {L"hash", L"string", false}, {L"state", L"string", false}, {L"state_name", L"string", false} };
    const McpToolArg kArgsWnfList[] = { {L"scope", L"string", false} };
    const McpToolArg kArgsTi[] = { {L"action", L"string", false}, {L"count", L"string", false}, {L"pid", L"string", false}, {L"task", L"string", false}, {L"pattern", L"string", false} };
    const McpToolArg kArgsModuleIntegrity[] = { {L"module", L"string", false}, {L"target", L"string", false}, {L"limit", L"string", false}, {L"summary", L"boolean", false}, {L"verbose", L"boolean", false}, {L"headers", L"boolean", false}, {L"sections", L"boolean", false}, {L"wx", L"boolean", false}, {L"mismatch", L"boolean", false}, {L"disk", L"boolean", false}, {L"iat", L"boolean", false}, {L"prologue", L"boolean", false} };
    const McpToolArg kArgsDriverIntegrity[] = { {L"driver", L"string", false}, {L"target", L"string", false}, {L"limit", L"string", false} };
    const McpToolArg kArgsDriverObject[] = { {L"driver", L"string", false}, {L"name", L"string", false}, {L"target", L"string", false}, {L"address", L"string", false} };
    const McpToolArg kArgsDeviceStack[] = { {L"address", L"string", false}, {L"va", L"string", false}, {L"device", L"string", false} };
    const McpToolArg kArgsHandles[] = { {L"pid", L"string", false}, {L"target", L"string", false}, {L"limit", L"string", false} };
    const McpToolArg kArgsDumpAnalyze[] = { {L"path", L"string", false}, {L"file", L"string", false} };

    // Write tools: lab-mode only, registered when --allow-write. Engine routes
    // each through the existing write-safety pipeline (preflight read, backup,
    // post-write verify diff, write audit JSONL).
    const McpToolArg kArgsWriteVirtual[] = { {L"address", L"string", true}, {L"bytes", L"string", true}, {L"width", L"string", false}, {L"process", L"string", false} };
    const McpToolArg kArgsWritePhysical[] = { {L"physical_address", L"string", true}, {L"bytes", L"string", true} };
    const McpToolArg kArgsFill[] = { {L"address", L"string", true}, {L"length", L"string", true}, {L"pattern", L"string", true} };
    const McpToolArg kArgsMove[] = { {L"source", L"string", true}, {L"dest", L"string", true}, {L"length", L"string", true} };
    const McpToolArg kArgsSetField[] = { {L"address", L"string", true}, {L"type", L"string", true}, {L"field", L"string", true}, {L"value", L"string", true} };
    // Arbitrary-target PS_PROTECTION: pid (optional, defaults to self) + level.
    const McpToolArg kArgsSetProtection[] = { {L"pid", L"string", false}, {L"level", L"string", true} };
    // path is required: the handler has no default-path synthesis, so the schema
    // must demand it (matches DispatchMcpWriteTool, which errors without it).
    const McpToolArg kArgsDumpRaw[] = { {L"address", L"string", true}, {L"length", L"string", true}, {L"path", L"string", true}, {L"zerofill", L"boolean", false} };
    const McpToolArg kArgsDumpPe[] = { {L"address", L"string", true}, {L"path", L"string", true} };

    // Read-only detection tools added by the catalog expansion (anti-cheat surface).
    const McpToolArg kArgsPoolScanPe[] = { {L"tag", L"string", false}, {L"limit", L"string", false}, {L"suspicious", L"boolean", false} };
    const McpToolArg kArgsPayloadInspect[] = { {L"address", L"string", false}, {L"va", L"string", false}, {L"symbol", L"string", false} };
    const McpToolArg kArgsPayloadScan[] = { {L"limit", L"string", false} };
    const McpToolArg kArgsMapperList[] = { {L"scope", L"string", false}, {L"limit", L"string", false} };
    const McpToolArg kArgsKpageList[] = { {L"deep", L"boolean", false}, {L"wx", L"boolean", false}, {L"pe", L"boolean", false}, {L"limit", L"string", false} };
    const McpToolArg kArgsHuntRun[] = { {L"mode", L"string", false} };
    const McpToolArg kArgsSnapshotCapture[] = { {L"name", L"string", false} };
    const McpToolArg kArgsSnapshotShow[] = { {L"source", L"string", false}, {L"path", L"string", false}, {L"domains", L"boolean", false}, {L"warnings", L"boolean", false} };
    const McpToolArg kArgsTimelineQuery[] = { {L"source", L"string", false}, {L"domain", L"string", false}, {L"pid", L"string", false}, {L"limit", L"string", false}, {L"order", L"string", false} };
    const McpToolArg kArgsGraphQuery[] = { {L"source", L"string", false}, {L"domain", L"string", false}, {L"image", L"string", false}, {L"pid", L"string", false}, {L"limit", L"string", false}, {L"order", L"string", false} };
    const McpToolArg kArgsTimelineReconcile[] = { {L"path", L"string", false}, {L"snapshot", L"string", false}, {L"source", L"string", false}, {L"domain", L"string", false}, {L"pid", L"string", false}, {L"limit", L"string", false} };

    // Read-only memory / code / symbol inspection tools (close the read surface
    // so a model can confirm bytes and instructions without the WRITE dump.*).
    const McpToolArg kArgsMemoryReadVirtual[] = { {L"address", L"string", false}, {L"va", L"string", false}, {L"symbol", L"string", false}, {L"width", L"string", false}, {L"count", L"string", false}, {L"process", L"string", false} };
    const McpToolArg kArgsMemoryReadPhysical[] = { {L"physical_address", L"string", true}, {L"width", L"string", false}, {L"count", L"string", false} };
    const McpToolArg kArgsSymbolSearch[] = { {L"mask", L"string", true}, {L"limit", L"string", false} };
    const McpToolArg kArgsCodeDisasm[] = { {L"address", L"string", false}, {L"symbol", L"string", false}, {L"count", L"string", false}, {L"function", L"boolean", false} };
    const McpToolArg kArgsMemorySearch[] = { {L"address", L"string", true}, {L"length", L"string", true}, {L"value", L"string", true}, {L"width", L"string", false} };
    const McpToolArg kArgsMemoryTranslate[] = { {L"address", L"string", false}, {L"va", L"string", false}, {L"symbol", L"string", false}, {L"process", L"string", false}, {L"cr3", L"string", false}, {L"length", L"string", false} };
    const McpToolArg kArgsMemoryProbe[] = { {L"address", L"string", false}, {L"va", L"string", false}, {L"symbol", L"string", false}, {L"length", L"string", false} };
    const McpToolArg kArgsMemoryReadPointers[] = { {L"address", L"string", false}, {L"va", L"string", false}, {L"symbol", L"string", false}, {L"width", L"string", false}, {L"count", L"string", false} };
    const McpToolArg kArgsMemoryCompare[] = { {L"address1", L"string", true}, {L"address2", L"string", true}, {L"length", L"string", true} };
    const McpToolArg kArgsTiSubscribe[] = { {L"action", L"string", false} };
    const McpToolArg kArgsSnapshotDiff[] = { {L"old", L"string", false}, {L"new", L"string", false}, {L"domain", L"string", false}, {L"risk", L"string", false}, {L"limit", L"string", false}, {L"summary", L"boolean", false} };
    const McpToolArg kArgsTiExport[] = { {L"path", L"string", true} };
    const McpToolArg kArgsOperationGet[] = { {L"operation_id", L"string", true} };

#define MCP_ARG_TABLE(arr) arr, (sizeof(arr) / sizeof((arr)[0]))

    const McpToolDef kTools[] =
    {
        { L"operations.get", L"Read retained engine outcome metadata after a response timeout; never retries or cancels execution.", true, MCP_ARG_TABLE(kArgsOperationGet), true },
        { L"process.find", L"Find live processes by image name, PID, or EPROCESS address.", true, MCP_ARG_TABLE(kArgsProcessFind) },
        { L"process.describe", L"Describe an _EPROCESS (PID, DTB, PEB, threads, parent).", true, MCP_ARG_TABLE(kArgsProcessDescribe) },
        { L"type.describe", L"Dump a kernel structure (dt) at an address or for a process.", true, MCP_ARG_TABLE(kArgsTypeDescribe) },
        { L"callbacks.list", L"Enumerate kernel callbacks (object/registry/process/thread/imageload/minifilter).", true, MCP_ARG_TABLE(kArgsCallbacks) },
        { L"wfp.list", L"Enumerate Windows Filtering Platform providers/sublayers/callouts/filters/layers.", true, MCP_ARG_TABLE(kArgsWfp) },
        { L"wfp.kernel_callouts", L"Resolve kernel-mode WFP classify/notify/flowDelete callout pointers from netio.sys.", true, nullptr, 0 },
        { L"alpc.list", L"Enumerate ALPC ports and connections.", true, MCP_ARG_TABLE(kArgsAlpc) },
        { L"vad.list", L"Enumerate VADs, scan a process for injected/hidden executable regions, or inventory loaded/mapped PEs (mode: list, scan, modules).", true, MCP_ARG_TABLE(kArgsVad) },
        { L"threads.list", L"Enumerate process threads, start addresses, APC and stack evidence.", true, MCP_ARG_TABLE(kArgsThreads) },
        { L"etw.integrity", L"Check ETW logger / GetCpuClock integrity (InfinityHook).", true, nullptr, 0 },
        { L"etw.providers", L"Heuristic/partial ETW provider registration surface and enable-callback ownership.", true, nullptr, 0 },
        { L"etw.ti_cross", L"Correlate active Threat-Intelligence subscription reception with silence/drop signals.", true, nullptr, 0 },
        { L"nmi.list", L"Enumerate registered NMI callbacks.", true, MCP_ARG_TABLE(kArgsNmi) },
        { L"minifilter.list", L"List filesystem minifilters and IRP pre/post registrations.", true, MCP_ARG_TABLE(kArgsMinifilterList) },
        { L"payload.inspect", L"Trace one kernel address: page walk, big-pool lookup, PE probe, disassembly.", true, MCP_ARG_TABLE(kArgsPayloadInspect) },
        { L"payload.scan", L"Sweep hook surfaces for unbacked pointers and trace each unique target.", true, MCP_ARG_TABLE(kArgsPayloadScan) },
        { L"mapper.list", L"Walk MmUnloadedDrivers, PiDDBCacheTable, and ci hash-bucket leftovers.", true, MCP_ARG_TABLE(kArgsMapperList) },
        { L"kpage.list", L"Find executable kernel pages outside loaded modules. deep=true enables the PFN pass.", true, MCP_ARG_TABLE(kArgsKpageList) },
        { L"hal.scan", L"Check HalDispatchTable / HalPrivateDispatchTable function-pointer ownership.", true, nullptr, 0 },
        { L"hive.list", L"Walk registry hive list and flag GetCellRoutine handlers outside ntoskrnl.", true, nullptr, 0 },
        { L"token.inspect", L"Inspect process token privilege Present/Enabled masks.", true, MCP_ARG_TABLE(kArgsTokenInspect) },
        { L"dpc.list", L"Enumerate sampled DPC deferred routines and flag non-image callbacks.", true, nullptr, 0 },
        { L"timer.list", L"Enumerate kernel timer DPC routines and flag non-image callbacks.", true, nullptr, 0 },
        { L"fwtable.list", L"Enumerate firmware table providers.", true, MCP_ARG_TABLE(kArgsFwtable) },
        { L"pool.find", L"Enumerate kernel big pool allocations (tag/size/addr/W+X filters).", true, MCP_ARG_TABLE(kArgsPool) },
        { L"address.inspect", L"Inspect a virtual address: page-table walk, permissions, owning module.", true, MCP_ARG_TABLE(kArgsAddress) },
        { L"wnf.decode", L"Decode a WNF state-name hash.", true, MCP_ARG_TABLE(kArgsWnfDecode) },
        { L"wnf.list", L"Enumerate live WNF instances / candidates / lists.", true, MCP_ARG_TABLE(kArgsWnfList) },
        { L"ti.query", L"Query the Threat-Intelligence ETW ring (recent/stats/by/grep).", true, MCP_ARG_TABLE(kArgsTi) },
        { L"module.integrity", L"Check loaded-module PE/section integrity and W+X evidence.", true, MCP_ARG_TABLE(kArgsModuleIntegrity) },
        { L"driver.integrity", L"Check DRIVER_OBJECT dispatch-table integrity.", true, MCP_ARG_TABLE(kArgsDriverIntegrity) },
        { L"driver.object", L"Inspect one DRIVER_OBJECT and its DEVICE_OBJECT / attached-device chain.", true, MCP_ARG_TABLE(kArgsDriverObject) },
        { L"device.stack", L"Walk a DEVICE_OBJECT AttachedDevice/AttachedTo stack.", true, MCP_ARG_TABLE(kArgsDeviceStack) },
        { L"handles.list", L"Enumerate process handles and flag non-system VM/DUP access to another process.", true, MCP_ARG_TABLE(kArgsHandles) },
        { L"hiddenproc.list", L"Cross-view hidden processes: ActiveProcessLinks vs SPI vs Toolhelp vs handle owners.", true, nullptr, 0 },
        { L"wdfilter.list", L"Walk WdFilter RuntimeDriver leftovers that survive after a mapper unloads.", true, nullptr, 0 },
        { L"inputstack.list", L"Walk keyboard/mouse class device stacks and flag unknown attached drivers.", true, nullptr, 0 },
        { L"dma.posture", L"Report IOMMU firmware tables, Kernel DMA Protection, and removable PCI bus posture.", true, nullptr, 0 },
        { L"hv.posture", L"Report hypervisor presence from CPUID, CR4.VMXE, and CPUID timing without FEATURE_CONTROL.", true, nullptr, 0 },
        { L"dump.analyze", L"Parse a dump-kernel DUMP_HEADER64, physical runs, and loaded modules (4-level or LA57 5-level VA walk).", true, MCP_ARG_TABLE(kArgsDumpAnalyze) },

        { L"ssdt.scan", L"Detect SSDT / shadow-SSDT syscall hooks (routines outside the expected kernel image).", true, nullptr, 0 },
        { L"idt.scan", L"Detect IDT interrupt-gate hooks and per-CPU handler divergence.", true, nullptr, 0 },
        { L"cr.scan", L"Check control registers (CR0.WP, SMEP/SMAP, per-CPU divergence).", true, nullptr, 0 },
        { L"msr.check", L"Check SYSCALL MSRs (LSTAR/CSTAR/STAR/FMASK/EFER) for hooks and per-CPU divergence.", true, nullptr, 0 },
        { L"vbs.scan", L"Report VBS/HVCI, Code Integrity options, hypervisor, Secure Kernel, and trustlets.", true, nullptr, 0 },
        { L"byovd.scan", L"Scan loaded kernel modules against the local BYOVD/LOLDrivers catalog (no network/subprocess).", true, nullptr, 0 },
        { L"byovd.status", L"Report local BYOVD catalog age, source counts, and YARA rule availability.", true, nullptr, 0 },
        { L"pool.scan_pe", L"Hunt PE images (intact or signature-wiped) staged in kernel big pool.", true, MCP_ARG_TABLE(kArgsPoolScanPe) },
        { L"hunt.run", L"Whole-system user-mode anomaly hunt (injection, VAD/PTE, threads, APC, driver/WFP/TI).", true, MCP_ARG_TABLE(kArgsHuntRun) },
        { L"snapshot.capture", L"Capture a same-boot evidence baseline in memory (read kn://snapshot/current; no disk writes).", true, MCP_ARG_TABLE(kArgsSnapshotCapture) },
        { L"snapshot.show", L"Show the current snapshot baseline or a snapshot JSON file; returns summary text plus structured JSON.", true, MCP_ARG_TABLE(kArgsSnapshotShow) },
        { L"timeline.status", L"Report the in-memory evidence timeline store status and counters.", true, nullptr, 0, true },
        { L"timeline.query", L"Query the in-memory evidence timeline by source/domain/PID/limit.", true, MCP_ARG_TABLE(kArgsTimelineQuery), true },
        { L"timeline.export", L"Return in-memory timeline events as JSONL text without writing to disk.", true, MCP_ARG_TABLE(kArgsTimelineQuery) },
        { L"graph.query", L"Derive a process/image/domain/source evidence graph from in-memory timeline events.", true, MCP_ARG_TABLE(kArgsGraphQuery), true },
        { L"timeline.reconcile", L"Compare ingested timeline evidence with a snapshot baseline or JSON file.", true, MCP_ARG_TABLE(kArgsTimelineReconcile) },

        { L"memory.read_virtual", L"Read bytes at a kernel/user virtual address (db/dq); returns hex with an unreadable-byte mask. width=1|2|4|8.", true, MCP_ARG_TABLE(kArgsMemoryReadVirtual) },
        { L"memory.read_physical", L"Read bytes at a physical address (!db/!dq); bypasses VA mappings. width=1|2|4|8.", true, MCP_ARG_TABLE(kArgsMemoryReadPhysical) },
        { L"memory.search", L"Search a virtual range for an integer value/pattern (s). width=1|2|4|8; returns match addresses (text).", true, MCP_ARG_TABLE(kArgsMemorySearch) },
        { L"memory.translate", L"Translate a virtual address to physical with page-table walk (vtop); supports per-process DTB (text).", true, MCP_ARG_TABLE(kArgsMemoryTranslate) },
        { L"memory.probe", L"Probe whether a virtual address is readable/writable (query) (text).", true, MCP_ARG_TABLE(kArgsMemoryProbe) },
        { L"memory.read_pointers", L"Dump a pointer table (dps/dds/dqs) with each slot resolved to its nearest symbol; for call tables/vtables/IAT (text). width=4|8.", true, MCP_ARG_TABLE(kArgsMemoryReadPointers) },
        { L"memory.compare", L"Compare two virtual ranges and report mismatch offsets (c); for inline-hook/patch detection (text).", true, MCP_ARG_TABLE(kArgsMemoryCompare) },
        { L"code.disasm", L"Disassemble instructions at an address or function (u/uf) (text).", true, MCP_ARG_TABLE(kArgsCodeDisasm) },
        { L"symbol.search", L"Enumerate symbols by wildcard (x module!mask) to resolve names to addresses.", true, MCP_ARG_TABLE(kArgsSymbolSearch) },
        { L"ti.subscribe", L"Control the Threat-Intelligence ETW subscription (action=start|stop|status); start/stop need --allow-write.", true, MCP_ARG_TABLE(kArgsTiSubscribe), true },
        { L"snapshot.diff", L"Diff the in-memory baseline against a fresh live capture, or two snapshot files (!diff) (text).", true, MCP_ARG_TABLE(kArgsSnapshotDiff) },

        { L"memory.write_virtual", L"[WRITE] Write bytes to a kernel virtual address (e*).", false, MCP_ARG_TABLE(kArgsWriteVirtual) },
        { L"memory.write_physical", L"[WRITE] Write bytes to a physical address (pe*).", false, MCP_ARG_TABLE(kArgsWritePhysical) },
        { L"memory.fill", L"[WRITE] Fill a kernel range with a byte pattern.", false, MCP_ARG_TABLE(kArgsFill) },
        { L"memory.move", L"[WRITE] Copy a kernel range from source to dest.", false, MCP_ARG_TABLE(kArgsMove) },
        { L"type.set_field", L"[WRITE] Set a struct field at an address (setfield).", false, MCP_ARG_TABLE(kArgsSetField) },
        { L"minifilter.set_irp", L"[WRITE] Cooperative CREATE pre/post control for KnLiveDbgMiniFilterFixture only. Provider-owned rundown and automatic restore on disconnect/process exit; no registered pointers change. External raw callback writes are unavailable.", false, MCP_ARG_TABLE(kArgsMinifilterSetIrp) },
        { L"callbacks.set", L"[WRITE] Cooperative control for KnLiveDbgMiniFilterFixture only, scope=minifilter|all. Provider-owned rundown and automatic restore; external raw callback writes are unavailable.", false, MCP_ARG_TABLE(kArgsCallbacksSet) },
        { L"process.set_protection", L"[WRITE] Set a process PS_PROTECTION. pid (optional, defaults to self); level=none|ppl-antimalware|ppl-lsa|ppl-windows|ppl-wintcb|pp-windows|pp-wintcb|pp-winsystem.", false, MCP_ARG_TABLE(kArgsSetProtection) },
        { L"ti.export", L"[WRITE] Export the Threat-Intelligence ETW ring to a JSONL file.", false, MCP_ARG_TABLE(kArgsTiExport) },
        { L"ti.clear", L"[WRITE] Clear the in-memory Threat-Intelligence ETW ring.", false, nullptr, 0 },
        { L"dump.raw", L"[WRITE] Dump a kernel range to the given file path (path required; no traversal).", false, MCP_ARG_TABLE(kArgsDumpRaw) },
        { L"dump.pe", L"[WRITE] Reconstruct an on-disk PE image from memory to the given file path (path required).", false, MCP_ARG_TABLE(kArgsDumpPe) },
    };

    const size_t kToolCount = sizeof(kTools) / sizeof(kTools[0]);

    struct McpPromptDef
    {
        const wchar_t* Name;
        const wchar_t* Description;
        const wchar_t* Argument; // single optional argument name, or nullptr
        const wchar_t* Body;     // guidance text (the model expands it)
    };

    const McpPromptDef kPrompts[] =
    {
        { L"callback-audit", L"Audit kernel callback surfaces and flag out-of-module targets.", L"module",
          L"Enumerate callbacks.list across object, registry, process, thread, imageload, and minifilter scopes (optionally filtered to the given module). For each callback target that does not resolve to a loaded module or sits outside its owning image, run address.inspect and module.integrity. Keep raw evidence: callback address, nearest symbol, owning module, altitude. Do not propose any write." },
        { L"driver-surface-map", L"Map one driver's kernel footprint and attack surface.", L"driver",
          L"For the given driver, run driver.integrity, module.integrity, callbacks.list filtered to it, and wfp.list with a module filter. Summarize dispatch targets, owned callbacks, and WFP callouts. Keep raw addresses and symbols. Read-only." },
        { L"address-provenance", L"Determine what a kernel pointer is and whether it is legitimate.", L"address",
          L"For the given address: run address.inspect (page-table walk, permissions, owning module, nearest symbol), then pool.find with addr= the enclosing region, then module.integrity for the owner. State the provenance and any W+X or out-of-module evidence. Read-only." },
        { L"minifilter-review", L"Review minifilter callbacks for rogue filters.", nullptr,
          L"Run callbacks.list scope=minifilter, sort by altitude, and run module.integrity on each filter's owning driver. Flag unusual altitudes, missing names/unload routines, and out-of-module operation callbacks. Read-only." },
        { L"hunt-triage", L"Triage a process for user-mode injection / evasion.", L"pid",
          L"For the given PID: process.find, then vad.list mode=scan, vad.list mode=modules, threads.list with stacks, and ti.query by pid. Rank findings by severity and keep raw VAD/PE/thread/TI evidence. Read-only." },
        { L"etw-infinityhook-check", L"Sweep for ETW/syscall tampering.", nullptr,
          L"Run etw.integrity and nmi.list. Correlate any flagged GetCpuClock or callback target with module ownership via address.inspect. Read-only." },
        { L"wfp-surface", L"Map the Windows Filtering Platform surface.", nullptr,
          L"Run wfp.list for providers, sublayers, callouts, filters, and layers. Run wfp.kernel_callouts for kernel classify/notify/flowDelete pointers, then address.inspect to confirm module ownership. Flag non-Microsoft owners. Read-only." },
    };

    const size_t kPromptCount = sizeof(kPrompts) / sizeof(kPrompts[0]);

    std::wstring RandomHex(size_t byteCount)
    {
        std::wstring out;
        out.reserve(byteCount * 2);
        for (size_t i = 0; i < byteCount; ++i)
        {
            unsigned int value = 0;
            if (rand_s(&value) != 0)
            {
                return std::wstring();
            }
            wchar_t pair[4];
            swprintf_s(pair, L"%02x", value & 0xFFu);
            out += pair;
        }
        return out;
    }

    bool BuildCurrentUserSecurityDescriptor(
        PSECURITY_DESCRIPTOR* descriptor,
        std::wstring* error)
    {
        bool ok = false;
        HANDLE token = nullptr;
        LPWSTR sidText = nullptr;
        PSECURITY_DESCRIPTOR localDescriptor = nullptr;

        do
        {
            if (descriptor == nullptr)
            {
                if (error != nullptr)
                {
                    *error = L"invalid security descriptor output";
                }
                break;
            }
            *descriptor = nullptr;

            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
            {
                if (error != nullptr)
                {
                    *error = L"OpenProcessToken failed: " + std::to_wstring(GetLastError());
                }
                break;
            }

            DWORD required = 0;
            GetTokenInformation(token, TokenUser, nullptr, 0, &required);
            if (required == 0)
            {
                if (error != nullptr)
                {
                    *error = L"GetTokenInformation size query failed: " +
                        std::to_wstring(GetLastError());
                }
                break;
            }

            std::vector<unsigned char> buffer(required);
            if (!GetTokenInformation(
                    token,
                    TokenUser,
                    buffer.data(),
                    required,
                    &required))
            {
                if (error != nullptr)
                {
                    *error = L"GetTokenInformation failed: " +
                        std::to_wstring(GetLastError());
                }
                break;
            }

            const TOKEN_USER* tokenUser =
                reinterpret_cast<const TOKEN_USER*>(buffer.data());
            if (!IsValidSid(tokenUser->User.Sid) ||
                !ConvertSidToStringSidW(tokenUser->User.Sid, &sidText) ||
                sidText == nullptr)
            {
                if (error != nullptr)
                {
                    *error = L"could not resolve the current user SID: " +
                        std::to_wstring(GetLastError());
                }
                break;
            }

            const std::wstring sddl =
                L"D:P(A;;FA;;;" + std::wstring(sidText) + L")";
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.c_str(),
                    SDDL_REVISION_1,
                    &localDescriptor,
                    nullptr) ||
                localDescriptor == nullptr)
            {
                if (error != nullptr)
                {
                    *error = L"could not create the current-user DACL: " +
                        std::to_wstring(GetLastError());
                }
                break;
            }

            *descriptor = localDescriptor;
            localDescriptor = nullptr;
            ok = true;
        } while (false);

        if (localDescriptor != nullptr)
        {
            LocalFree(localDescriptor);
        }
        if (sidText != nullptr)
        {
            LocalFree(sidText);
        }
        if (token != nullptr)
        {
            CloseHandle(token);
        }
        return ok;
    }

    bool ConstantTimeEqual(const std::string& a, const std::string& b)
    {
        // Length difference is itself a signal, but we still iterate over the
        // expected length to avoid an early-out timing oracle on content.
        size_t maxLen = a.size() > b.size() ? a.size() : b.size();
        unsigned int diff = static_cast<unsigned int>(a.size() ^ b.size());
        for (size_t i = 0; i < maxLen; ++i)
        {
            unsigned char ca = i < a.size() ? static_cast<unsigned char>(a[i]) : 0;
            unsigned char cb = i < b.size() ? static_cast<unsigned char>(b[i]) : 0;
            diff |= static_cast<unsigned int>(ca ^ cb);
        }
        return diff == 0;
    }

    std::string KnownHeader(const HTTP_REQUEST* request, HTTP_HEADER_ID id)
    {
        const HTTP_KNOWN_HEADER& header = request->Headers.KnownHeaders[id];
        if (header.pRawValue != nullptr && header.RawValueLength > 0)
        {
            return std::string(header.pRawValue, header.RawValueLength);
        }
        return std::string();
    }

    bool EqualsAsciiNoCase(const char* a, size_t aLen, const char* b)
    {
        size_t bLen = strlen(b);
        if (aLen != bLen)
        {
            return false;
        }
        for (size_t i = 0; i < aLen; ++i)
        {
            char ca = a[i];
            char cb = b[i];
            if (ca >= 'A' && ca <= 'Z')
            {
                ca = static_cast<char>(ca - 'A' + 'a');
            }
            if (cb >= 'A' && cb <= 'Z')
            {
                cb = static_cast<char>(cb - 'A' + 'a');
            }
            if (ca != cb)
            {
                return false;
            }
        }
        return true;
    }

    bool UnknownHeader(const HTTP_REQUEST* request, const char* name, std::string* value)
    {
        for (USHORT i = 0; i < request->Headers.UnknownHeaderCount; ++i)
        {
            const HTTP_UNKNOWN_HEADER& header = request->Headers.pUnknownHeaders[i];
            if (header.pName != nullptr && EqualsAsciiNoCase(header.pName, header.NameLength, name))
            {
                if (header.pRawValue != nullptr && header.RawValueLength > 0)
                {
                    *value = std::string(header.pRawValue, header.RawValueLength);
                }
                else
                {
                    value->clear();
                }
                return true;
            }
        }
        return false;
    }

    mcprequest::Headers ReadProtocolHeaders(const HTTP_REQUEST& request)
    {
        mcprequest::Headers headers;
        for (USHORT i = 0; i < request.Headers.UnknownHeaderCount; ++i)
        {
            const auto& field = request.Headers.pUnknownHeaders[i];
            if (!field.pName) { continue; }
            const auto named = [&](const char* key) { return EqualsAsciiNoCase(field.pName, field.NameLength, key); };
            std::optional<std::string>* value = nullptr;
            if (named("mcp-protocol-version")) { value = &headers.Version; }
            else if (named("mcp-method")) { value = &headers.Method; }
            else if (named("mcp-name")) { value = &headers.Name; }
            else if (named("mcp-session-id"))
            {
                // HTTP.sys can combine repeated fields. Our session IDs are
                // hexadecimal, so neither representation can contain a list.
                if (headers.Session || (field.pRawValue &&
                    std::string_view(field.pRawValue, field.RawValueLength).find(',') != std::string_view::npos))
                {
                    headers.Invalid = true;
                }
                headers.Session = true;
            }
            else if (field.NameLength >= 10 && EqualsAsciiNoCase(field.pName, 10, "mcp-param-"))
            {
                // No retained schema advertises a routing parameter.
                headers.Invalid = true;
            }
            if (!value) { continue; }
            if (*value || !field.pRawValue || !field.RawValueLength) { headers.Invalid = true; }
            else { value->emplace(field.pRawValue, field.RawValueLength); }
        }
        return headers;
    }

    bool IsProtocolDate(const std::wstring& text)
    {
        if (text.size() != 10) { return false; }
        for (size_t i = 0; i < text.size(); ++i)
        {
            if (i == 4 || i == 7)
            {
                if (text[i] != L'-') { return false; }
            }
            else if (text[i] < L'0' || text[i] > L'9') { return false; }
        }
        SYSTEMTIME date{};
        date.wYear = static_cast<WORD>(std::stoi(text.substr(0, 4)));
        date.wMonth = static_cast<WORD>(std::stoi(text.substr(5, 2)));
        date.wDay = static_cast<WORD>(std::stoi(text.substr(8, 2)));
        FILETIME time{};
        return SystemTimeToFileTime(&date, &time) != FALSE;
    }

    // Strips a trailing :port from a host/authority token for comparison.
    std::string HostNameOnly(const std::string& host)
    {
        if (!host.empty() && host.front() == '[')
        {
            size_t close = host.find(']');
            if (close != std::string::npos)
            {
                return host.substr(0, close + 1);
            }
        }
        size_t colon = host.rfind(':');
        if (colon != std::string::npos)
        {
            return host.substr(0, colon);
        }
        return host;
    }

    bool IsLoopbackHost(const std::string& host)
    {
        std::string name = HostNameOnly(host);
        return name == "127.0.0.1" || name == "localhost" || name == "[::1]" || name == "::1";
    }

    bool IsAllowedOrigin(const std::string& origin)
    {
        // An absent Origin is fine (non-browser clients). A present Origin must
        // resolve to a loopback authority to defeat DNS-rebinding.
        size_t scheme = origin.find("://");
        if (scheme == std::string::npos)
        {
            return false;
        }
        std::string authority = origin.substr(scheme + 3);
        size_t slash = authority.find('/');
        if (slash != std::string::npos)
        {
            authority = authority.substr(0, slash);
        }
        return IsLoopbackHost(authority);
    }

    const wchar_t* ScopeNameFor(const McpServerConfig& config, const McpObserveGrant& grant = {})
    {
        if (!config.Principals.empty()) { return grant.Target ? L"observe_target" : L"observe_source"; }
        if (config.ObserveOnly) { return L"observe"; }
        return config.AllowWrite ? L"legacy_write_enabled" : L"legacy_write_locked";
    }

    bool ToolVisible(const McpToolDef& tool, const McpServerConfig& config, const McpObserveGrant& grant)
    {
        if (!config.Principals.empty())
        {
            return !grant.Fingerprint.empty() && tool.Observe && tool.ReadOnly &&
                ((grant.ReadsEvidence() && wcscmp(tool.Name, L"timeline.query") == 0) ||
                 (grant.ReadsOperations() && wcscmp(tool.Name, L"operations.get") == 0));
        }
        return config.ObserveOnly ? (tool.Observe && tool.ReadOnly) : (tool.ReadOnly || config.AllowWrite);
    }

    template<size_t N>
    auto WithTargetSession(const McpToolArg (&args)[N])
    {
        std::array<McpToolArg, N + 1> result{};
        std::copy_n(args, N, result.begin());
        result.back() = {L"target_session", L"string", true};
        return result;
    }

    constexpr wchar_t NextQueryUri[] = L"kn://operations/next";

    bool CanReserveQuery(const McpServerConfig& config, const McpObserveGrant& grant)
    {
        return config.ObserveOnly && !config.OperationJournalDirectory.empty() &&
            grant.ReadsEvidence() && grant.ReadsOperations();
    }

    McpToolDef ScopedTool(McpToolDef tool, bool targetBound, bool allowReservation)
    {
        if (allowReservation && wcscmp(tool.Name, L"timeline.query") == 0)
        {
            static const auto args = []
            {
                constexpr size_t count = std::size(kArgsTimelineQuery);
                std::array<McpToolArg, count + 2> fields{};
                std::copy_n(kArgsTimelineQuery, count, fields.begin());
                fields[count] = {L"operation_id", L"string", false};
                fields[count + 1] = {L"target_session", L"string", true};
                return fields;
            }();
            tool.Args = args.data();
            tool.ArgCount = targetBound ? args.size() : args.size() - 1;
        }
        else if (targetBound && wcscmp(tool.Name, L"timeline.query") == 0)
        {
            static const auto args = WithTargetSession(kArgsTimelineQuery);
            tool.Args = args.data();
            tool.ArgCount = args.size();
        }
        else if (targetBound && wcscmp(tool.Name, L"operations.get") == 0)
        {
            static const auto args = WithTargetSession(kArgsOperationGet);
            tool.Args = args.data();
            tool.ArgCount = args.size();
        }
        return tool;
    }

    std::wstring BuildToolSchema(const McpToolDef& tool, bool observe, bool offerForm)
    {
        std::wstring schema = L"{\"type\":\"object\",\"properties\":{";
        std::wstring required;
        for (size_t i = 0; i < tool.ArgCount; ++i)
        {
            const McpToolArg& arg = tool.Args[i];
            if (i > 0)
            {
                schema += L",";
            }
            schema += mcpjson::Quote(arg.Name);
            if (wcscmp(arg.Type, L"array") == 0)
            {
                // Array-of-string parameter (e.g. a multi-field selector). The
                // engine parses it with ExtractJsonStringArrayValues, so the
                // advertised JSON Schema must say array, not string.
                schema += L":{\"type\":\"array\",\"items\":{\"type\":\"string\"}}";
            }
            else
            {
                schema += L":{\"type\":";
                schema += mcpjson::Quote(arg.Type);
                if (observe)
                {
                    const std::wstring key(arg.Name);
                    if (key == L"action") { schema += LR"(,"enum":["status"])"; }
                    else if (key == L"order") { schema += LR"(,"enum":["newest","oldest"])"; }
                    else if (key == L"limit" && offerForm && wcscmp(tool.Name, L"timeline.query") == 0)
                    {
                        schema += LR"(,"pattern":"^(ask|[1-9]|[1-5][0-9]|6[0-4])$","default":"50","description":"Use ask to choose the event limit in a form before admission.")";
                    }
                    else if (key == L"limit") { schema += LR"(,"pattern":"^([1-9]|[1-5][0-9]|6[0-4])$","default":"50")"; }
                    else if (key == L"pid") { schema += LR"(,"pattern":"^(0|[1-9][0-9]{0,9})$","description":"Decimal PID up to 4294967295")"; }
                    else if (key == L"operation_id" || key == L"target_session") { schema += LR"(,"pattern":"^[0-9a-f]{32}$")"; }
                    else { schema += LR"(,"maxLength":128,"pattern":"^[^\\u0000-\\u001f\\u007f]*$")"; }
                }
                schema += L"}";
            }
            if (arg.Required)
            {
                if (!required.empty())
                {
                    required += L",";
                }
                required += mcpjson::Quote(arg.Name);
            }
        }
        schema += L"},\"additionalProperties\":false";
        if (!required.empty())
        {
            schema += L",\"required\":[";
            schema += required;
            schema += L"]";
        }
        schema += L"}";
        return schema;
    }

    // Count only entries visible to this caller. The unpaged capability
    // resource uses the very same serializer without a window.
    struct CatalogPage
    {
        size_t Offset = 0;
        size_t Limit = 0;
        size_t Seen = 0;

        bool Include()
        {
            const auto index = Seen++;
            return index >= Offset && index - Offset < Limit;
        }
    };

    enum class ToolOutput { Unspecified, Observe, DebuggerRead, DebuggerWrite };

    ToolOutput OutputFor(const McpServerConfig& config, const McpToolDef* tool)
    {
        if (config.ObserveOnly) { return ToolOutput::Observe; }
        if (!tool) { return ToolOutput::Unspecified; }
        if (tool->ReadOnly) { return ToolOutput::DebuggerRead; }
        // A locked listener still returns its original refusal for hidden tools.
        return config.AllowWrite ? ToolOutput::DebuggerWrite : ToolOutput::Unspecified;
    }

    bool SessionProgressAllowed(const McpServerConfig& config, const std::wstring& name)
    {
        if (config.AllowWrite) { return false; }
        return IsMcpRetainedTimelineRead(name) || (config.ObserveOnly && name == L"ti.subscribe");
    }

    std::wstring BuildToolsList(const McpServerConfig& config, const McpObserveGrant& grant, bool offerForm,
        CatalogPage* page = nullptr)
    {
        std::wstring out = L"{\"tools\":[";
        bool first = true;
        for (size_t i = 0; i < kToolCount; ++i)
        {
            const McpToolDef& tool = kTools[i];
            if (!ToolVisible(tool, config, grant))
            {
                continue;
            }
            if (page && !page->Include()) { continue; }
            if (!first)
            {
                out += L",";
            }
            first = false;
            out += L"{\"name\":";
            out += mcpjson::Quote(tool.Name);
            out += L",\"description\":";
            out += mcpjson::Quote(config.ObserveOnly && wcscmp(tool.Name, L"ti.subscribe") == 0
                ? L"Read Threat-Intelligence subscription status and counters." : tool.Description);
            out += L",\"inputSchema\":";
            out += BuildToolSchema(ScopedTool(tool, grant.Target.has_value(), CanReserveQuery(config, grant)),
                config.ObserveOnly, offerForm);
            const auto output = OutputFor(config, &tool);
            if (output == ToolOutput::Observe)
            {
                const auto schema = mcpoutput::Schema(tool.Name, grant);
                if (!schema.empty()) { out += L",\"outputSchema\":" + schema; }
            }
            else if (output == ToolOutput::DebuggerRead)
            {
                out += L",\"outputSchema\":" + mcpoutput::DebuggerSchema(tool.Name, ScopeNameFor(config));
            }
            else if (output == ToolOutput::DebuggerWrite)
            {
                out += L",\"outputSchema\":" + mcpoutput::WriteResultSchema(ScopeNameFor(config));
            }
            out += L",\"annotations\":{\"readOnlyHint\":";
            out += tool.ReadOnly ? L"true" : L"false";
            out += L",\"openWorldHint\":false";
            if (!tool.ReadOnly)
            {
                out += L",\"destructiveHint\":true";
            }
            out += L"}}";
        }
        out += L"]}";
        return out;
    }

    const McpToolDef* FindTool(const std::wstring& name)
    {
        for (size_t i = 0; i < kToolCount; ++i)
        {
            if (name == kTools[i].Name)
            {
                return &kTools[i];
            }
        }
        return nullptr;
    }

    struct McpResourceDef
    {
        const wchar_t* Uri;
        const wchar_t* Name;
        const wchar_t* Description;
        bool Observe;
    };

    const McpResourceDef kResources[] = {
        { L"kn://session/info", L"session-info", L"Driver session, ABI, ownership, write-arm state.", true },
        { L"kn://capabilities", L"capabilities", L"Enabled MCP tools and their argument schemas.", true },
        { NextQueryUri, L"next-query-id", L"Reserve a single-use timeline.query operation ID. Replaces this session's unused ID.", true },
        { L"kn://modules/kernel", L"kernel-modules", L"Loaded kernel module list (name/base/size) -- the name->address map.", false },
        { L"kn://drivers/status", L"drivers-status", L"Driver service state plus single-controller session ownership.", true },
        { L"kn://session/symbols", L"symbols", L"Symbol search path, loaded module count, and engine ready state.", false },
        { L"kn://ti/stats", L"ti-stats", L"Threat-Intelligence ETW ring statistics and active state.", true },
        { L"kn://snapshot/current", L"snapshot-baseline", L"Current in-memory snapshot baseline (kn-live-dbg.snapshot.v1), if captured.", false },
        { L"kn://audit/tail", L"audit-tail", L"Last 50 write-audit JSONL entries (when audit is enabled).", false }
    };

    bool ResourceVisible(const std::wstring& uri, const McpServerConfig& config, const McpObserveGrant& grant)
    {
        if (uri == NextQueryUri) { return CanReserveQuery(config, grant); }
        if (!config.Principals.empty()) { return uri == L"kn://capabilities"; }
        for (const auto& resource : kResources)
        {
            if (uri == resource.Uri) { return !config.ObserveOnly || resource.Observe; }
        }
        return false;
    }

    std::wstring BuildResourcesList(const McpServerConfig& config, const McpObserveGrant& grant, CatalogPage* page)
    {
        std::wstring out = L"{\"resources\":[";
        bool first = true;
        for (const auto& resource : kResources)
        {
            if (!ResourceVisible(resource.Uri, config, grant)) { continue; }
            if (page && !page->Include()) { continue; }
            if (!first) { out += L","; }
            first = false;
            out += L"{\"uri\":" + mcpjson::Quote(resource.Uri) + L",\"name\":" + mcpjson::Quote(resource.Name) +
                L",\"description\":" + mcpjson::Quote(resource.Description) + L",\"mimeType\":\"application/json\"}";
        }
        out += L"]}";
        return out;
    }

    std::wstring BuildCapabilitiesResource(const McpServerConfig& config, const std::wstring& budget, const McpObserveGrant& grant,
        const std::wstring& targetSession, bool offerForm)
    {
        std::wstring out = L"{\"server\":";
        out += mcpjson::Quote(kServerName);
        out += L",\"scope\":" + mcpjson::Quote(ScopeNameFor(config, grant));
        if (config.Tls) { out += L",\"transport\":\"https\""; }
        out += L",\"writeEnabled\":";
        out += config.AllowWrite && !config.ObserveOnly ? L"true" : L"false";
        if (!budget.empty()) { out += L",\"observe_budget\":" + budget; }
        if (!grant.Source.empty())
        {
            if (grant.ReadsEvidence()) { out += L",\"evidence_source\":" + mcpjson::Quote(grant.Source); }
            out += L",\"observe_access\":" + mcpjson::Quote(grant.AccessName());
        }
        if (grant.Target)
        {
            out += L",\"target_session\":" + (targetSession.empty() ? L"null" : mcpjson::Quote(targetSession));
            out += L",\"target_session_ttl_seconds\":" + std::to_wstring(config.TargetSessionSeconds);
        }
        if (grant.ReadsOperations() && !config.OperationJournalDirectory.empty()) { out += L",\"operation_journal\":\"bounded_private_journal\""; }
        if (CanReserveQuery(config, grant)) { out += L",\"timeline_query_reservation\":" + mcpjson::Quote(NextQueryUri); }
        out += L",\"tools\":";
        out += BuildToolsList(config, grant, offerForm);
        out += L"}";
        return out;
    }

    std::wstring BuildPromptsList(CatalogPage* page)
    {
        std::wstring out = L"{\"prompts\":[";
        bool first = true;
        for (size_t i = 0; i < kPromptCount; ++i)
        {
            if (page && !page->Include()) { continue; }
            const McpPromptDef& prompt = kPrompts[i];
            if (!first) { out += L","; }
            first = false;
            out += L"{\"name\":";
            out += mcpjson::Quote(prompt.Name);
            out += L",\"description\":";
            out += mcpjson::Quote(prompt.Description);
            if (prompt.Argument != nullptr)
            {
                out += L",\"arguments\":[{\"name\":";
                out += mcpjson::Quote(prompt.Argument);
                out += L",\"required\":false}]";
            }
            out += L"}";
        }
        out += L"]}";
        return out;
    }

    // Owned by the serial HTTP listener. There is at most one random token
    // per visible page boundary, grant, method and negotiated catalog shape.
    // No client-provided offset or result payload is ever retained.
    class CatalogCursors
    {
        struct Entry
        {
            McpObserveGrant Grant;
            std::wstring Session, Method, Token;
            bool Form;
            size_t Offset;
        };
        std::vector<Entry> entries_;

    public:
        void Retire(const std::wstring& session)
        {
            entries_.erase(std::remove_if(entries_.begin(), entries_.end(),
                [&](const Entry& e) { return e.Session == session; }), entries_.end());
        }

        int List(const McpServerConfig& config, const McpObserveGrant& grant, const std::wstring& session,
            const std::wstring& method, const std::wstring& params, std::wstring& result)
        {
            std::wstring meta, opt, token;
            const bool flag = mcpjson::FindRawValue(params, L"_meta", &meta) &&
                mcpjson::FindRawValue(meta, L"knlivedbg/paginate", &opt);
            const bool continuation = mcpjson::FindRawValue(params, L"cursor", &token);
            if ((flag && opt != L"true" && opt != L"false") || (continuation && opt == L"false") ||
                ((flag || continuation) && !mcprequest::OnlyKeys(params, {L"_meta", L"cursor"})))
            {
                return -32602;
            }
            const bool tools = method == L"tools/list";
            const bool form = tools && session.empty() && mcprequest::SupportsForm(params);
            const auto matches = [&](const Entry& e)
            {
                return e.Session == session && e.Method == method && e.Form == form && e.Grant == grant;
            };
            CatalogPage window;
            window.Limit = config.ObserveOnly ? (grant.Source.empty() ? 2 : 1) : (tools ? 16 : 4);
            if (continuation)
            {
                if (!mcpjson::GetString(params, L"cursor", &token) || token.size() != 32) { return -32602; }
                const auto found = std::find_if(entries_.begin(), entries_.end(),
                    [&](const Entry& e) { return matches(e) && e.Token == token; });
                if (found == entries_.end()) { return -32602; }
                window.Offset = found->Offset;
            }
            CatalogPage* page = continuation || opt == L"true" ? &window : nullptr;
            if (tools) { result = BuildToolsList(config, grant, form, page); }
            else if (method == L"resources/list") { result = BuildResourcesList(config, grant, page); }
            else if (method == L"resources/templates/list") { result = L"{\"resourceTemplates\":[]}"; }
            else { result = config.ObserveOnly ? L"{\"prompts\":[]}" : BuildPromptsList(page); }

            const auto next = window.Offset + window.Limit;
            if (window.Seen <= next) { return 0; }
            auto found = std::find_if(entries_.begin(), entries_.end(),
                [&](const Entry& e) { return matches(e) && e.Offset == next; });
            if (found == entries_.end())
            {
                token = RandomHex(16);
                if (token.empty() || std::any_of(entries_.begin(), entries_.end(),
                    [&](const Entry& e) { return e.Token == token; })) { return -32603; }
                entries_.push_back({grant, session, method, token, form, next});
            }
            else { token = found->Token; }
            result.pop_back();
            result += L",\"nextCursor\":" + mcpjson::Quote(token) + L"}";
            return 0;
        }
    };

    const McpPromptDef* FindPrompt(const std::wstring& name)
    {
        for (size_t i = 0; i < kPromptCount; ++i)
        {
            if (name == kPrompts[i].Name)
            {
                return &kPrompts[i];
            }
        }
        return nullptr;
    }

    std::wstring AuditTimestamp()
    {
        SYSTEMTIME st = {};
        GetSystemTime(&st);
        wchar_t buffer[40];
        swprintf_s(buffer, L"%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
        return buffer;
    }

    // Extracts the remote port from the request's sockaddr without pulling in
    // winsock: sa_family is the first 2 bytes, the port follows at offset 2 in
    // network byte order for both AF_INET and AF_INET6.
    unsigned int AuditPeerPort(const HTTP_REQUEST* request)
    {
        const void* remote = request->Address.pRemoteAddress;
        if (remote == nullptr)
        {
            return 0;
        }
        const unsigned char* sa = reinterpret_cast<const unsigned char*>(remote);
        return (static_cast<unsigned int>(sa[2]) << 8) | static_cast<unsigned int>(sa[3]);
    }

    std::wstring RpcResult(const std::wstring& idRaw, const std::wstring& resultJson)
    {
        std::wstring id = idRaw.empty() ? std::wstring(L"null") : idRaw;
        return L"{\"jsonrpc\":\"2.0\",\"id\":" + id + L",\"result\":" + resultJson + L"}";
    }

    std::wstring RpcError(const std::wstring& idRaw, int code, const std::wstring& message, const std::wstring& data = L"")
    {
        std::wstring id = idRaw.empty() ? std::wstring(L"null") : idRaw;
        return L"{\"jsonrpc\":\"2.0\",\"id\":" + id + L",\"error\":{\"code\":" +
               std::to_wstring(code) + L",\"message\":" + mcpjson::Quote(message) +
               (data.empty() ? L"" : L",\"data\":" + data) + L"}}";
    }

    std::wstring ProtocolResult(std::wstring object, const wchar_t* type, const std::wstring& operation = {})
    {
        // Build a single metadata object. Completing the RPC says nothing
        // about the outcome of an admitted operation.
        object.pop_back();
        if (object.size() > 1) { object += L","; }
        object += L"\"resultType\":" + mcpjson::Quote(type) + LR"(,"_meta":{"io.modelcontextprotocol/serverInfo":{"name":)";
        object += mcpjson::Quote(kServerName) + L",\"version\":" + mcpjson::Quote(kServerVersion) + L"}";
        if (!operation.empty()) { object += L",\"knlivedbg/operation\":" + operation; }
        object += L"}}";
        return object;
    }

    std::wstring BuildToolResult(const McpEngineResult& result, bool includeOperation,
        bool perRequest = false, ToolOutput output = ToolOutput::Unspecified)
    {
        // content[0].text MUST carry the exact data (serialized JSON when
        // structured, otherwise the captured text) so non-structured clients
        // are not lossy.
        const auto& primaryText = result.StructuredJson.empty() ? result.Text : result.StructuredJson;
        // Preserve the original first text block for old timeout readers. The
        // structured fallback describes delivery only. The receipt still owns
        // the operation state, which can change after a response deadline.
        const bool unavailable = output == ToolOutput::Observe && result.StructuredJson.empty();
        std::wstring fallback;
        if (unavailable)
        {
            fallback = result.OutcomeUnknown
                ? LR"({"status":"unknown_outcome","automatic_retry":false})"
                : LR"({"status":"result_unavailable","automatic_retry":false})";
        }
        else if (output == ToolOutput::DebuggerRead && result.StructuredJson.empty())
        {
            // Point at the original text. Duplicating large JSONL here would
            // inflate both the structured body and its serialized text block.
            fallback = mcpoutput::DebuggerText(result.IsError, result.OutcomeUnknown);
        }
        else if (output == ToolOutput::DebuggerWrite && result.StructuredJson.empty())
        {
            fallback = mcpoutput::WriteResult(result.IsError, result.OutcomeUnknown);
        }
        std::wstring out = L"{\"content\":[{\"type\":\"text\",\"text\":";
        out += mcpjson::Quote(primaryText);
        out += L"}";
        if (!result.StructuredJson.empty() && !result.Text.empty())
        {
            out += L",{\"type\":\"text\",\"text\":";
            out += mcpjson::Quote(result.Text);
            out += L"}";
        }
        if (!fallback.empty())
        {
            out += L",{\"type\":\"text\",\"text\":" + mcpjson::Quote(fallback) + L"}";
        }
        if (includeOperation && !result.OperationJson.empty())
        {
            out += L",{\"type\":\"text\",\"text\":" + mcpjson::Quote(result.OperationJson) + L"}";
        }
        out += L"]";
        if (!perRequest && includeOperation && !result.OperationJson.empty())
        {
            out += L",\"_meta\":{\"knlivedbg/operation\":" + result.OperationJson + L"}";
        }
        if (!result.StructuredJson.empty() || !fallback.empty())
        {
            out += L",\"structuredContent\":";
            out += fallback.empty() ? result.StructuredJson : fallback;
        }
        out += L",\"isError\":";
        const bool uncertainWrite = output == ToolOutput::DebuggerWrite && result.OutcomeUnknown;
        out += result.IsError || unavailable || uncertainWrite ? L"true" : L"false";
        out += L"}";
        if (perRequest) { return ProtocolResult(std::move(out), L"complete", includeOperation ? result.OperationJson : L""); }
        return out;
    }
}

bool IsMcpRetainedTimelineRead(const std::wstring& name)
{
    return name == L"timeline.query" || name == L"graph.query" || name == L"timeline.status";
}

bool McpOperationWireSelfTest()
{
    McpServerConfig locked;
    for (const auto& tool : kTools)
    {
        const std::wstring name = tool.Name;
        const bool retained = name == L"timeline.query" || name == L"timeline.status" || name == L"graph.query";
        if (SessionProgressAllowed(locked, name) != retained || (retained && !tool.ReadOnly)) { return false; }
    }
    locked.AllowWrite = true;
    for (const auto& tool : kTools) { if (SessionProgressAllowed(locked, tool.Name)) { return false; } }

    McpEngineResult result;
    result.IsError = true;
    result.Text = L"synthetic timeout";
    result.StructuredJson = L"{\"fixture\":true}";
    McpOperationSnapshot snapshot;
    snapshot.Id = std::wstring(32, L'1');
    snapshot.Name = L"fixture.operation";
    result.OperationJson = McpOperationJson(snapshot);
    const auto wire = BuildToolResult(result, true);
    const auto evidenceWire = BuildToolResult(result, false);
    std::wstring structured;
    std::wstring meta;
    std::wstring operation;
    std::wstring error;
    std::wstring data;
    return mcpjson::IsObject(evidenceWire) && evidenceWire.find(snapshot.Id) == std::wstring::npos &&
        !mcpjson::FindRawValue(evidenceWire, L"_meta", &meta) &&
        mcpjson::FindRawValue(evidenceWire, L"structuredContent", &structured) && structured == result.StructuredJson &&
        mcpjson::IsObject(wire) &&
        mcpjson::FindRawValue(wire, L"structuredContent", &structured) && structured == result.StructuredJson &&
        mcpjson::FindRawValue(wire, L"_meta", &meta) &&
        mcpjson::FindRawValue(meta, L"knlivedbg/operation", &operation) && operation == result.OperationJson &&
        wire.find(mcpjson::Quote(result.OperationJson)) != std::wstring::npos &&
        mcpjson::FindRawValue(RpcError(L"1", -32603, result.Text, result.OperationJson), L"error", &error) &&
        mcpjson::FindRawValue(error, L"data", &data) && data == result.OperationJson;
}

bool SanitizeMcpPassword(
    const std::wstring& raw,
    std::wstring* password,
    std::wstring* error)
{
    bool ok = false;

    do
    {
        if (password == nullptr)
        {
            if (error != nullptr)
            {
                *error = L"invalid MCP password output";
            }
            break;
        }

        password->clear();
        const std::wstring value = TrimCopy(raw);
        if (value.size() < 4 || value.size() > 128)
        {
            if (error != nullptr)
            {
                *error = L"MCP password must be 4-128 printable ASCII characters without spaces";
            }
            break;
        }

        bool printable = true;
        for (wchar_t ch : value)
        {
            if (ch < 0x21 || ch > 0x7e)
            {
                printable = false;
                break;
            }
        }
        if (!printable)
        {
            if (error != nullptr)
            {
                *error = L"MCP password must be 4-128 printable ASCII characters without spaces";
            }
            break;
        }

        *password = value;
        ok = true;
    } while (false);

    return ok;
}

bool McpAuthorizationMatchesPassword(
    const std::string& authorization,
    const std::wstring& password)
{
    bool matches = false;

    do
    {
        const std::string expected = mcpjson::WideToUtf8(password);
        if (expected.empty())
        {
            break;
        }

        std::string presented = authorization;
        if (presented.size() >= 7)
        {
            bool bearer = true;
            const char kBearer[] = "bearer ";
            for (size_t index = 0; index < 7; ++index)
            {
                char ch = presented[index];
                if (ch >= 'A' && ch <= 'Z')
                {
                    ch = static_cast<char>(ch - 'A' + 'a');
                }
                if (ch != kBearer[index])
                {
                    bearer = false;
                    break;
                }
            }
            if (bearer)
            {
                presented = presented.substr(7);
            }
        }

        matches = ConstantTimeEqual(presented, expected);
    } while (false);

    return matches;
}

bool IsMcpWildcardBind(const std::wstring& bindAddress)
{
    const std::wstring value = TrimCopy(bindAddress);
    return value.empty() ||
           _wcsicmp(value.c_str(), L"0.0.0.0") == 0 ||
           _wcsicmp(value.c_str(), L"*") == 0 ||
           _wcsicmp(value.c_str(), L"+") == 0 ||
           _wcsicmp(value.c_str(), L"all") == 0 ||
           _wcsicmp(value.c_str(), L"any") == 0;
}

bool IsMcpLoopbackBind(const std::wstring& bindAddress)
{
    const std::wstring value = TrimCopy(bindAddress);
    if (value.find(L'\0') != std::wstring::npos) { return false; }
    return _wcsicmp(value.c_str(), L"loopback") == 0 ||
           _wcsicmp(value.c_str(), L"localhost") == 0 ||
           _wcsicmp(value.c_str(), L"127.0.0.1") == 0 ||
           _wcsicmp(value.c_str(), L"::1") == 0 ||
           _wcsicmp(value.c_str(), L"[::1]") == 0;
}

static const McpObserveGrant* AuthenticateObserveGrant(const std::string& authorization, const std::vector<McpObserveGrant>& grants)
{
    constexpr size_t prefix = 7;
    if (authorization.size() != prefix + 64 || _strnicmp(authorization.data(), "Bearer ", prefix) != 0 ||
        authorization.find_first_not_of("0123456789abcdef", prefix) != std::string::npos) { return nullptr; }
    ContentHash hash;
    if (!hash.Add(reinterpret_cast<const uint8_t*>(authorization.data() + prefix), 64)) { return nullptr; }
    const auto fingerprint = mcpjson::WideToUtf8(hash.Finish());
    for (const auto& grant : grants)
    {
        if (ConstantTimeEqual(fingerprint, mcpjson::WideToUtf8(grant.Fingerprint))) { return &grant; }
    }
    return nullptr;
}

static bool McpTlsAddress(const McpServerConfig& config, SOCKADDR_IN* address)
{
    if (!config.Port || config.BindAddress.find(L'\0') != std::wstring::npos ||
        InetPtonW(AF_INET, config.BindAddress.c_str(), &address->sin_addr) != 1) { return false; }
    wchar_t canonical[INET_ADDRSTRLEN]{};
    const auto first = address->sin_addr.S_un.S_un_b.s_b1;
    if (!InetNtopW(AF_INET, &address->sin_addr, canonical, INET_ADDRSTRLEN) || config.BindAddress != canonical ||
        first == 0 || first >= 224 || (first == 127 && config.BindAddress != L"127.0.0.1")) { return false; }
    address->sin_family = AF_INET;
    address->sin_port = htons(config.Port);
    return true;
}

bool IsMcpTlsClientUrl(const std::wstring& url)
{
    const size_t colon = url.find(L':', 8);
    if (url.rfind(L"https://", 0) != 0 || colon == std::wstring::npos || url.size() < colon + 7 ||
        url.compare(url.size() - 5, 5, L"/mcp/") != 0) { return false; }
    McpServerConfig config;
    config.BindAddress = url.substr(8, colon - 8);
    const auto port = url.substr(colon + 1, url.size() - colon - 6);
    SOCKADDR_IN address{};
    return commandinput::ParsePort(port, &config.Port) && std::to_wstring(config.Port) == port && McpTlsAddress(config, &address);
}

bool ValidateMcpObservationConfig(const McpServerConfig& config, std::wstring* error)
{
    if (!config.TargetSessionSeconds || config.TargetSessionSeconds > 3600 || (config.TargetSessionSeconds != 300 &&
        std::none_of(config.Principals.begin(), config.Principals.end(), [](const auto& grant) { return grant.Target.has_value(); })))
    {
        if (error) { *error = L"--target-ttl requires a process target and a lifetime of 1 to 3600 seconds"; }
        return false;
    }
    if (!config.Principals.empty() && (!config.ObserveOnly || !ValidMcpObserveGrants(config.Principals)))
    {
        if (error) { *error = L"--principal requires --observe, a unique SHA-256 principal fingerprint and an exact source label"; }
        return false;
    }
    if (!config.OperationJournalDirectory.empty() && !config.ObserveOnly)
    {
        if (error) { *error = L"--journal requires --observe"; }
        return false;
    }
    SOCKADDR_IN address{};
    if (!mcpoauth::ValidConfiguration(config))
    {
        if (error) { *error = L"OAuth requires scoped --tls observation, an HTTPS issuer and a public RSA modulus or same-origin HTTPS JWKS URL"; }
        return false;
    }
    if (config.Tls && (!config.ObserveOnly || config.AllowWrite || config.Principals.empty() || !McpTlsAddress(config, &address)))
    {
        if (error) { *error = L"--tls requires --observe, an assigned principal and one canonical unicast IPv4 bind"; }
        return false;
    }
    if (config.ObserveOnly && (config.AllowWrite || (!config.Tls && !IsMcpLoopbackBind(config.BindAddress))))
    {
        if (error != nullptr) { *error = L"--observe requires a loopback bind and excludes --allow-write"; }
        return false;
    }
    return true;
}

static bool IsMcpLoopbackAddress(const SOCKADDR* address)
{
    if (address == nullptr) { return false; }
    if (address->sa_family == AF_INET)
    {
        return (ntohl(reinterpret_cast<const SOCKADDR_IN*>(address)->sin_addr.s_addr) >> 24) == 127;
    }
    return address->sa_family == AF_INET6 &&
        IN6_IS_ADDR_LOOPBACK(&reinterpret_cast<const SOCKADDR_IN6*>(address)->sin6_addr);
}

// Use only an exact administrator-provisioned IP:port record. Querying the
// binding does not reserve a URL, install a key or change Schannel policy.
static bool CheckMcpTlsBinding(const McpServerConfig& config, std::wstring* error)
{
    SOCKADDR_IN address{};
    if (!McpTlsAddress(config, &address)) { return false; }
    HTTP_SERVICE_CONFIG_SSL_QUERY query{};
    query.QueryDesc = HttpServiceConfigQueryExact;
    query.KeyDesc.pIpPort = reinterpret_cast<SOCKADDR*>(&address);
    ULONG bytes = 0;
    ULONG status = HttpQueryServiceConfiguration(nullptr, HttpServiceConfigSSLCertInfo, &query, sizeof(query),
        nullptr, 0, &bytes, nullptr);
    if (status == ERROR_INSUFFICIENT_BUFFER && bytes >= sizeof(HTTP_SERVICE_CONFIG_SSL_SET) && bytes <= 1024 * 1024)
    {
        std::vector<unsigned char> buffer(bytes);
        status = HttpQueryServiceConfiguration(nullptr, HttpServiceConfigSSLCertInfo, &query, sizeof(query),
            buffer.data(), bytes, &bytes, nullptr);
        if (status == NO_ERROR)
        {
            const auto& record = *reinterpret_cast<const HTTP_SERVICE_CONFIG_SSL_SET*>(buffer.data());
            const auto* key = reinterpret_cast<const SOCKADDR_IN*>(record.KeyDesc.pIpPort);
            const auto& binding = record.ParamDesc;
            if (key && key->sin_family == AF_INET && key->sin_port == address.sin_port &&
                key->sin_addr.s_addr == address.sin_addr.s_addr && binding.pSslHash && binding.SslHashLength &&
                (binding.DefaultFlags & HTTP_SERVICE_CONFIG_SSL_FLAG_DISABLE_LEGACY_TLS)) { return true; }
            if (error) { *error = L"the selected HTTP.sys SSL binding requires a server certificate and disablelegacytls=enable"; }
            return false;
        }
    }
    if (error) { *error = L"exact HTTP.sys SSL certificate binding unavailable for " + config.BindAddress +
        L":" + std::to_wstring(config.Port) + L" (status " + std::to_wstring(status) + L")"; }
    return false;
}

static bool McpTlsRequestAllowed(const McpServerConfig& config, const HTTP_REQUEST& request)
{
    SOCKADDR_IN expected{};
    const auto* local = request.Address.pLocalAddress;
    if (!request.pSslInfo || !local || local->sa_family != AF_INET || !McpTlsAddress(config, &expected)) { return false; }
    const auto* endpoint = reinterpret_cast<const SOCKADDR_IN*>(local);
    if (expected.sin_port != endpoint->sin_port || expected.sin_addr.s_addr != endpoint->sin_addr.s_addr) { return false; }
    const auto ip = mcpjson::WideToUtf8(config.BindAddress);
    const auto host = KnownHeader(&request, HttpHeaderHost);
    if (host != ip + ":" + std::to_string(config.Port) && !(config.Port == 443 && host == ip)) { return false; }
    std::string origin;
    if (UnknownHeader(&request, "origin", &origin) || !request.CookedUrl.pAbsPath || request.CookedUrl.QueryStringLength) { return false; }
    const std::wstring path(request.CookedUrl.pAbsPath, request.CookedUrl.AbsPathLength / sizeof(wchar_t));
    return path == L"/mcp/" || (config.OAuth.Enabled() ? path == mcpoauth::MetadataPath : path == L"/mcp");
}

bool McpObserveAddressSelfTest()
{
    SOCKADDR_IN v4{};
    v4.sin_family = AF_INET;
    v4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    SOCKADDR_IN6 v6{};
    v6.sin6_family = AF_INET6;
    v6.sin6_addr = in6addr_loopback;
    if (!IsMcpLoopbackAddress(reinterpret_cast<const SOCKADDR*>(&v4)) ||
        !IsMcpLoopbackAddress(reinterpret_cast<const SOCKADDR*>(&v6))) { return false; }
    v4.sin_addr.s_addr = htonl(0xc0000201u);
    v6.sin6_addr.u.Byte[0] = 0x20;
    return !IsMcpLoopbackAddress(nullptr) && !IsMcpLoopbackAddress(reinterpret_cast<const SOCKADDR*>(&v4)) &&
        !IsMcpLoopbackAddress(reinterpret_cast<const SOCKADDR*>(&v6));
}

bool McpObserveTlsSelfTest()
{
    McpServerConfig config;
    config.Tls = true;
    config.ObserveOnly = true;
    config.BindAddress = L"192.0.2.10";
    if (ValidateMcpObservationConfig(config, nullptr)) { return false; }
    config.Principals.push_back({std::wstring(64, L'a'), L"fixture"});
    if (!ValidateMcpObservationConfig(config, nullptr)) { return false; }
    for (const auto* address : {L"+", L"0.0.0.0", L"::1", L"localhost", L"192.0.2.010", L"224.0.0.1", L"127.1", L"192.0.2.10/extra"})
    {
        config.BindAddress = address;
        if (ValidateMcpObservationConfig(config, nullptr)) { return false; }
    }
    config.BindAddress = L"192.0.2.10";
    config.AllowWrite = true;
    if (ValidateMcpObservationConfig(config, nullptr)) { return false; }
    config.AllowWrite = false;
    config.Tls = false;
    if (ValidateMcpObservationConfig(config, nullptr)) { return false; }
    config.Tls = true;
    config.ObserveOnly = false;
    if (ValidateMcpObservationConfig(config, nullptr)) { return false; }
    config.ObserveOnly = true;
    SOCKADDR_IN local{};
    HTTP_REQUEST request{};
    HTTP_SSL_INFO tls{};
    if (!McpTlsAddress(config, &local)) { return false; }
    request.Address.pLocalAddress = reinterpret_cast<SOCKADDR*>(&local);
    const std::string authority = "192.0.2.10:" + std::to_string(config.Port);
    auto& host = request.Headers.KnownHeaders[HttpHeaderHost];
    host.pRawValue = authority.c_str();
    host.RawValueLength = static_cast<USHORT>(authority.size());
    request.CookedUrl.pAbsPath = L"/mcp/";
    request.CookedUrl.AbsPathLength = 5 * sizeof(wchar_t);
    if (McpTlsRequestAllowed(config, request)) { return false; }
    request.pSslInfo = &tls;
    if (!McpTlsRequestAllowed(config, request)) { return false; }
    request.CookedUrl.pAbsPath = mcpoauth::MetadataPath;
    request.CookedUrl.AbsPathLength = sizeof(mcpoauth::MetadataPath) - sizeof(wchar_t);
    if (McpTlsRequestAllowed(config, request)) { return false; }
    config.OAuth.Issuer = L"https://issuer.example";
    if (!McpTlsRequestAllowed(config, request) || ValidateMcpObservationConfig(config, nullptr)) { return false; }
    request.CookedUrl.QueryStringLength = sizeof(wchar_t);
    if (McpTlsRequestAllowed(config, request)) { return false; }
    request.CookedUrl.QueryStringLength = 0;
    request.CookedUrl.pAbsPath = L"/mcp/";
    request.CookedUrl.AbsPathLength = 5 * sizeof(wchar_t);
    if (!McpTlsRequestAllowed(config, request)) { return false; }
    config.OAuth = {};
    HTTP_UNKNOWN_HEADER origin{};
    origin.pName = "Origin";
    origin.NameLength = 6;
    request.Headers.pUnknownHeaders = &origin;
    request.Headers.UnknownHeaderCount = 1;
    if (McpTlsRequestAllowed(config, request)) { return false; }
    request.Headers.UnknownHeaderCount = 0;
    request.CookedUrl.QueryStringLength = sizeof(wchar_t);
    if (McpTlsRequestAllowed(config, request)) { return false; }
    request.CookedUrl.QueryStringLength = 0;
    request.CookedUrl.pAbsPath = L"/mcpX";
    if (McpTlsRequestAllowed(config, request)) { return false; }
    request.CookedUrl.pAbsPath = L"/mcp/";
    --host.RawValueLength;
    if (McpTlsRequestAllowed(config, request)) { return false; }
    ++host.RawValueLength;
    local.sin_port = htons(config.Port + 1);
    if (McpTlsRequestAllowed(config, request)) { return false; }
    local.sin_port = htons(config.Port);
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return !McpTlsRequestAllowed(config, request);
}

bool IsMcpConcreteIpv4Bind(const std::wstring& bindAddress)
{
    bool ok = false;
    const std::wstring value = TrimCopy(bindAddress);
    size_t pos = 0;

    do
    {
        for (int octetIndex = 0; octetIndex < 4; ++octetIndex)
        {
            if (pos >= value.size() || value[pos] < L'0' || value[pos] > L'9')
            {
                break;
            }

            unsigned int octet = 0;
            size_t digits = 0;
            while (pos < value.size() && value[pos] >= L'0' && value[pos] <= L'9')
            {
                octet = octet * 10u + static_cast<unsigned int>(value[pos] - L'0');
                ++pos;
                ++digits;
                if (digits > 3 || octet > 255)
                {
                    break;
                }
            }
            if (digits == 0 || digits > 3 || octet > 255)
            {
                break;
            }
            if (octetIndex < 3)
            {
                if (pos >= value.size() || value[pos] != L'.')
                {
                    break;
                }
                ++pos;
            }
            else if (pos == value.size())
            {
                ok = true;
            }
        }
    } while (false);

    return ok;
}

std::wstring NormalizeMcpBindAddress(const std::wstring& bindAddress)
{
    std::wstring value;
    do
    {
        if (IsMcpLoopbackBind(bindAddress))
        {
            value = L"loopback";
            break;
        }
        if (IsMcpWildcardBind(bindAddress))
        {
            value = L"0.0.0.0";
            break;
        }
        value = TrimCopy(bindAddress);
    } while (false);
    return value;
}

void CollectMcpListenAddresses(std::vector<McpListenAddress>* addresses)
{
    do
    {
        if (addresses == nullptr)
        {
            break;
        }
        addresses->clear();

        McpListenAddress loopback = {};
        loopback.Ip = L"127.0.0.1";
        loopback.AdapterName = L"loopback";
        loopback.Loopback = true;
        addresses->push_back(loopback);

        ULONG flags =
            GAA_FLAG_SKIP_ANYCAST |
            GAA_FLAG_SKIP_MULTICAST |
            GAA_FLAG_SKIP_DNS_SERVER;
        ULONG status = ERROR_BUFFER_OVERFLOW;
        std::vector<unsigned char> buffer;
        for (int attempt = 0; attempt < 3 && status == ERROR_BUFFER_OVERFLOW; ++attempt)
        {
            ULONG size = static_cast<ULONG>(buffer.size());
            if (size < 16 * 1024)
            {
                size = 16 * 1024;
            }
            buffer.resize(size);
            status = GetAdaptersAddresses(
                AF_INET,
                flags,
                nullptr,
                reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()),
                &size);
            if (status == ERROR_BUFFER_OVERFLOW && size > buffer.size())
            {
                buffer.resize(size);
            }
        }
        if (status != NO_ERROR || buffer.empty())
        {
            break;
        }

        IP_ADAPTER_ADDRESSES* adapters =
            reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());

        for (IP_ADAPTER_ADDRESSES* adapter = adapters;
             adapter != nullptr;
             adapter = adapter->Next)
        {
            if (adapter->OperStatus != IfOperStatusUp ||
                adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
            {
                continue;
            }

            for (IP_ADAPTER_UNICAST_ADDRESS* unicast = adapter->FirstUnicastAddress;
                 unicast != nullptr;
                 unicast = unicast->Next)
            {
                if (unicast->Address.lpSockaddr == nullptr ||
                    unicast->Address.lpSockaddr->sa_family != AF_INET)
                {
                    continue;
                }

                const sockaddr_in* v4 =
                    reinterpret_cast<const sockaddr_in*>(unicast->Address.lpSockaddr);
                const std::wstring ip = FormatIpv4(v4->sin_addr);
                if (ip.empty() || ip == L"0.0.0.0" || ip == L"127.0.0.1")
                {
                    continue;
                }

                bool duplicate = false;
                for (const McpListenAddress& existing : *addresses)
                {
                    if (existing.Ip == ip)
                    {
                        duplicate = true;
                        break;
                    }
                }
                if (duplicate)
                {
                    continue;
                }

                McpListenAddress item = {};
                item.Ip = ip;
                if (adapter->FriendlyName != nullptr)
                {
                    item.AdapterName = adapter->FriendlyName;
                }
                const unsigned char* bytes =
                    reinterpret_cast<const unsigned char*>(&v4->sin_addr);
                item.LinkLocal = (bytes[0] == 169 && bytes[1] == 254);
                addresses->push_back(item);
            }
        }
    } while (false);
}

// ---------------------------------------------------------------------------
// McpServer
//
// The engine-thread dispatch lives in main.cpp: it drains jobs via TryPopJob()
// and fulfills each job's promise. The listener thread only enqueues + waits.
// ---------------------------------------------------------------------------

bool WriteMcpSensitiveFile(
    const std::wstring& path,
    const std::string& bytes,
    std::wstring* error,
    const EvidencePrivacyGuard* privateDirectory)
{
    bool ok = false;
    HANDLE file = INVALID_HANDLE_VALUE;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    std::wstring temporaryPath;

    do
    {
        if (path.empty() || bytes.size() > MAXDWORD)
        {
            if (error != nullptr)
            {
                *error = L"invalid MCP sensitive-file path or size";
            }
            break;
        }

        const size_t slash = path.find_last_of(L"\\/");
        if (!privateDirectory && slash != std::wstring::npos)
        {
            const std::wstring directory = path.substr(0, slash);
            if (!CreateDirectoryW(directory.c_str(), nullptr) &&
                GetLastError() != ERROR_ALREADY_EXISTS)
            {
                if (error != nullptr)
                {
                    *error = L"could not create MCP state directory: " +
                        std::to_wstring(GetLastError());
                }
                break;
            }
        }

        if (!privateDirectory && !BuildCurrentUserSecurityDescriptor(&descriptor, error))
        {
            break;
        }

        SECURITY_ATTRIBUTES attributes = {};
        attributes.nLength = sizeof(attributes);
        attributes.lpSecurityDescriptor = descriptor;
        attributes.bInheritHandle = FALSE;

        const DWORD processId = GetCurrentProcessId();
        const ULONGLONG tick = GetTickCount64();
        for (uint32_t attempt = 0; attempt < 16; ++attempt)
        {
            temporaryPath = path + L".tmp." + std::to_wstring(processId) +
                L"." + std::to_wstring(tick) + L"." + std::to_wstring(attempt);
            file = CreateFileW(
                temporaryPath.c_str(),
                GENERIC_WRITE | (privateDirectory ? READ_CONTROL | FILE_READ_ATTRIBUTES : 0),
                0,
                privateDirectory ? nullptr : &attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_TEMPORARY,
                nullptr);
            if (file != INVALID_HANDLE_VALUE)
            {
                break;
            }
            if (GetLastError() != ERROR_FILE_EXISTS)
            {
                break;
            }
        }

        if (file == INVALID_HANDLE_VALUE)
        {
            const DWORD creationError = GetLastError();
            temporaryPath.clear(); // CREATE_NEW did not give us ownership of this name.
            if (error != nullptr)
            {
                *error = L"could not create protected MCP temporary file: " +
                    std::to_wstring(creationError);
            }
            break;
        }
        if (privateDirectory && !privateDirectory->CheckFile(file)) { break; }

        size_t offset = 0;
        while (offset < bytes.size())
        {
            const DWORD remaining = static_cast<DWORD>(bytes.size() - offset);
            DWORD written = 0;
            if (!WriteFile(file, bytes.data() + offset, remaining, &written, nullptr) ||
                written == 0)
            {
                if (error != nullptr)
                {
                    *error = L"could not write protected MCP file: " +
                        std::to_wstring(GetLastError());
                }
                break;
            }
            offset += written;
        }

        if (offset != bytes.size())
        {
            break;
        }
        if (!FlushFileBuffers(file))
        {
            if (error != nullptr)
            {
                *error = L"could not flush protected MCP file: " +
                    std::to_wstring(GetLastError());
            }
            break;
        }

        CloseHandle(file);
        file = INVALID_HANDLE_VALUE;

        DWORD moveError = ERROR_SUCCESS;
        for (uint32_t attempt = 0; attempt < 5; ++attempt)
        {
            if (MoveFileExW(
                    temporaryPath.c_str(),
                    path.c_str(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            {
                moveError = ERROR_SUCCESS;
                break;
            }
            moveError = GetLastError();
            if (moveError != ERROR_SHARING_VIOLATION &&
                moveError != ERROR_ACCESS_DENIED)
            {
                break;
            }
            Sleep(10);
        }

        if (moveError != ERROR_SUCCESS)
        {
            if (error != nullptr)
            {
                *error = L"could not install protected MCP file: " +
                    std::to_wstring(moveError);
            }
            break;
        }

        temporaryPath.clear();
        ok = true;
    } while (false);

    if (file != INVALID_HANDLE_VALUE)
    {
        CloseHandle(file);
    }
    if (!temporaryPath.empty())
    {
        DeleteFileW(temporaryPath.c_str());
    }
    if (descriptor != nullptr)
    {
        LocalFree(descriptor);
    }
    return ok;
}

std::vector<McpToolCatalogEntry> BuildMcpToolCatalogSnapshot()
{
    std::vector<McpToolCatalogEntry> entries;
    entries.reserve(kToolCount);

    for (size_t index = 0; index < kToolCount; ++index)
    {
        const McpToolDef& tool = kTools[index];
        McpToolCatalogEntry entry = {};
        entry.Name = tool.Name;
        entry.ReadOnly = tool.ReadOnly;
        for (size_t argIndex = 0; argIndex < tool.ArgCount; ++argIndex)
        {
            entry.Arguments.push_back(tool.Args[argIndex].Name);
        }
        entries.push_back(entry);
    }

    return entries;
}

bool FindMcpToolCatalogEntry(const std::wstring& name, McpToolCatalogEntry* entry)
{
    bool found = false;

    do
    {
        const McpToolDef* tool = FindTool(name);
        if (tool == nullptr)
        {
            break;
        }

        if (entry != nullptr)
        {
            entry->Name = tool->Name;
            entry->ReadOnly = tool->ReadOnly;
            entry->Arguments.clear();
            for (size_t index = 0; index < tool->ArgCount; ++index)
            {
                entry->Arguments.push_back(tool->Args[index].Name);
            }
        }

        found = true;
    } while (false);

    return found;
}

static bool ValidateToolArguments(const std::wstring& name, const std::wstring& json, std::wstring* error, bool targetBound,
    const std::wstring& reservedId)
{
    auto reject = [&](const std::wstring& reason)
    {
        if (error != nullptr)
        {
            *error = reason;
        }
        return false;
    };
    const McpToolDef* catalog = FindTool(name);
    size_t pos = 0;
    mcpjson::SkipWhitespace(json, &pos);
    if (catalog == nullptr || pos >= json.size() || json[pos] != L'{' || !mcpjson::ValidateDocument(json))
    {
        return reject(L"tool arguments must be a complete JSON object with unique keys");
    }
    const McpToolDef tool = ScopedTool(*catalog, targetBound, !reservedId.empty());
    if (!reservedId.empty())
    {
        std::wstring supplied;
        if (name != L"timeline.query" || !IsMcpOperationId(reservedId) ||
            !mcpjson::GetString(json, L"operation_id", &supplied) || supplied != reservedId)
        {
            return reject(L"invalid reserved operation ID");
        }
    }
    ++pos;
    mcpjson::SkipWhitespace(json, &pos);
    while (pos < json.size() && json[pos] != L'}')
    {
        const size_t keyStart = pos;
        if (!mcpjson::ScanString(json, &pos))
        {
            return reject(L"invalid argument key");
        }
        const std::wstring key = mcpjson::Unescape(json.substr(keyStart, pos - keyStart));
        mcpjson::SkipWhitespace(json, &pos);
        ++pos;
        mcpjson::SkipWhitespace(json, &pos);
        const size_t valueStart = pos;
        if (!mcpjson::ScanValue(json, pos, &pos))
        {
            return reject(L"invalid argument value");
        }
        const McpToolArg* definition = nullptr;
        for (size_t index = 0; index < tool.ArgCount; ++index)
        {
            if (key == tool.Args[index].Name)
            {
                definition = &tool.Args[index];
                break;
            }
        }
        if (definition == nullptr)
        {
            return reject(L"unsupported tool argument: " + key);
        }
        const std::wstring raw = json.substr(valueStart, pos - valueStart);
        const std::wstring type = definition->Type;
        if ((type == L"string" && raw.front() != L'"') ||
            (type == L"boolean" && raw != L"true" && raw != L"false") ||
            (type == L"array" && raw.front() != L'['))
        {
            return reject(L"invalid argument type for " + key + L": expected " + type);
        }
        if (type == L"array")
        {
            size_t element = 1;
            mcpjson::SkipWhitespace(raw, &element);
            while (element < raw.size() && raw[element] != L']')
            {
                if (!mcpjson::ScanString(raw, &element))
                {
                    return reject(L"array argument must contain strings: " + key);
                }
                mcpjson::SkipWhitespace(raw, &element);
                if (element < raw.size() && raw[element] == L',')
                {
                    ++element;
                    mcpjson::SkipWhitespace(raw, &element);
                }
            }
        }
        mcpjson::SkipWhitespace(json, &pos);
        if (pos < json.size() && json[pos] == L',')
        {
            ++pos;
            mcpjson::SkipWhitespace(json, &pos);
        }
    }
    for (size_t index = 0; index < tool.ArgCount; ++index)
    {
        std::wstring raw;
        if (tool.Args[index].Required && !mcpjson::FindRawValue(json, tool.Args[index].Name, &raw))
        {
            return reject(std::wstring(L"missing required tool argument: ") + tool.Args[index].Name);
        }
    }
    if (targetBound)
    {
        std::wstring handle;
        if (!mcpjson::GetString(json, L"target_session", &handle) || !IsMcpOperationId(handle)) { return reject(L"invalid target session"); }
    }
    return true;
}

bool ValidateMcpToolArguments(const std::wstring& name, const std::wstring& json, std::wstring* error, bool targetBound)
{
    return ValidateToolArguments(name, json, error, targetBound, {});
}

// The observe path consumes typed filters directly in the retained store.
// A missing limit always selects a finite window, including for graph queries.
static bool ParseObservedTimelineOptions(const std::wstring& args, TimelineGraphQueryOptions* options)
{
    options->Limit = 50;
    mcpjson::GetString(args, L"source", &options->Source);
    mcpjson::GetString(args, L"domain", &options->Domain);
    mcpjson::GetString(args, L"image", &options->Image);
    for (const auto* filter : { &options->Source, &options->Domain, &options->Image })
    {
        // Unescape has normalized UTF-16. JSON Schema maxLength counts scalar values.
        const auto scalars = std::count_if(filter->begin(), filter->end(),
            [](wchar_t ch) { return ch < 0xdc00 || ch > 0xdfff; });
        if (scalars > 128 || std::any_of(filter->begin(), filter->end(),
            [](wchar_t ch) { return ch < 0x20 || ch == 0x7f; }))
        {
            return false;
        }
    }
    std::wstring value;
    uint64_t number = 0;
    if (mcpjson::GetString(args, L"pid", &value))
    {
        if (!commandinput::ParseDigits(value, 10, &number) || number > UINT32_MAX ||
            value != std::to_wstring(number)) { return false; }
        options->HasProcessId = true;
        options->ProcessId = static_cast<uint32_t>(number);
    }
    if (mcpjson::GetString(args, L"limit", &value))
    {
        if (!commandinput::ParseDigits(value, 10, &number) || number == 0 || number > 64 ||
            value != std::to_wstring(number)) { return false; }
        options->Limit = static_cast<size_t>(number);
    }
    if (mcpjson::GetString(args, L"order", &value))
    {
        if (value != L"oldest" && value != L"newest") { return false; }
        options->NewestFirst = value == L"newest";
    }
    return true;
}

static McpEngineResult McpAuthorityError(const wchar_t* scope, bool invalid = false)
{
    McpEngineResult result;
    result.IsError = true;
    result.Text = invalid ? L"invalid arguments for this MCP session" : L"request blocked by MCP session policy";
    result.StructuredJson = L"{\"schema\":\"kn.mcp_authority.v1\",\"scope\":" + mcpjson::Quote(scope) +
        L",\"status\":" + mcpjson::Quote(invalid ? L"invalid_arguments" : L"blocked_by_policy") + L"}";
    return result;
}

bool McpWriteResultSelfTest(bool emitSamples)
{
    // Render only. This configuration is never passed to a listener or an
    // engine. The ledger contains a synthetic name absent from the catalog.
    McpServerConfig catalog;
    catalog.AllowWrite = true;
    const McpServerConfig locked;
    const auto sample = [&](const wchar_t* label, const std::wstring& json)
    {
        if (emitSamples) { std::wcout << L"mcp-safety " << label << L" " << json << L"\n"; }
    };
    size_t count = 0;
    for (const auto& tool : kTools)
    {
        if (tool.ReadOnly) { continue; }
        if (ToolVisible(tool, locked, {}) || !ToolVisible(tool, catalog, {}) ||
            OutputFor(locked, &tool) != ToolOutput::Unspecified ||
            OutputFor(catalog, &tool) != ToolOutput::DebuggerWrite) { return false; }
        ++count;
    }
    if (count != 12) { return false; }
    if (emitSamples)
    {
        sample(L"catalog", BuildToolsList(catalog, {}, false));
        sample(L"capabilities", BuildCapabilitiesResource(catalog, {}, {}, {}, false));
    }

    const McpToolDef fixture{L"fixture.effect", L"", false, nullptr, 0};
    const auto output = OutputFor(catalog, &fixture);
    McpEngineResult refused;
    refused.IsError = true;
    refused.Text = L"refused";
    const auto hidden = BuildToolResult(refused, true, false, OutputFor(locked, &fixture));
    if (hidden.find(L"structuredContent") != std::wstring::npos) { return false; }
    sample(L"locked", hidden);
    sample(L"busy", BuildToolResult(refused, true, false, output));
    sample(L"invalid", BuildToolResult(McpAuthorityError(ScopeNameFor(catalog), true), true, false, output));
    sample(L"denied", BuildToolResult(McpAuthorityError(ScopeNameFor(catalog)), true, false, output));

    McpOperationLedger ledger;
    const auto render = [&](const wchar_t* label, const std::wstring& id, bool failed, bool unknown, const wchar_t* expected)
    {
        McpOperationSnapshot snapshot;
        if (!ledger.Get(id, &snapshot)) { return false; }
        McpEngineResult result;
        result.Text = L"fixture \"text\"\n";
        result.IsError = failed;
        result.OutcomeUnknown = unknown;
        result.OperationJson = McpOperationJson(snapshot);
        const auto wire = BuildToolResult(result, true, false, output);
        sample(label, wire);
        std::wstring body, status, error, flag;
        if (!mcpjson::FindRawValue(wire, L"structuredContent", &body) ||
            !mcpjson::GetString(body, L"status", &status) || status != expected ||
            !mcpjson::FindRawValue(wire, L"isError", &error) || error != (failed || unknown ? L"true" : L"false"))
        {
            return false;
        }
        for (const auto* key : { L"effects_verified", L"rollback_performed", L"automatic_retry" })
        {
            if (!mcpjson::FindRawValue(body, key, &flag) || flag != L"false") { return false; }
        }
        return true;
    };
    const std::wstring late(32, L'1'), cancelled(32, L'2'), failed(32, L'3'), uncertain(32, L'4');
    if (!ledger.Begin(late, fixture.Name, 1) || !ledger.Start(late, 2)) { return false; }
    ledger.WaitEnded(late);
    return render(L"timeout", late, true, true, L"unknown_outcome") &&
        ledger.Complete(late, false, false, 3) && render(L"returned", late, false, false, L"effect_unverified") &&
        ledger.Begin(cancelled, fixture.Name, 4) && ledger.CancelQueued(cancelled, 5) &&
        render(L"cancelled", cancelled, true, false, L"error") &&
        ledger.Begin(failed, fixture.Name, 6) && ledger.Start(failed, 7) && ledger.Complete(failed, true, false, 8) &&
        render(L"failed", failed, true, false, L"error") &&
        ledger.Begin(uncertain, fixture.Name, 9) && ledger.Start(uncertain, 10) && ledger.Complete(uncertain, true, true, 11) &&
        render(L"unknown", uncertain, true, true, L"unknown_outcome") &&
        render(L"unknown-without-flag", uncertain, false, true, L"unknown_outcome");
}

static McpEngineResult ObserveBudgetError(McpBudgetLimit limit, const wchar_t* stage)
{
    const wchar_t* dimension = McpBudgetDimension(limit);
    McpEngineResult result;
    result.IsError = true;
    result.BudgetLimit = limit;
    result.Text = std::wstring(L"observe budget exhausted: ") + dimension;
    result.StructuredJson = L"{\"schema\":\"kn.mcp_observe_budget_denial.v1\",\"status\":\"budget_exhausted\",\"dimension\":" +
        mcpjson::Quote(dimension) + L",\"stage\":" + mcpjson::Quote(stage) + L"}";
    return result;
}

static McpEngineResult McpTargetSessionDenied(bool perRequest = false)
{
    McpEngineResult result;
    result.IsError = true;
    result.Text = perRequest ? L"Target session unavailable. Read the current handle from kn://capabilities." :
        L"Target session unavailable. Initialize and use the handle from kn://capabilities.";
    result.StructuredJson = LR"({"schema":"kn.mcp_authority.v1","scope":"observe_target","status":"target_session_unavailable"})";
    return result;
}

static McpEngineResult InterruptedObservation(const std::wstring& name)
{
    McpEngineResult result;
    result.IsError = true;
    result.Text = name == L"ti.subscribe" ? L"TI status read cancelled after dispatch" : L"retained scan cancelled after dispatch";
    result.StructuredJson = LR"({"status":"cancelled_after_dispatch","automatic_retry":false})";
    return result;
}

McpEngineResult ReadMcpObservedTiStats(TimelineScanBudget& scan, const std::function<std::optional<TiSubscriberStats>()>& snapshot)
{
    while (!scan.CheckCancellation())
    {
        const auto stats = snapshot();
        if (scan.CheckCancellation()) { break; }
        if (!stats)
        {
            // The subscriber dropped all locks. Back off without charging
            // visits or issuing a second operation.
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            continue;
        }
        McpEngineResult result;
        result.StructuredJson = BuildMcpTiStatsJson(*stats);
        if (scan.CheckCancellation()) { break; }
        return result;
    }
    return InterruptedObservation(L"ti.subscribe");
}

McpEngineResult ReadMcpObservedTimeline(const McpEngineRequest& request, const TimelineStore& timeline, TimelineScanBudget& scan)
{
    const wchar_t* scope = request.Grant.Target ? L"observe_target" : request.Grant.Source.empty() ? L"observe" : L"observe_source";
    if (!request.Grant.ReadsEvidence() || request.Kind != McpRequestKind::ToolCall ||
        (request.Name != L"timeline.status" && request.Name != L"timeline.query" && request.Name != L"graph.query"))
    {
        return McpAuthorityError(scope);
    }
    TimelineGraphQueryOptions options;
    if (request.ArgumentsJson.size() > 4096 ||
        (!request.ReservedOperationId.empty() && !request.Grant.ReadsOperations()) ||
        !ValidateToolArguments(request.Name, request.ArgumentsJson, nullptr, request.Grant.Target.has_value(), request.ReservedOperationId) ||
        !ParseObservedTimelineOptions(request.ArgumentsJson, &options))
    {
        return McpAuthorityError(scope, true);
    }
    McpEngineResult result;
    if (scan.CheckCancellation()) { return InterruptedObservation(request.Name); }
    if (!request.Grant.Fingerprint.empty() || !request.Grant.Source.empty() || request.Grant.Target)
    {
        const auto* target = request.Grant.Target ? &*request.Grant.Target : nullptr;
        if (request.Name != L"timeline.query" || request.Grant.Fingerprint.empty() || request.Grant.Source.empty() ||
            (!options.Source.empty() && options.Source != request.Grant.Source) ||
            (target && (!IsRetainedProcessLifetime(*target) || (options.HasProcessId && options.ProcessId != target->ProcessId))))
        {
            return McpAuthorityError(scope);
        }
        const TimelineQueryOptions query{options.Source, options.Domain, options.HasProcessId, options.ProcessId, options.Limit, options.NewestFirst};
        uint64_t stored = 0;
        const auto rows = timeline.QuerySource(request.Grant.Source, query, stored, scan, target);
        if (!scan.IsIncomplete())
        {
            if (scan.CheckCancellation()) { return InterruptedObservation(request.Name); }
            const auto labelJson = [](const std::optional<std::wstring>& label) { return label ? mcpjson::Quote(*label) : L"null"; };
            std::wstring body = target ? L"{\"schema\":\"kn.mcp_target_timeline.v1\",\"subject\":\"event_header_process\"" : L"{\"schema\":\"kn.mcp_source_timeline.v1\"";
            body += L",\"source\":" + mcpjson::Quote(request.Grant.Source) +
                L",\"total_stored\":" + std::to_wstring(stored) + L",\"returned\":" + std::to_wstring(rows.size()) + L",\"events\":[";
            for (const auto& row : rows)
            {
                if (scan.CheckCancellation()) { return InterruptedObservation(request.Name); }
                if (body.back() != L'[') { body += L","; }
                body += L"{\"timestamp_filetime\":" + mcpjson::Quote(std::to_wstring(row.TimestampFileTime)) +
                    L",\"domain\":" + labelJson(row.Domain) + L",\"action\":" + labelJson(row.Action) +
                    L",\"pid\":" + std::to_wstring(row.ProcessId) + L",\"tid\":" + std::to_wstring(row.ThreadId);
                if (!target) { body += L",\"target_pid\":" + std::to_wstring(row.TargetProcessId); }
                body += L"}";
                if (body.size() > McpObserveUsage::MaxResultPayloadBytes) { return ObserveBudgetError(McpBudgetLimit::ResultPayloadBytes, L"dispatch"); }
            }
            result.StructuredJson = std::move(body) + L"]}";
        }
    }
    else if (request.Name == L"graph.query")
    {
        const auto graph = timeline.BuildGraph(options, &scan);
        if (!scan.IsIncomplete() && !scan.CheckCancellation()) { result.StructuredJson = BuildTimelineGraphJson(graph); }
    }
    else if (request.Name == L"timeline.status")
    {
        const auto stats = timeline.GetStats(&scan);
        if (!scan.IsIncomplete() && !scan.CheckCancellation()) { result.StructuredJson = BuildTimelineStatusJson(stats); }
    }
    else
    {
        TimelineQueryOptions query{ options.Source, options.Domain, options.HasProcessId, options.ProcessId,
            options.Limit, options.NewestFirst };
        uint64_t totalStored = 0;
        const auto events = timeline.Query(query, &totalStored, &scan);
        if (!scan.IsIncomplete() && !scan.CheckCancellation()) { result.StructuredJson = BuildTimelineEventsJson(events, query, totalStored); }
    }
    if (scan.IsIncomplete())
    {
        return ObserveBudgetError(scan.ReachedLocalLimit() ? McpBudgetLimit::QueryExaminedEvents :
            McpBudgetLimit::ExaminedEvents, L"dispatch");
    }
    if (scan.CheckCancellation()) { return InterruptedObservation(request.Name); }
    return result;
}

McpServer::McpServer()
{
}

McpServer::~McpServer()
{
    Stop();
}

bool McpServer::IsRunning() const
{
    return running_.load();
}

bool McpServer::AllowWrite() const
{
    return !config_.ObserveOnly && config_.AllowWrite;
}

bool McpServer::IsWriteTool(const std::wstring& name) const
{
    const McpToolDef* tool = FindTool(name);
    return tool != nullptr && !tool->ReadOnly;
}

uint16_t McpServer::Port() const
{
    return config_.Port;
}

std::wstring McpServer::BindAddress() const
{
    return config_.BindAddress;
}

bool McpServer::IsLoopbackOnly() const
{
    if (wildcardBound_ || !registeredHosts_.empty())
    {
        return !IsNetworkExposed();
    }
    return IsMcpLoopbackBind(config_.BindAddress);
}

bool McpServer::WildcardBound() const
{
    return wildcardBound_;
}

bool McpServer::IsNetworkExposed() const
{
    bool exposed = false;

    do
    {
        if (wildcardBound_)
        {
            exposed = true;
            break;
        }
        for (const std::wstring& host : registeredHosts_)
        {
            if (!IsMcpLoopbackBind(host) && host != L"[::1]")
            {
                exposed = true;
                break;
            }
        }
    } while (false);

    return exposed;
}

std::vector<std::wstring> McpServer::RegisteredHosts() const
{
    return registeredHosts_;
}

std::wstring McpServer::Token() const
{
    return token_;
}

std::wstring McpServer::Password() const
{
    return token_;
}

std::wstring McpServer::TokenSource() const
{
    return tokenSource_;
}

bool McpServer::AddUrlPrefix(void* urlGroup, const std::wstring& host, std::wstring* error)
{
    bool ok = false;

    do
    {
        if (urlGroup == nullptr || host.empty())
        {
            if (error != nullptr)
            {
                *error = L"invalid MCP URL prefix";
            }
            break;
        }

        const std::wstring formattedHost = FormatHttpSysHost(host);
        const auto origin = (config_.Tls ? L"https://" : L"http://") + formattedHost + L":" + std::to_wstring(config_.Port);
        const auto add = [&](const std::wstring& url)
        {
            const ULONG status = HttpAddUrlToUrlGroup(reinterpret_cast<HTTP_URL_GROUP_ID>(urlGroup), url.c_str(), 0, 0);
            if (status == NO_ERROR) { return true; }
            if (error) { *error = L"HttpAddUrlToUrlGroup(" + url + L") failed: " + std::to_wstring(status); }
            return false;
        };
        if (!add(origin + L"/mcp/") || (config_.OAuth.Enabled() && !add(origin + mcpoauth::MetadataPath))) { break; }
        if (host == L"+" || host == L"*")
        {
            wildcardBound_ = true;
        }
        registeredHosts_.push_back(host);
        ok = true;
    } while (false);

    return ok;
}

std::wstring McpServer::AuditPath() const
{
    return config_.AuditPath;
}

void McpServer::AppendAuditLine(const std::wstring& line)
{
    if (config_.AuditPath.empty())
    {
        return;
    }

    std::lock_guard<std::mutex> lock(auditMutex_);
    std::ofstream file(config_.AuditPath.c_str(), std::ios::app | std::ios::binary);
    if (file)
    {
        std::string utf8 = mcpjson::WideToUtf8(line);
        file.write(utf8.data(), static_cast<std::streamsize>(utf8.size()));
        file.put('\n');
    }
}

HANDLE McpServer::JobReadyEvent() const
{
    return jobReadyEvent_;
}

static McpEngineResult McpJournalUnavailable(const std::wstring& admittedId = {})
{
    McpEngineResult result;
    result.IsError = true;
    result.OutcomeUnknown = !admittedId.empty();
    result.Text = L"private operation journal unavailable";
    result.StructuredJson = L"{\"status\":\"journal_unavailable\",\"automatic_retry\":false}";
    if (!admittedId.empty())
    {
        result.OperationJson = L"{\"schema\":\"kn.mcp_operation.v1\",\"operation_id\":" + mcpjson::Quote(admittedId) +
            L",\"state\":\"unknown_outcome\",\"journal_unavailable\":true,\"outcome_known\":false,\"automatic_retry\":false}";
    }
    return result;
}

static bool GrantAllowed(const McpServerConfig& config, const McpObserveGrant& grant);

// Protocol results are kept only by this listener. The durable ledger holds
// the receipt under the same ID, never the arguments or the evidence body.
struct McpQueryTask
{
    std::wstring Id;
    std::shared_ptr<std::atomic<bool>> Cancellation;
    McpObserveGrant Grant;
    std::wstring Target;
    uint64_t Expires = 0;
    uint64_t Ttl = 0;
    std::wstring Created;
    std::wstring Updated;
    bool Cancelled = false;
    std::optional<McpEngineResult> Result;

    std::wstring Describe(bool initial) const
    {
        std::wstring out = L"{\"taskId\":" + mcpjson::Quote(Id) + L",\"createdAt\":" + mcpjson::Quote(Created) +
            L",\"lastUpdatedAt\":" + mcpjson::Quote(initial ? Created : Updated) +
            L",\"ttlMs\":" + std::to_wstring(Ttl);
        if (!initial && Cancelled) { out += L",\"status\":\"cancelled\""; }
        else if (!initial && Result)
        {
            // A tool-level error still completes the protocol request.
            out += L",\"status\":\"completed\",\"result\":" + BuildToolResult(*Result, true, true, ToolOutput::Observe);
        }
        else { out += L",\"status\":\"working\",\"pollIntervalMs\":1000"; }
        return out + L"}";
    }
};

void McpServer::ExpireTasksLocked(uint64_t now)
{
    const auto expired = [&](const auto& task)
    {
        return now >= task->Expires || !TargetSessionAllowedLocked(task->Grant, task->Target);
    };
    for (auto it = queue_.begin(); it != queue_.end();)
    {
        if ((*it)->Task && expired((*it)->Task))
        {
            operations_.CancelQueued((*it)->OperationId, now);
            it = queue_.erase(it);
        }
        else { ++it; }
    }
    tasks_.erase(std::remove_if(tasks_.begin(), tasks_.end(), expired), tasks_.end());
}

int McpServer::ReadOrCancelTask(const McpObserveGrant& grant, const std::wstring& method, const std::wstring& id,
    std::wstring& result, std::wstring& target, uint64_t& expires)
{
    std::lock_guard<std::mutex> lock(queueMutex_);
    if (!CanReserveQuery(config_, grant) || !GrantAllowed(config_, grant) || stopRequested_.load()) { return -32602; }
    ExpireTasksLocked(GetTickCount64());
    const auto at = std::find_if(tasks_.begin(), tasks_.end(), [&](const auto& task)
    {
        return task->Id == id && task->Grant == grant;
    });
    if (at == tasks_.end()) { return -32602; }
    if (!journal_ || !journal_->Healthy()) { return -32603; }
    auto& task = **at;
    target = task.Target;
    expires = task.Expires;
    if (method == L"tasks/cancel" && !task.Cancelled && !task.Result)
    {
        const auto pending = std::find_if(queue_.begin(), queue_.end(), [&](const auto& job) { return job->Task == *at; });
        // TryPopJob claims dispatch under this lock. Once claimed, only an
        // engine checkpoint followed by a saved receipt can confirm a stop.
        if (pending != queue_.end())
        {
            if (!operations_.CancelQueued(id, GetTickCount64())) { return -32603; }
            queue_.erase(pending);
            task.Cancelled = true;
            task.Updated = AuditTimestamp();
        }
        else { task.Cancellation->store(true); }
    }
    // All forms are resolved before admission. No update key is outstanding.
    result = method == L"tasks/get" ? task.Describe(false) : L"{}";
    return 0;
}

std::shared_ptr<McpJob> McpServer::TryPopJob()
{
    std::shared_ptr<McpJob> job;
    {
        std::lock_guard<std::mutex> lock(queueMutex_);
        if (!stopRequested_.load() && !queue_.empty())
        {
            job = queue_.front();
            queue_.pop_front();
            if ((job->Task && GetTickCount64() >= job->Task->Expires) ||
                !TargetSessionAllowedLocked(job->Request.Grant, job->Request.TargetSession))
            {
                operations_.CancelQueued(job->OperationId, GetTickCount64());
                job->ResultPromise.set_value(McpTargetSessionDenied());
                if (!queue_.empty()) { SetEvent(jobReadyEvent_); }
                job.reset();
            }
            else if (!operations_.Start(job->OperationId, GetTickCount64()))
            {
                if (journal_ && !journal_->Healthy()) { job->ResultPromise.set_value(McpJournalUnavailable(job->OperationId)); }
                job.reset();
            }
            else { job->ReadyToDispatch = true; }
        }
    }
    return job;
}

static uint32_t ObservePayloadCost(const McpEngineResult& result)
{
    uint32_t bytes = 0;
    constexpr uint32_t maximum = McpObserveUsage::MaxResultPayloadBytes;
    for (const auto* part : { &result.Text, &result.StructuredJson })
    {
        if (part->empty()) { continue; }
        if (part->size() > maximum - bytes) { return maximum + 1; }
        const size_t encoded = mcpjson::WideToUtf8(*part).size();
        if (encoded == 0 || encoded > maximum - bytes) { return maximum + 1; }
        bytes += static_cast<uint32_t>(encoded);
    }
    return bytes;
}

void McpServer::CompleteJob(const std::shared_ptr<McpJob>& job, McpEngineResult result, uint32_t examinedEvents,
    bool interrupted)
{
    // Serialize publication with queue removal and admission/eviction. The
    // first engine completion wins, including after the waiter has timed out.
    std::lock_guard<std::mutex> lock(queueMutex_);
    if (!job || job->Owner != this || job->Generation != listenerGeneration_) { return; }
    const bool deliver = TargetSessionAllowedLocked(job->Request.Grant, job->Request.TargetSession);
    McpObserveSettlement cost;
    if (job->Observe) { cost.ExaminedEvents = examinedEvents; }
    if (interrupted)
    {
        // Publish a stop only after the reader saw it. Never retain a
        // partial response. Only observe sessions have visit charges.
        cost.CancelledAfterDispatch = true;
        result = InterruptedObservation(job->Request.Name);
    }
    else if (job->Observe)
    {
        if (result.BudgetLimit != McpBudgetLimit::None)
        {
            result = ObserveBudgetError(result.BudgetLimit, L"dispatch");
        }
        else if (deliver)
        {
            cost.PayloadBytes = ObservePayloadCost(result);
            McpBudgetLimit limit = McpBudgetLimit::None;
            if (cost.PayloadBytes > McpObserveUsage::MaxResultPayloadBytes) { limit = McpBudgetLimit::ResultPayloadBytes; }
            else if (cost.PayloadBytes > job->Observe->PayloadLimit - job->Observe->PayloadBytes) { limit = McpBudgetLimit::PayloadBytes; }
            if (limit != McpBudgetLimit::None)
            {
                const bool unknown = result.OutcomeUnknown;
                result = ObserveBudgetError(limit, L"publication");
                result.OutcomeUnknown = unknown;
                cost.PayloadBytes = 0;
                cost.AtPublication = true;
            }
        }
        cost.DeniedBy = result.BudgetLimit;
    }
    if (!operations_.Complete(job->OperationId, result.IsError, result.OutcomeUnknown, GetTickCount64(), cost))
    {
        if (journal_ && !journal_->Healthy()) { job->ResultPromise.set_value(deliver ? McpJournalUnavailable(job->OperationId) : McpTargetSessionDenied()); }
        return;
    }
    job->ReadyToDispatch = false;
    if (job->Observe) { job->Observe->PayloadBytes += cost.PayloadBytes; }
    if (!deliver) { job->ResultPromise.set_value(McpTargetSessionDenied()); return; }
    McpOperationSnapshot snapshot;
    if (operations_.Get(job->OperationId, &snapshot))
    {
        result.OperationJson = McpOperationJson(snapshot);
    }
    if (job->Task)
    {
        if (GetTickCount64() < job->Task->Expires)
        {
            if (interrupted) { job->Task->Cancelled = true; }
            else { job->Task->Result = std::move(result); }
            job->Task->Updated = AuditTimestamp();
        }
    }
    else { job->ResultPromise.set_value(std::move(result)); }
}

// An OAuth access token can narrow an existing grant. Leases and usage
// counters still belong to the registered identity across token renewals.
static auto RegisteredGrant(const McpServerConfig& config, const McpObserveGrant& grant)
{
    return std::find_if(config.Principals.begin(), config.Principals.end(), [&](const auto& known)
    {
        return config.OAuth.Enabled() ? mcpoauth::AllowsGrant(known, grant) : known == grant;
    });
}

static bool GrantAllowed(const McpServerConfig& config, const McpObserveGrant& grant)
{
    if (config.Principals.empty()) { return grant.Fingerprint.empty() && grant.Source.empty() && !grant.Target && grant.Access == McpObserveAccess::Both; }
    return RegisteredGrant(config, grant) != config.Principals.end();
}

bool McpServer::TargetSessionAllowedLocked(const McpObserveGrant& grant, const std::wstring& handle, uint64_t* expires) const
{
    if (expires) { *expires = 0; }
    if (!grant.Target) { return handle.empty(); }
    const auto at = RegisteredGrant(config_, grant);
    if (at == config_.Principals.end() || handle.empty() || stopRequested_.load()) { return false; }
    const auto& lease = targetLeases_[at - config_.Principals.begin()];
    if (lease.Handle != handle || GetTickCount64() >= lease.ExpiresTick) { return false; }
    if (expires) { *expires = lease.ExpiresTick; }
    return true;
}

McpEngineResult McpServer::OperationStatus(const std::wstring& operationId, const McpObserveGrant& grant, const std::wstring& targetSession) const
{
    std::lock_guard<std::mutex> lock(queueMutex_);
    McpEngineResult result;
    McpOperationSnapshot snapshot;
    if (!GrantAllowed(config_, grant) || !grant.ReadsOperations()) { return McpAuthorityError(ScopeNameFor(config_, grant)); }
    if (!IsMcpOperationId(operationId))
    {
        result.IsError = true;
        result.Text = L"operation_id must be exactly 32 lowercase hexadecimal characters";
    }
    else if (!TargetSessionAllowedLocked(grant, targetSession)) { return McpTargetSessionDenied(); }
    else if (journal_ && !journal_->Healthy())
    {
        return McpJournalUnavailable();
    }
    else if (!operations_.Get(operationId, &snapshot) || snapshot.OwnerFingerprint != grant.Fingerprint)
    {
        if (journal_ && journal_->Lookup(operationId, grant, &result.StructuredJson)) { return result; }
        result.IsError = true;
        result.Text = L"operation metadata is not retained; this does not establish an execution outcome";
        result.StructuredJson = L"{\"schema\":\"kn.mcp_operation.v1\",\"operation_id\":" + mcpjson::Quote(operationId) +
            L",\"state\":\"not_retained\",\"outcome_known\":false,\"automatic_retry\":false}";
    }
    else
    {
        result.StructuredJson = McpOperationJson(snapshot);
    }
    return result;
}

const wchar_t* McpServer::ScopeName() const
{
    return ScopeNameFor(config_);
}

static bool ValidateEngineRequestForScope(const McpServerConfig& scope, const McpEngineRequest& request,
    McpEngineResult* result, uint32_t* requestedEvents = nullptr)
{
    const auto* scopeName = ScopeNameFor(scope, request.Grant);
    if (!GrantAllowed(scope, request.Grant)) { *result = McpAuthorityError(scopeName); return false; }
    if (request.Kind == McpRequestKind::ResourceRead)
    {
        if (ResourceVisible(request.Name, scope, request.Grant) && request.Name != L"kn://capabilities" &&
            request.Name != NextQueryUri && request.ReservedOperationId.empty() && request.ArgumentsJson.empty()) { return true; }
    }
    else if (request.Kind == McpRequestKind::ToolCall)
    {
        const auto* tool = FindTool(request.Name);
        if (tool != nullptr && ToolVisible(*tool, scope, request.Grant) && request.Name != L"operations.get")
        {
            const auto& args = request.ArgumentsJson;
            std::wstring error;
            if ((scope.ObserveOnly && args.size() > 4096) ||
                (!request.ReservedOperationId.empty() && !CanReserveQuery(scope, request.Grant)) ||
                !ValidateToolArguments(request.Name, args, &error, request.Grant.Target.has_value(), request.ReservedOperationId))
            {
                *result = McpAuthorityError(scopeName, true);
                if (!scope.ObserveOnly) { result->Text = error; }
                return false;
            }
            if (request.Name == L"ti.subscribe" && (scope.ObserveOnly || !scope.AllowWrite))
            {
                std::wstring action;
                if (mcpjson::GetString(args, L"action", &action))
                {
                    if (!scope.ObserveOnly)
                    {
                        const auto visible = [](wchar_t ch) { return !std::iswspace(ch); };
                        const auto first = std::find_if(action.begin(), action.end(), visible);
                        const auto last = std::find_if(action.rbegin(), action.rend(), visible).base();
                        action = first < last ? std::wstring(first, last) : L"";
                    }
                    const bool status = scope.ObserveOnly ? action == L"status" :
                        (action.empty() || (action.size() == 6 && _wcsicmp(action.c_str(), L"status") == 0));
                    if (!status)
                    {
                        *result = McpAuthorityError(scopeName);
                        return false;
                    }
                }
            }
            if (scope.ObserveOnly && (request.Name == L"timeline.query" || request.Name == L"graph.query"))
            {
                TimelineGraphQueryOptions options;
                if (!ParseObservedTimelineOptions(args, &options))
                {
                    *result = McpAuthorityError(scopeName, true);
                    return false;
                }
                if (requestedEvents) { *requestedEvents = static_cast<uint32_t>(options.Limit); }
                if (request.Grant.Target)
                {
                    std::wstring handle;
                    if (!mcpjson::GetString(args, L"target_session", &handle) || handle != request.TargetSession ||
                        (options.HasProcessId && options.ProcessId != request.Grant.Target->ProcessId))
                    {
                        *result = McpAuthorityError(L"observe_target");
                        return false;
                    }
                }
                if (!request.Grant.Source.empty() && !options.Source.empty() && options.Source != request.Grant.Source)
                {
                    *result = McpAuthorityError(scopeName);
                    return false;
                }
            }
            return true;
        }
    }
    *result = McpAuthorityError(scopeName);
    return false;
}

bool McpServer::AuthorizeEngineRequest(const McpEngineRequest& request, McpEngineResult* result, uint32_t* requestedEvents) const
{
    // Called by the listener. Start cannot replace its configuration before Stop joins it.
    return ValidateEngineRequestForScope(config_, request, result, requestedEvents);
}

static McpBudgetLimit AvailableObserveWork(const McpObserveUsage& usage, const McpEngineRequest& request)
{
    if (usage.PayloadBytes == usage.PayloadLimit) { return McpBudgetLimit::PayloadBytes; }
    if (usage.RemainingScan.load(std::memory_order_relaxed) == 0 && request.Kind == McpRequestKind::ToolCall &&
        (request.Name == L"timeline.query" || request.Name == L"timeline.status" || request.Name == L"graph.query"))
    {
        return McpBudgetLimit::ExaminedEvents;
    }
    return McpBudgetLimit::None;
}

void McpServer::ResetObserveUsageLocked()
{
    tasks_.clear();
    tasks_.reserve(McpObserveUsage::MaxCalls);
    observeUsage_ = config_.ObserveOnly && config_.Principals.empty() ? std::make_shared<McpObserveUsage>() : nullptr;
    principalUsage_.clear();
    targetLeases_.assign(config_.Principals.size(), TargetLease{});
    const auto readers = static_cast<uint32_t>(std::count_if(config_.Principals.begin(), config_.Principals.end(),
        [](const auto& grant) { return grant.ReadsEvidence(); }));
    for (const auto& grant : config_.Principals)
    {
        principalUsage_.push_back(grant.ReadsEvidence() ? std::make_shared<McpObserveUsage>(readers) : nullptr);
    }
}

std::shared_ptr<McpObserveUsage> McpServer::UsageForGrantLocked(const McpObserveGrant& grant) const
{
    if (config_.Principals.empty()) { return observeUsage_; }
    const auto at = RegisteredGrant(config_, grant);
    return at == config_.Principals.end() ? nullptr : principalUsage_[at - config_.Principals.begin()];
}

std::wstring McpServer::ReserveQueryId(const McpObserveGrant& grant)
{
    std::lock_guard<std::mutex> lock(queueMutex_);
    if (stopRequested_.load() || !CanReserveQuery(config_, grant) || !GrantAllowed(config_, grant) ||
        !journal_ || !journal_->Healthy()) { return {}; }
    const auto bucket = UsageForGrantLocked(grant);
    if (!bucket) { return {}; }
    if (grant.Target)
    {
        const auto at = RegisteredGrant(config_, grant);
        const auto& lease = targetLeases_[at - config_.Principals.begin()];
        if (!TargetSessionAllowedLocked(grant, lease.Handle)) { return {}; }
    }
    bucket->NextQueryId = RandomHex(16);
    return bucket->NextQueryId;
}

std::wstring McpServer::ObserveBudgetJson(const McpObserveGrant& grant) const
{
    std::lock_guard<std::mutex> lock(queueMutex_);
    if (!grant.ReadsEvidence()) { return {}; }
    const auto bucket = UsageForGrantLocked(grant);
    if (!bucket) { return {}; }
    const auto& usage = *bucket;
    auto balance = [](uint32_t limit, uint32_t used)
    {
        return L"{\"limit\":" + std::to_wstring(limit) + L",\"used\":" + std::to_wstring(used) +
            L",\"remaining\":" + std::to_wstring(limit - used) + L"}";
    };
    return L"{\"schema\":\"kn.mcp_observe_budget.v1\",\"lifetime\":\"listener\",\"admitted_calls\":" +
        balance(usage.CallLimit, usage.AdmittedCalls) + L",\"requested_events\":" + balance(usage.RequestLimit, usage.RequestedEvents) +
        L",\"examined_events\":" + balance(usage.ExaminedLimit, usage.ExaminedLimit - usage.RemainingScan.load(std::memory_order_relaxed)) +
        L",\"payload_utf8_bytes\":" + balance(usage.PayloadLimit, usage.PayloadBytes) +
        L",\"per_query_examined_events\":" + std::to_wstring(usage.MaxQueryExaminedEvents) +
        L",\"per_result_payload_utf8_bytes\":" + std::to_wstring(usage.MaxResultPayloadBytes) + L"}";
}

bool McpServer::DispatchJob(const std::shared_ptr<McpJob>& job, const McpEngineDispatchFn& dispatch,
    const McpEngineDispatchFn& debuggerTimeline)
{
    McpEngineResult result;
    McpServerConfig scope;
    std::optional<TimelineScanBudget> scan;
    bool interrupted = false;
    try
    {
        {
            std::lock_guard<std::mutex> lock(queueMutex_);
            if (!job || job->Owner != this || job->Generation != listenerGeneration_ || !job->ReadyToDispatch) { return false; }
            job->ReadyToDispatch = false;
            scope.ObserveOnly = config_.ObserveOnly;
            scope.AllowWrite = config_.AllowWrite;
            scope.Principals = config_.Principals;
            scope.OAuth = config_.OAuth;
            scope.OperationJournalDirectory = config_.OperationJournalDirectory;
            if (stopRequested_.load()) { result = McpAuthorityError(ScopeNameFor(scope, job->Request.Grant)); }
            else if (!TargetSessionAllowedLocked(job->Request.Grant, job->Request.TargetSession)) { result = McpTargetSessionDenied(); }
            else if (journal_ && !journal_->Healthy()) { result = McpJournalUnavailable(job->OperationId); }
            else if (!job->Request.ReservedOperationId.empty() &&
                (!journal_ || job->Request.ReservedOperationId != job->OperationId))
            {
                result = McpAuthorityError(ScopeNameFor(scope, job->Request.Grant), true);
            }
            else if (job->Observe)
            {
                const auto limit = AvailableObserveWork(*job->Observe, job->Request);
                if (limit != McpBudgetLimit::None) { result = ObserveBudgetError(limit, L"dispatch"); }
            }
        }
        if (!result.IsError && ValidateEngineRequestForScope(scope, job->Request, &result))
        {
            if (job->Observe)
            {
                std::function<bool()> cancellation;
                if (job->Cancellation)
                {
                    cancellation = [signal = job->Cancellation]() { return signal->load(); };
                }
                scan.emplace(McpObserveUsage::MaxQueryExaminedEvents, job->Observe->RemainingScan, std::move(cancellation));
                result = dispatch(job->Request, &*scan);
                interrupted = scan->WasInterrupted() && !result.OutcomeUnknown;
                if (!interrupted && scan->IsIncomplete())
                {
                    result = ObserveBudgetError(scan->ReachedLocalLimit() ? McpBudgetLimit::QueryExaminedEvents :
                        McpBudgetLimit::ExaminedEvents, L"dispatch");
                }
            }
            else if (job->Cancellation)
            {
                if (!debuggerTimeline || scope.ObserveOnly || job->Request.Kind != McpRequestKind::ToolCall ||
                    !SessionProgressAllowed(scope, job->Request.Name))
                {
                    result = McpAuthorityError(ScopeNameFor(scope, job->Request.Grant));
                }
                else
                {
                    // Preserve the debugger's query limits. Visits provide
                    // checkpoints without sharing any observe allowance.
                    std::atomic<uint32_t> remaining{UINT32_MAX};
                    TimelineScanBudget read(UINT32_MAX, remaining, [signal = job->Cancellation]() { return signal->load(); });
                    if (!read.CheckCancellation()) { result = debuggerTimeline(job->Request, &read); }
                    interrupted = read.WasInterrupted() && !result.OutcomeUnknown;
                    if (read.IsIncomplete() && !interrupted && !result.OutcomeUnknown)
                    {
                        result = {};
                        result.IsError = true;
                        result.Text = L"timeline read exceeded the visit counter";
                    }
                }
            }
            else { result = dispatch(job->Request, nullptr); }
        }
    }
    catch (const std::exception& ex)
    {
        result = {};
        result.IsError = result.OutcomeUnknown = true;
        result.Text = L"tool raised an unhandled exception";
        if (job && !job->Observe && ex.what())
        {
            const char* detail = ex.what();
            result.Text += L": " + std::wstring(detail, detail + strlen(detail));
        }
    }
    catch (...)
    {
        result = {};
        result.IsError = result.OutcomeUnknown = true;
        result.Text = L"tool raised an unhandled exception (unknown type)";
    }
    CompleteJob(job, std::move(result), scan ? scan->ExaminedCount() : 0, interrupted);
    return true;
}

// Ordinary synchronous requests and streamed requests use the very same
// future, timeout and ledger transitions. Moving the waiter never re-enqueues.
struct McpServer::PendingReply
{
    std::shared_ptr<McpJob> Job;
    std::future<McpEngineResult> Future;
    uint64_t TargetExpires = 0;
    std::chrono::steady_clock::time_point Deadline;
};

bool McpServer::EnqueueAndWait(const McpEngineRequest& request, uint32_t timeoutMs, McpEngineResult* result,
    std::shared_ptr<McpQueryTask>* task, PendingReply* pending)
{
    if (result == nullptr)
    {
        return false;
    }
    *result = McpEngineResult{};
    if (task) { task->reset(); }
    uint32_t requestedEvents = 0;
    if (!AuthorizeEngineRequest(request, result, &requestedEvents)) { return true; }
    std::shared_ptr<McpJob> job;
    std::future<McpEngineResult> future;
    uint64_t targetExpires = 0;
    {
        std::lock_guard<std::mutex> lock(queueMutex_);
        if (!tasks_.empty()) { ExpireTasksLocked(GetTickCount64()); }
        if (stopRequested_.load() || queue_.size() >= maxPending_)
        {
            return false;
        }
        if (!TargetSessionAllowedLocked(request.Grant, request.TargetSession, &targetExpires)) { *result = McpTargetSessionDenied(); return true; }
        const auto bucket = UsageForGrantLocked(request.Grant);
        if (task && (!journal_ || request.Name != L"timeline.query" || !CanReserveQuery(config_, request.Grant)))
        {
            return false;
        }
        const auto& reserved = request.ReservedOperationId;
        if (!reserved.empty() && (!journal_ || !bucket || reserved != bucket->NextQueryId))
        {
            result->IsError = true;
            result->Text = L"Reservation unavailable. Check the original operation ID before taking further action.";
            result->StructuredJson = LR"({"status":"reservation_unavailable","automatic_retry":false})";
            return true;
        }
        if (config_.ObserveOnly)
        {
            if (!bucket) { *result = McpAuthorityError(ScopeNameFor(config_, request.Grant)); return true; }
            const auto& usage = *bucket;
            auto limit = AvailableObserveWork(usage, request);
            if (usage.AdmittedCalls == usage.CallLimit) { limit = McpBudgetLimit::Calls; }
            else if (requestedEvents > usage.RequestLimit - usage.RequestedEvents) { limit = McpBudgetLimit::RequestedEvents; }
            if (limit != McpBudgetLimit::None) { *result = ObserveBudgetError(limit, L"admission"); return true; }
        }
        if (task && tasks_.size() >= McpObserveUsage::MaxCalls) { return false; }
        std::optional<McpJournalIdentity> identity;
        if (journal_)
        {
            identity = journal_->Identify(request);
            if (!identity) { *result = McpJournalUnavailable(); return true; }
        }
        // Once admission begins, the same ID cannot authorize another attempt,
        // including when the journal cannot acknowledge the first write.
        if (!reserved.empty()) { bucket->NextQueryId.clear(); }
        job = std::make_shared<McpJob>(request, reserved.empty() ? RandomHex(16) : reserved);
        job->Owner = this;
        job->Generation = listenerGeneration_;
        job->Observe = bucket;
        if (task || pending) { job->Cancellation = std::make_shared<std::atomic<bool>>(false); }
        if (task)
        {
            auto& createdTask = job->Task;
            createdTask = std::make_shared<McpQueryTask>();
            createdTask->Cancellation = job->Cancellation;
            createdTask->Id = job->OperationId;
            createdTask->Grant = request.Grant;
            createdTask->Target = request.TargetSession;
            createdTask->Created = createdTask->Updated = AuditTimestamp();
            const auto now = GetTickCount64();
            createdTask->Expires = (std::min)(now + 300000ULL, targetExpires ? targetExpires : UINT64_MAX);
            if (now >= createdTask->Expires) { *result = McpTargetSessionDenied(); return true; }
            createdTask->Ttl = createdTask->Expires - now;
        }
        else { future = job->ResultPromise.get_future(); }
        queue_.push_back(job);
        try
        {
            const auto observeEvents = job->Observe ? std::optional<uint32_t>(requestedEvents) : std::nullopt;
            if (!operations_.Begin(job->OperationId, request.Name, GetTickCount64(), observeEvents, std::move(identity), request.Grant.Fingerprint))
            {
                queue_.pop_back();
                if (journal_ && !journal_->Healthy()) { *result = McpJournalUnavailable(); return true; }
                return false;
            }
        }
        catch (...)
        {
            queue_.pop_back();
            throw;
        }
        if (job->Observe)
        {
            ++job->Observe->AdmittedCalls;
            job->Observe->RequestedEvents += requestedEvents;
        }
        if (task)
        {
            // The bounded vector has reserved one slot per possible admission.
            // The journal write and the task are visible before HTTP can reply.
            tasks_.push_back(job->Task);
            *task = job->Task;
        }
    }
    SetEvent(jobReadyEvent_);
    if (task) { return true; }

    PendingReply reply{job, std::move(future), targetExpires,
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs)};
    if (pending) { *pending = std::move(reply); }
    else { *result = AwaitReply(reply); }
    return true;
}

McpEngineResult McpServer::AwaitReply(PendingReply& pending, const std::function<bool()>& poll)
{
    using namespace std::chrono;
    auto& future = pending.Future;
    while (future.wait_for(milliseconds(0)) != std::future_status::ready)
    {
        if (stopRequested_.load() || steady_clock::now() >= pending.Deadline ||
            (pending.TargetExpires && GetTickCount64() >= pending.TargetExpires))
        {
            return AbandonReply(pending);
        }
        // A transport disconnect requests cancellation. Merely exhausting
        // the response deadline still permits the original engine return.
        if (poll && !poll()) { return AbandonReply(pending, true); }
        future.wait_until((std::min)(pending.Deadline, steady_clock::now() + milliseconds(50)));
    }
    return future.get();
}

McpEngineResult McpServer::AbandonReply(PendingReply& pending, bool cancelScan)
{
    std::lock_guard<std::mutex> lock(queueMutex_);
    if (pending.Future.wait_for(std::chrono::milliseconds(0)) == std::future_status::ready)
    {
        return pending.Future.get();
    }
    pending.Future = {};
    const auto& job = pending.Job;
    const auto at = std::find(queue_.begin(), queue_.end(), job);
    const bool cancelled = at != queue_.end();
    if (cancelled)
    {
        queue_.erase(at);
        operations_.CancelQueued(job->OperationId, GetTickCount64());
    }
    else
    {
        if (cancelScan && job->Cancellation) { job->Cancellation->store(true); }
        operations_.WaitEnded(job->OperationId);
    }
    if (!TargetSessionAllowedLocked(job->Request.Grant, job->Request.TargetSession)) { return McpTargetSessionDenied(); }
    if (journal_ && !journal_->Healthy()) { return McpJournalUnavailable(job->OperationId); }
    McpEngineResult result;
    result.IsError = true;
    result.OutcomeUnknown = !cancelled;
    result.Text = cancelled
        ? L"engine wait ended; request cancelled before execution"
        : L"engine wait ended after dispatch; outcome unknown, inspect state before retrying";
    McpOperationSnapshot snapshot;
    if (operations_.Get(job->OperationId, &snapshot)) { result.OperationJson = McpOperationJson(snapshot); }
    return result;
}

bool McpServer::Start(const McpServerConfig& config, std::wstring* error, std::wstring_view statusCredential)
{
    std::lock_guard<std::mutex> lifecycle(lifecycleMutex_);
    bool ok = false;
    HTTPAPI_VERSION version = HTTPAPI_VERSION_2;
    HTTP_SERVER_SESSION_ID serverSession = 0;
    HTTP_URL_GROUP_ID urlGroup = 0;

    do
    {
        if (running_.load() || listener_.joinable())
        {
            if (error != nullptr)
            {
                *error = L"MCP listener must finish stopping before another start";
            }
            return false;
        }

        if (!ValidateMcpObservationConfig(config, error)) { return false; }
        {
            std::lock_guard<std::mutex> lock(queueMutex_);
            if (listenerGeneration_ == UINT64_MAX)
            {
                if (error) { *error = L"MCP listener generation exhausted"; }
                return false;
            }
            ++listenerGeneration_;
            config_ = config;
            ResetObserveUsageLocked();
            operations_.Reset();
        }
        if (!config_.Tls) { config_.BindAddress = NormalizeMcpBindAddress(config_.BindAddress); }
        sessionId_.clear();
        token_.clear();
        tokenSource_.clear();
        registeredHosts_.clear();
        wildcardBound_ = false;
        stopRequested_.store(false);

        std::wstring passwordError;
        const bool scoped = !config_.Principals.empty();
        if (!config_.Password.empty()) { SecureZeroMemory(config_.Password.data(), config_.Password.size() * sizeof(wchar_t)); }
        config_.Password.clear();
        if ((!scoped || !config_.OperationJournalDirectory.empty()) && !SanitizeMcpPassword(config.Password, &config_.Password, &passwordError))
        {
            if (error != nullptr)
            {
                *error = passwordError;
            }
            break;
        }
        tokenSource_ = config_.OAuth.Enabled() ? L"oauth" : scoped ? L"principal" : L"password";
        if (!scoped) { token_ = config_.Password; }
        else if (!config_.Password.empty())
        {
            auto header = "Bearer " + mcpjson::WideToUtf8(config_.Password);
            const bool clientSecret = AuthenticateObserveGrant(header, config_.Principals) != nullptr;
            SecureZeroMemory(header.data(), header.size());
            if (clientSecret)
            {
                if (error) { *error = L"use a separate journal unlock password"; }
                break;
            }
        }

        jobReadyEvent_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (jobReadyEvent_ == nullptr || stopEvent_ == nullptr)
        {
            if (error != nullptr)
            {
                *error = L"failed to create MCP synchronization events";
            }
            break;
        }

        if (!config_.OAuth.IntrospectionUrl.empty())
        {
            if (statusCredential != config_.Password)
            {
                issuerLookup_ = mcpoauth::IssuerLookup(config_.OAuth.IntrospectionUrl, statusCredential, stopEvent_);
            }
            if (!issuerLookup_)
            {
                if (error) { *error = L"OAuth introspection requires a separate issuer credential"; }
                break;
            }
        }
        const ULONG initFlags = HTTP_INITIALIZE_SERVER | (config_.Tls ? HTTP_INITIALIZE_CONFIG : 0);
        ULONG status = HttpInitialize(version, initFlags, nullptr);
        if (status != NO_ERROR)
        {
            if (error != nullptr)
            {
                *error = L"HttpInitialize failed: " + std::to_wstring(status);
            }
            break;
        }
        httpInitialized_ = true;
        if (config_.Tls && !CheckMcpTlsBinding(config_, error)) { break; }

        status = HttpCreateServerSession(version, &serverSession, 0);
        if (status != NO_ERROR)
        {
            if (error != nullptr)
            {
                *error = L"HttpCreateServerSession failed: " + std::to_wstring(status);
            }
            break;
        }
        serverSessionId_ = reinterpret_cast<void*>(serverSession);

        status = HttpCreateUrlGroup(serverSession, &urlGroup, 0);
        if (status != NO_ERROR)
        {
            if (error != nullptr)
            {
                *error = L"HttpCreateUrlGroup failed: " + std::to_wstring(status);
            }
            break;
        }
        urlGroupId_ = reinterpret_cast<void*>(urlGroup);

        status = HttpCreateRequestQueue(version, nullptr, nullptr, 0, &requestQueue_);
        if (status != NO_ERROR)
        {
            if (error != nullptr)
            {
                *error = L"HttpCreateRequestQueue failed: " + std::to_wstring(status);
            }
            break;
        }

        HTTP_BINDING_INFO binding = {};
        binding.Flags.Present = 1;
        binding.RequestQueueHandle = requestQueue_;
        status = HttpSetUrlGroupProperty(urlGroup, HttpServerBindingProperty, &binding, sizeof(binding));
        if (status != NO_ERROR)
        {
            if (error != nullptr)
            {
                *error = L"HttpSetUrlGroupProperty failed: " + std::to_wstring(status);
            }
            break;
        }

        bool prefixesOk = false;
        std::wstring prefixError;
        if (config_.Tls)
        {
            prefixesOk = AddUrlPrefix(urlGroupId_, config_.BindAddress, &prefixError);
        }
        else if (IsMcpLoopbackBind(config_.BindAddress))
        {
            prefixesOk = AddUrlPrefix(urlGroupId_, L"127.0.0.1", &prefixError);
            AddUrlPrefix(urlGroupId_, L"[::1]", nullptr);
        }
        else if (IsMcpWildcardBind(config_.BindAddress))
        {
            // Strong wildcard covers every adapter, including loopback. Do not
            // also register 127.0.0.1: overlapping prefixes can fail.
            prefixesOk = AddUrlPrefix(urlGroupId_, L"+", &prefixError);
            if (!prefixesOk)
            {
                prefixesOk = AddUrlPrefix(urlGroupId_, L"127.0.0.1", &prefixError);
                AddUrlPrefix(urlGroupId_, L"[::1]", nullptr);

                std::vector<McpListenAddress> listenAddresses;
                CollectMcpListenAddresses(&listenAddresses);
                size_t extra = 0;
                for (const McpListenAddress& address : listenAddresses)
                {
                    if (address.Loopback)
                    {
                        continue;
                    }
                    if (AddUrlPrefix(urlGroupId_, address.Ip, nullptr))
                    {
                        ++extra;
                    }
                }
                if (!prefixesOk && extra == 0)
                {
                    if (error != nullptr)
                    {
                        *error = prefixError +
                            L" (port in use, URL reserved, or insufficient rights)";
                    }
                    break;
                }
                prefixesOk = true;
            }
        }
        else
        {
            prefixesOk = AddUrlPrefix(urlGroupId_, config_.BindAddress, &prefixError);
            if (!prefixesOk)
            {
                if (error != nullptr)
                {
                    *error = prefixError +
                        L" (address is not local, port in use, or insufficient rights)";
                }
                break;
            }
            AddUrlPrefix(urlGroupId_, L"127.0.0.1", nullptr);
            AddUrlPrefix(urlGroupId_, L"[::1]", nullptr);
        }
        if (!prefixesOk)
        {
            if (error != nullptr)
            {
                *error = prefixError +
                    L" (port in use or insufficient rights)";
            }
            break;
        }

        if (!config_.OAuth.JwksUrl.empty() && !issuerKeys_.Refresh(config_.OAuth.JwksUrl, stopEvent_))
        {
            if (error) { *error = L"Could not load the OAuth signing keys. Check HTTPS trust and the public JWKS."; }
            break;
        }
        if (!config_.OperationJournalDirectory.empty())
        {
            auto journal = std::make_unique<McpOperationJournal>();
            const auto mode = config_.Tls ? McpJournalMode::ScopedHttps :
                (scoped ? McpJournalMode::ScopedLoopback : McpJournalMode::SharedLoopback);
            if (!journal->Open(config_.OperationJournalDirectory, config_.Password, error, mode)) { break; }
            if (scoped)
            {
                SecureZeroMemory(config_.Password.data(), config_.Password.size() * sizeof(wchar_t));
                config_.Password.clear();
            }
            std::lock_guard<std::mutex> lock(queueMutex_);
            journal_ = std::move(journal);
            operations_.Reset([this](const McpOperationSnapshot& op) { return journal_->Persist(op); });
        }
        // Create the best-effort audit directory after establishing any private root.
        const auto slash = config_.AuditPath.find_last_of(L"\\/");
        if (slash != std::wstring::npos) { CreateDirectoryW(config_.AuditPath.substr(0, slash).c_str(), nullptr); }
        try
        {
            if (!config_.OAuth.JwksUrl.empty())
            {
                keyWorker_ = std::thread(&McpServer::RefreshIssuerKeys, this);
            }
            listener_ = std::thread(&McpServer::ListenerThreadMain, this);
            running_.store(true);
            ok = true;
        }
        catch (...)
        {
            if (error != nullptr)
            {
                *error = L"failed to start MCP listener thread";
            }
        }
    } while (false);

    if (!ok)
    {
        StopLocked();
    }

    return ok;
}

void McpServer::RefreshIssuerKeys()
{
    while (WaitForSingleObject(stopEvent_, mcpoauth::KeySet::RefreshMs) == WAIT_TIMEOUT)
    {
        issuerKeys_.Refresh(config_.OAuth.JwksUrl, stopEvent_);
    }
}

void McpServer::RequestStop()
{
    std::lock_guard<std::mutex> lifecycle(lifecycleMutex_);
    stopRequested_.store(true);
    running_.store(false);
    if (stopEvent_ != nullptr)
    {
        SetEvent(stopEvent_);
    }
}

void McpServer::Stop()
{
    std::lock_guard<std::mutex> lifecycle(lifecycleMutex_);
    StopLocked();
}

void McpServer::StopLocked()
{
    stopRequested_.store(true);
    if (stopEvent_ != nullptr)
    {
        SetEvent(stopEvent_);
    }

    running_.store(false);

    if (requestQueue_ != nullptr)
    {
        // Unblock a pending HttpReceiveHttpRequest.
        HttpShutdownRequestQueue(requestQueue_);
    }

    if (listener_.joinable())
    {
        listener_.join();
    }
    if (keyWorker_.joinable()) { keyWorker_.join(); }
    issuerLookup_ = {};
    issuerKeys_.Clear();

    // Fail any jobs still queued so transport waiters unblock.
    {
        std::lock_guard<std::mutex> queueLock(queueMutex_);
        while (!queue_.empty())
        {
            std::shared_ptr<McpJob> job = queue_.front();
            queue_.pop_front();
            McpEngineResult result;
            result.IsError = true;
            result.Text = L"MCP server stopping";
            operations_.CancelQueued(job->OperationId, GetTickCount64());
            McpOperationSnapshot snapshot;
            if (journal_ && !journal_->Healthy()) { result = McpJournalUnavailable(job->OperationId); }
            else if (operations_.Get(job->OperationId, &snapshot))
            {
                result.OperationJson = McpOperationJson(snapshot);
            }
            try
            {
                job->ResultPromise.set_value(result);
            }
            catch (...)
            {
            }
        }
        tasks_.clear();
        if (journal_)
        {
            operations_.Reset();
            journal_.reset();
        }
    }

    if (urlGroupId_ != nullptr)
    {
        HttpCloseUrlGroup(reinterpret_cast<HTTP_URL_GROUP_ID>(urlGroupId_));
        urlGroupId_ = nullptr;
    }
    if (requestQueue_ != nullptr)
    {
        HttpCloseRequestQueue(requestQueue_);
        requestQueue_ = nullptr;
    }
    if (serverSessionId_ != nullptr)
    {
        HttpCloseServerSession(reinterpret_cast<HTTP_SERVER_SESSION_ID>(serverSessionId_));
        serverSessionId_ = nullptr;
    }
    if (httpInitialized_)
    {
        HttpTerminate(HTTP_INITIALIZE_SERVER | (config_.Tls ? HTTP_INITIALIZE_CONFIG : 0), nullptr);
        httpInitialized_ = false;
    }
    if (stopEvent_ != nullptr)
    {
        CloseHandle(stopEvent_);
        stopEvent_ = nullptr;
    }
    if (jobReadyEvent_ != nullptr)
    {
        CloseHandle(jobReadyEvent_);
        jobReadyEvent_ = nullptr;
    }

    if (!token_.empty())
    {
        SecureZeroMemory(&token_[0], token_.size() * sizeof(wchar_t));
    }
    token_.clear();
    tokenSource_.clear();
    sessionId_.clear();
    if (!config_.Password.empty())
    {
        SecureZeroMemory(&config_.Password[0], config_.Password.size() * sizeof(wchar_t));
    }
    config_.Password.clear();
    registeredHosts_.clear();
    wildcardBound_ = false;
}

static USHORT OAuthFailureStatus(const mcpoauth::Decision& access)
{
    return access.Error == mcpoauth::Denial::Invalid || access.Error == mcpoauth::Denial::Missing ? 401 : 403;
}

static void CheckOAuthScope(mcpoauth::Decision& access, const std::wstring& method, const std::wstring& params)
{
    if (method != L"tools/call" && method != L"resources/read" &&
        method != mcprequest::Listen && !mcprequest::TaskMethod(method)) { return; }
    std::wstring name, args, raw;
    mcpjson::GetString(params, method == L"tools/call" ? L"name" : L"uri", &name);
    const bool reserved = name == L"timeline.query" && mcpjson::FindRawValue(params, L"arguments", &args) &&
        mcpjson::FindRawValue(args, L"operation_id", &raw);
    mcpoauth::RequireScope(access, method, name, reserved);
}

// One worker owns each SSE response. The listener alone owns and reaps
// these slots and joins all of them before closing the HTTP request queue.
// A worker never retains the listener's HTTP_REQUEST buffer or a bearer.
struct McpServer::ResponseStream
{
    McpServer& Server;
    const HTTP_REQUEST_ID RequestId;
    const bool Http1;
    const std::wstring RpcId;
    const mcpoauth::Lifetime Access;
    // A subscription watches tasks. A query owns a single response waiter.
    std::vector<std::shared_ptr<McpQueryTask>> Watched;
    PendingReply Pending;
    std::wstring ProgressToken;
    ToolOutput Output = ToolOutput::Unspecified;
    // Session calls can receive an explicit cancellation on a second POST.
    // The per-request protocol has no session and uses the response lifetime.
    std::wstring SessionId;
    std::wstring RequestKey;
    bool SessionEnded = false; // guarded by queueMutex_
    std::function<void(const McpEngineResult&, bool)> Audit;
    std::atomic<bool> Done{ false };
    std::atomic<bool> Closing{ false };
    std::thread Worker;

    ResponseStream(McpServer& server, const HTTP_REQUEST& request, const std::wstring& id, const mcpoauth::Lifetime& access)
        : Server(server), RequestId(request.RequestId), Http1(request.Version.MajorVersion == 1),
          RpcId(id), Access(access) {}

    ~ResponseStream()
    {
        Closing.store(true);
        if (Worker.joinable()) { Worker.join(); }
    }

    bool AllowedLocked() const
    {
        if (Closing.load() || SessionEnded || Server.stopRequested_.load() ||
            (Server.journal_ && !Server.journal_->Healthy())) { return false; }
        if (Server.config_.OAuth.Enabled() && !Access.Current()) { return false; }
        if (Pending.Job)
        {
            const auto& request = Pending.Job->Request;
            return Server.TargetSessionAllowedLocked(request.Grant, request.TargetSession);
        }
        if (!Server.journal_) { return false; }
        const auto tick = GetTickCount64();
        for (const auto& task : Watched)
        {
            if (tick >= task->Expires || !Server.TargetSessionAllowedLocked(task->Grant, task->Target)) { return false; }
        }
        return true;
    }

    bool CanSendLocked(bool last) const
    {
        if (Server.config_.OAuth.Enabled() && !Access.Fresh()) { return false; }
        // The terminal subscription frame has no task data and can outlive
        // the last task, but must not outlive its authorization.
        if (last && !Pending.Job) { return true; }
        return AllowedLocked();
    }

    bool CheckIssuer() const
    {
        return !Server.config_.OAuth.Enabled() || Access.Check(Server.issuerLookup_) == mcpoauth::Denial::None;
    }

    // The send is submitted under the lease lock. Never hold that lock
    // while waiting for a slow peer. All I/O storage outlives completion.
    bool Send(HANDLE event, const std::string& bytes, bool first = false, bool last = false,
        unsigned expectedStage = 0, bool* skipped = nullptr)
    {
        HTTP_DATA_CHUNK chunk{};
        chunk.DataChunkType = HttpDataChunkFromMemory;
        chunk.FromMemory.pBuffer = const_cast<char*>(bytes.data());
        chunk.FromMemory.BufferLength = static_cast<ULONG>(bytes.size());
        HTTP_RESPONSE response{};
        response.StatusCode = 200;
        response.pReason = "OK";
        response.ReasonLength = 2;
        const auto header = [&](HTTP_HEADER_ID key, const char* value)
        {
            auto& h = response.Headers.KnownHeaders[key];
            h.pRawValue = value;
            h.RawValueLength = static_cast<USHORT>(strlen(value));
        };
        header(HttpHeaderContentType, "text/event-stream");
        header(HttpHeaderCacheControl, "no-store");
        if (Http1) { header(HttpHeaderConnection, "close"); }
        response.pEntityChunks = &chunk;
        response.EntityChunkCount = 1;
        OVERLAPPED op{};
        op.hEvent = event;
        ResetEvent(event);
        ULONG status;
        const auto queue = Server.requestQueue_;
        // Introspection can block. Recheck all local leases under the lock
        // after it returns, including for heartbeats and terminal frames.
        if (!CheckIssuer()) { return false; }
        {
            std::lock_guard<std::mutex> lock(Server.queueMutex_);
            if (!CanSendLocked(last)) { return false; }
            if (expectedStage)
            {
                // A quick return can win the race with serialization. Never
                // announce an earlier phase once dispatch or completion won.
                if (StageLocked() != expectedStage) { *skipped = true; return true; }
            }
            const ULONG flags = last ? (Http1 ? HTTP_SEND_RESPONSE_FLAG_DISCONNECT : 0) : HTTP_SEND_RESPONSE_FLAG_MORE_DATA;
            status = first ?
                HttpSendHttpResponse(queue, RequestId, flags, &response, nullptr, nullptr, nullptr, 0, &op, nullptr) :
                HttpSendResponseEntityBody(queue, RequestId, flags, 1, &chunk, nullptr, nullptr, 0, &op, nullptr);
        }
        if (status != ERROR_IO_PENDING) { return status == NO_ERROR; }
        HANDLE signals[] = {event, Server.stopEvent_};
        const bool finished = WaitForMultipleObjects(2, signals, FALSE, 3000) == WAIT_OBJECT_0;
        if (!finished) { CancelIoEx(queue, &op); }
        DWORD sent = 0;
        return GetOverlappedResult(queue, &op, &sent, TRUE) && finished;
    }

    unsigned StageLocked() const
    {
        McpOperationSnapshot snapshot;
        if (!Server.operations_.Get(Pending.Job->OperationId, &snapshot) || snapshot.Finished ||
            Pending.Future.wait_for(std::chrono::milliseconds(0)) == std::future_status::ready) { return 0; }
        return snapshot.Dispatched ? 2 : 1;
    }

    static std::string Frame(const std::wstring& json)
    {
        return "data: " + mcpjson::WideToUtf8(json) + "\n\n";
    }

    bool DeliverQuery(HANDLE event)
    {
        unsigned announced = 0;
        uint64_t heartbeat = 0;
        bool connected = event != nullptr;
        const auto poll = [&]()
        {
            unsigned stage;
            {
                std::lock_guard<std::mutex> lock(Server.queueMutex_);
                if (!connected || !AllowedLocked()) { return connected = false; }
                stage = StageLocked();
            }
            if (stage > announced)
            {
                const auto message = stage == 1 ? L"Query admitted" : L"Dispatch authorized";
                const auto frame = Frame(LR"({"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":)" +
                    ProgressToken + LR"(,"progress":)" + std::to_wstring(stage) +
                    LR"(,"message":)" + mcpjson::Quote(message) + L"}}");
                bool skipped = false;
                if (!Send(event, frame, announced == 0, false, stage, &skipped)) { return connected = false; }
                if (!skipped) { announced = stage; heartbeat = GetTickCount64() + 500; }
            }
            else if (stage && announced && GetTickCount64() >= heartbeat)
            {
                if (!Send(event, ":\n\n")) { return connected = false; }
                heartbeat = GetTickCount64() + 500;
            }
            return true;
        };
        const bool perRequest = SessionId.empty();
        const auto result = Server.AwaitReply(Pending, [&]()
        {
            if (poll()) { return true; }
            // A 2025 session can still send notifications/cancelled after
            // losing the response. Keep its waiter until completion or timeout.
            return !perRequest && !Closing.load();
        });
        // A fast request may complete before the first notification. In that
        // case the single response is both the first and last SSE frame.
        const auto reply = RpcResult(RpcId, BuildToolResult(result, Pending.Job->Request.Grant.ReadsOperations(), perRequest, Output));
        const bool sent = connected && Send(event, Frame(reply), announced == 0, true);
        Audit(result, sent);
        return sent;
    }

    bool Deliver(HANDLE event)
    {
        const auto meta = LR"("_meta":{"io.modelcontextprotocol/subscriptionId":)" + RpcId + L"}";
        std::wstring ids;
        for (const auto& task : Watched)
        {
            if (!ids.empty()) { ids += L","; }
            ids += mcpjson::Quote(task->Id);
        }
        const auto ack = LR"({"jsonrpc":"2.0","method":"notifications/subscriptions/acknowledged","params":{)" +
            meta + LR"(,"notifications":{"taskIds":[)" + ids + L"]}}}";
        if (!Send(event, Frame(ack), true)) { return false; }

        // Each task has one initial snapshot and at most one transition
        // (working to completed/cancelled). No unbounded notification queue.
        std::vector<bool> settled(Watched.size());
        bool initial = true;
        while (!Closing.load() && !Server.stopRequested_.load())
        {
            bool working = false;
            for (size_t i = 0; i < Watched.size(); ++i)
            {
                if (settled[i]) { continue; }
                std::wstring state;
                {
                    std::lock_guard<std::mutex> lock(Server.queueMutex_);
                    if (!AllowedLocked()) { return false; }
                    const auto& task = Watched[i];
                    settled[i] = task->Cancelled || task->Result.has_value();
                    if (!settled[i]) { working = true; }
                    if (initial || settled[i]) { state = task->Describe(false); }
                }
                if (state.empty()) { continue; }
                state.pop_back();
                const auto message = LR"({"jsonrpc":"2.0","method":"notifications/tasks","params":)" +
                    state + L"," + meta + L"}}";
                if (!Send(event, Frame(message))) { return false; }
            }
            if (!working) { break; }
            initial = false;
            // Heartbeats detect a disconnected peer even if the engine is idle.
            if (WaitForSingleObject(Server.stopEvent_, 1000) != WAIT_TIMEOUT) { break; }
            if (!Send(event, ":\n\n")) { return false; }
        }
        const auto end = RpcResult(RpcId, LR"({"resultType":"complete",)" + meta + L"}");
        return Send(event, Frame(end), false, true);
    }

    void Run() noexcept
    {
        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        bool sent = false;
        try
        {
            if (Pending.Job) { sent = DeliverQuery(event); }
            else if (event) { sent = Deliver(event); }
        }
        catch (...)
        {
            // Never strand an admitted operation on a worker-side failure.
            try
            {
                if (Pending.Future.valid()) { Audit(Server.AbandonReply(Pending), false); }
            }
            catch (...) {}
        }
        if (event) { CloseHandle(event); }
        if (!sent) { HttpCancelHttpRequest(Server.requestQueue_, RequestId, nullptr); }
        Done.store(true);
    }
};

struct McpServer::HttpIo
{
    using Slot = std::unique_ptr<ResponseStream>;
    std::array<Slot, 8> Streams;
    std::array<Slot, 8> Queries;

    // Only the listener claims slots. Check before changing a reservation,
    // admission budget or journal, independently of long-lived subscriptions.
    Slot* QuerySlot(const McpObserveGrant& grant, const std::wstring& token,
        const std::wstring& session, const std::wstring& key, bool& duplicate)
    {
        size_t owned = 0;
        Slot* free = nullptr;
        for (auto& slot : Queries)
        {
            if (slot && slot->Done.load()) { slot.reset(); }
            if (!slot) { free = &slot; continue; }
            if (slot->Pending.Job->Request.Grant.Fingerprint != grant.Fingerprint) { continue; }
            if (slot->SessionId == session &&
                (slot->ProgressToken == token || (!session.empty() && slot->RequestKey == key)))
            {
                duplicate = true;
                return nullptr;
            }
            ++owned;
        }
        return owned >= 2 ? nullptr : free;
    }

    void RetireSession(McpServer& server, const std::wstring& session)
    {
        if (session.empty()) { return; }
        Catalogs.Retire(session);
        std::lock_guard<std::mutex> lock(server.queueMutex_);
        for (auto& slot : Queries)
        {
            if (slot && slot->SessionId == session) { slot->SessionEnded = true; }
        }
    }

    void CancelSessionQuery(McpServer& server, const McpObserveGrant& grant,
        const std::wstring& session, const std::wstring& key)
    {
        if (session.empty() || key.empty()) { return; }
        std::lock_guard<std::mutex> lock(server.queueMutex_);
        for (auto& slot : Queries)
        {
            if (!slot || slot->SessionId != session || slot->RequestKey != key ||
                slot->Done.load() || slot->Closing.load() || !slot->AllowedLocked()) { continue; }
            const auto& job = slot->Pending.Job;
            if (!(job->Request.Grant == grant)) { continue; }
            // A timed-out waiter can still be writing the terminal frame.
            // Its ID no longer identifies a cancellable RPC.
            if (std::chrono::steady_clock::now() >= slot->Pending.Deadline) { return; }
            McpOperationSnapshot snapshot;
            if (!server.operations_.Get(job->OperationId, &snapshot) || snapshot.Finished) { return; }
            // TryPopJob and CompleteJob take the same lock. Only the worker
            // touches the future. Never publish a cancellation for a running
            // scan until the engine has actually observed the signal.
            slot->Closing.store(true);
            if (snapshot.Dispatched)
            {
                job->Cancellation->store(true);
                return;
            }
            const auto at = std::find(server.queue_.begin(), server.queue_.end(), job);
            if (at == server.queue_.end()) { return; }
            server.queue_.erase(at);
            McpEngineResult result;
            result.IsError = true;
            if (server.operations_.CancelQueued(job->OperationId, GetTickCount64()) &&
                server.operations_.Get(job->OperationId, &snapshot))
            {
                result.OperationJson = McpOperationJson(snapshot);
            }
            else { result = McpJournalUnavailable(job->OperationId); }
            job->ResultPromise.set_value(std::move(result));
            return;
        }
    }

    int Subscribe(McpServer& server, const std::wstring& rpcId, const std::vector<std::wstring>& ids,
        const McpObserveGrant& grant, const mcpoauth::Lifetime& access)
    {
        if (!CanReserveQuery(server.config_, grant) || !GrantAllowed(server.config_, grant)) { return -32602; }
        auto stream = std::make_unique<ResponseStream>(server, *Request, rpcId, access);
        {
            std::lock_guard<std::mutex> lock(server.queueMutex_);
            server.ExpireTasksLocked(GetTickCount64());
            // Reject a mixed filter as a unit. Never disclose other owners' IDs.
            for (const auto& id : ids)
            {
                const auto it = std::find_if(server.tasks_.begin(), server.tasks_.end(), [&](const auto& task)
                {
                    return task->Id == id && task->Grant == grant;
                });
                if (it == server.tasks_.end()) { return -32602; }
                stream->Watched.push_back(*it);
            }
            if (!server.journal_ || !server.journal_->Healthy()) { return -32603; }
            if (!stream->AllowedLocked()) { return -32602; }
        }
        size_t owned = 0;
        for (auto& slot : Streams)
        {
            if (slot && slot->Done.load()) { slot.reset(); }
            if (slot && slot->Watched.front()->Grant.Fingerprint == grant.Fingerprint) { ++owned; }
        }
        const auto freeSlot = std::find(Streams.begin(), Streams.end(), nullptr);
        if (owned >= 2 || freeSlot == Streams.end()) { return -32000; }
        try { stream->Worker = std::thread(&ResponseStream::Run, stream.get()); }
        catch (...) { return -32603; }
        *freeSlot = std::move(stream);
        return 0;
    }

    const HTTP_REQUEST* Request = nullptr;
    std::vector<std::wstring> PrincipalSessions;
    CatalogCursors Catalogs;
    std::function<ULONG(HTTP_REQUEST_ID, std::string*)> Read;
    std::function<void(HTTP_REQUEST_ID, HTTP_RESPONSE&)> Send;
    mcpoauth::Lifetime* CaptureAccess = nullptr; // local authorization fixture only
};

// Run synthetic HTTP requests through the product handler. Only the queue
// I/O is substituted. The fixture never opens a socket, journal or engine.
int RunMcpOAuthFixture(const McpServerConfig& config)
{
    if (!config.OAuth.Enabled() || !ValidateMcpObservationConfig(config, nullptr)) { return 2; }
    McpServer server;
    server.config_ = config;
    server.ResetObserveUsageLocked();
    McpServer::HttpIo io;
    io.PrincipalSessions.resize(config.Principals.size());
    HTTP_REQUEST request{};
    io.Request = &request;
    HTTP_SSL_INFO tls{};
    request.pSslInfo = &tls;
    SOCKADDR_IN local{};
    if (!McpTlsAddress(config, &local)) { return 2; }
    request.Address.pLocalAddress = reinterpret_cast<SOCKADDR*>(&local);
    const auto authority = mcpjson::WideToUtf8(config.BindAddress) + ":" + std::to_string(config.Port);
    const auto known = [&](HTTP_HEADER_ID id, const std::string& value)
    {
        auto& field = request.Headers.KnownHeaders[id];
        field.pRawValue = value.data();
        field.RawValueLength = static_cast<USHORT>(value.size());
    };
    known(HttpHeaderHost, authority);
    std::string body;
    bool retireOnRead = false;
    bool pauseOnRead = false;
    bool catalogPage = false;
    const bool inspect = !config.OAuth.IntrospectionUrl.empty();
    if (inspect)
    {
        // Only the local fixture supplies issuer replies over stdin. Do not
        // echo the token or contact the configured endpoint in this fixture.
        server.issuerLookup_ = [](std::string_view, std::string& reply)
        {
            std::wcout << LR"({"introspect":true})" << std::endl;
            std::wstring document;
            if (!std::getline(std::wcin, document) || document.empty() || document.size() > 32768) { return false; }
            reply = mcpjson::WideToUtf8(document);
            return true;
        };
    }
    io.Read = [&](HTTP_REQUEST_ID, std::string* bytes) -> ULONG
    {
        if (pauseOnRead)
        {
            std::wcout << LR"({"reading":true})" << std::endl;
            std::wstring resume;
            if (!std::getline(std::wcin, resume) || resume != L"continue") { return static_cast<ULONG>(ERROR_CANCELLED); }
        }
        if (retireOnRead) { server.issuerKeys_.Clear(); }
        *bytes = body;
        return NO_ERROR;
    };
    bool valid = true;
    io.Send = [&](HTTP_REQUEST_ID, HTTP_RESPONSE& response)
    {
        const auto header = [&](HTTP_HEADER_ID id)
        {
            const auto& value = response.Headers.KnownHeaders[id];
            return value.pRawValue ? std::string(value.pRawValue, value.RawValueLength) : std::string();
        };
        if (header(HttpHeaderCacheControl) != "no-store") { valid = false; return; }
        const auto challenge = header(HttpHeaderWwwAuthenticate);
        if (inspect && response.StatusCode == 503)
        {
            if (!challenge.empty() || response.EntityChunkCount || response.Headers.UnknownHeaderCount) { valid = false; return; }
            std::wcout << LR"({"status":503})" << std::endl;
            return;
        }
        const bool invalidPage = catalogPage && response.StatusCode == 400;
        if (response.StatusCode != 200 && !invalidPage)
        {
            if (challenge.empty() || response.EntityChunkCount) { valid = false; return; }
            std::wcout << L"{\"status\":" << response.StatusCode << L",\"challenge\":"
                       << mcpjson::Quote(mcpjson::Utf8ToWide(challenge)) << L"}" << std::endl;
            return;
        }
        if (!challenge.empty() || response.EntityChunkCount != 1 || header(HttpHeaderContentType) != "application/json")
        {
            valid = false;
            return;
        }
        const auto& chunk = response.pEntityChunks[0].FromMemory;
        const auto reply = mcpjson::Utf8ToWide(std::string(static_cast<const char*>(chunk.pBuffer), chunk.BufferLength));
        if (invalidPage)
        {
            std::wstring error, code;
            if (!mcpjson::FindRawValue(reply, L"error", &error) || !mcpjson::FindRawValue(error, L"code", &code) ||
                code != L"-32602") { valid = false; return; }
        }
        std::wcout << reply << std::endl;
    };
    request.Verb = HttpVerbGET;
    request.CookedUrl.pAbsPath = mcpoauth::MetadataPath;
    request.CookedUrl.AbsPathLength = sizeof(mcpoauth::MetadataPath) - sizeof(wchar_t);
    server.ProcessHttpRequest(io);
    request.Verb = HttpVerbPOST;
    request.CookedUrl.pAbsPath = L"/mcp/";
    request.CookedUrl.AbsPathLength = 5 * sizeof(wchar_t);
    const std::string contentType = "application/json";
    known(HttpHeaderContentType, contentType);
    std::wstring line;
    std::unique_ptr<McpServer::ResponseStream> watched, terminal;
    while (valid && std::getline(std::wcin, line))
    {
        std::wstring header, method, params;
        if (inspect && line == L"{\"recheck\":true}")
        {
            if (!watched || !terminal) { return 2; }
            const bool active = watched->CheckIssuer() && watched->CanSendLocked(false);
            const bool final = terminal->CheckIssuer() && terminal->CanSendLocked(true);
            std::wcout << L"{\"active\":" << (active ? L"true" : L"false") <<
                L",\"final\":" << (final ? L"true" : L"false") << L"}" << std::endl;
            continue;
        }
        // Local self-test controls only. The HTTP handler cannot install
        // keys, choose an endpoint or request a refresh.
        if (!config.OAuth.JwksUrl.empty())
        {
            std::wstring document;
            if (line.size() > 2 * mcpoauth::KeySet::MaxBytes) { return 2; }
            if (line == L"{\"watch\":true}")
            {
                if (server.keyWorker_.joinable()) { return 2; }
                if (!server.stopEvent_) { server.stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr); }
                if (!server.stopEvent_) { return 2; }
                server.keyWorker_ = std::thread(&McpServer::RefreshIssuerKeys, &server);
                std::wcout << L"{\"watching\":true}" << std::endl;
                continue;
            }
            if (line == L"{\"reload\":true}" || mcpjson::GetString(line, L"jwks", &document))
            {
                if (server.keyWorker_.joinable()) { return 2; }
                if (!server.stopEvent_) { server.stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr); }
                if (!server.stopEvent_) { return 2; }
                const bool installed = line == L"{\"reload\":true}" ?
                    server.issuerKeys_.Refresh(config.OAuth.JwksUrl, server.stopEvent_) :
                    server.issuerKeys_.Install(mcpjson::WideToUtf8(document));
                std::wcout << L"{\"installed\":" << (installed ? L"true" : L"false") <<
                    L",\"active\":" << (watched && watched->CanSendLocked(false) ? L"true" : L"false") <<
                    L",\"final\":" << (terminal && terminal->CanSendLocked(true) ? L"true" : L"false") << L"}" << std::endl;
                continue;
            }
            retireOnRead = mcpjson::FindRawValue(line, L"retireOnRead", &document) && document == L"true";
        }
        if (line.size() > 32768 || !mcpjson::GetString(line, L"authorization", &header) ||
            !mcpjson::GetString(line, L"method", &method) || !mcpjson::FindRawValue(line, L"params", &params) ||
            !mcpjson::IsObject(params)) { return 2; }
        const auto auth = mcpjson::WideToUtf8(header);
        if (auth.size() > 32768) { return 2; }
        std::wstring option;
        // A local fixture control to exercise continuation across signed
        // credentials of the same principal with different effective scopes.
        catalogPage = method == L"tools/list" &&
            mcpjson::FindRawValue(line, L"catalogPage", &option) && option == L"true";
        pauseOnRead = inspect && mcpjson::FindRawValue(line, L"pauseOnRead", &option) && option == L"true";
        mcpoauth::Lifetime captured;
        io.CaptureAccess = nullptr;
        known(HttpHeaderAuthorization, auth);
        auto access = mcpoauth::Authenticate(config, auth, server.issuerKeys_);
        CheckOAuthScope(access, method, params);
        if (access.Error == mcpoauth::Denial::None)
        {
            const auto& grant = access.Effective;
            if (!access.Principal || !GrantAllowed(config, grant)) { return 2; }
            auto changed = grant;
            changed.Source += L"-other";
            if (GrantAllowed(config, changed)) { return 2; }
            const auto bucket = server.UsageForGrantLocked(grant);
            if (bucket != server.UsageForGrantLocked(*access.Principal) || (grant.ReadsEvidence() && !bucket)) { return 2; }
            std::wstring retain;
            if ((inspect || !config.OAuth.JwksUrl.empty()) &&
                mcpjson::FindRawValue(line, L"retain", &retain) && retain == L"true")
            {
                io.CaptureAccess = &captured;
            }
            // Authorized controls read their actual projected catalog. All
            // denied calls retain the original requested operation and scope.
            if (!catalogPage)
            {
                method = L"resources/read";
                params = LR"({"uri":"kn://capabilities"})";
            }
        }
        std::wstring name;
        mcpjson::GetString(params, mcprequest::TaskMethod(method) ? L"taskId" :
            method == L"resources/read" ? L"uri" : L"name", &name);
        const auto verb = mcpjson::WideToUtf8(method);
        const auto item = mcpjson::WideToUtf8(name);
        if (verb.size() > 128 || item.size() > 512) { return 2; }
        HTTP_UNKNOWN_HEADER fields[3]{};
        request.Headers.pUnknownHeaders = fields;
        request.Headers.UnknownHeaderCount = 0;
        auto field = [&](const char* key, const char* value)
        {
            auto& h = fields[request.Headers.UnknownHeaderCount++];
            h.pName = key;
            h.NameLength = static_cast<USHORT>(strlen(key));
            h.pRawValue = value;
            h.RawValueLength = static_cast<USHORT>(strlen(value));
        };
        field("Mcp-Method", verb.c_str());
        field("MCP-Protocol-Version", "2026-07-28");
        if (!item.empty()) { field("Mcp-Name", item.c_str()); }
        const auto members = params.substr(1, params.size() - 2);
        body = mcpjson::WideToUtf8(LR"({"jsonrpc":"2.0","id":1,"method":)" + mcpjson::Quote(method) +
            L",\"params\":{" + members + (members.empty() ? L"" : L",") +
            LR"("_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":)" +
            (mcprequest::TaskMethod(method) || method == mcprequest::Listen ?
                LR"({"extensions":{"io.modelcontextprotocol/tasks":{}}})" : L"{}") +
            (catalogPage ? LR"(,"knlivedbg/paginate":true)" : L"") + L"}}}");
        server.ProcessHttpRequest(io);
        io.CaptureAccess = nullptr;
        if (captured.ExpiresUtc)
        {
            watched = std::make_unique<McpServer::ResponseStream>(server, request, L"1", captured);
            terminal = std::make_unique<McpServer::ResponseStream>(server, request, L"2", captured);
            McpEngineRequest pending{};
            pending.Grant = access.Effective;
            watched->Pending.Job = std::make_shared<McpJob>(pending, L"");
            if (!watched->CanSendLocked(false) || !terminal->CanSendLocked(true)) { return 2; }
        }
    }
    return valid && std::wcin.eof() ? 0 : 2;
}

void McpServer::ProcessHttpRequest(HttpIo& io, bool oversized)
{
    auto& principalSessions = io.PrincipalSessions;
    auto& readBody = io.Read;
    mcpoauth::Decision access;
    // Sends an HTTP response with a JSON (or empty) body. ANSI strings are kept
    // local so they outlive the synchronous HttpSendHttpResponse call.
    struct TargetReply
    {
        const McpObserveGrant& Grant;
        const std::wstring& Handle;
        const std::wstring& Id;
        bool PerRequest;
        uint64_t TaskExpires = 0;
    };
    auto sendResponse = [&](HTTP_REQUEST_ID requestId, USHORT statusCode, const char* reason, const std::wstring& bodyWide,
                            const std::wstring* initializedSession = nullptr, const TargetReply* target = nullptr,
                            const std::string& challenge = {})
    {
        std::string body = mcpjson::WideToUtf8(bodyWide);
        std::string sessionAnsi = initializedSession ? mcpjson::WideToUtf8(*initializedSession) : std::string();

        HTTP_RESPONSE response = {};
        response.StatusCode = statusCode;
        response.pReason = reason;
        response.ReasonLength = static_cast<USHORT>(strlen(reason));

        const char* contentType = "application/json";
        response.Headers.KnownHeaders[HttpHeaderContentType].pRawValue = contentType;
        response.Headers.KnownHeaders[HttpHeaderContentType].RawValueLength = static_cast<USHORT>(strlen(contentType));

        if (config_.OAuth.Enabled())
        {
            auto& cache = response.Headers.KnownHeaders[HttpHeaderCacheControl];
            cache.pRawValue = "no-store";
            cache.RawValueLength = 8;
            if (!challenge.empty())
            {
                auto& authenticate = response.Headers.KnownHeaders[HttpHeaderWwwAuthenticate];
                authenticate.pRawValue = challenge.c_str();
                authenticate.RawValueLength = static_cast<USHORT>(challenge.size());
            }
        }
        HTTP_UNKNOWN_HEADER unknownHeaders[1] = {};
        if (!sessionAnsi.empty())
        {
            unknownHeaders[0].pName = "Mcp-Session-Id";
            unknownHeaders[0].NameLength = static_cast<USHORT>(strlen("Mcp-Session-Id"));
            unknownHeaders[0].pRawValue = sessionAnsi.c_str();
            unknownHeaders[0].RawValueLength = static_cast<USHORT>(sessionAnsi.size());
            response.Headers.pUnknownHeaders = unknownHeaders;
            response.Headers.UnknownHeaderCount = 1;
        }

        const auto credential = access.Access.ExpiresUtc ? access.Access.Check(issuerLookup_) : mcpoauth::Denial::None;
        bool allowed = true;
        if (target)
        {
            // Serialization can outlast a lease. Decide on the bytes immediately
            // before handing them to HTTP.sys, outside any audit or disk path.
            std::lock_guard<std::mutex> lock(queueMutex_);
            allowed = TargetSessionAllowedLocked(target->Grant, target->Handle);
            if (target->TaskExpires && (!allowed || stopRequested_.load() || GetTickCount64() >= target->TaskExpires))
            {
                allowed = false;
                response.StatusCode = 400;
                response.pReason = "Bad Request";
                response.ReasonLength = 11;
                body = mcpjson::WideToUtf8(RpcError(target->Id, -32602, L"task unavailable"));
            }
            else if (!allowed)
            {
                body = mcpjson::WideToUtf8(RpcResult(target->Id,
                    BuildToolResult(McpTargetSessionDenied(target->PerRequest), false, target->PerRequest)));
            }
        }
        // Body reads and query execution can outlast the token or the
        // signing key. Do not release a completed result or a session ID.
        std::string expired;
        if (access.Access.ExpiresUtc && (credential != mcpoauth::Denial::None || !access.Access.Fresh()))
        {
            const bool unavailable = credential == mcpoauth::Denial::Unavailable ||
                (credential == mcpoauth::Denial::None && access.Access.Current());
            auto& authenticate = response.Headers.KnownHeaders[HttpHeaderWwwAuthenticate];
            authenticate = {};
            if (!unavailable)
            {
                expired = mcpoauth::Challenge(config_, mcpoauth::Decision{});
                authenticate.pRawValue = expired.c_str();
                authenticate.RawValueLength = static_cast<USHORT>(expired.size());
            }
            response.Headers.UnknownHeaderCount = 0;
            response.Headers.pUnknownHeaders = nullptr;
            response.StatusCode = unavailable ? 503 : 401;
            response.pReason = unavailable ? "Service Unavailable" : "Unauthorized";
            response.ReasonLength = static_cast<USHORT>(strlen(response.pReason));
            body.clear();
            allowed = false;
        }
        HTTP_DATA_CHUNK chunk = {};
        if (!body.empty())
        {
            chunk.DataChunkType = HttpDataChunkFromMemory;
            chunk.FromMemory.pBuffer = const_cast<char*>(body.data());
            chunk.FromMemory.BufferLength = static_cast<ULONG>(body.size());
            response.EntityChunkCount = 1;
            response.pEntityChunks = &chunk;
        }

        io.Send(requestId, response);
        return allowed;
    };

    // Append one forensic JSONL record per data-bearing MCP request. Always on
    // while the server runs (independent of the operator's `ai audit` setting).
    auto writeAudit = [this, port = oversized ? 0U : AuditPeerPort(io.Request)](const McpObserveGrant& grant,
                          const std::wstring& method, const std::wstring& name,
                          const std::wstring& args, const std::wstring& decision, bool isError, size_t resultBytes,
                          const std::wstring& operation = L"", const std::wstring& budgetDenial = L"",
                          const std::wstring* admittedSession = nullptr)
    {
        std::wstring record = L"{\"ts\":" + mcpjson::Quote(AuditTimestamp());
        if (!config_.ObserveOnly) { record += L",\"session\":" + mcpjson::Quote(admittedSession ? *admittedSession : sessionId_); }
        record += L",\"scope\":" + mcpjson::Quote(ScopeNameFor(config_, grant));
        if (config_.Tls) { record += L",\"transport\":\"https\""; }
        if (!grant.Fingerprint.empty()) { record += L",\"observe_access\":" + mcpjson::Quote(grant.AccessName()); }
        record += L",\"peerPort\":" + std::to_wstring(port);
        record += L",\"method\":" + mcpjson::Quote(method);
        const auto* tool = FindTool(name);
        if (!name.empty() && (!config_.ObserveOnly ||
            (method == L"tools/call" && tool != nullptr && ToolVisible(*tool, config_, grant)) ||
            (method == L"resources/read" && ResourceVisible(name, config_, grant))))
        {
            record += L",\"tool\":" + mcpjson::Quote(name);
        }
        if (!args.empty() && !config_.ObserveOnly)
        {
            std::wstring trimmedArgs = args.size() > 512 ? (args.substr(0, 512) + L"...(truncated)") : args;
            record += L",\"args\":" + mcpjson::Quote(trimmedArgs);
        }
        record += L",\"decision\":" + mcpjson::Quote(decision);
        record += L",\"isError\":";
        record += isError ? L"true" : L"false";
        record += L",\"resultBytes\":" + std::to_wstring(resultBytes);
        if (!operation.empty())
        {
            if (config_.OperationJournalDirectory.empty()) { record += L",\"operation\":" + operation; }
            else
            {
                std::wstring id, state;
                if (mcpjson::GetString(operation, L"operation_id", &id) && IsMcpOperationId(id) &&
                    mcpjson::GetString(operation, L"state", &state))
                {
                    record += L",\"operation\":{\"operation_id\":" + mcpjson::Quote(id) + L",\"state\":" + mcpjson::Quote(state) + L"}";
                }
            }
        }
        if (!budgetDenial.empty()) { record += L",\"budget_denial\":" + budgetDenial; }
        record += L",\"writeArmed\":";
        record += config_.AllowWrite ? L"true" : L"false";
        record += L"}";
        AppendAuditLine(record);
    };

    auto processRequest = [&](const HTTP_REQUEST* request)
    {
        HTTP_REQUEST_ID requestId = request->RequestId;

        // Transport-layer gating before any JSON-RPC work.
        if (config_.Tls && !McpTlsRequestAllowed(config_, *request))
        {
            sendResponse(requestId, 403, "Forbidden", L"");
            return;
        }
        if (config_.ObserveOnly && !config_.Tls && (!IsMcpLoopbackAddress(request->Address.pRemoteAddress) ||
            !IsMcpLoopbackAddress(request->Address.pLocalAddress)))
        {
            sendResponse(requestId, 403, "Forbidden", L"");
            return;
        }
        std::wstring path;
        if (request->CookedUrl.pAbsPath != nullptr && request->CookedUrl.AbsPathLength > 0)
        {
            path.assign(request->CookedUrl.pAbsPath, request->CookedUrl.AbsPathLength / sizeof(wchar_t));
        }
        const bool oauth = config_.OAuth.Enabled();
        if (oauth && path == mcpoauth::MetadataPath)
        {
            if (request->Verb == HttpVerbGET) { sendResponse(requestId, 200, "OK", mcpoauth::Metadata(config_)); }
            else { sendResponse(requestId, 405, "Method Not Allowed", L""); }
            return;
        }
        if (request->Verb != HttpVerbPOST)
        {
            sendResponse(requestId, 405, "Method Not Allowed", L"");
            return;
        }
        if (path.rfind(L"/mcp", 0) != 0)
        {
            sendResponse(requestId, 404, "Not Found", L"");
            return;
        }

        // Loopback-only mode enforces a strict loopback Host (DNS-rebinding
        // defense). Wildcard/all-interface and specific-IP binds accept any
        // Host; the session password plus Origin rejection remain the barrier
        // (non-browser MCP clients send no Origin).
        std::string host = KnownHeader(request, HttpHeaderHost);
        if (!config_.Tls && !IsNetworkExposed() && !IsLoopbackHost(host))
        {
            sendResponse(requestId, 403, "Forbidden", L"");
            return;
        }

        std::string origin;
        if (!config_.Tls && UnknownHeader(request, "origin", &origin) && !origin.empty() && !IsAllowedOrigin(origin))
        {
            sendResponse(requestId, 403, "Forbidden", L"");
            return;
        }

        std::string authorization = KnownHeader(request, HttpHeaderAuthorization);
        const McpObserveGrant* principal = nullptr;
        auto denyOAuth = [&]()
        {
            const auto status = OAuthFailureStatus(access);
            sendResponse(requestId, status, status == 401 ? "Unauthorized" : "Forbidden", L"",
                nullptr, nullptr, mcpoauth::Challenge(config_, access));
        };
        if (oauth)
        {
            access = mcpoauth::Authenticate(config_, authorization, issuerKeys_);
            principal = access.Principal;
        }
        else if (!config_.Principals.empty()) { principal = AuthenticateObserveGrant(authorization, config_.Principals); }
        const bool authenticated = principal || (!oauth && config_.Principals.empty() && McpAuthorizationMatchesPassword(authorization, token_));
        if (!authorization.empty()) { SecureZeroMemory(authorization.data(), authorization.size()); }
        if (!authenticated)
        {
            if (oauth) { denyOAuth(); }
            else { sendResponse(requestId, 401, "Unauthorized", L""); }
            return;
        }
        if (access.Access.ExpiresUtc && access.Access.Check(issuerLookup_) != mcpoauth::Denial::None)
        {
            denyOAuth();
            return;
        }
        const McpObserveGrant grant = oauth ? access.Effective : principal ? *principal : McpObserveGrant{};
        auto& session = principal ? principalSessions[principal - config_.Principals.data()] : sessionId_;

        const auto headers = ReadProtocolHeaders(*request);
        const bool routed = headers.Invalid || headers.Method || headers.Name ||
            (headers.Version && *headers.Version != mcpjson::WideToUtf8(kProtocolVersion));
        // Shared-password and session-bearing requests keep the session
        // contract. Never reinterpret a mixed request as a fresh principal.
        const bool eligible = principal && config_.ObserveOnly && !headers.Session;
        if (routed && !eligible)
        {
            sendResponse(requestId, 400, "Bad Request", RpcError(L"", -32600, L"unsupported MCP protocol headers"));
            return;
        }

        std::string bodyUtf8;
        const ULONG bodyStatus = readBody(requestId, &bodyUtf8);
        if (bodyStatus != NO_ERROR)
        {
            const bool tooLarge = bodyStatus == ERROR_FILE_TOO_LARGE;
            sendResponse(requestId, tooLarge ? 413 : 400, tooLarge ? "Content Too Large" : "Bad Request",
                RpcError(L"", -32700, tooLarge ? L"request body exceeds 1 MiB" : L"request body could not be read"));
            return;
        }
        if (access.Access.ExpiresUtc && access.Access.Check(issuerLookup_) != mcpoauth::Denial::None)
        {
            access.Error = mcpoauth::Denial::Invalid;
            denyOAuth();
            return;
        }
        if (io.CaptureAccess) { *io.CaptureAccess = access.Access; }
        std::wstring body = mcpjson::Utf8ToWide(bodyUtf8);
        if (!mcpjson::IsObject(body))
        {
            sendResponse(requestId, routed ? 400 : 200, routed ? "Bad Request" : "OK",
                RpcError(L"", -32700, L"invalid JSON object"));
            return;
        }

        std::wstring method;
        std::wstring version;
        std::wstring idRaw;
        std::wstring params;
        mcpjson::GetString(body, L"method", &method);
        mcpjson::GetString(body, L"jsonrpc", &version);
        mcpjson::FindRawValue(body, L"id", &idRaw);
        if (!mcpjson::FindRawValue(body, L"params", &params))
        {
            params = L"{}";
        }

        // With a valid identity but no overlapping permission, use the
        // requested operation only to construct a complete scope challenge.
        // Do not initialize a session, reserve an ID or issue a target handle.
        if (oauth && access.Error != mcpoauth::Denial::None)
        {
            CheckOAuthScope(access, method, params);
            denyOAuth();
            return;
        }

        const bool modernBody = mcprequest::HasMetadata(params) || method == L"server/discover";
        const bool perRequest = eligible && (routed || modernBody);
        bool tasks = false;
        std::wstring progressToken;
        const auto invalid = [&](int code, const wchar_t* reason, bool validId = true)
        {
            sendResponse(requestId, perRequest ? 400 : 200, perRequest ? "Bad Request" : "OK",
                RpcError(validId ? idRaw : L"", code, reason));
        };
        if (version != L"2.0" ||
            (!idRaw.empty() && idRaw != L"null" && idRaw.front() != L'\"' &&
                idRaw.front() != L'-' && (idRaw.front() < L'0' || idRaw.front() > L'9')))
        {
            invalid(-32600, L"invalid JSON-RPC version or id", false);
            return;
        }
        if (!mcpjson::IsObject(params))
        {
            invalid(-32602, L"params must be an object");
            return;
        }

        if (method.empty())
        {
            invalid(-32600, L"invalid request: requires method and jsonrpc 2.0");
            return;
        }

        const auto sendResult = [&](std::wstring object)
        {
            if (perRequest) { object = ProtocolResult(std::move(object), L"complete"); }
            sendResponse(requestId, 200, "OK", RpcResult(idRaw, object));
        };
        if (perRequest)
        {
            if (UnknownHeader(request, "origin", &origin))
            {
                sendResponse(requestId, 403, "Forbidden", L"");
                return;
            }
            if ((path != L"/mcp" && path != L"/mcp/") || request->CookedUrl.QueryStringLength)
            {
                sendResponse(requestId, 404, "Not Found", L"");
                return;
            }
            const auto mediaType = KnownHeader(request, HttpHeaderContentType);
            const auto type = mediaType.substr(0, mediaType.find(';'));
            const auto length = type.find_last_not_of(" \t") + 1;
            if (!EqualsAsciiNoCase(type.data(), length, "application/json") || mediaType.find(',') != std::string::npos)
            {
                sendResponse(requestId, 415, "Unsupported Media Type", L"");
                return;
            }
            if (const auto failure = mcprequest::Validate(headers, body, idRaw, method, params, tasks))
            {
                const bool unknown = failure->Code == -32601;
                sendResponse(requestId, unknown ? 404 : 400, unknown ? "Not Found" : "Bad Request",
                    idRaw.empty() ? L"" : RpcError(failure->Code == -32600 ? L"" : idRaw,
                        failure->Code, failure->Message, failure->Data));
                return;
            }
            if (!mcprequest::ProgressToken(params, progressToken))
            {
                invalid(-32602, L"progressToken requires a bounded string or integer");
                return;
            }
            if (method == L"server/discover")
            {
                sendResult(L"{\"supportedVersions\":" + mcprequest::SupportedVersions() +
                    L",\"capabilities\":{\"tools\":{},\"resources\":{}" +
                    (CanReserveQuery(config_, grant) ? LR"(,"extensions":{"io.modelcontextprotocol/tasks":{}})" : L"") + L"}}");
                return;
            }
        }
        else if (modernBody)
        {
            sendResponse(requestId, 400, "Bad Request", RpcError(idRaw, -32600, L"per-request MCP negotiation is unavailable"));
            return;
        }
        std::wstring offered;
        if (!perRequest && (mcpjson::FindRawValue(params, L"inputResponses", &offered) ||
            mcpjson::FindRawValue(params, L"requestState", &offered)))
        {
            invalid(-32602, L"input responses require the per-request protocol");
            return;
        }
        const bool hasOffer = mcpjson::FindRawValue(params, L"protocolVersion", &offered);
        if (method != L"initialize" && hasOffer)
        {
            sendResponse(requestId, 400, "Bad Request", RpcError(idRaw, -32602, L"protocolVersion requires initialize"));
            return;
        }

        // Notifications carry no id and expect no JSON-RPC response.
        if (method.rfind(L"notifications/", 0) == 0)
        {
            // Do not disclose whether a request exists. Only an authenticated
            // session with the original grant may affect its own active scan.
            std::string clientSession;
            std::wstring key;
            if (method == L"notifications/cancelled" && idRaw.empty() && !perRequest &&
                !config_.AllowWrite && grant.ReadsEvidence() && !session.empty() &&
                UnknownHeader(request, "mcp-session-id", &clientSession) &&
                clientSession == mcpjson::WideToUtf8(session) &&
                mcprequest::OnlyKeys(body, {L"jsonrpc", L"method", L"params"}) &&
                mcprequest::CancellationKey(params, key))
            {
                io.CancelSessionQuery(*this, grant, session, key);
            }
            sendResponse(requestId, 202, "Accepted", L"");
            return;
        }

        if (method == L"initialize")
        {
            // A valid offer can name a different revision. Reply with our
            // supported version and let the client decide whether to proceed.
            // Keep the original empty-params handshake for existing clients.
            if (idRaw.empty() || idRaw == L"null")
            {
                sendResponse(requestId, 400, "Bad Request", RpcError(L"", -32600, L"initialize requires a request id"));
                return;
            }
            if ((!hasOffer && params.find_first_not_of(L"{} \r\n\t") != std::wstring::npos) ||
                (hasOffer && (!mcpjson::GetString(params, L"protocolVersion", &offered) || !IsProtocolDate(offered))))
            {
                sendResponse(requestId, 200, "OK", RpcError(idRaw, -32602, L"invalid MCP protocolVersion"));
                return;
            }
            if (hasOffer && headers.Version && offered != kProtocolVersion)
            {
                sendResponse(requestId, 400, "Bad Request", RpcError(idRaw, -32602, L"conflicting MCP versions"));
                return;
            }
            io.RetireSession(*this, session);
            session = RandomHex(16);
            if (CanReserveQuery(config_, grant))
            {
                std::lock_guard<std::mutex> lock(queueMutex_);
                if (const auto bucket = UsageForGrantLocked(grant)) { bucket->NextQueryId.clear(); }
            }
            if (grant.Target)
            {
                std::lock_guard<std::mutex> lock(queueMutex_);
                auto& lease = targetLeases_[principal - config_.Principals.data()];
                lease = {};
                if (!session.empty())
                {
                    lease.Handle = RandomHex(16);
                    if (lease.Handle.empty()) { session.clear(); }
                    else { lease.ExpiresTick = GetTickCount64() + uint64_t(config_.TargetSessionSeconds) * 1000; }
                }
            }
            if (session.empty()) { sendResponse(requestId, 503, "Unavailable", L""); return; }
            std::wstring result =
                L"{\"protocolVersion\":" + mcpjson::Quote(kProtocolVersion) +
                L",\"capabilities\":{\"tools\":{\"listChanged\":false},\"resources\":{},\"prompts\":{}}" +
                L",\"serverInfo\":{\"name\":" + mcpjson::Quote(kServerName) +
                L",\"version\":" + mcpjson::Quote(kServerVersion) + L"}}";
            writeAudit(grant, L"initialize", L"", L"", L"session-open", false, 0);
            sendResponse(requestId, 200, "OK", RpcResult(idRaw, result), &session);
            return;
        }

        if (method == L"ping")
        {
            sendResult(L"{}");
            return;
        }

        if (!perRequest)
        {
            if (session.empty())
            {
                sendResponse(requestId, 200, "OK", RpcError(idRaw, -32600, L"initialize required before this request"));
                return;
            }
            std::string clientSession;
            UnknownHeader(request, "mcp-session-id", &clientSession);
            if (mcpjson::Utf8ToWide(clientSession) != session)
            {
                sendResponse(requestId, 200, "OK", RpcError(idRaw, -32600, L"invalid or missing Mcp-Session-Id"));
                return;
            }
        }

        if (oauth)
        {
            CheckOAuthScope(access, method, params);
            if (access.Error != mcpoauth::Denial::None) { denyOAuth(); return; }
        }

        const auto accepts = [&](const char* mediaType)
        {
            const auto accept = KnownHeader(request, HttpHeaderAccept);
            for (size_t pos = 0; pos < accept.size();)
            {
                const auto end = accept.find(',', pos);
                const auto item = accept.substr(pos, end - pos);
                const auto first = item.find_first_not_of(" \t");
                if (first != std::string::npos &&
                    EqualsAsciiNoCase(item.data() + first, item.find_last_not_of(" \t") + 1 - first, mediaType))
                {
                    return true;
                }
                if (end == std::string::npos) { break; }
                pos = end + 1;
            }
            return false;
        };

        if (perRequest && method == mcprequest::Listen)
        {
            std::vector<std::wstring> ids;
            if (!mcprequest::TaskFilter(params, ids))
            {
                invalid(-32602, L"expected one to eight distinct task IDs");
                return;
            }
            if (!accepts("text/event-stream"))
            {
                sendResponse(requestId, 406, "Not Acceptable", RpcError(idRaw, -32602, L"expected text/event-stream"));
                return;
            }
            const auto code = io.Subscribe(*this, idRaw, ids, grant, access.Access);
            if (code != 0)
            {
                const bool busy = code == -32000;
                const bool internal = code == -32603;
                sendResponse(requestId, busy ? 429 : internal ? 500 : 400,
                    busy ? "Too Many Requests" : internal ? "Internal Server Error" : "Bad Request",
                    RpcError(idRaw, code, busy ? L"subscription limit reached" : L"task subscription unavailable"));
            }
            writeAudit(grant, method, L"", L"", code ? L"subscription_denied" : L"subscription_open", code != 0, 0);
            return;
        }

        if (perRequest && mcprequest::TaskMethod(method))
        {
            std::wstring id, object, handle;
            uint64_t expires = 0;
            mcpjson::GetString(params, L"taskId", &id);
            const auto code = ReadOrCancelTask(grant, method, id, object, handle, expires);
            if (code)
            {
                const bool internal = code == -32603;
                sendResponse(requestId, internal ? 500 : 400, internal ? "Internal Server Error" : "Bad Request",
                    RpcError(idRaw, code, internal ? L"task journal unavailable" : L"task unavailable"));
                writeAudit(grant, method, L"", L"", L"task_unavailable", true, 0);
                return;
            }
            const TargetReply target{grant, handle, idRaw, true, expires};
            const auto reply = RpcResult(idRaw, ProtocolResult(std::move(object), L"complete"));
            const bool sent = sendResponse(requestId, 200, "OK", reply, nullptr, &target);
            writeAudit(grant, method, L"", L"", sent ? L"ok" : L"task_unavailable", !sent, sent ? reply.size() : 0);
            return;
        }

        if (method == L"tools/list" || method == L"resources/list" ||
            method == L"resources/templates/list" || method == L"prompts/list")
        {
            std::wstring object;
            const int code = io.Catalogs.List(config_, grant, perRequest ? L"" : session, method, params, object);
            if (code == -32602) { invalid(code, L"invalid catalog cursor or pagination parameters"); }
            else if (code)
            {
                sendResponse(requestId, perRequest ? 500 : 200, perRequest ? "Internal Server Error" : "OK",
                    RpcError(idRaw, code, L"catalog unavailable"));
            }
            else { sendResult(std::move(object)); }
            return;
        }

        if (method == L"tools/call")
        {
            std::wstring name;
            mcpjson::GetString(params, L"name", &name);
            std::wstring argsRaw;
            if (!mcpjson::FindRawValue(params, L"arguments", &argsRaw) || argsRaw.empty())
            {
                argsRaw = L"{}";
            }
            if (!mcpjson::IsObject(argsRaw))
            {
                sendResponse(requestId, 200, "OK", RpcError(idRaw, -32602, L"arguments must be an object"));
                return;
            }

            const McpToolDef* tool = FindTool(name);
            if (tool == nullptr && !config_.ObserveOnly)
            {
                writeAudit(grant, L"tools/call", name, argsRaw, L"unknown-tool", true, 0);
                sendResponse(requestId, 200, "OK", RpcError(idRaw, -32601, L"unknown tool: " + name));
                return;
            }

            McpEngineResult result;
            std::wstring targetSession;
            if (grant.Target && argsRaw.size() <= 4096) { mcpjson::GetString(argsRaw, L"target_session", &targetSession); }
            using mcprequest::LimitAction;
            const auto action = perRequest && name == L"timeline.query"
                ? mcprequest::ResolveTimelineLimit(params, argsRaw) : LimitAction::Execute;
            bool prompt = false;
            std::wstring decision = L"ok";
            if (config_.ObserveOnly && (tool == nullptr || !ToolVisible(*tool, config_, grant)))
            {
                result = McpAuthorityError(ScopeNameFor(config_, grant));
                decision = L"blocked_by_policy";
            }
            else if (tool != nullptr && !tool->ReadOnly && !config_.AllowWrite)
            {
                result.IsError = true;
                result.Text = L"writes are disabled; start the MCP server with --allow-write (lab mode)";
                decision = L"writes-disabled";
            }
            else if (action == LimitAction::Invalid)
            {
                invalid(-32602, L"invalid timeline limit response or missing form capability");
                return;
            }
            else if (action == LimitAction::Prompt)
            {
                // Never enqueue, reserve or charge while waiting for user input.
                prompt = true;
                decision = L"input_required";
            }
            else if (action == LimitAction::Cancel || action == LimitAction::Decline)
            {
                decision = action == LimitAction::Cancel ? L"input_cancelled" : L"input_declined";
                result.IsError = true;
                result.StructuredJson = L"{\"status\":" + mcpjson::Quote(decision) + L",\"automatic_retry\":false}";
            }
            else if (name == L"operations.get")
            {
                // The engine can still be busy after a response timeout.
                // This lookup must never queue behind that same operation.
                std::wstring error;
                std::wstring operationId;
                if ((config_.ObserveOnly && argsRaw.size() > 4096) || !ValidateMcpToolArguments(name, argsRaw, &error, grant.Target.has_value()) ||
                    !mcpjson::GetString(argsRaw, L"operation_id", &operationId))
                {
                    result = McpAuthorityError(ScopeNameFor(config_, grant), true);
                    if (!config_.ObserveOnly) { result.Text = error.empty() ? L"operation_id is required" : error; }
                }
                else
                {
                    result = OperationStatus(operationId, grant, targetSession);
                }
                decision = result.IsError ? L"operation-unavailable" : L"operation-status";
            }
            else
            {
                McpEngineRequest engineRequest;
                engineRequest.Kind = McpRequestKind::ToolCall;
                engineRequest.Grant = grant;
                engineRequest.TargetSession = targetSession;
                engineRequest.Name = name;
                engineRequest.ArgumentsJson = argsRaw;
                if (name == L"timeline.query" && CanReserveQuery(config_, grant) && argsRaw.size() <= 4096)
                {
                    mcpjson::GetString(argsRaw, L"operation_id", &engineRequest.ReservedOperationId);
                }
                std::shared_ptr<McpQueryTask> created;
                const bool asyncQuery = tasks && name == L"timeline.query" && CanReserveQuery(config_, grant);
                // Only explicitly listed reads may opt into progress. Keep existing
                // session callers on JSON unless they explicitly negotiate
                // the session revision, both reply types and a token.
                HttpIo::Slot* slot = nullptr;
                HttpIo::Slot progress;
                std::wstring progressSession, requestKey;
                if (!perRequest && headers.Version && SessionProgressAllowed(config_, name) &&
                    accepts("text/event-stream") && accepts("application/json"))
                {
                    if (!mcprequest::ProgressToken(params, progressToken) ||
                        (!progressToken.empty() && !mcprequest::CorrelationKey(idRaw, requestKey)))
                    {
                        invalid(-32602, L"progressToken and request id require bounded strings or integers");
                        return;
                    }
                    progressSession = session;
                }
                if (!tasks && !progressToken.empty() &&
                    (!progressSession.empty() || (perRequest && name == L"timeline.query" && accepts("text/event-stream"))))
                {
                    bool duplicate = false;
                    slot = io.QuerySlot(grant, progressToken, progressSession, requestKey, duplicate);
                    if (!slot)
                    {
                        sendResponse(requestId, duplicate ? 400 : 429, duplicate ? "Bad Request" : "Too Many Requests",
                            RpcError(idRaw, duplicate ? -32602 : -32000,
                                duplicate ? (perRequest ? L"progress token in use" : L"progress token or request id in use") :
                                L"progress stream limit reached"));
                        writeAudit(grant, method, name, L"", L"progress_denied", true, 0);
                        return;
                    }
                    progress = std::make_unique<ResponseStream>(*this, *request, idRaw, access.Access);
                    progress->ProgressToken = std::move(progressToken);
                    progress->Output = OutputFor(config_, tool);
                    progress->SessionId = std::move(progressSession);
                    progress->RequestKey = std::move(requestKey);
                    // A new initialize can rotate sessionId_ before the
                    // worker finishes. Carry the admission identity by value.
                    progress->Audit = [writeAudit, grant, name, admitted = progress->SessionId,
                        args = config_.ObserveOnly ? std::wstring() : argsRaw.substr(0, 513)](const McpEngineResult& value, bool sent)
                    {
                        writeAudit(grant, L"tools/call", name, args,
                            !sent ? L"progress_interrupted" : value.BudgetLimit != McpBudgetLimit::None ?
                            L"budget_exhausted" : value.IsError ? L"tool-error" : L"ok",
                            !sent || value.IsError, sent ? value.Text.size() + value.StructuredJson.size() : 0,
                            value.OperationJson, value.BudgetLimit != McpBudgetLimit::None ? value.StructuredJson : L"", &admitted);
                    };
                }
                if (!EnqueueAndWait(engineRequest, 30000, &result, asyncQuery ? &created : nullptr,
                    progress ? &progress->Pending : nullptr))
                {
                    result.IsError = true;
                    result.Text = L"engine busy; retry shortly";
                    decision = L"engine-busy";
                }
                else if (progress && progress->Pending.Job)
                {
                    try
                    {
                        progress->Worker = std::thread(&ResponseStream::Run, progress.get());
                        *slot = std::move(progress);
                        return;
                    }
                    catch (const std::system_error&)
                    {
                        // Admission already happened. Serve this same stream
                        // inline if a worker could not be created.
                        progress->Run();
                        return;
                    }
                }
                else if (created)
                {
                    const TargetReply target{grant, targetSession, idRaw, true, created->Expires};
                    const auto reply = RpcResult(idRaw, ProtocolResult(created->Describe(true), L"task"));
                    const bool sent = sendResponse(requestId, 200, "OK", reply, nullptr, &target);
                    writeAudit(grant, method, name, L"", sent ? L"task_created" : L"task_unavailable", !sent,
                        sent ? reply.size() : 0, L"{\"operation_id\":" + mcpjson::Quote(created->Id) + L",\"state\":\"queued\"}");
                    return;
                }
                else if (result.IsError)
                {
                    decision = L"tool-error";
                    if (result.BudgetLimit != McpBudgetLimit::None) { decision = L"budget_exhausted"; }
                    else if (result.OperationJson.empty()) { mcpjson::GetString(result.StructuredJson, L"status", &decision); }
                }
            }

            const auto auditTool = [&]()
            {
                writeAudit(grant, L"tools/call", name, argsRaw, decision, result.IsError,
                    result.Text.size() + result.StructuredJson.size(), result.OperationJson,
                    result.BudgetLimit != McpBudgetLimit::None ? result.StructuredJson : L"");
            };
            const auto output = OutputFor(config_, tool);
            const auto reply = RpcResult(idRaw, prompt ? ProtocolResult(
                LR"({"inputRequests":{"window":{"method":"elicitation/create","params":{"mode":"form",)"
                LR"("message":"How many timeline events should this query request?",)"
                LR"("requestedSchema":{"type":"object","properties":{"limit":{"type":"integer","minimum":1,"maximum":64}},"required":["limit"]}}}}})",
                L"input_required") : BuildToolResult(result, grant.ReadsOperations(), perRequest, output));
            if (grant.Target)
            {
                const TargetReply target{grant, targetSession, idRaw, perRequest};
                if (!sendResponse(requestId, 200, "OK", reply, nullptr, &target))
                {
                    result = McpTargetSessionDenied();
                    decision = L"target_session_unavailable";
                }
                auditTool();
            }
            else
            {
                auditTool();
                sendResponse(requestId, 200, "OK", reply);
            }
            return;
        }

        if (method == L"resources/read")
        {
            std::wstring uri;
            mcpjson::GetString(params, L"uri", &uri);

            std::wstring contentsText;
            std::wstring operationJson;
            if (uri == L"kn://capabilities")
            {
                // Static manifest; served transport-side without an engine hop.
                std::wstring handle;
                if (grant.Target)
                {
                    std::lock_guard<std::mutex> lock(queueMutex_);
                    auto& lease = targetLeases_[principal - config_.Principals.data()];
                    const auto now = GetTickCount64();
                    if (perRequest && now >= lease.ExpiresTick && !stopRequested_.load())
                    {
                        // One application lease per grant. Discovery never
                        // rotates a live handle or extends its lifetime.
                        const auto fresh = RandomHex(16);
                        if (!fresh.empty())
                        {
                            lease = {fresh, now + uint64_t(config_.TargetSessionSeconds) * 1000};
                            if (const auto bucket = UsageForGrantLocked(grant)) { bucket->NextQueryId.clear(); }
                        }
                    }
                    if (now < lease.ExpiresTick) { handle = lease.Handle; }
                }
                contentsText = BuildCapabilitiesResource(config_, ObserveBudgetJson(grant), grant, handle,
                    perRequest && mcprequest::SupportsForm(params));
            }
            else if (uri == NextQueryUri && CanReserveQuery(config_, grant))
            {
                const auto next = ReserveQueryId(grant);
                if (next.empty())
                {
                    writeAudit(grant, L"resources/read", uri, L"", L"reservation_unavailable", true, 0);
                    invalid(-32602, L"query reservation unavailable");
                    return;
                }
                contentsText = L"{\"schema\":\"kn.mcp_query_reservation.v1\",\"tool\":\"timeline.query\",\"operation_id\":" +
                    mcpjson::Quote(next) + L",\"admitted\":false,\"automatic_retry\":false}";
            }
            else if (ResourceVisible(uri, config_, grant))
            {
                McpEngineRequest engineRequest;
                engineRequest.Kind = McpRequestKind::ResourceRead;
                engineRequest.Grant = grant;
                engineRequest.Name = uri;
                McpEngineResult result;
                if (!EnqueueAndWait(engineRequest, 30000, &result))
                {
                    writeAudit(grant, L"resources/read", uri, L"", L"engine-busy", true, 0);
                    sendResponse(requestId, 200, "OK", RpcError(idRaw, -32603, L"engine busy"));
                    return;
                }
                if (result.IsError)
                {
                    const bool exhausted = result.BudgetLimit != McpBudgetLimit::None;
                    writeAudit(grant, L"resources/read", uri, L"", exhausted ? L"budget_exhausted" : L"resource-error",
                        true, 0, result.OperationJson, exhausted ? result.StructuredJson : L"");
                    std::wstring message = result.Text.empty() ? (L"unknown resource: " + uri) : result.Text;
                    std::wstring data = result.OperationJson;
                    if (exhausted)
                    {
                        if (data.empty()) { data = result.StructuredJson; }
                        else { data.insert(data.size() - 1, L",\"budget_denial\":" + result.StructuredJson); }
                    }
                    sendResponse(requestId, 200, "OK", RpcError(idRaw, exhausted ? -32001 : -32602, message, data));
                    return;
                }
                contentsText = result.StructuredJson.empty() ? result.Text : result.StructuredJson;
                operationJson = result.OperationJson;
            }
            else
            {
                writeAudit(grant, L"resources/read", uri, L"", config_.ObserveOnly ? L"blocked_by_policy" : L"unknown-resource", true, 0);
                if (perRequest) { invalid(-32602, L"resource unavailable"); }
                else
                {
                    sendResponse(requestId, 200, "OK", RpcError(idRaw, -32602,
                        config_.ObserveOnly ? L"request blocked by MCP session policy" : L"unknown resource: " + uri));
                }
                return;
            }

            writeAudit(grant, L"resources/read", uri, L"", L"ok", false, contentsText.size(), operationJson);
            std::wstring result = L"{\"contents\":[{\"uri\":" + mcpjson::Quote(uri) +
                L",\"mimeType\":\"application/json\",\"text\":" + mcpjson::Quote(contentsText) + L"}]";
            if (!operationJson.empty())
            {
                result += L",\"_meta\":{\"knlivedbg/operation\":" + operationJson + L"}";
            }
            result += L"}";
            sendResult(std::move(result));
            return;
        }

        if (method == L"prompts/get")
        {
            if (config_.ObserveOnly)
            {
                writeAudit(grant, L"prompts/get", L"", L"", L"blocked_by_policy", true, 0);
                sendResponse(requestId, 200, "OK", RpcError(idRaw, -32602, L"request blocked by MCP session policy"));
                return;
            }
            std::wstring name;
            mcpjson::GetString(params, L"name", &name);
            std::wstring argsRaw;
            mcpjson::FindRawValue(params, L"arguments", &argsRaw);

            const McpPromptDef* prompt = FindPrompt(name);
            if (prompt == nullptr)
            {
                sendResponse(requestId, 200, "OK", RpcError(idRaw, -32602, L"unknown prompt: " + name));
                return;
            }

            std::wstring text = prompt->Body;
            if (prompt->Argument != nullptr && !argsRaw.empty())
            {
                std::wstring value;
                if (mcpjson::GetString(argsRaw, prompt->Argument, &value) && !value.empty())
                {
                    text += L"\n\nTarget ";
                    text += prompt->Argument;
                    text += L": ";
                    text += value;
                }
            }

            std::wstring result = L"{\"description\":" + mcpjson::Quote(prompt->Description) +
                L",\"messages\":[{\"role\":\"user\",\"content\":{\"type\":\"text\",\"text\":" +
                mcpjson::Quote(text) + L"}}]}";
            sendResponse(requestId, 200, "OK", RpcResult(idRaw, result));
            return;
        }

        sendResponse(requestId, 200, "OK", RpcError(idRaw, -32601, L"method not found: " + method));
    };

    if (oversized) { sendResponse(io.Request->RequestId, 431, "Request Header Fields Too Large", L""); }
    else { processRequest(io.Request); }
}

void McpServer::ListenerThreadMain()
{
    std::vector<char> buffer(65536);
    HttpIo io;
    io.PrincipalSessions.resize(config_.Principals.size());

    OVERLAPPED overlapped = {};
    overlapped.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (overlapped.hEvent == nullptr)
    {
        return;
    }

    io.Read = [&](HTTP_REQUEST_ID requestId, std::string* body) -> ULONG
    {
        return ReadMcpRequestBody([&](char* chunk, ULONG capacity, ULONG* got)
        {
            return HttpReceiveRequestEntityBody(requestQueue_, requestId, 0, chunk, capacity, got, nullptr);
        }, body);
    };

    io.Send = [&](HTTP_REQUEST_ID requestId, HTTP_RESPONSE& response)
    {
        ULONG bytesSent = 0;
        HttpSendHttpResponse(requestQueue_, requestId, 0, &response, nullptr, &bytesSent, nullptr, 0, nullptr, nullptr);
    };

    while (!stopRequested_.load())
    {
        ResetEvent(overlapped.hEvent);
        HTTP_REQUEST* request = reinterpret_cast<HTTP_REQUEST*>(buffer.data());
        ZeroMemory(buffer.data(), buffer.size());

        ULONG status = HttpReceiveHttpRequest(
            requestQueue_,
            HTTP_NULL_ID,
            0,
            request,
            static_cast<ULONG>(buffer.size()),
            nullptr,
            &overlapped);

        if (status == ERROR_IO_PENDING)
        {
            HANDLE handles[2] = { overlapped.hEvent, stopEvent_ };
            DWORD waitResult;
            do
            {
                DWORD timeout = INFINITE;
                {
                    std::lock_guard<std::mutex> lock(queueMutex_);
                    const auto now = GetTickCount64();
                    if (!tasks_.empty()) { ExpireTasksLocked(now); }
                    for (const auto& task : tasks_)
                    {
                        timeout = (std::min)(timeout, static_cast<DWORD>(task->Expires - now));
                    }
                }
                waitResult = WaitForMultipleObjects(2, handles, FALSE, timeout);
            } while (waitResult == WAIT_TIMEOUT);
            if (waitResult != WAIT_OBJECT_0)
            {
                // Stop requested while a receive is pending. Cancel it and wait
                // for the cancellation to complete so no kernel I/O still
                // references the overlapped/event when we close it.
                CancelIoEx(requestQueue_, &overlapped);
                DWORD drained = 0;
                GetOverlappedResult(requestQueue_, &overlapped, &drained, TRUE);
                break;
            }

            DWORD bytes = 0;
            if (!GetOverlappedResult(requestQueue_, &overlapped, &bytes, FALSE))
            {
                DWORD overlappedError = GetLastError();
                if (overlappedError == ERROR_OPERATION_ABORTED || stopRequested_.load())
                {
                    break;
                }
                if (overlappedError != ERROR_MORE_DATA)
                {
                    continue;
                }
                // Preserve oversized-header completion for the common 431 path.
                status = overlappedError;
            }
            else
            {
                status = NO_ERROR;
            }
        }

        if (status == NO_ERROR || status == ERROR_MORE_DATA)
        {
            io.Request = request;
            ProcessHttpRequest(io, status == ERROR_MORE_DATA);
            continue;
        }

        if (status == ERROR_OPERATION_ABORTED || stopRequested_.load())
        {
            break;
        }

        // Transient error: avoid a busy spin.
        Sleep(10);
    }

    CloseHandle(overlapped.hEvent);
}
