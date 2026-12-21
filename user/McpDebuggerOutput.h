#pragma once

#include "McpObserveOutput.h"

namespace mcpoutput
{
    // Native reports are extensible. Pin their version and a distinguishing
    // field without closing the schema over scanner-specific evidence.
    inline std::wstring DebuggerReport(const std::wstring& tool)
    {
        constexpr auto rows = LR"({"type":"array","items":{"type":"object"}})";
        constexpr auto record = LR"({"type":"object"})";
        struct Report
        {
            const wchar_t* Tool;
            const wchar_t* Version;
            const wchar_t* Key;
            const wchar_t* Value;
        };
        static constexpr Report reports[] = {
            {L"process.find", L"process-list.v1", L"processes", rows},
            {L"process.describe", L"process-list.v1", L"processes", rows},
            {L"type.describe", L"type.v1", L"dumps", rows},
            {L"callbacks.list", L"callbacks.v1", L"incomplete", Flag},
            {L"wfp.list", L"wfp.v1", L"records", rows},
            {L"wfp.kernel_callouts", L"wfp-kernel-callouts.v1", L"resolved", Flag},
            {L"alpc.list", L"alpc.v1", L"records", rows},
            {L"etw.integrity", L"etw-integrity.v1", L"records", rows},
            {L"etw.providers", L"etw-providers.v1", L"coverageComplete", Flag},
            {L"etw.ti_cross", L"etw-ti-cross.v1", L"tiActive", Flag},
            {L"nmi.list", L"nmi.v1", L"count", Count},
            {L"minifilter.list", L"minifilter.v1", L"fltGlobals", Text},
            {L"payload.inspect", L"payload.v1", L"traced", Count},
            {L"payload.scan", L"payload.v1", L"traced", Count},
            {L"mapper.list", L"mapper.v1", L"anySuspicious", Flag},
            {L"kpage.list", L"kpage.v1", L"pagingLevels", Count},
            {L"hal.scan", L"hal.v1", L"tables", rows},
            {L"hive.list", L"hive.v1", L"coverageComplete", Flag},
            {L"token.inspect", L"token.v1", L"coverageComplete", Flag},
            {L"dpc.list", L"dpc.v1", L"suspiciousCount", Count},
            {L"timer.list", L"timer.v1", L"suspiciousCount", Count},
            {L"fwtable.list", L"fwtable.v1", L"records", rows},
            {L"pool.find", L"pool.v1", L"count", Count},
            {L"address.inspect", L"address.v1", L"isCanonical", Flag},
            {L"wnf.decode", L"wnf-decode.v1", L"version", Count},
            {L"wnf.list", L"wnf.v1", L"instances", rows},
            {L"module.integrity", L"module-integrity.v1", L"summary", record},
            {L"driver.integrity", L"driver-integrity.v1", L"summary", record},
            {L"driver.object", L"drvobj.v1", L"found", Flag},
            {L"device.stack", L"device-stack.v1", L"stack", rows},
            {L"handles.list", L"handle-table.v1", L"coverage_complete", Flag},
            {L"hiddenproc.list", L"hidden-process.v1", L"policy", Text},
            {L"wdfilter.list", L"wdfilter-runtime.v1", L"records", rows},
            {L"inputstack.list", L"input-stack.v1", L"records", rows},
            {L"dma.posture", L"dma-posture.v1", L"firmware_inventory_complete", Flag},
            {L"hv.posture", L"hv-posture.v1", L"cpuid_hypervisor", Flag},
            {L"dump.analyze", L"dump-analyze.v1", L"header_valid", Flag},
            {L"ssdt.scan", L"ssdt.v1", L"tables", rows},
            {L"idt.scan", L"idt.v1", L"entryCount", Count},
            {L"cr.scan", L"cr.v1", L"readings", rows},
            {L"msr.check", L"msr.v1", L"readings", rows},
            {L"vbs.scan", L"vbs.v2", L"vbsActiveKnown", Flag},
            {L"byovd.scan", L"byovd-scan.v1", L"summary", record},
            {L"pool.scan_pe", L"pool-pe.v1", L"count", Count},
            {L"hunt.run", L"hunt.v1", L"mode", Text},
            {L"snapshot.capture", L"snapshot.v1", L"label", Text},
            {L"snapshot.show", L"snapshot.v1", L"label", Text},
            {L"timeline.reconcile", L"timeline-reconcile.v1", L"comparedEvents", Count},
            {L"symbol.search", L"symbol-list.v1", L"symbols", rows}
        };
        for (const auto& report : reports)
        {
            if (tool == report.Tool)
            {
                const auto version = std::wstring(L"kn-live-dbg.") + report.Version;
                return Object({{L"schema", Constant(version.c_str())}, {report.Key, report.Value}}, true);
            }
        }
        if (tool == L"vad.list" || tool == L"threads.list")
        {
            const auto schema = tool == L"vad.list"
                ? LR"({"enum":["kn-live-dbg.vad.v1","kn-live-dbg.process-pe.v1"]})"
                : LR"({"const":"kn-live-dbg.threads.v1"})";
            return Object({{L"processes", Array(Object({{L"schema", schema}, {L"target", record}}, true))}});
        }
        if (tool == L"memory.read_virtual" || tool == L"memory.read_physical")
        {
            return Object({
                {L"schema", Constant(L"kn-live-dbg.memory-read.v1")},
                {L"space", Constant(tool == L"memory.read_virtual" ? L"virtual" : L"physical")},
                {L"length", Count}, {L"validBytes", Count}, {L"anyValid", Flag}
            }, true);
        }
        if (tool == L"timeline.status") { return Status(); }
        if (tool == L"timeline.query") { return Timeline(false); }
        if (tool == L"graph.query") { return Graph(false); }
        if (tool == L"ti.subscribe") { return TiStats(); }
        if (tool == L"ti.query")
        {
            return TiStats() + L"," + Object({
                {L"schema", Constant(L"kn-live-dbg.ti.v1")}, {L"action", Text},
                {L"active", Flag}, {L"count", Count}, {L"events", rows}
            });
        }
        if (tool == L"operations.get") { return OperationAlternatives(); }
        // Text handlers (including JSONL export) have no native JSON report.
        return {};
    }

    inline std::wstring DebuggerAuthority(const wchar_t* scope)
    {
        return Object({
            {L"schema", Constant(L"kn.mcp_authority.v1")}, {L"scope", Constant(scope)},
            {L"status", LR"({"enum":["invalid_arguments","blocked_by_policy"]})"}
        });
    }

    inline std::wstring DebuggerSchema(const std::wstring& tool, const wchar_t* scope)
    {
        const auto report = DebuggerReport(tool);
        const auto authority = DebuggerAuthority(scope);
        const auto text = Object({
            {L"schema", Constant(L"kn.mcp_text.v1")}, {L"content_index", LR"({"const":0})"},
            {L"status", LR"({"enum":["text","error","unknown_outcome"]})"}, {L"automatic_retry", Never}
        });
        return LR"({"type":"object","oneOf":[)" + (report.empty() ? L"" : report + L",") + authority + L"," + text + L"]}";
    }

    inline std::wstring DebuggerText(bool failed, bool unknown)
    {
        const auto status = unknown ? L"unknown_outcome" : failed ? L"error" : L"text";
        return LR"({"schema":"kn.mcp_text.v1","content_index":0,"status":)" +
            mcpjson::Quote(status) + LR"(,"automatic_retry":false})";
    }

    // A successful engine return cannot prove an external effect. Report the
    // same limits as the receipt, including when no receipt was issued.
    inline std::wstring WriteResultSchema(const wchar_t* scope)
    {
        const auto result = Object({
            {L"schema", Constant(L"kn.mcp_write_result.v1")}, {L"content_index", LR"({"const":0})"},
            {L"status", LR"({"enum":["effect_unverified","error","unknown_outcome"]})"},
            {L"effects_verified", Never}, {L"rollback_performed", Never}, {L"automatic_retry", Never}
        });
        return LR"({"type":"object","oneOf":[)" + DebuggerAuthority(scope) + L"," + result + L"]}";
    }

    inline std::wstring WriteResult(bool failed, bool unknown)
    {
        const auto status = unknown ? L"unknown_outcome" : failed ? L"error" : L"effect_unverified";
        return LR"({"schema":"kn.mcp_write_result.v1","content_index":0,"status":)" + mcpjson::Quote(status) +
            LR"(,"effects_verified":false,"rollback_performed":false,"automatic_retry":false})";
    }
}
