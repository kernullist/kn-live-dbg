#pragma once

#include "McpJson.h"
#include "McpObserveGrant.h"

#include <initializer_list>
#include <string>

// JSON Schema for structuredContent. Responses never need an external schema
// resolver, and the catalog only describes the projection visible to this grant.
namespace mcpoutput
{
    inline constexpr wchar_t Text[] = LR"({"type":"string"})";
    inline constexpr wchar_t Flag[] = LR"({"type":"boolean"})";
    inline constexpr wchar_t Count[] = LR"({"type":"integer","minimum":0})";
    inline constexpr wchar_t Dword[] = LR"({"type":"integer","minimum":0,"maximum":4294967295})";
    inline constexpr wchar_t Decimal[] = LR"({"type":"string","pattern":"^[0-9]+$"})";
    inline constexpr wchar_t Id[] = LR"({"type":"string","pattern":"^[0-9a-f]{32}$"})";
    inline constexpr wchar_t Never[] = LR"({"const":false})";
    inline constexpr wchar_t Limit[] = LR"({"type":"integer","minimum":1,"maximum":64})";
    inline constexpr wchar_t Dimension[] =
        LR"({"enum":["admitted_calls","requested_events","examined_events","per_query_examined_events","payload_utf8_bytes","per_result_payload_utf8_bytes"]})";

    struct Field
    {
        const wchar_t* Name;
        std::wstring Schema;
        bool Optional = false;
    };

    inline std::wstring Object(std::initializer_list<Field> fields, bool allowExtra = false)
    {
        std::wstring out = LR"({"type":"object","properties":{)";
        std::wstring required;
        for (const auto& field : fields)
        {
            if (!field.Name) { continue; }
            const auto name = mcpjson::Quote(field.Name);
            if (out.back() != L'{') { out += L','; }
            out += name + L":" + field.Schema;
            if (!field.Optional)
            {
                if (!required.empty()) { required += L','; }
                required += name;
            }
        }
        return out + (allowExtra ? LR"(},"required":[)" : LR"(},"additionalProperties":false,"required":[)") + required + L"]}";
    }

    inline std::wstring Constant(const wchar_t* value)
    {
        return LR"({"const":)" + mcpjson::Quote(value) + L"}";
    }

    inline std::wstring Nullable(const std::wstring& value)
    {
        return LR"({"anyOf":[{"type":"null"},)" + value + L"]}";
    }

    inline std::wstring Array(const std::wstring& items, bool eventLimit = false)
    {
        return LR"({"type":"array","items":)" + items + (eventLimit ? LR"(,"maxItems":64})" : L"}");
    }

    inline std::wstring ScopedTimeline(bool target)
    {
        const auto row = Object({
            {L"timestamp_filetime", Decimal}, {L"domain", Nullable(Text)}, {L"action", Nullable(Text)},
            {L"pid", Dword}, {L"tid", Dword}, {target ? nullptr : L"target_pid", Dword}
        });
        return Object({
            {L"schema", Constant(target ? L"kn.mcp_target_timeline.v1" : L"kn.mcp_source_timeline.v1")},
            {target ? L"subject" : nullptr, Constant(L"event_header_process")},
            {L"source", Text}, {L"total_stored", Count}, {L"returned", Count}, {L"events", Array(row, true)}
        });
    }

    inline constexpr wchar_t DebuggerLimit[] = LR"({"type":"integer","minimum":1,"maximum":5000})";

    inline std::wstring Timeline(bool observe = true)
    {
        const auto event = Object({
            {L"eventId", Count}, {L"timestampFileTime", Count, true}, {L"timestampUtc", Text, true},
            {L"source", Text}, {L"acquisition", Text}, {L"snapshotBootSource", Text, true},
            {L"domain", Text}, {L"action", Text}, {L"pid", Dword, true}, {L"tid", Dword, true},
            {L"targetPid", Dword, true}, {L"entity", Text, true}, {L"summary", Text, true},
            {L"risk", Text, true}, {L"confidence", Text, true},
            {L"evidence", LR"({"type":"object","additionalProperties":{"type":"string"}})"}
        });
        return Object({
            {L"schema", Constant(L"kn-live-dbg.timeline.v1")}, {L"count", Count}, {L"totalStored", Count},
            {L"limit", observe ? Limit : DebuggerLimit}, {L"source", Text, true}, {L"domain", Text, true}, {L"pid", Dword, true},
            {L"newestFirst", Flag}, {L"events", Array(event, observe)}
        });
    }

    inline std::wstring Graph(bool observe = true)
    {
        const auto node = Object({{L"id", Text}, {L"kind", Text}, {L"label", Text}, {L"eventCount", Count}});
        const auto edge = Object({
            {L"from", Text}, {L"to", Text}, {L"kind", Text}, {L"eventCount", Count},
            {L"firstEventId", Count, true}, {L"lastEventId", Count, true}, {L"evidence", LR"({"type":"object"})", true}
        });
        return Object({
            {L"schema", Constant(L"kn-live-dbg.timeline-graph.v1")}, {L"totalEvents", Count},
            {L"matchedEvents", Count}, {L"truncated", Flag}, {L"limit", observe ? Limit : DebuggerLimit}, {L"source", Text, true},
            {L"domain", Text, true}, {L"image", Text, true}, {L"pid", Dword, true}, {L"newestFirst", Flag},
            {L"nodes", Array(node)}, {L"edges", Array(edge)}
        });
    }

    inline std::wstring SessionLoss()
    {
        const auto request = LR"({"enum":[null,"query","stop"]})";
        return Object({
            {L"generation", Decimal}, {L"sample", request}, {L"sampleFiletime", Nullable(Decimal)},
            {L"eventsLost", Nullable(Count)}, {L"logBuffersLost", Nullable(Count)},
            {L"realTimeBuffersLost", Nullable(Count)}, {L"lastRequest", request},
            {L"lastRequestFiletime", Nullable(Decimal)}, {L"lastWin32", Nullable(Dword)}, {L"identityMismatch", Flag}
        });
    }

    inline std::wstring Exclusions()
    {
        return Object({
            {L"generation", Decimal}, {L"records", Count}, {L"rtLostEvent", Count},
            {L"rtLostBuffer", Count}, {L"rtLostFile", Count}
        });
    }

    inline std::wstring Status()
    {
        const auto counters = LR"({"type":"object","additionalProperties":{"type":"integer","minimum":0}})";
        const auto ring = Object({
            {L"sampled", Flag}, {L"cursor", Count}, {L"generation", Count}, {L"generationFirstSequence", Count},
            {L"missingSequences", Count}, {L"lastReaderGap", Nullable(LR"({"type":"object"})")},
            {L"generationChanges", Count}, {L"cursorResets", Count}, {L"readEarlierGeneration", Flag},
            {L"tiSessionLoss", SessionLoss()}, {L"lastPositiveTiSessionLoss", Nullable(SessionLoss())},
            {L"tiExcludedCallbacks", Exclusions()}, {L"lastTiCallbackLoss", Nullable(Exclusions())}
        });
        return Object({
            {L"schema", Constant(L"kn-live-dbg.timeline-status.v1")}, {L"stored", Count}, {L"capacity", Count},
            {L"nextEventId", Count}, {L"dropped", Count}, {L"tiRecentRing", ring},
            {L"bySource", counters}, {L"byDomain", counters}
        });
    }

    inline std::wstring TiStats()
    {
        return Object({
            {L"schema", Constant(L"kn-live-dbg.ti-stats.v1")}, {L"active", Flag}, {L"eventsReceived", Count},
            {L"eventsKept", Count}, {L"eventsDropped", Count}, {L"tiSessionLoss", SessionLoss()},
            {L"tiExcludedCallbacks", Exclusions()}, {L"eventsSelfExcluded", Count}, {L"eventsWatchMatched", Count},
            {L"eventsLogged", Count}, {L"logWriteFailures", Count}, {L"lastLogError", Dword},
            {L"logBytesWritten", Count}, {L"logRotations", Count}, {L"keywordMode", Constant(L"all")},
            {L"matchAnyKeyword", Count}, {L"matchAllKeyword", Count}
        });
    }

    inline std::wstring Operation()
    {
        const auto journal = Object({
            {L"schema", Constant(L"kn.mcp_observe_journal.v1")},
            {L"approved_scope", LR"({"enum":["loopback_observe","loopback_observe_source","loopback_observe_target","https_observe_source","https_observe_target"]})"},
            {L"principal_id", Id}, {L"target_generation", Id}, {L"controller_generation", Id, true},
            {L"approved_access", LR"({"enum":["evidence","both"]})", true},
            {L"request_hmac_sha256", LR"({"type":"string","pattern":"^[0-9a-f]{64}$"})"},
            {L"utc_clock", Constant(L"windows_filetime_100ns")}, {L"admitted_utc", Decimal},
            {L"dispatched_utc", Nullable(Decimal)}, {L"engine_returned_utc", Nullable(Decimal)},
            {L"effect_verified_utc", LR"({"type":"null"})"}, {L"recovered", Flag},
            {L"last_recorded_phase", LR"({"enum":["admitted","dispatch_authorized","cancelled","engine_returned"]})"}
        });
        const auto denial = Object({{L"dimension", Dimension}, {L"stage", LR"({"enum":["dispatch","publication"]})"}});
        const auto charge = Object({
            {L"admitted_calls", LR"({"const":1})"}, {L"requested_events", Count},
            {L"examined_events", Nullable(Count)}, {L"payload_utf8_bytes", Nullable(Count)}, {L"budget_denial", denial, true}
        });
        return Object({
            {L"schema", Constant(L"kn.mcp_operation.v1")}, {L"operation_id", Id}, {L"name", Text},
            {L"state", LR"({"enum":["queued","running","cancelled_before_execution","cancelled_after_dispatch","unknown_outcome","succeeded","failed"]})"},
            {L"engine_dispatched", Flag}, {L"operation_finished", Flag}, {L"engine_finished", Flag},
            {L"queued_tick_ms", Decimal}, {L"started_tick_ms", Nullable(Decimal)}, {L"finished_tick_ms", Nullable(Decimal)},
            {L"clock", Constant(L"collector_boot_tick_ms")}, {L"capacity", LR"({"const":256})"},
            {L"retention", LR"({"enum":["bounded_server_lifetime","bounded_private_journal"]})"},
            {L"journal", journal, true}, {L"observe_charge", charge, true}, {L"result_payload_retained", Never},
            {L"effects_verified", Never}, {L"rollback_performed", Never}, {L"automatic_retry", Never}
        });
    }

    inline std::wstring OperationAlternatives()
    {
        return Operation() + L"," + Object({
            {L"schema", Constant(L"kn.mcp_operation.v1")}, {L"operation_id", Id}, {L"state", Constant(L"not_retained")},
            {L"outcome_known", Never}, {L"automatic_retry", Never}
        });
    }

    inline std::wstring Schema(const std::wstring& tool, const McpObserveGrant& grant)
    {
        std::wstring body;
        if (tool == L"timeline.query")
        {
            body = grant.Source.empty() ? Timeline() : ScopedTimeline(grant.Target.has_value());
        }
        else if (tool == L"timeline.status") { body = Status(); }
        else if (tool == L"graph.query") { body = Graph(); }
        else if (tool == L"ti.subscribe") { body = TiStats(); }
        else if (tool == L"operations.get") { body = OperationAlternatives(); }
        else { return {}; }

        const auto scope = grant.Target ? L"observe_target" : grant.Source.empty() ? L"observe" : L"observe_source";
        const auto authority = Object({
            {L"schema", Constant(L"kn.mcp_authority.v1")}, {L"scope", Constant(scope)},
            {L"status", LR"({"enum":["invalid_arguments","blocked_by_policy","target_session_unavailable"]})"}
        });
        const auto budget = Object({
            {L"schema", Constant(L"kn.mcp_observe_budget_denial.v1")}, {L"status", Constant(L"budget_exhausted")},
            {L"dimension", Dimension}, {L"stage", LR"({"enum":["admission","dispatch","publication"]})"}
        });
        const auto unavailable = Object({
            {L"status", LR"({"enum":["journal_unavailable","reservation_unavailable","input_cancelled","input_declined","cancelled_after_dispatch","unknown_outcome","result_unavailable"]})"},
            {L"automatic_retry", Never}
        });
        return LR"({"type":"object","oneOf":[)" + body + L"," + authority + L"," + budget + L"," + unavailable + L"]}";
    }
}
