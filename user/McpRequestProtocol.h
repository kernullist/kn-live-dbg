#pragma once

#include "McpJson.h"
#include <wincrypt.h>

#include <algorithm>
#include <initializer_list>
#include <optional>
#include <string>
#include <vector>

#pragma comment(lib, "crypt32.lib")

// The retained HTTP binding carries a complete protocol offer on each POST.
// Authentication, target authority and accounting stay with McpServer.
namespace mcprequest
{
    inline constexpr wchar_t SessionRevision[] = L"2025-06-18";
    inline constexpr wchar_t Revision[] = L"2026-07-28";
    inline constexpr wchar_t VersionKey[] = L"io.modelcontextprotocol/protocolVersion";
    inline constexpr wchar_t CapabilitiesKey[] = L"io.modelcontextprotocol/clientCapabilities";
    inline constexpr wchar_t InfoKey[] = L"io.modelcontextprotocol/clientInfo";
    inline constexpr wchar_t TasksKey[] = L"io.modelcontextprotocol/tasks";
    inline constexpr wchar_t Listen[] = L"subscriptions/listen";

    inline bool TaskId(const std::wstring& value)
    {
        return value.size() == 32 && value.find_first_not_of(L"0123456789abcdef") == std::wstring::npos;
    }

    inline bool TaskMethod(const std::wstring& method)
    {
        return method == L"tasks/get" || method == L"tasks/update" || method == L"tasks/cancel";
    }

    inline std::wstring SupportedVersions()
    {
        return L"[" + mcpjson::Quote(Revision) + L"," + mcpjson::Quote(SessionRevision) + L"]";
    }

    struct Headers
    {
        std::optional<std::string> Version;
        std::optional<std::string> Method;
        std::optional<std::string> Name;
        bool Session = false;
        bool Invalid = false;
    };

    inline bool HasMetadata(const std::wstring& params)
    {
        std::wstring meta, raw;
        if (!mcpjson::FindRawValue(params, L"_meta", &meta)) { return false; }
        return !mcpjson::IsObject(meta) || mcpjson::FindRawValue(meta, VersionKey, &raw) ||
            mcpjson::FindRawValue(meta, CapabilitiesKey, &raw) || mcpjson::FindRawValue(meta, InfoKey, &raw);
    }

    // Scan only the keys of an already validated JSON object. Nested fields
    // (including tool arguments) belong to their own schema.
    inline bool OnlyKeys(const std::wstring& object, std::initializer_list<const wchar_t*> allowed)
    {
        size_t pos = 0;
        mcpjson::SkipWhitespace(object, &pos);
        if (pos == object.size() || object[pos++] != L'{') { return false; }
        mcpjson::SkipWhitespace(object, &pos);
        while (pos < object.size() && object[pos] != L'}')
        {
            const size_t start = pos;
            if (!mcpjson::ScanString(object, &pos)) { return false; }
            const auto key = mcpjson::Unescape(object.substr(start, pos - start));
            if (std::find(allowed.begin(), allowed.end(), key) == allowed.end()) { return false; }
            mcpjson::SkipWhitespace(object, &pos);
            if (pos == object.size() || object[pos++] != L':') { return false; }
            mcpjson::SkipWhitespace(object, &pos);
            if (!mcpjson::ScanValue(object, pos, &pos)) { return false; }
            mcpjson::SkipWhitespace(object, &pos);
            if (pos < object.size() && object[pos] == L',')
            {
                ++pos;
                mcpjson::SkipWhitespace(object, &pos);
            }
        }
        return pos < object.size() && object[pos] == L'}';
    }

    // An empty elicitation declaration is the compatibility spelling for form.
    inline bool SupportsForm(const std::wstring& params)
    {
        std::wstring meta, capabilities, elicitation, form;
        return mcpjson::FindRawValue(params, L"_meta", &meta) &&
            mcpjson::FindRawValue(meta, CapabilitiesKey, &capabilities) &&
            mcpjson::FindRawValue(capabilities, L"elicitation", &elicitation) && mcpjson::IsObject(elicitation) &&
            (OnlyKeys(elicitation, {}) ||
                (mcpjson::FindRawValue(elicitation, L"form", &form) && mcpjson::IsObject(form)));
    }

    enum class LimitAction { Execute, Prompt, Decline, Cancel, Invalid };

    // This form needs no requestState. An accepted value has exactly the
    // authority of an ordinary explicit limit, subject to the same admission.
    inline LimitAction ResolveTimelineLimit(const std::wstring& params, std::wstring& arguments)
    {
        std::wstring responses, limit;
        const bool supplied = mcpjson::FindRawValue(params, L"inputResponses", &responses);
        size_t offset = 0;
        if (!mcpjson::FindRawValue(arguments, L"limit", &limit, &offset) ||
            limit.front() != L'"' || mcpjson::Unescape(limit) != L"ask")
        {
            return supplied ? LimitAction::Invalid : LimitAction::Execute;
        }
        if (arguments.size() > 4096 || !SupportsForm(params)) { return LimitAction::Invalid; }
        if (!supplied) { return LimitAction::Prompt; }
        if (!mcpjson::IsObject(responses)) { return LimitAction::Invalid; }
        std::wstring answer, action, content, raw;
        if (!mcpjson::FindRawValue(responses, L"window", &answer)) { return LimitAction::Prompt; }
        if (!mcpjson::GetString(answer, L"action", &action)) { return LimitAction::Invalid; }
        const bool hasContent = mcpjson::FindRawValue(answer, L"content", &content);
        if (!hasContent && action == L"decline") { return LimitAction::Decline; }
        if (!hasContent && action == L"cancel") { return LimitAction::Cancel; }
        if (action != L"accept" || !hasContent || !mcpjson::FindRawValue(content, L"limit", &raw) ||
            !OnlyKeys(content, {L"limit"}) || raw.empty() || raw.size() > 2 || raw.front() == L'0' ||
            raw.find_first_not_of(L"0123456789") != std::wstring::npos || (raw.size() == 2 && raw > L"64"))
        {
            return LimitAction::Invalid;
        }
        // Use the parsed member span, even for escaped keys or identical filter strings.
        arguments.replace(offset, limit.size(), mcpjson::Quote(raw));
        return LimitAction::Execute;
    }

    inline bool MatchesName(const std::string& header, const std::wstring& name)
    {
        if (header.empty() || name.empty()) { return false; }
        const auto bytes = mcpjson::WideToUtf8(name);
        if (header.compare(0, 9, "=?base64?") != 0 || header.compare(header.size() - 2, 2, "?=") != 0)
        {
            return header == bytes && std::all_of(header.begin(), header.end(),
                [](unsigned char c) { return c >= 0x20 && c <= 0x7e; });
        }
        if (header.size() <= 11) { return false; }
        const auto encoded = header.substr(9, header.size() - 11);
        // WinCrypt accepts whitespace in Base64. Require a canonical encoding
        // so every routing layer compares the same UTF-8 bytes.
        DWORD length = static_cast<DWORD>(encoded.size());
        std::string decoded(length, '\0');
        if (!CryptStringToBinaryA(encoded.data(), length, CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT,
                reinterpret_cast<BYTE*>(decoded.data()), &length, nullptr, nullptr)) { return false; }
        decoded.resize(length);
        if (decoded != bytes) { return false; }
        std::string canonical(encoded.size() + 1, '\0');
        DWORD capacity = static_cast<DWORD>(canonical.size());
        return CryptBinaryToStringA(reinterpret_cast<const BYTE*>(decoded.data()), length,
            CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, canonical.data(), &capacity) &&
            capacity == encoded.size() && canonical.compare(0, capacity, encoded) == 0;
    }

    struct Failure
    {
        int Code;
        const wchar_t* Message;
        std::wstring Data{};
    };

    // Re-encode strings so different JSON escapes cannot alias an active
    // token. Preserve integer precision and keep "0" distinct from 0.
    inline bool CorrelationKey(const std::wstring& raw, std::wstring& token)
    {
        if (raw.empty()) { return false; }
        if (raw.front() == L'"')
        {
            const auto value = mcpjson::Unescape(raw);
            if (value.size() > 256) { return false; }
            token = mcpjson::Quote(value);
            return true;
        }
        const size_t start = raw.front() == L'-' ? 1 : 0;
        if (raw.size() <= start || raw.size() - start > 256 ||
            raw.find_first_not_of(L"0123456789", start) != std::wstring::npos) { return false; }
        token = raw == L"-0" ? L"0" : raw;
        return true;
    }

    inline bool ProgressToken(const std::wstring& params, std::wstring& token)
    {
        std::wstring meta, raw;
        token.clear();
        if (!mcpjson::FindRawValue(params, L"_meta", &meta) ||
            !mcpjson::FindRawValue(meta, L"progressToken", &raw)) { return true; }
        return CorrelationKey(raw, token);
    }

    inline bool CancellationKey(const std::wstring& params, std::wstring& key)
    {
        std::wstring raw;
        return OnlyKeys(params, {L"requestId", L"reason", L"_meta"}) &&
            (!mcpjson::FindRawValue(params, L"reason", &raw) || (!raw.empty() && raw.front() == L'"')) &&
            (!mcpjson::FindRawValue(params, L"_meta", &raw) || mcpjson::IsObject(raw)) &&
            mcpjson::FindRawValue(params, L"requestId", &raw) && CorrelationKey(raw, key);
    }

    // The document parser has already rejected malformed JSON and duplicate
    // fields. Support a bounded set of distinct task IDs per stream.
    inline bool TaskFilter(const std::wstring& params, std::vector<std::wstring>& ids)
    {
        std::wstring filter, list;
        if (!OnlyKeys(params, {L"_meta", L"notifications"}) ||
            !mcpjson::FindRawValue(params, L"notifications", &filter) || !mcpjson::IsObject(filter) ||
            !mcpjson::FindRawValue(filter, L"taskIds", &list) || list.empty() || list.front() != L'[') { return false; }
        size_t pos = 1;
        for (;;)
        {
            mcpjson::SkipWhitespace(list, &pos);
            const auto start = pos;
            if (ids.size() == 8 || !mcpjson::ScanString(list, &pos)) { return false; }
            auto value = mcpjson::Unescape(list.substr(start, pos - start));
            if (!TaskId(value) || std::find(ids.begin(), ids.end(), value) != ids.end()) { return false; }
            ids.push_back(std::move(value));
            mcpjson::SkipWhitespace(list, &pos);
            if (pos == list.size()) { return false; }
            if (list[pos] == L']') { return true; }
            if (list[pos++] != L',') { return false; }
        }
    }

    inline std::optional<Failure> Validate(const Headers& headers, const std::wstring& body,
        const std::wstring& id, const std::wstring& method, const std::wstring& params, bool& tasks)
    {
        tasks = false;
        if (id == L"null" || (!id.empty() && id.front() != L'"' && id.find_first_of(L".eE") != std::wstring::npos) ||
            !OnlyKeys(body, {L"jsonrpc", L"id", L"method", L"params"}))
        {
            return Failure{-32600, L"invalid MCP request"};
        }
        const Failure mismatch{-32020, L"MCP routing headers missing or inconsistent"};
        if (headers.Invalid || !headers.Version || !headers.Method || *headers.Method != mcpjson::WideToUtf8(method) ||
            !std::all_of(headers.Method->begin(), headers.Method->end(), [](unsigned char c) { return c >= 0x21 && c <= 0x7e; }))
        {
            return mismatch;
        }
        std::wstring meta, requested, capabilities, info, value;
        if (!mcpjson::FindRawValue(params, L"_meta", &meta) || !mcpjson::IsObject(meta) ||
            !mcpjson::GetString(meta, VersionKey, &requested) ||
            !mcpjson::FindRawValue(meta, CapabilitiesKey, &capabilities) || !mcpjson::IsObject(capabilities))
        {
            return Failure{-32602, L"protocolVersion and clientCapabilities are required"};
        }
        if (mcpjson::FindRawValue(meta, InfoKey, &info) && (!mcpjson::IsObject(info) ||
            !mcpjson::GetString(info, L"name", &value) || !mcpjson::GetString(info, L"version", &value)))
        {
            return Failure{-32602, L"invalid clientInfo"};
        }
        if (*headers.Version != mcpjson::WideToUtf8(requested)) { return mismatch; }
        if (requested == SessionRevision)
        {
            return Failure{-32600, L"session protocol requires initialize without per-request metadata"};
        }
        if (requested != Revision)
        {
            return Failure{-32022, L"unsupported MCP revision",
                L"{\"supported\":" + SupportedVersions() + L",\"requested\":" + mcpjson::Quote(requested) + L"}"};
        }

        const bool tool = method == L"tools/call";
        const bool read = method == L"resources/read";
        const bool task = TaskMethod(method);
        std::wstring extensions, declaration;
        if (mcpjson::FindRawValue(capabilities, L"extensions", &extensions))
        {
            if (!mcpjson::IsObject(extensions)) { return Failure{-32602, L"invalid extensions"}; }
            if (mcpjson::FindRawValue(extensions, TasksKey, &declaration))
            {
                if (!mcpjson::IsObject(declaration)) { return Failure{-32602, L"invalid tasks capability"}; }
                tasks = true;
            }
        }
        if ((task || method == Listen) && !tasks)
        {
            return Failure{-32021, L"missing tasks capability",
                LR"({"requiredCapabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}}})"};
        }
        if (task)
        {
            if (!mcpjson::GetString(params, L"taskId", &value) || !TaskId(value))
            {
                return Failure{-32602, L"invalid task ID"};
            }
            if (!headers.Name || !MatchesName(*headers.Name, value)) { return mismatch; }
        }
        else if (tool || read || method == L"prompts/get")
        {
            if (!headers.Name || !mcpjson::GetString(params, read ? L"uri" : L"name", &value) ||
                !MatchesName(*headers.Name, value)) { return mismatch; }
        }
        else if (headers.Name) { return mismatch; }

        if (!task && !tool && !read && method != Listen && method != L"server/discover" && method != L"ping" &&
            method != L"tools/list" && method != L"resources/list" && method != L"resources/templates/list")
        {
            return Failure{-32601, L"method not found"};
        }
        if (id.empty()) { return Failure{-32600, L"request ID required"}; }
        if (method == Listen)
        {
            if (id.size() > 256) { return Failure{-32600, L"subscription ID too long"}; }
            return std::nullopt; // TaskFilter validates the filter once, before subscribing.
        }
        if (task)
        {
            if (method == L"tasks/update")
            {
                if (!OnlyKeys(params, {L"_meta", L"taskId", L"inputResponses"}) ||
                    !mcpjson::FindRawValue(params, L"inputResponses", &value) || !mcpjson::IsObject(value))
                {
                    return Failure{-32602, L"invalid task update"};
                }
            }
            else if (!OnlyKeys(params, {L"_meta", L"taskId"})) { return Failure{-32602, L"invalid task parameters"}; }
        }
        else if (tool)
        {
            if (value != L"timeline.query" && value != L"operations.get") { return Failure{-32602, L"unknown tool"}; }
            const bool allowed = value == L"timeline.query"
                ? OnlyKeys(params, {L"_meta", L"name", L"arguments", L"inputResponses"})
                : OnlyKeys(params, {L"_meta", L"name", L"arguments"});
            if (!allowed ||
                (mcpjson::FindRawValue(params, L"arguments", &value) && !mcpjson::IsObject(value)))
            {
                return Failure{-32602, L"invalid tool parameters"};
            }
        }
        else if (method == L"tools/list" || method == L"resources/list")
        {
            if (!OnlyKeys(params, {L"_meta", L"cursor"})) { return Failure{-32602, L"unexpected list parameters"}; }
        }
        else if (!(read ? OnlyKeys(params, {L"_meta", L"uri"}) : OnlyKeys(params, {L"_meta"})))
        {
            return Failure{-32602, L"unexpected parameters"};
        }
        return std::nullopt;
    }
}
