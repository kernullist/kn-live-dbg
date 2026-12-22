#include "AiProvider.h"
#include "AiModelCatalog.h"
#include "AiDisplay.h"

#include <winsock2.h>
#include <Windows.h>
#include <winhttp.h>
#include "DisclosureInput.h"
#include "EvidenceDisclosure.h"
#include "EvidencePrivacy.h"
#include "McpJson.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <climits>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <iomanip>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>

static const wchar_t* kDefaultCodexBaseUrl = L"https://chatgpt.com/backend-api/codex";
static const wchar_t* kDefaultDeepSeekBaseUrl = L"https://api.deepseek.com";
static const wchar_t* kDefaultOpenRouterBaseUrl = L"https://openrouter.ai/api/v1";
static constexpr wchar_t kRemotePolicyVariable[] = L"KNLIVEDBG_AI_REMOTE_POLICY";
static const wchar_t* kCodexOAuthTokenUrl = L"https://auth.openai.com/oauth/token";
static const wchar_t* kCodexOAuthClientId = L"app_EMoamEEZ73f0CkXaXp7hrann";

// A retained grant keeps its own marker alive. Restoring the same settings
// in this or another runtime can never recreate the previous identity.
struct AiDisclosureScope {};

class AiDisclosureGrant
{
public:
    std::shared_ptr<const AiDisclosureScope> Scope;
    std::wstring Id, Destination, Binding, Facts, FactsSha, ManifestSha, System, Access, Refresh;
    EvidenceDisclosurePackage Package;
    std::atomic<unsigned> State{0}; // 0 reviewed; 1 approved with intent; 2 consumed/revoked; 3 preparing intent.
};

static std::wstring Trim(const std::wstring& value)
{
    size_t begin = 0;
    size_t end = value.size();

    while (begin < end && iswspace(value[begin]) != 0)
    {
        ++begin;
    }

    while (end > begin && iswspace(value[end - 1]) != 0)
    {
        --end;
    }

    return value.substr(begin, end - begin);
}

static std::wstring ToLowerString(const std::wstring& value)
{
    std::wstring result = value;

    for (wchar_t& ch : result)
    {
        ch = static_cast<wchar_t>(towlower(ch));
    }

    return result;
}

static bool ParseRemotePolicy(const std::wstring& value, AiRemotePolicy& policy)
{
    const auto text = ToLowerString(Trim(value));
    if (text == L"allow" || text == L"allow-remote" || text == L"remote" || text == L"online")
    {
        policy = AiRemotePolicy::AllowRemote;
        return true;
    }
    if (text == L"local" || text == L"local-only" || text == L"block-remote")
    {
        policy = AiRemotePolicy::LocalOnly;
        return true;
    }
    if (text == L"offline")
    {
        policy = AiRemotePolicy::Offline;
        return true;
    }
    return false;
}

const wchar_t* AiProviderRuntime::ProviderBlockReason(AiProviderKind provider) const
{
    if (provider == AiProviderKind::Disabled || settings_.RemotePolicy == AiRemotePolicy::AllowRemote)
    {
        return nullptr;
    }
    if (settings_.RemotePolicy == AiRemotePolicy::LocalOnly)
    {
        return provider == AiProviderKind::CodexCli ? nullptr : L"AI provider is blocked by local-only policy";
    }
    return L"AI provider is blocked by offline policy";
}

static std::wstring GetEnvString(const wchar_t* name, bool* present = nullptr)
{
    std::wstring value;
    SetLastError(ERROR_SUCCESS);
    DWORD required = GetEnvironmentVariableW(name, nullptr, 0);
    if (present) { *present = required != 0 || GetLastError() != ERROR_ENVVAR_NOT_FOUND; }

    do
    {
        if (required == 0)
        {
            break;
        }

        std::wstring buffer(required, L'\0');
        DWORD written = GetEnvironmentVariableW(name, &buffer[0], required);
        if (written == 0 || written >= required)
        {
            break;
        }

        buffer.resize(written);
        value = Trim(buffer);
    } while (false);

    return value;
}

static std::wstring ExpandEnvironment(const std::wstring& value)
{
    std::wstring expanded = value;
    DWORD required = ExpandEnvironmentStringsW(value.c_str(), nullptr, 0);

    do
    {
        if (required == 0)
        {
            break;
        }

        std::wstring buffer(required, L'\0');
        DWORD written = ExpandEnvironmentStringsW(value.c_str(), &buffer[0], required);
        if (written == 0 || written > required)
        {
            break;
        }

        if (written > 0)
        {
            buffer.resize(written - 1);
            expanded = buffer;
        }
    } while (false);

    return expanded;
}

static std::wstring JoinPath(const std::wstring& left, const std::wstring& right)
{
    std::wstring result = left;

    if (!result.empty() && result.back() != L'\\' && result.back() != L'/')
    {
        result += L"\\";
    }

    result += right;
    return result;
}

static std::wstring UserProfilePath()
{
    std::wstring profile = GetEnvString(L"USERPROFILE");

    if (profile.empty())
    {
        std::wstring drive = GetEnvString(L"HOMEDRIVE");
        std::wstring path = GetEnvString(L"HOMEPATH");
        if (!drive.empty() && !path.empty())
        {
            profile = drive + path;
        }
    }

    return profile;
}

static constexpr size_t kMaxSettingsBytes = 1024 * 1024;
struct SettingsFileVersion
{
    FILE_ID_INFO Id{};
    DWORD Attributes = 0;
};
static bool IsMissingSettingsFile(const std::wstring& path, DWORD openError)
{
    if (openError != ERROR_FILE_NOT_FOUND && openError != ERROR_PATH_NOT_FOUND) { return false; }
    // A partially completed Windows replacement can leave the prior policy
    // under its recovery name. Do not select the absent-file default then.
    WIN32_FIND_DATAW found{};
    const auto search = FindFirstFileW((path + L".kn-ai-*.previous").c_str(), &found);
    if (search != INVALID_HANDLE_VALUE) { FindClose(search); return false; }
    const auto result = GetLastError();
    return result == ERROR_FILE_NOT_FOUND || result == ERROR_PATH_NOT_FOUND;
}
static bool ReadTextFileUtf8OrWide(const std::wstring& path, std::wstring* output, bool* missing = nullptr,
    SettingsFileVersion* version = nullptr)
{
    bool ok = false;
    HANDLE file = INVALID_HANDLE_VALUE;
    if (missing) { *missing = false; }

    do
    {
        if (output == nullptr || path.empty())
        {
            break;
        }

        file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (file == INVALID_HANDLE_VALUE)
        {
            const auto error = GetLastError();
            if (missing) { *missing = IsMissingSettingsFile(path, error); }
            break;
        }
        FILE_ATTRIBUTE_TAG_INFO info{};
        if (GetFileType(file) != FILE_TYPE_DISK || !GetFileInformationByHandleEx(file, FileAttributeTagInfo, &info, sizeof(info)) ||
            (info.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)))
        {
            break;
        }
        if (version)
        {
            if (!GetFileInformationByHandleEx(file, FileIdInfo, &version->Id, sizeof(version->Id))) { break; }
            version->Attributes = info.FileAttributes;
        }

        LARGE_INTEGER size = {};
        if (!GetFileSizeEx(file, &size) || size.QuadPart < 0 || static_cast<ULONGLONG>(size.QuadPart) > kMaxSettingsBytes)
        {
            break;
        }

        std::string bytes;
        bytes.resize(static_cast<size_t>(size.QuadPart));
        DWORD read = 0;
        if (!bytes.empty() && !ReadFile(file, &bytes[0], static_cast<DWORD>(bytes.size()), &read, nullptr))
        {
            break;
        }
        if (read != bytes.size()) { break; }
        if (bytes.empty())
        {
            output->clear();
            ok = true;
            break;
        }

        const bool little = bytes.compare(0, 2, "\xff\xfe") == 0;
        if (little || bytes.compare(0, 2, "\xfe\xff") == 0)
        {
            if ((bytes.size() % 2) != 0) { break; }
            std::wstring text;
            text.reserve(bytes.size()/2 - 1);
            for (size_t i = 2; i < bytes.size(); i += 2)
            {
                const unsigned low = static_cast<unsigned char>(bytes[little ? i : i+1]);
                const unsigned high = static_cast<unsigned char>(bytes[little ? i+1 : i]);
                text.push_back(static_cast<wchar_t>(low | (high << 8)));
            }
            if (text.find(L'\0') != std::wstring::npos || mcpjson::SanitizeUtf16(text) != text) { break; }
            *output = std::move(text);
            ok = true;
            break;
        }
        if (bytes.find('\0') != std::string::npos) { break; }
        int required = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(), static_cast<int>(bytes.size()), nullptr, 0);
        if (required <= 0)
        {
            if (bytes.compare(0, 3, "\xef\xbb\xbf") == 0) { break; }
            required = MultiByteToWideChar(CP_ACP, 0, bytes.data(), static_cast<int>(bytes.size()), nullptr, 0);
            if (required <= 0)
            {
                break;
            }

            std::wstring text(required, L'\0');
            MultiByteToWideChar(CP_ACP, 0, bytes.data(), static_cast<int>(bytes.size()), &text[0], required);
            *output = text;
            ok = true;
            break;
        }

        std::wstring text(required, L'\0');
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(), static_cast<int>(bytes.size()), &text[0], required);
        *output = text;
        ok = true;
    } while (false);

    if (file != INVALID_HANDLE_VALUE)
    {
        CloseHandle(file);
    }

    return ok;
}

static std::string WideToUtf8(const std::wstring& value, DWORD conversionFlags = 0)
{
    std::string result;

    do
    {
        if (value.empty() || value.size() > static_cast<size_t>(INT_MAX))
        {
            break;
        }

        int required = WideCharToMultiByte(CP_UTF8, conversionFlags, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
        if (required <= 0)
        {
            break;
        }

        result.resize(required);
        if (WideCharToMultiByte(CP_UTF8, conversionFlags, value.data(), static_cast<int>(value.size()), result.data(),
            required, nullptr, nullptr) != required) { result.clear(); }
    } while (false);

    return result;
}

static std::wstring Utf8ToWide(const std::string& value)
{
    std::wstring result;

    do
    {
        if (value.empty())
        {
            break;
        }

        int required = MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0);
        if (required <= 0)
        {
            required = MultiByteToWideChar(CP_ACP, 0, value.data(), static_cast<int>(value.size()), nullptr, 0);
            if (required <= 0)
            {
                break;
            }

            result.resize(required);
            MultiByteToWideChar(CP_ACP, 0, value.data(), static_cast<int>(value.size()), &result[0], required);
            break;
        }

        result.resize(required);
        MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), &result[0], required);
    } while (false);

    return result;
}

static bool IsDotEnvName(const std::wstring& name)
{
    bool ok = !name.empty();

    for (wchar_t ch : name)
    {
        if ((ch >= L'A' && ch <= L'Z') ||
            (ch >= L'a' && ch <= L'z') ||
            (ch >= L'0' && ch <= L'9') ||
            ch == L'_')
        {
            continue;
        }

        ok = false;
        break;
    }

    return ok;
}

static std::wstring TrimUnquotedDotEnvValue(const std::wstring& value)
{
    std::wstring result = value;

    for (size_t index = 0; index < result.size(); ++index)
    {
        if (result[index] == L'#' && (index == 0 || iswspace(result[index - 1]) != 0))
        {
            result = result.substr(0, index);
            break;
        }
    }

    return Trim(result);
}

static std::wstring DecodeQuotedDotEnvValue(const std::wstring& value)
{
    std::wstring result;

    do
    {
        std::wstring text = Trim(value);
        if (text.size() < 2)
        {
            result = text;
            break;
        }

        wchar_t quote = text.front();
        if ((quote != L'\'' && quote != L'\"') || text.back() != quote)
        {
            result = TrimUnquotedDotEnvValue(text);
            break;
        }

        std::wstring inner = text.substr(1, text.size() - 2);
        if (quote == L'\'')
        {
            result = inner;
            break;
        }

        for (size_t index = 0; index < inner.size(); ++index)
        {
            wchar_t ch = inner[index];
            if (ch != L'\\' || index + 1 >= inner.size())
            {
                result += ch;
                continue;
            }

            wchar_t escaped = inner[++index];
            switch (escaped)
            {
            case L'n':
                result += L'\n';
                break;
            case L'r':
                result += L'\r';
                break;
            case L't':
                result += L'\t';
                break;
            case L'\"':
            case L'\\':
                result += escaped;
                break;
            default:
                result += escaped;
                break;
            }
        }
    } while (false);

    return result;
}

static bool ParseDotEnvLine(const std::wstring& line, std::wstring* name, std::wstring* value)
{
    bool ok = false;

    do
    {
        if (name == nullptr || value == nullptr)
        {
            break;
        }

        std::wstring text = Trim(line);
        if (!text.empty() && text.front() == static_cast<wchar_t>(0xfeff))
        {
            text.erase(text.begin());
            text = Trim(text);
        }

        if (text.empty() || text.front() == L'#')
        {
            break;
        }

        const std::wstring exportPrefix = L"export ";
        if (text.rfind(exportPrefix, 0) == 0)
        {
            text = Trim(text.substr(exportPrefix.size()));
        }

        size_t equals = text.find(L'=');
        if (equals == std::wstring::npos)
        {
            break;
        }

        std::wstring parsedName = Trim(text.substr(0, equals));
        if (!IsDotEnvName(parsedName))
        {
            break;
        }

        *name = _wcsicmp(parsedName.c_str(), kRemotePolicyVariable) == 0 ? kRemotePolicyVariable : parsedName;
        *value = DecodeQuotedDotEnvValue(text.substr(equals + 1));
        ok = true;
    } while (false);

    return ok;
}

static std::string JsonEscape(const std::wstring& value)
{
    std::string utf8 = WideToUtf8(value);
    std::ostringstream out;

    for (unsigned char ch : utf8)
    {
        switch (ch)
        {
        case '\"':
            out << "\\\"";
            break;
        case '\\':
            out << "\\\\";
            break;
        case '\b':
            out << "\\b";
            break;
        case '\f':
            out << "\\f";
            break;
        case '\n':
            out << "\\n";
            break;
        case '\r':
            out << "\\r";
            break;
        case '\t':
            out << "\\t";
            break;
        default:
            if (ch < 0x20)
            {
                out << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(ch);
            }
            else
            {
                out << static_cast<char>(ch);
            }
            break;
        }
    }

    return out.str();
}

static bool ParseJsonStringAt(const std::wstring& text, size_t quote, std::wstring* value, size_t* next)
{
    bool ok = false;
    std::wstring result;

    do
    {
        if (value == nullptr || quote >= text.size() || text[quote] != L'\"')
        {
            break;
        }

        for (size_t index = quote + 1; index < text.size(); ++index)
        {
            wchar_t ch = text[index];
            if (ch == L'\"')
            {
                *value = result;
                if (next != nullptr)
                {
                    *next = index + 1;
                }
                ok = true;
                break;
            }

            if (ch != L'\\' || index + 1 >= text.size())
            {
                result += ch;
                continue;
            }

            wchar_t escaped = text[++index];
            switch (escaped)
            {
            case L'\"':
            case L'\\':
            case L'/':
                result += escaped;
                break;
            case L'b':
                result += L'\b';
                break;
            case L'f':
                result += L'\f';
                break;
            case L'n':
                result += L'\n';
                break;
            case L'r':
                result += L'\r';
                break;
            case L't':
                result += L'\t';
                break;
            case L'u':
                if (index + 4 < text.size())
                {
                    wchar_t* end = nullptr;
                    std::wstring hex = text.substr(index + 1, 4);
                    unsigned long code = wcstoul(hex.c_str(), &end, 16);
                    if (end != nullptr && *end == L'\0')
                    {
                        result += static_cast<wchar_t>(code);
                        index += 4;
                    }
                }
                break;
            default:
                result += escaped;
                break;
            }
        }
    } while (false);

    return ok;
}

static bool ExtractJsonString(const std::wstring& text, const std::wstring& key, std::wstring* value)
{
    bool ok = false;
    std::wstring pattern = L"\"" + key + L"\"";
    size_t pos = 0;

    do
    {
        if (value == nullptr || key.empty())
        {
            break;
        }

        while ((pos = text.find(pattern, pos)) != std::wstring::npos)
        {
            size_t colon = text.find(L':', pos + pattern.size());
            if (colon == std::wstring::npos)
            {
                break;
            }

            size_t quote = colon + 1;
            while (quote < text.size() && iswspace(text[quote]) != 0)
            {
                ++quote;
            }

            if (quote < text.size() && text[quote] == L'\"')
            {
                ok = ParseJsonStringAt(text, quote, value, nullptr);
                break;
            }

            pos = colon + 1;
        }
    } while (false);

    return ok;
}

static std::wstring ExtractProviderError(const std::wstring& body)
{
    std::wstring message;

    if (!ExtractJsonString(body, L"message", &message))
    {
        message = Trim(body);
    }

    if (message.size() > 512)
    {
        message = message.substr(0, 512) + L"...";
    }

    return message;
}

static bool ExtractJsonObjectAt(
    const std::wstring& text,
    size_t openBrace,
    std::wstring* object,
    size_t* end)
{
    bool ok = false;

    do
    {
        if (object == nullptr || openBrace >= text.size() || text[openBrace] != L'{')
        {
            break;
        }

        int depth = 0;
        bool inString = false;
        bool escaped = false;
        for (size_t index = openBrace; index < text.size(); ++index)
        {
            wchar_t ch = text[index];
            if (inString)
            {
                if (escaped)
                {
                    escaped = false;
                }
                else if (ch == L'\\')
                {
                    escaped = true;
                }
                else if (ch == L'\"')
                {
                    inString = false;
                }

                continue;
            }

            if (ch == L'\"')
            {
                inString = true;
            }
            else if (ch == L'{')
            {
                ++depth;
            }
            else if (ch == L'}')
            {
                --depth;
                if (depth == 0)
                {
                    *object = text.substr(openBrace, index - openBrace + 1);
                    if (end != nullptr)
                    {
                        *end = index + 1;
                    }

                    ok = true;
                    break;
                }
            }
        }
    } while (false);

    return ok;
}

static bool FindJsonKeyColon(
    const std::wstring& text,
    const std::wstring& key,
    size_t from,
    size_t* colon)
{
    bool ok = false;
    const std::wstring pattern = L"\"" + key + L"\"";
    size_t pos = from;

    while ((pos = text.find(pattern, pos)) != std::wstring::npos)
    {
        size_t after = pos + pattern.size();
        while (after < text.size() && iswspace(text[after]) != 0)
        {
            ++after;
        }

        if (after < text.size() && text[after] == L':')
        {
            if (colon != nullptr)
            {
                *colon = after;
            }

            ok = true;
            break;
        }

        ++pos;
    }

    return ok;
}

static size_t SkipJsonWhitespace(const std::wstring& text, size_t index)
{
    while (index < text.size() && iswspace(text[index]) != 0)
    {
        ++index;
    }

    return index;
}

static bool FindDirectJsonKeyValue(
    const std::wstring& object,
    const std::wstring& key,
    size_t* valueIndex)
{
    bool ok = false;

    do
    {
        if (valueIndex == nullptr || object.empty() || object[0] != L'{' || key.empty())
        {
            break;
        }

        const std::wstring pattern = L"\"" + key + L"\"";
        int depth = 0;
        bool inString = false;
        bool escaped = false;
        for (size_t index = 0; index < object.size(); ++index)
        {
            const wchar_t ch = object[index];
            if (inString)
            {
                if (escaped)
                {
                    escaped = false;
                }
                else if (ch == L'\\')
                {
                    escaped = true;
                }
                else if (ch == L'\"')
                {
                    inString = false;
                }

                continue;
            }

            if (ch == L'\"')
            {
                bool matchedKey = false;
                if (depth == 1 &&
                    index + pattern.size() <= object.size() &&
                    object.compare(index, pattern.size(), pattern) == 0)
                {
                    size_t after = SkipJsonWhitespace(object, index + pattern.size());
                    if (after < object.size() && object[after] == L':')
                    {
                        *valueIndex = SkipJsonWhitespace(object, after + 1);
                        matchedKey = true;
                        ok = *valueIndex < object.size();
                    }
                }

                if (matchedKey)
                {
                    break;
                }

                inString = true;
                continue;
            }

            if (ch == L'{')
            {
                ++depth;
            }
            else if (ch == L'}')
            {
                --depth;
                if (depth <= 0)
                {
                    break;
                }
            }
        }
    } while (false);

    return ok;
}

static bool ExtractDirectJsonString(
    const std::wstring& object,
    const std::wstring& key,
    std::wstring* value)
{
    bool ok = false;
    size_t valueIndex = 0;

    do
    {
        if (value == nullptr || !FindDirectJsonKeyValue(object, key, &valueIndex))
        {
            break;
        }

        if (object[valueIndex] != L'\"')
        {
            break;
        }

        ok = ParseJsonStringAt(object, valueIndex, value, nullptr);
    } while (false);

    return ok;
}

static bool IsReasoningPartType(const std::wstring& type)
{
    const std::wstring lowered = ToLowerString(Trim(type));
    return lowered.find(L"reason") != std::wstring::npos ||
           lowered.find(L"think") != std::wstring::npos;
}

static bool ExtractNamedJsonObject(
    const std::wstring& text,
    const std::wstring& key,
    std::wstring* object)
{
    bool ok = false;
    size_t colon = 0;

    do
    {
        if (!FindJsonKeyColon(text, key, 0, &colon))
        {
            break;
        }

        size_t open = SkipJsonWhitespace(text, colon + 1);
        if (!ExtractJsonObjectAt(text, open, object, nullptr))
        {
            break;
        }

        ok = true;
    } while (false);

    return ok;
}

static bool ExtractFirstArrayObject(
    const std::wstring& text,
    const std::wstring& key,
    std::wstring* object)
{
    bool ok = false;
    size_t colon = 0;

    do
    {
        if (!FindJsonKeyColon(text, key, 0, &colon))
        {
            break;
        }

        size_t open = SkipJsonWhitespace(text, colon + 1);
        if (open >= text.size() || text[open] != L'[')
        {
            break;
        }

        size_t cursor = open + 1;
        while (cursor < text.size() && text[cursor] != L'{' && text[cursor] != L']')
        {
            ++cursor;
        }

        if (!ExtractJsonObjectAt(text, cursor, object, nullptr))
        {
            break;
        }

        ok = true;
    } while (false);

    return ok;
}

static bool ExtractMessageContent(const std::wstring& message, std::wstring* content)
{
    bool ok = false;
    size_t value = 0;

    do
    {
        if (content == nullptr || !FindDirectJsonKeyValue(message, L"content", &value))
        {
            break;
        }

        if (message[value] == L'n')
        {
            break;
        }

        if (message[value] == L'\"')
        {
            ok = ParseJsonStringAt(message, value, content, nullptr);
            break;
        }

        if (message[value] != L'[')
        {
            break;
        }

        std::wstring combined;
        size_t cursor = value + 1;
        for (;;)
        {
            while (cursor < message.size() &&
                   message[cursor] != L'{' &&
                   message[cursor] != L']')
            {
                ++cursor;
            }

            if (cursor >= message.size() || message[cursor] == L']')
            {
                break;
            }

            std::wstring part;
            size_t end = 0;
            if (!ExtractJsonObjectAt(message, cursor, &part, &end))
            {
                break;
            }

            cursor = end;
            std::wstring type;
            ExtractDirectJsonString(part, L"type", &type);
            if (IsReasoningPartType(type))
            {
                continue;
            }

            std::wstring text;
            if (ExtractDirectJsonString(part, L"text", &text) && !Trim(text).empty())
            {
                combined += text;
            }
        }

        if (Trim(combined).empty())
        {
            break;
        }

        *content = combined;
        ok = true;
    } while (false);

    return ok;
}

static bool FinishReasonIsTruncated(const std::wstring& reason)
{
    std::wstring text = ToLowerString(Trim(reason));
    return text == L"length" ||
           text == L"max_tokens" ||
           text == L"max_output_tokens" ||
           text == L"incomplete";
}

static void ApplyFinishReasonFlag(const std::wstring& object, bool* truncated)
{
    if (truncated == nullptr)
    {
        return;
    }

    std::wstring reason;
    if (ExtractDirectJsonString(object, L"finish_reason", &reason) ||
        ExtractDirectJsonString(object, L"native_finish_reason", &reason) ||
        ExtractDirectJsonString(object, L"status", &reason))
    {
        if (FinishReasonIsTruncated(reason))
        {
            *truncated = true;
        }
    }
}

static bool ExtractAssistantFromOutputArray(const std::wstring& body, std::wstring* text)
{
    bool ok = false;
    size_t colon = 0;

    do
    {
        if (text == nullptr || !FindJsonKeyColon(body, L"output", 0, &colon))
        {
            break;
        }

        size_t open = SkipJsonWhitespace(body, colon + 1);
        if (open >= body.size() || body[open] != L'[')
        {
            break;
        }

        std::wstring combined;
        size_t cursor = open + 1;
        for (;;)
        {
            while (cursor < body.size() &&
                   body[cursor] != L'{' &&
                   body[cursor] != L']')
            {
                ++cursor;
            }

            if (cursor >= body.size() || body[cursor] == L']')
            {
                break;
            }

            std::wstring part;
            size_t end = 0;
            if (!ExtractJsonObjectAt(body, cursor, &part, &end))
            {
                break;
            }

            cursor = end;
            std::wstring type;
            ExtractDirectJsonString(part, L"type", &type);
            if (IsReasoningPartType(type))
            {
                continue;
            }

            std::wstring piece;
            const std::wstring lowered = ToLowerString(Trim(type));
            if (lowered == L"output_text" || lowered == L"text")
            {
                if (ExtractDirectJsonString(part, L"text", &piece) && !Trim(piece).empty())
                {
                    combined += piece;
                }

                continue;
            }

            if (ExtractMessageContent(part, &piece) && !Trim(piece).empty())
            {
                combined += piece;
            }
        }

        if (Trim(combined).empty())
        {
            break;
        }

        *text = combined;
        ok = true;
    } while (false);

    return ok;
}

static std::wstring ExtractAssistantText(const std::wstring& body, bool* truncated)
{
    std::wstring text;

    if (truncated != nullptr)
    {
        *truncated = false;
    }

    do
    {
        std::wstring choice;
        if (ExtractFirstArrayObject(body, L"choices", &choice))
        {
            ApplyFinishReasonFlag(choice, truncated);

            std::wstring message;
            if (ExtractNamedJsonObject(choice, L"message", &message))
            {
                if (ExtractMessageContent(message, &text) && !Trim(text).empty())
                {
                    break;
                }
            }
            else if (ExtractDirectJsonString(choice, L"text", &text) && !Trim(text).empty())
            {
                break;
            }
        }

        if (ExtractAssistantFromOutputArray(body, &text) && !Trim(text).empty())
        {
            ApplyFinishReasonFlag(body, truncated);
            break;
        }

        if (ExtractDirectJsonString(body, L"output_text", &text) && !Trim(text).empty())
        {
            ApplyFinishReasonFlag(body, truncated);
            break;
        }

        text.clear();
    } while (false);

    return Trim(text);
}

static std::wstring EnsureScheme(const std::wstring& value, const std::wstring& scheme)
{
    std::wstring result = Trim(value);

    if (!result.empty() && result.find(L"://") == std::wstring::npos)
    {
        result = scheme + L"://" + result;
    }

    while (!result.empty() && result.back() == L'/')
    {
        result.pop_back();
    }

    return result;
}

static bool EndsWithNoCase(const std::wstring& value, const std::wstring& suffix)
{
    bool result = false;

    if (value.size() >= suffix.size())
    {
        std::wstring tail = value.substr(value.size() - suffix.size());
        result = ToLowerString(tail) == ToLowerString(suffix);
    }

    return result;
}

static std::wstring OpenAICompatibleUrl(AiProviderKind provider, const std::wstring& baseUrl)
{
    std::wstring base = Trim(baseUrl);
    std::wstring url;

    if (provider == AiProviderKind::DeepSeek)
    {
        if (base.empty())
        {
            base = kDefaultDeepSeekBaseUrl;
        }
        base = EnsureScheme(base, L"https");
        if (EndsWithNoCase(base, L"/chat/completions") || EndsWithNoCase(base, L"/v1/chat/completions"))
        {
            url = base;
        }
        else if (EndsWithNoCase(base, L"/v1"))
        {
            url = base.substr(0, base.size() - 3) + L"/chat/completions";
        }
        else
        {
            url = base + L"/chat/completions";
        }
    }
    else
    {
        if (base.empty())
        {
            base = kDefaultOpenRouterBaseUrl;
        }
        base = EnsureScheme(base, L"https");
        if (EndsWithNoCase(base, L"/chat/completions") || EndsWithNoCase(base, L"/v1/chat/completions"))
        {
            url = base;
        }
        else if (EndsWithNoCase(base, L"/v1"))
        {
            url = base + L"/chat/completions";
        }
        else
        {
            url = base + L"/v1/chat/completions";
        }
    }

    return url;
}

static std::wstring CodexApiUrl(const std::wstring& baseUrl)
{
    std::wstring base = Trim(baseUrl);

    if (base.empty())
    {
        base = kDefaultCodexBaseUrl;
    }

    base = EnsureScheme(base, L"https");
    if (!EndsWithNoCase(base, L"/responses"))
    {
        base += L"/responses";
    }

    return base;
}

struct HttpResult
{
    uint32_t StatusCode;
    std::wstring Body;
};

static constexpr size_t kMaxHttpResponseBytes = 8u * 1024u * 1024u;

// The caller and the request each hold one reference. HANDLE_CLOSING releases
// the request reference, keeping buffers alive after timeout cancellation.
struct HttpAsyncState
{
    std::atomic<unsigned> References{1};
    std::atomic<DWORD> Status{0};
    std::atomic<DWORD> Error{0};
    std::atomic<DWORD> Bytes{0};
    HANDLE Completed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    char Buffer[8192] = {};
    std::string UploadBody;
    std::wstring Headers;

    ~HttpAsyncState()
    {
        if (Completed != nullptr)
        {
            CloseHandle(Completed);
        }
    }

    void Release()
    {
        if (References.fetch_sub(1) == 1)
        {
            delete this;
        }
    }

    void Reset()
    {
        ResetEvent(Completed);
        Status.store(0);
        Error.store(0);
        Bytes.store(0);
    }
};

static void CALLBACK HttpStatusCallback(HINTERNET, DWORD_PTR context, DWORD status,
    void* information, DWORD informationLength)
{
    auto* state = reinterpret_cast<HttpAsyncState*>(context);
    if (state == nullptr)
    {
        return;
    }
    if (status == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING)
    {
        state->Release();
        return;
    }
    if (status == WINHTTP_CALLBACK_STATUS_REQUEST_ERROR)
    {
        const auto* result = static_cast<const WINHTTP_ASYNC_RESULT*>(information);
        state->Error.store(result != nullptr && informationLength >= sizeof(*result) ?
            result->dwError : ERROR_GEN_FAILURE);
    }
    else if (status != WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE &&
        status != WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE && status != WINHTTP_CALLBACK_STATUS_READ_COMPLETE)
    {
        return;
    }
    state->Bytes.store(status == WINHTTP_CALLBACK_STATUS_READ_COMPLETE ? informationLength : 0);
    state->Status.store(status);
    SetEvent(state->Completed);
}

static bool WaitHttpOperation(HttpAsyncState* state, ULONGLONG started, ULONGLONG timeoutMs,
    DWORD expected, std::wstring* error)
{
    const ULONGLONG elapsed = GetTickCount64() - started;
    const DWORD wait = elapsed >= timeoutMs ? WAIT_TIMEOUT : WaitForSingleObject(state->Completed,
        static_cast<DWORD>((std::min)(timeoutMs - elapsed, static_cast<ULONGLONG>(MAXDWORD - 1))));
    if (wait != WAIT_OBJECT_0 || GetTickCount64() - started >= timeoutMs)
    {
        if (error != nullptr)
        {
            *error = L"AI HTTP response timed out or wait failed";
        }
        return false;
    }
    if (state->Status.load() != expected)
    {
        if (error != nullptr)
        {
            *error = L"AI HTTP operation failed: " + std::to_wstring(state->Error.load());
        }
        return false;
    }
    return true;
}

template<typename Reader, typename Clock>
static bool ReadHttpResponseBody(Reader&& reader, Clock&& clock, ULONGLONG started,
    ULONGLONG timeoutMs, std::string* body, std::wstring* error,
    size_t maxBytes = kMaxHttpResponseBytes, size_t expectedBytes = static_cast<size_t>(-1))
{
    body->clear();
    for (;;)
    {
        const ULONGLONG elapsed = clock() - started;
        if (elapsed >= timeoutMs)
        {
            if (error != nullptr)
            {
                *error = L"AI HTTP response timed out";
            }
            return false;
        }
        const int remaining = static_cast<int>((std::min)(timeoutMs - elapsed, 0x7fffffffull));
        char chunk[8192];
        DWORD read = 0;
        if (!reader(chunk, static_cast<DWORD>(sizeof(chunk)), &read, remaining))
        {
            return false;
        }
        if (clock() - started >= timeoutMs)
        {
            if (error != nullptr)
            {
                *error = L"AI HTTP response timed out";
            }
            return false;
        }
        if (read > sizeof(chunk) || body->size() > maxBytes || read > maxBytes - body->size())
        {
            if (error != nullptr)
            {
                *error = L"AI HTTP response exceeded capture limit";
            }
            return false;
        }
        if (read == 0)
        {
            if (expectedBytes != static_cast<size_t>(-1) && body->size() != expectedBytes)
            {
                if (error != nullptr)
                {
                    *error = L"AI HTTP response body is incomplete";
                }
                return false;
            }
            return true;
        }
        body->append(chunk, read);
    }
}

bool AiProviderRuntime::HttpResponseBodySelfTest()
{
    for (unsigned scenario = 0; scenario < 7; ++scenario)
    {
        ULONGLONG now = 0;
        unsigned reads = 0;
        std::string body;
        std::wstring error;
        auto reader = [&](char* chunk, DWORD capacity, DWORD* read, int remaining)
        {
            if (remaining <= 0 || remaining > 1000)
            {
                return false;
            }
            ++reads;
            *read = reads == 1 && scenario != 0 ? 8u : 0u;
            if (scenario == 2 && reads == 2)
            {
                *read = 1;
            }
            if (scenario == 3 && reads == 2)
            {
                return false;
            }
            if (scenario == 4)
            {
                now += 1000;
            }
            if (scenario == 5)
            {
                *read = capacity + 1;
            }
            if (scenario == 6 && reads == 1)
            {
                *read = 7;
            }
            memset(chunk, 'x', capacity);
            return true;
        };
        const auto clock = [&]()
        {
            return now;
        };
        const bool ok = ReadHttpResponseBody(reader, clock, 0, 1000, &body, &error, 8,
            scenario == 6 ? 8 : static_cast<size_t>(-1));
        if (ok != (scenario < 2) || body.size() > 8 || reads > 2 ||
            (scenario == 0 && !body.empty()) || (scenario == 1 && body != std::string(8, 'x')))
        {
            return false;
        }
    }
    return true;
}

static bool ParseAiHttpDestination(const std::wstring& url, URL_COMPONENTS& parts, std::wstring* error)
{
    parts = {};
    parts.dwStructSize = sizeof(parts);
    parts.dwSchemeLength = parts.dwHostNameLength = parts.dwUrlPathLength = static_cast<DWORD>(-1);
    parts.dwExtraInfoLength = static_cast<DWORD>(-1);
    if (url.empty() || url.size() > MAXDWORD ||
        ai_display::ContainsControl(url) ||
        !WinHttpCrackUrl(url.c_str(), static_cast<DWORD>(url.size()), ICU_REJECT_USERPWD, &parts) || !parts.dwHostNameLength)
    {
        if (error) { *error = L"Invalid AI provider URL or embedded credentials"; }
        return false;
    }
    const std::wstring_view host(parts.lpszHostName, parts.dwHostNameLength);
    const bool loopback = host == L"127.0.0.1" || host == L"::1" || host == L"[::1]";
    if (parts.nScheme != INTERNET_SCHEME_HTTPS && !(parts.nScheme == INTERNET_SCHEME_HTTP && loopback))
    {
        if (error) { *error = L"AI provider requires HTTPS or HTTP on an explicit numeric loopback address"; }
        return false;
    }
    return true;
}

static bool CheckAiBaseUrl(const std::wstring& baseUrl, std::wstring* error)
{
    if (baseUrl.empty()) { return true; }
    URL_COMPONENTS parts{};
    return ParseAiHttpDestination(EnsureScheme(baseUrl, L"https"), parts, error);
}

static std::wstring DescribeAiBaseUrl(const std::wstring& baseUrl)
{
    if (baseUrl.empty()) { return L"(default)"; }
    if (!CheckAiBaseUrl(baseUrl, nullptr)) { return L"(invalid provider URL)"; }
    const auto extra = baseUrl.find_first_of(L"?#");
    return extra == std::wstring::npos ? baseUrl : baseUrl.substr(0, extra) + L" (query or fragment omitted)";
}

static bool HttpRequest(
    const wchar_t* method,
    const std::wstring& url,
    const std::wstring& headers,
    const std::string& body,
    uint32_t timeoutSeconds,
    HttpResult* result,
    std::wstring* error)
{
    bool ok = false;
    HINTERNET session = nullptr;
    HINTERNET connect = nullptr;
    HINTERNET request = nullptr;
    HttpAsyncState* async = nullptr;

    do
    {
        if (result == nullptr)
        {
            break;
        }

        URL_COMPONENTS parts{};
        if (!ParseAiHttpDestination(url, parts, error))
        {
            break;
        }

        std::wstring host(parts.lpszHostName, parts.dwHostNameLength);
        std::wstring path(parts.lpszUrlPath, parts.dwUrlPathLength);
        if (parts.dwExtraInfoLength > 0)
        {
            path.append(parts.lpszExtraInfo, parts.dwExtraInfoLength);
        }
        if (path.empty())
        {
            path = L"/";
        }

        // A permitted plaintext loopback request must also connect directly to that host.
        const DWORD accessType = parts.nScheme == INTERNET_SCHEME_HTTP ? WINHTTP_ACCESS_TYPE_NO_PROXY : WINHTTP_ACCESS_TYPE_DEFAULT_PROXY;
        session = WinHttpOpen(L"KnLiveDbg/ai", accessType,
            WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, WINHTTP_FLAG_ASYNC);
        if (session == nullptr)
        {
            if (error != nullptr)
            {
                *error = L"WinHttpOpen failed";
            }
            break;
        }

        const ULONGLONG timeoutMs = static_cast<ULONGLONG>((std::max)(timeoutSeconds, 1u)) * 1000;
        const int timeout = static_cast<int>((std::min)(timeoutMs, 0x7fffffffull));
        if (!WinHttpSetTimeouts(session, timeout, timeout, timeout, timeout))
        {
            if (error != nullptr)
            {
                *error = L"WinHttpSetTimeouts failed";
            }
            break;
        }

        connect = WinHttpConnect(session, host.c_str(), parts.nPort, 0);
        if (connect == nullptr)
        {
            if (error != nullptr)
            {
                *error = L"WinHttpConnect failed";
            }
            break;
        }

        DWORD flags = parts.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0;
        const wchar_t* verb = (method != nullptr && method[0] != L'\0') ? method : L"POST";
        request = WinHttpOpenRequest(connect, verb, path.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
        if (request == nullptr)
        {
            if (error != nullptr)
            {
                *error = L"WinHttpOpenRequest failed";
            }
            break;
        }

        // A redirect must not forward provider credentials or request bodies.
        // Provider requests use explicit credentials, never implicit Windows logon/cookies.
        DWORD disabledFeatures = WINHTTP_DISABLE_AUTHENTICATION | WINHTTP_DISABLE_COOKIES;
        if (!WinHttpSetOption(request, WINHTTP_OPTION_DISABLE_FEATURE, &disabledFeatures, sizeof(disabledFeatures)))
        {
            if (error) { *error = L"Could not disable implicit AI HTTP authentication/cookies"; }
            break;
        }
        DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        if (!WinHttpSetOption(request, WINHTTP_OPTION_REDIRECT_POLICY,
            &redirectPolicy, sizeof(redirectPolicy)))
        {
            if (error != nullptr)
            {
                *error = L"Could not disable AI HTTP redirects";
            }
            break;
        }

        async = new HttpAsyncState();
        if (async->Completed == nullptr || body.size() > MAXDWORD || headers.size() > MAXDWORD ||
            WinHttpSetStatusCallback(request, HttpStatusCallback,
                WINHTTP_CALLBACK_FLAG_SENDREQUEST_COMPLETE | WINHTTP_CALLBACK_FLAG_HEADERS_AVAILABLE |
                WINHTTP_CALLBACK_FLAG_READ_COMPLETE | WINHTTP_CALLBACK_FLAG_REQUEST_ERROR |
                WINHTTP_CALLBACK_FLAG_HANDLES, 0) == WINHTTP_INVALID_STATUS_CALLBACK)
        {
            if (error != nullptr)
            {
                *error = L"Could not initialize AI HTTP completion state";
            }
            break;
        }
        DWORD_PTR context = reinterpret_cast<DWORD_PTR>(async);
        async->References.fetch_add(1);
        if (!WinHttpSetOption(request, WINHTTP_OPTION_CONTEXT_VALUE, &context, sizeof(context)))
        {
            async->Release();
            if (error != nullptr)
            {
                *error = L"Could not bind AI HTTP completion state";
            }
            break;
        }
        async->UploadBody = body;
        async->Headers = headers;
        const DWORD bodySize = static_cast<DWORD>(async->UploadBody.size());
        void* bodyData = async->UploadBody.empty() ? nullptr : async->UploadBody.data();
        const ULONGLONG started = GetTickCount64();
        async->Reset();
        if (!WinHttpSendRequest(request, async->Headers.c_str(), static_cast<DWORD>(async->Headers.size()),
            bodyData, bodySize, bodySize, context))
        {
            if (error != nullptr)
            {
                *error = L"WinHttpSendRequest failed";
            }
            break;
        }
        if (!WaitHttpOperation(async, started, timeoutMs, WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE, error))
        {
            break;
        }

        async->Reset();
        if (!WinHttpReceiveResponse(request, nullptr))
        {
            if (error != nullptr)
            {
                *error = L"WinHttpReceiveResponse failed";
            }
            break;
        }
        if (!WaitHttpOperation(async, started, timeoutMs, WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE, error))
        {
            break;
        }

        DWORD statusCode = 0;
        DWORD statusSize = sizeof(statusCode);
        if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            nullptr, &statusCode, &statusSize, nullptr))
        {
            if (error != nullptr)
            {
                *error = L"WinHttpQueryHeaders failed";
            }
            break;
        }

        size_t expectedBytes = static_cast<size_t>(-1);
        wchar_t lengthText[32] = {};
        DWORD lengthSize = sizeof(lengthText);
        if (WinHttpQueryHeaders(request, WINHTTP_QUERY_CONTENT_LENGTH, nullptr, lengthText, &lengthSize, nullptr))
        {
            const std::wstring declared = Trim(lengthText);
            uint64_t parsed = 0;
            bool valid = !declared.empty();
            for (wchar_t digit : declared)
            {
                if (digit < L'0' || digit > L'9' || parsed > kMaxHttpResponseBytes / 10)
                {
                    valid = false;
                    break;
                }
                parsed = parsed * 10 + (digit - L'0');
            }
            if (!valid || parsed > kMaxHttpResponseBytes)
            {
                if (error != nullptr)
                {
                    *error = L"AI HTTP Content-Length is invalid or exceeds capture limit";
                }
                break;
            }
            if (_wcsicmp(verb, L"HEAD") != 0 && statusCode != 204 && statusCode != 304)
            {
                expectedBytes = static_cast<size_t>(parsed);
            }
        }
        else if (GetLastError() != ERROR_WINHTTP_HEADER_NOT_FOUND)
        {
            if (error != nullptr)
            {
                *error = L"Could not read AI HTTP Content-Length";
            }
            break;
        }

        std::string responseBytes;
        const bool readOk = ReadHttpResponseBody([&](char* chunk, DWORD capacity, DWORD* read, int)
        {
            async->Reset();
            if (!WinHttpReadData(request, async->Buffer, static_cast<DWORD>(sizeof(async->Buffer)), nullptr))
            {
                if (error != nullptr)
                {
                    *error = L"WinHttpReadData failed";
                }
                return false;
            }
            if (!WaitHttpOperation(async, started, timeoutMs, WINHTTP_CALLBACK_STATUS_READ_COMPLETE, error))
            {
                return false;
            }
            *read = async->Bytes.load();
            if (*read > capacity)
            {
                return false;
            }
            memcpy(chunk, async->Buffer, *read);
            return true;
        }, []()
        {
            return GetTickCount64();
        }, started, timeoutMs, &responseBytes, error, kMaxHttpResponseBytes, expectedBytes);

        if (!readOk)
        {
            break;
        }

        result->StatusCode = statusCode;
        result->Body = Utf8ToWide(responseBytes);
        ok = true;
    } while (false);

    if (request != nullptr)
    {
        WinHttpCloseHandle(request);
    }
    if (connect != nullptr)
    {
        WinHttpCloseHandle(connect);
    }
    if (session != nullptr)
    {
        WinHttpCloseHandle(session);
    }
    if (async != nullptr)
    {
        async->Release();
    }

    return ok;
}

bool AiProviderRuntime::HttpRedirectSelfTest()
{
    WSADATA data = {};
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0)
    {
        return false;
    }
    bool passed = false;
    {
        struct Fixture
        {
            SOCKET Listener = INVALID_SOCKET;
            std::atomic<bool> Stop{false};
            std::atomic<bool> Healthy{true};
            std::atomic<unsigned> Requests{0};
            std::atomic<unsigned> Status{200};
            std::thread Worker;

            ~Fixture()
            {
                Stop.store(true);
                if (Worker.joinable())
                {
                    Worker.join();
                }
                if (Listener != INVALID_SOCKET)
                {
                    closesocket(Listener);
                }
            }
        } fixture;
        do
        {
            fixture.Listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            sockaddr_in address = {};
            address.sin_family = AF_INET;
            address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            BOOL exclusive = TRUE;
            u_long nonblocking = 1;
            int addressSize = sizeof(address);
            if (fixture.Listener == INVALID_SOCKET ||
                setsockopt(fixture.Listener, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                    reinterpret_cast<const char*>(&exclusive), sizeof(exclusive)) != 0 ||
                bind(fixture.Listener, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0 ||
                getsockname(fixture.Listener, reinterpret_cast<sockaddr*>(&address), &addressSize) != 0 ||
                listen(fixture.Listener, SOMAXCONN) != 0 ||
                ioctlsocket(fixture.Listener, FIONBIO, &nonblocking) != 0)
            {
                break;
            }
            const std::string port = std::to_string(ntohs(address.sin_port));
            try
            {
                fixture.Worker = std::thread([&fixture, port]()
                {
                    while (!fixture.Stop.load())
                    {
                        fd_set ready;
                        FD_ZERO(&ready);
                        FD_SET(fixture.Listener, &ready);
                        timeval wait = {0, 50000};
                        const int selected = select(0, &ready, nullptr, nullptr, &wait);
                        if (selected <= 0)
                        {
                            if (selected == SOCKET_ERROR)
                            {
                                fixture.Healthy.store(false);
                                break;
                            }
                            continue;
                        }
                        SOCKET client = accept(fixture.Listener, nullptr, nullptr);
                        if (client == INVALID_SOCKET)
                        {
                            continue;
                        }
                        u_long blocking = 0;
                        const DWORD timeout = 1000;
                        bool valid = ioctlsocket(client, FIONBIO, &blocking) == 0 &&
                            setsockopt(client, SOL_SOCKET, SO_RCVTIMEO,
                                reinterpret_cast<const char*>(&timeout), sizeof(timeout)) == 0 &&
                            setsockopt(client, SOL_SOCKET, SO_SNDTIMEO,
                                reinterpret_cast<const char*>(&timeout), sizeof(timeout)) == 0;
                        std::string request;
                        const ULONGLONG started = GetTickCount64();
                        while (valid && request.size() < 8192 && GetTickCount64() - started < 1000)
                        {
                            const size_t headerEnd = request.find("\r\n\r\n");
                            const size_t bodySize = request.compare(0, 5, "POST ") == 0 ? 11 : 0;
                            if (headerEnd != std::string::npos && request.size() >= headerEnd + 4 + bodySize)
                            {
                                break;
                            }
                            char buffer[1024];
                            const int received = recv(client, buffer, sizeof(buffer), 0);
                            if (received <= 0)
                            {
                                valid = false;
                                break;
                            }
                            request.append(buffer, received);
                        }
                        valid = valid && request.find("\r\n\r\n") != std::string::npos &&
                            request.find("Authorization: Bearer review-only\r\n") != std::string::npos;
                        if (request.compare(0, 5, "POST ") == 0)
                        {
                            valid = valid && request.size() >= 11 &&
                                request.compare(request.size() - 11, 11, "review-body") == 0;
                        }
                        fixture.Requests.fetch_add(1);
                        const unsigned status = request.find(" /redirected ") != std::string::npos ?
                            200 : fixture.Status.load();
                        const std::string response = "HTTP/1.1 " + std::to_string(status) +
                            " Test\r\nConnection: close\r\nContent-Length: 0\r\nLocation: http://127.0.0.1:" +
                            port + "/redirected\r\n\r\n";
                        size_t sent = 0;
                        while (valid && sent < response.size())
                        {
                            const int count = send(client, response.data() + sent,
                                static_cast<int>(response.size() - sent), 0);
                            if (count <= 0)
                            {
                                valid = false;
                                break;
                            }
                            sent += count;
                        }
                        closesocket(client);
                        if (!valid)
                        {
                            fixture.Healthy.store(false);
                        }
                    }
                });
                passed = true;
                for (const wchar_t* verb : {L"GET", L"POST"})
                {
                    for (unsigned status : {200u, 301u, 302u, 303u, 307u, 308u})
                    {
                        fixture.Status.store(status);
                        const unsigned before = fixture.Requests.load();
                        HttpResult result = {};
                        std::wstring error;
                        const bool ok = HttpRequest(verb, L"http://127.0.0.1:" +
                            std::to_wstring(ntohs(address.sin_port)) + L"/original",
                            L"Authorization: Bearer review-only\r\nContent-Type: text/plain\r\n",
                            wcscmp(verb, L"POST") == 0 ? "review-body" : "", 2, &result, &error);
                        passed = passed && ok && result.StatusCode == status && result.Body.empty() &&
                            fixture.Requests.load() == before + 1 && fixture.Healthy.load();
                    }
                }
            }
            catch (...)
            {
                passed = false;
            }
        } while (false);
    }
    WSACleanup();
    return passed;
}

static bool HttpPost(
    const std::wstring& url,
    const std::wstring& headers,
    const std::string& body,
    uint32_t timeoutSeconds,
    HttpResult* result,
    std::wstring* error)
{
    return HttpRequest(L"POST", url, headers, body, timeoutSeconds, result, error);
}

static bool HttpGet(
    const std::wstring& url,
    const std::wstring& headers,
    uint32_t timeoutSeconds,
    HttpResult* result,
    std::wstring* error)
{
    return HttpRequest(L"GET", url, headers, std::string(), timeoutSeconds, result, error);
}

static std::wstring ExecutableDirectory()
{
    std::wstring directory;
    wchar_t path[MAX_PATH];
    DWORD written = GetModuleFileNameW(nullptr, path, MAX_PATH);

    do
    {
        if (written == 0 || written >= MAX_PATH)
        {
            break;
        }

        directory = path;
        size_t slash = directory.find_last_of(L"\\/");
        if (slash == std::wstring::npos)
        {
            directory.clear();
            break;
        }

        directory.resize(slash);
    } while (false);

    return directory;
}

static std::wstring EncodeDotEnvValue(const std::wstring& value)
{
    std::wstring encoded = value;
    bool quote = false;

    for (wchar_t ch : value)
    {
        if (iswspace(ch) != 0 || ch == L'#' || ch == L'\"' || ch == L'\'')
        {
            quote = true;
            break;
        }
    }

    if (quote)
    {
        std::wstring escaped;
        escaped.push_back(L'\"');
        for (wchar_t ch : value)
        {
            if (ch == L'\\' || ch == L'\"')
            {
                escaped.push_back(L'\\');
            }

            escaped.push_back(ch);
        }

        escaped.push_back(L'\"');
        encoded = escaped;
    }

    return encoded;
}

using SettingsHandle = std::unique_ptr<void, decltype(&CloseHandle)>;
static SettingsHandle OwnSettingsHandle(HANDLE file)
{
    return {file == INVALID_HANDLE_VALUE ? nullptr : file, &CloseHandle};
}

static SettingsHandle OpenMatchingSettingsFile(const std::wstring& path, const FILE_ID_INFO& expected)
{
    auto file = OwnSettingsHandle(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | DELETE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    FILE_ID_INFO id{};
    if (!file || !GetFileInformationByHandleEx(file.get(), FileIdInfo, &id, sizeof(id)) ||
        id.VolumeSerialNumber != expected.VolumeSerialNumber || std::memcmp(&id.FileId, &expected.FileId, sizeof(id.FileId)) != 0)
    {
        file.reset();
    }
    return file;
}

static bool RemoveSettingsFile(HANDLE file)
{
    FILE_DISPOSITION_INFO remove{TRUE};
    return file && SetFileInformationByHandle(file, FileDispositionInfo, &remove, sizeof(remove));
}

static bool PublishSettings(const std::wstring& path, const std::wstring& text, const SettingsFileVersion* original, std::wstring* error)
{
    const auto fail = [&](const std::wstring& reason) { if (error) { *error = reason; } return false; };
    const auto bytes = WideToUtf8(text);
    if (bytes.empty() || bytes.size() > kMaxSettingsBytes) { return fail(L"encoded AI settings exceed the readable size or cannot be encoded"); }
    const auto id = NewDisclosureId();
    if (id.empty()) { return fail(L"could not allocate an AI settings staging name"); }
    const auto scratch = path + L".kn-ai-" + id;
    const auto backup = scratch + L".previous";
    auto file = OwnSettingsHandle(CreatePrivateSettingsFile(scratch, original && (original->Attributes & FILE_ATTRIBUTE_ENCRYPTED)));
    if (!file) { return fail(L"could not create a protected AI settings file"); }
    FILE_ID_INFO stagingId{};
    DWORD written = 0;
    if (!GetFileInformationByHandleEx(file.get(), FileIdInfo, &stagingId, sizeof(stagingId)) ||
        !WriteFile(file.get(), bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) ||
        written != bytes.size() || !FlushFileBuffers(file.get()))
    {
        const bool removed = RemoveSettingsFile(file.get());
        return fail(removed ? L"could not write and flush AI settings" : L"could not remove incomplete AI settings at " + scratch);
    }
    file.reset(); // ReplaceFile opens the replacement with exclusive sharing.
    const bool published = original ? ReplaceFileW(path.c_str(), scratch.c_str(), backup.c_str(), 0, nullptr, nullptr) != FALSE
                                    : MoveFileExW(scratch.c_str(), path.c_str(), MOVEFILE_WRITE_THROUGH) != FALSE;
    if (!published)
    {
        const DWORD code = GetLastError();
        // Windows can move the original to the backup before reporting this error.
        // Restore only our original file, without replacing a newly created name.
        if (original && code == ERROR_UNABLE_TO_MOVE_REPLACEMENT_2)
        {
            auto prior = OpenMatchingSettingsFile(backup, original->Id);
            if (!prior || !MoveFileExW(backup.c_str(), path.c_str(), MOVEFILE_WRITE_THROUGH))
            {
                return fail(L"AI settings recovery requires inspecting " + backup + L" and " + scratch);
            }
        }
        auto staged = OpenMatchingSettingsFile(scratch, stagingId);
        if (!RemoveSettingsFile(staged.get())) { return fail(L"save failed with AI settings staging file at " + scratch); }
        return fail(L"could not publish AI settings (Windows error " + std::to_wstring(code) + L")");
    }
    if (original)
    {
        auto prior = OpenMatchingSettingsFile(backup, original->Id);
        if (!RemoveSettingsFile(prior.get())) { return fail(L"AI settings were published with previous settings retained at " + backup); }
    }
    return true;
}

static std::string UrlEncodeUtf8(const std::wstring& value)
{
    std::string input = WideToUtf8(value);
    std::ostringstream out;

    for (unsigned char ch : input)
    {
        if ((ch >= 'A' && ch <= 'Z') ||
            (ch >= 'a' && ch <= 'z') ||
            (ch >= '0' && ch <= '9') ||
            ch == '-' || ch == '_' || ch == '.' || ch == '~')
        {
            out << static_cast<char>(ch);
        }
        else
        {
            out << '%' << std::uppercase << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(ch);
        }
    }

    return out.str();
}

bool AiProviderRuntime::ResolveCodexTokens(std::wstring* accessToken, std::wstring* refreshToken, std::wstring* source) const
{
    bool ok = false;

    do
    {
        if (accessToken == nullptr || refreshToken == nullptr)
        {
            break;
        }

        std::wstring valueSource;
        *accessToken = ConfigValue(L"KNLIVEDBG_CODEX_ACCESS_TOKEN", &valueSource);
        if (!accessToken->empty())
        {
            if (source != nullptr)
            {
                *source = valueSource;
            }
            ok = true;
            break;
        }

        *accessToken = ConfigValue(L"KERNFORGE_CODEX_ACCESS_TOKEN", &valueSource);
        if (!accessToken->empty())
        {
            if (source != nullptr)
            {
                *source = valueSource;
            }
            ok = true;
            break;
        }

        std::vector<std::wstring> paths;
        std::wstring configured = ConfigValue(L"KNLIVEDBG_CODEX_AUTH_FILE", nullptr);
        if (!configured.empty())
        {
            paths.push_back(ExpandEnvironment(configured));
        }
        configured = ConfigValue(L"KERNFORGE_CODEX_AUTH_FILE", nullptr);
        if (!configured.empty())
        {
            paths.push_back(ExpandEnvironment(configured));
        }

        std::wstring profile = UserProfilePath();
        if (!profile.empty())
        {
            paths.push_back(JoinPath(profile, L".kernforge\\codex_auth.json"));
            paths.push_back(JoinPath(profile, L".codex\\auth.json"));
        }

        for (const std::wstring& path : paths)
        {
            std::wstring text;
            if (!ReadTextFileUtf8OrWide(path, &text))
            {
                continue;
            }

            std::wstring access;
            std::wstring refresh;
            ExtractJsonString(text, L"access_token", &access);
            ExtractJsonString(text, L"refresh_token", &refresh);
            if (!Trim(access).empty() || !Trim(refresh).empty())
            {
                *accessToken = Trim(access);
                *refreshToken = Trim(refresh);
                if (source != nullptr)
                {
                    *source = path;
                }
                ok = true;
                break;
            }
        }
    } while (false);

    return ok;
}

static bool RefreshCodexAccessToken(
    const AiProviderSettings& settings,
    const std::wstring& refreshToken,
    std::wstring* accessToken,
    std::wstring* error)
{
    bool ok = false;

    do
    {
        if (accessToken == nullptr || Trim(refreshToken).empty())
        {
            if (error != nullptr)
            {
                *error = L"missing OpenAI Codex OAuth refresh token";
            }
            break;
        }

        std::string body = "grant_type=refresh_token&refresh_token=" +
                           UrlEncodeUtf8(refreshToken) +
                           "&client_id=" +
                           UrlEncodeUtf8(kCodexOAuthClientId);

        std::wstring headers = L"Content-Type: application/x-www-form-urlencoded\r\nAccept: application/json\r\n";
        HttpResult result = {};
        if (!HttpPost(kCodexOAuthTokenUrl, headers, body, settings.TimeoutSeconds, &result, error))
        {
            break;
        }

        if (result.StatusCode >= 300)
        {
            if (error != nullptr)
            {
                *error = L"OpenAI Codex OAuth refresh failed: " + ExtractProviderError(result.Body);
            }
            break;
        }

        std::wstring token;
        if (!ExtractJsonString(result.Body, L"access_token", &token) || Trim(token).empty())
        {
            if (error != nullptr)
            {
                *error = L"OpenAI Codex OAuth refresh returned no access token";
            }
            break;
        }

        *accessToken = Trim(token);
        ok = true;
    } while (false);

    return ok;
}

static std::wstring QuoteCommandLineArg(const std::wstring& value)
{
    std::wstring result = L"\"";
    size_t backslashes = 0;

    for (wchar_t ch : value)
    {
        if (ch == L'\\')
        {
            ++backslashes;
            continue;
        }

        if (ch == L'\"')
        {
            result.append(backslashes * 2 + 1, L'\\');
            result += ch;
            backslashes = 0;
            continue;
        }

        if (backslashes > 0)
        {
            result.append(backslashes, L'\\');
            backslashes = 0;
        }

        result += ch;
    }

    if (backslashes > 0)
    {
        result.append(backslashes * 2, L'\\');
    }

    result += L"\"";
    return result;
}

static bool FeedProcessInput(HANDLE& pipe, const std::string& input, size_t& position, std::wstring* error)
{
    if (pipe == INVALID_HANDLE_VALUE) { return true; }
    if (position < input.size())
    {
        // The write end is nonblocking. A full pipe can accept zero bytes.
        const auto chunk = static_cast<DWORD>((std::min)(input.size() - position, size_t{4096}));
        DWORD written = 0;
        if (!WriteFile(pipe, input.data() + position, chunk, &written, nullptr))
        {
            if (error) { *error = L"Could not deliver the operator request to process standard input"; }
            return false;
        }
        position += written;
    }
    if (position == input.size())
    {
        CloseHandle(pipe);
        pipe = INVALID_HANDLE_VALUE;
    }
    return true;
}

static bool ReadPipeAvailable(HANDLE pipe, std::string* output, size_t maxBytes,
    bool* drained, std::wstring* error)
{
    *drained = false;
    // Bound each drain so continuous output cannot starve the deadline check.
    for (unsigned batch = 0; batch < 16; ++batch)
    {
        DWORD available = 0;
        if (!PeekNamedPipe(pipe, nullptr, 0, nullptr, &available, nullptr))
        {
            if (GetLastError() == ERROR_BROKEN_PIPE)
            {
                *drained = true;
                return true;
            }
            if (error != nullptr)
            {
                *error = L"Could not inspect process output pipe";
            }
            return false;
        }
        if (available == 0)
        {
            *drained = true;
            return true;
        }
        char buffer[4096];
        DWORD read = 0;
        const DWORD toRead = (std::min)(available, static_cast<DWORD>(sizeof(buffer)));
        if (!ReadFile(pipe, buffer, toRead, &read, nullptr) || read == 0)
        {
            if (error != nullptr)
            {
                *error = L"Could not read process output pipe";
            }
            return false;
        }
        if (output->size() > maxBytes || read > maxBytes - output->size())
        {
            if (error != nullptr)
            {
                *error = L"Process output exceeded capture limit";
            }
            return false;
        }
        output->append(buffer, read);
    }
    return true;
}

// Preserve paths needed to start the CLI and locate its own profile. Never
// copy the debugger's entire environment or change it for other threads.
static bool BuildCaptureEnvironment(std::wstring& block)
{
    static constexpr const wchar_t* names[] = {
        L"APPDATA", L"CODEX_HOME", L"ComSpec", L"HOME", L"HOMEDRIVE", L"HOMEPATH",
        L"LOCALAPPDATA", L"PATH", L"PATHEXT", L"ProgramData", L"ProgramFiles",
        L"ProgramFiles(x86)", L"ProgramW6432", L"SystemDrive", L"SystemRoot",
        L"TEMP", L"TMP", L"USERPROFILE", L"windir"
    };
    std::vector<wchar_t> value(32768);
    block.clear();
    for (const auto name : names)
    {
        SetLastError(ERROR_SUCCESS);
        const DWORD length = GetEnvironmentVariableW(name, value.data(), static_cast<DWORD>(value.size()));
        if (length == 0)
        {
            const DWORD status = GetLastError();
            if (status == ERROR_ENVVAR_NOT_FOUND) { continue; }
            if (status != ERROR_SUCCESS) { return false; }
        }
        if (length >= value.size()) { return false; }
        block.append(name).push_back(L'=');
        block.append(value.data(), length).push_back(L'\0');
    }
    // The string's own terminator supplies the second NUL, even for an empty list.
    if (block.empty()) { block.push_back(L'\0'); }
    return true;
}

// Dropping a configured proxy or base URL could silently change the destination.
// Refuse these overrides without retrieving their values or passing them through.
static const wchar_t* CliRouteError()
{
    static constexpr const wchar_t* names[] = {
        L"HTTP_PROXY", L"HTTPS_PROXY", L"ALL_PROXY", L"NO_PROXY", L"OPENAI_BASE_URL", L"OPENAI_API_BASE"
    };
    for (const auto name : names)
    {
        SetLastError(ERROR_SUCCESS);
        const DWORD size = GetEnvironmentVariableW(name, nullptr, 0);
        if (size > 1) { return L"External CLI blocked by proxy or endpoint environment override"; }
        if (size == 0 && GetLastError() != ERROR_ENVVAR_NOT_FOUND)
        {
            return L"Could not check external CLI routing environment";
        }
    }
    return nullptr;
}

static bool AbsoluteCliDirectory(const std::wstring& path)
{
    return path.size() > 3 && path.size() <= 29000 && path[1] == L':' && path[2] == L'\\' &&
        ((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) &&
        path.find_first_of(L"<>\"|?*:", 2) == std::wstring::npos &&
        std::none_of(path.begin(), path.end(), [](wchar_t c) { return c < 32; }) &&
        std::filesystem::path(path).lexically_normal().native() == path;
}

// Keep only an identity between requests. A launch leases the complete directory
// chain, including the leaf, until capture has finished.
class AiCliDirectoryBinding
{
public:
    explicit AiCliDirectoryBinding(const std::wstring& path) : Path(path) {}
    const std::wstring Path;

    bool Pin(symbol_artifacts::Directories& lease)
    {
        return AbsoluteCliDirectory(Path) && lease.Pin(Path, false) && Check(true);
    }

    bool Intact() { return Check(false); }

private:
    bool Check(bool bind)
    {
        const auto raw = CreateFileW(Path.c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL, nullptr);
        if (raw == INVALID_HANDLE_VALUE) { return false; }
        disclosure_input::ReadLease handle(raw, CloseHandle);
        FILE_ID_INFO id{};
        FILE_ATTRIBUTE_TAG_INFO tag{};
        constexpr DWORD excluded = FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE |
            FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
        if (!IsLocalFileDevice(raw) || !GetFileInformationByHandleEx(raw, FileAttributeTagInfo, &tag, sizeof(tag)) ||
            !(tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (tag.FileAttributes & excluded) ||
            !GetFileInformationByHandleEx(raw, FileIdInfo, &id, sizeof(id))) { return false; }
        std::lock_guard<std::mutex> lock(Guard);
        if (bind && !Bound)
        {
            Identity = id;
            Bound = true;
        }
        return Bound && std::memcmp(&Identity, &id, sizeof(id)) == 0;
    }

    std::mutex Guard;
    FILE_ID_INFO Identity{};
    bool Bound = false;
};

static const wchar_t* CliLaunchError(const AiProviderSettings& settings)
{
    if (const auto route = CliRouteError()) { return route; }
    const auto& path = settings.CodexCliPath;
    if (path.size() < 8 || path.size() > 29000 || path[1] != L':' || path[2] != L'\\' ||
        path.find_first_of(L"<>\"|?*:", 2) != std::wstring::npos || path.find(L'\0') != std::wstring::npos ||
        _wcsicmp(path.c_str() + path.size() - 4, L".exe") != 0 ||
        std::filesystem::path(path).lexically_normal().native() != path)
    {
        return L"Set KNLIVEDBG_CODEX_CLI_PATH to an absolute local .exe path";
    }
    const auto& digest = settings.CodexCliSha256;
    if (digest.size() != 64 || digest.find_first_not_of(L"0123456789abcdefABCDEF") != std::wstring::npos)
    {
        return L"Set KNLIVEDBG_CODEX_CLI_SHA256 to the approved executable SHA-256";
    }
    if (!AbsoluteCliDirectory(settings.CodexCliWorkDir))
    {
        return L"Set KNLIVEDBG_CODEX_CLI_WORKDIR to an absolute local working directory";
    }
    return nullptr;
}

// The file and every parent remain leased from the first hash through capture.
// Confirm the suspended image before running any child code or sending input.
static bool ConfirmCaptureImage(HANDLE process, disclosure_input::FollowupFile& image)
{
    try
    {
        std::vector<wchar_t> name(32768);
        DWORD length = static_cast<DWORD>(name.size());
        if (!QueryFullProcessImageNameW(process, 0, name.data(), &length)) { return false; }
        std::wstring_view actual(name.data(), length);
        if (actual.substr(0, 4) == L"\\\\?\\") { actual.remove_prefix(4); }
        return actual == std::wstring_view(image.File.Path) && image.File.PathNamesFile() && image.Intact();
    }
    catch (...)
    {
        return false;
    }
}

static constexpr DWORD CaptureJobLimits = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;

static bool ConfirmCaptureRestrictions(HANDLE process, HANDLE job)
{
    BOOL assigned = FALSE;
    JOBOBJECT_BASIC_LIMIT_INFORMATION limits{};
    PROCESS_MITIGATION_CHILD_PROCESS_POLICY policy{};
    return IsProcessInJob(process, job, &assigned) && assigned &&
        QueryInformationJobObject(job, JobObjectBasicLimitInformation, &limits, sizeof(limits), nullptr) &&
        (limits.LimitFlags & CaptureJobLimits) == CaptureJobLimits && limits.ActiveProcessLimit == 1 &&
        !(limits.LimitFlags & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK)) &&
        GetProcessMitigationPolicy(process, ProcessChildProcessPolicy, &policy, sizeof(policy)) &&
        policy.NoChildProcessCreation && !policy.AllowSecureProcessCreation;
}

static bool RunProcessCapture(
    disclosure_input::FollowupFile& image,
    AiCliDirectoryBinding& directory,
    const std::wstring& arguments,
    const std::string& standardInput,
    uint32_t timeoutSeconds,
    std::wstring* output,
    uint32_t* exitCode,
    std::wstring* error,
    size_t maxOutputBytes = 8u * 1024u * 1024u)
{
    bool ok = false;
    HANDLE readPipe = INVALID_HANDLE_VALUE;
    HANDLE writePipe = INVALID_HANDLE_VALUE;
    HANDLE input = INVALID_HANDLE_VALUE;
    HANDLE inputWriter = INVALID_HANDLE_VALUE;
    HANDLE process = nullptr;
    HANDLE thread = nullptr;
    HANDLE job = nullptr;
    STARTUPINFOEXW startup = {};
    bool attributesInitialized = false;
    std::vector<uint8_t> attributes;
    constexpr DWORD attributeCount = 3;
    DWORD childPolicy = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
    HANDLE inherited[2]{};
    symbol_artifacts::Directories directoryLease;

    do
    {
        if (output == nullptr || exitCode == nullptr)
        {
            break;
        }
        output->clear();
        *exitCode = ERROR_GEN_FAILURE;
        if (!directory.Pin(directoryLease))
        {
            if (error) { *error = L"External CLI working directory unavailable or changed"; }
            break;
        }
        std::wstring mutableCommand = QuoteCommandLineArg(image.File.Path) + arguments;
        std::wstring environment;
        if (!BuildCaptureEnvironment(environment))
        {
            if (error) { *error = L"Could not prepare restricted process environment"; }
            break;
        }
        SIZE_T attributeBytes = 0;
        InitializeProcThreadAttributeList(nullptr, attributeCount, 0, &attributeBytes);
        attributes.resize(attributeBytes);
        SECURITY_ATTRIBUTES sa = {};
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = TRUE;
        if (!CreatePipe(&readPipe, &writePipe, &sa, 0) ||
            !SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0))
        {
            if (error != nullptr)
            {
                *error = L"Could not create process output pipe";
            }
            break;
        }
        DWORD writeMode = PIPE_NOWAIT;
        if (!CreatePipe(&input, &inputWriter, &sa, 65536) ||
            !SetHandleInformation(inputWriter, HANDLE_FLAG_INHERIT, 0) ||
            !SetNamedPipeHandleState(inputWriter, &writeMode, nullptr, nullptr))
        {
            if (error) { *error = L"Could not create process standard input"; }
            break;
        }
        job = CreateJobObjectW(nullptr, nullptr);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {};
        limits.BasicLimitInformation.LimitFlags = CaptureJobLimits;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
        if (input == INVALID_HANDLE_VALUE || job == nullptr ||
            !SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits)))
        {
            if (error != nullptr)
            {
                *error = L"Could not create isolated process capture resources";
            }
            break;
        }
        startup.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributes.data());
        if (!InitializeProcThreadAttributeList(startup.lpAttributeList, attributeCount, 0, &attributeBytes))
        {
            if (error != nullptr)
            {
                *error = L"Could not initialize process handle list";
            }
            break;
        }
        attributesInitialized = true;
        // Assign the kill-on-close job at creation. The child must not be
        // orphaned if the controller exits during the second hash.
        inherited[0] = writePipe;
        inherited[1] = input;
        if (!UpdateProcThreadAttribute(startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            inherited, sizeof(inherited), nullptr, nullptr) ||
            !UpdateProcThreadAttribute(startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
                &job, sizeof(job), nullptr, nullptr) ||
            !UpdateProcThreadAttribute(startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
                &childPolicy, sizeof(childPolicy), nullptr, nullptr))
        {
            if (error != nullptr)
            {
                *error = L"Could not set capture handles, job and child process restrictions";
            }
            break;
        }
        startup.StartupInfo.cb = sizeof(startup);
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdOutput = writePipe;
        startup.StartupInfo.hStdError = writePipe;
        startup.StartupInfo.hStdInput = input;
        PROCESS_INFORMATION info = {};
        if (!CreateProcessW(image.File.Path.c_str(), mutableCommand.data(), nullptr, nullptr, TRUE,
            DETACHED_PROCESS | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
            environment.data(), directory.Path.c_str(), &startup.StartupInfo, &info))
        {
            if (error != nullptr)
            {
                *error = L"CreateProcessW failed";
            }
            break;
        }
        process = info.hProcess;
        thread = info.hThread;
        // The approval covers one image. Verify both restrictions before
        // resuming the process or making the operator request available.
        if (!ConfirmCaptureRestrictions(process, job))
        {
            if (error) { *error = L"Could not confirm single-process capture restrictions"; }
            break;
        }
        if (!ConfirmCaptureImage(process, image))
        {
            if (error) { *error = L"Could not confirm the suspended process image"; }
            break;
        }
        if (!directory.Intact())
        {
            if (error) { *error = L"External CLI working directory changed during startup"; }
            break;
        }
        if (ResumeThread(thread) != 1)
        {
            if (error != nullptr)
            {
                *error = L"Could not start process in capture job";
            }
            break;
        }
        CloseHandle(writePipe);
        writePipe = INVALID_HANDLE_VALUE;
        CloseHandle(input);
        input = INVALID_HANDLE_VALUE;
        const ULONGLONG started = GetTickCount64();
        const ULONGLONG timeoutMs = static_cast<ULONGLONG>((std::max)(timeoutSeconds, 1u)) * 1000;
        std::string bytes;
        size_t sent = 0;
        for (;;)
        {
            const size_t before = sent;
            if (!FeedProcessInput(inputWriter, standardInput, sent, error)) { break; }
            bool drained = false;
            if (!ReadPipeAvailable(readPipe, &bytes, maxOutputBytes, &drained, error))
            {
                break;
            }
            const DWORD waitResult = WaitForSingleObject(process, sent == before ? 10 : 0);
            if (waitResult == WAIT_FAILED)
            {
                if (error != nullptr)
                {
                    *error = L"Could not wait for captured process";
                }
                break;
            }
            if (waitResult == WAIT_OBJECT_0 && drained)
            {
                // The process may have written after the preceding empty peek.
                if (!ReadPipeAvailable(readPipe, &bytes, maxOutputBytes, &drained, error))
                {
                    break;
                }
                if (drained)
                {
                    if (sent != standardInput.size())
                    {
                        if (error) { *error = L"Process exited before the operator request could be delivered"; }
                        break;
                    }
                    DWORD processExit = 0;
                    if (!GetExitCodeProcess(process, &processExit))
                    {
                        if (error != nullptr)
                        {
                            *error = L"Could not read captured process exit status";
                        }
                        break;
                    }
                    *exitCode = processExit;
                    *output = Trim(Utf8ToWide(bytes));
                    ok = true;
                    break;
                }
            }
            if (GetTickCount64() - started >= timeoutMs)
            {
                if (error != nullptr)
                {
                    *error = L"Codex CLI timed out";
                }
                break;
            }
        }
    } while (false);

    if (!ok && process != nullptr)
    {
        TerminateProcess(process, ERROR_CANCELLED);
    }
    if (job != nullptr)
    {
        // Keep kill-on-close in force through all capture and error paths.
        CloseHandle(job);
    }
    if (process != nullptr)
    {
        if (!ok)
        {
            WaitForSingleObject(process, 1000);
        }
        CloseHandle(process);
    }
    if (thread != nullptr)
    {
        CloseHandle(thread);
    }
    if (attributesInitialized)
    {
        DeleteProcThreadAttributeList(startup.lpAttributeList);
    }
    if (input != INVALID_HANDLE_VALUE)
    {
        CloseHandle(input);
    }
    if (inputWriter != INVALID_HANDLE_VALUE)
    {
        CloseHandle(inputWriter);
    }
    if (writePipe != INVALID_HANDLE_VALUE)
    {
        CloseHandle(writePipe);
    }
    if (readPipe != INVALID_HANDLE_VALUE)
    {
        CloseHandle(readPipe);
    }
    return ok;
}

bool AiProviderRuntime::ProcessCaptureSelfTest()
{
    wchar_t systemDirectory[MAX_PATH] = {};
    const UINT length = GetSystemDirectoryW(systemDirectory, MAX_PATH);
    if (length == 0 || length >= MAX_PATH)
    {
        return false;
    }
    disclosure_input::FollowupFile shell;
    if (!shell.Open(std::wstring(systemDirectory) + L"\\cmd.exe", ReferenceArtifactMaxBytes)) { return false; }
    AiCliDirectoryBinding directory(systemDirectory);
    const std::wstring switches = L" /d /c ";
    std::wstring output;
    std::wstring error;
    uint32_t code = 0;
    if (!RunProcessCapture(shell, directory, switches + L"\"echo capture-ok& exit /b 7\"", {}, 5, &output, &code, &error) ||
        output != L"capture-ok" || code != 7)
    {
        return false;
    }
    // A different process must not serve as an image witness. Then perturb
    // only the retained digest to exercise the post-create, pre-resume refusal.
    if (ConfirmCaptureImage(GetCurrentProcess(), shell)) { return false; }
    const auto digest = shell.File.Sha256;
    shell.File.Sha256[0] = digest[0] == L'0' ? L'1' : L'0';
    if (RunProcessCapture(shell, directory, switches + L"\"echo rejected\"", {}, 5, &output, &code, &error) ||
        error != L"Could not confirm the suspended process image" || !output.empty() || code != ERROR_GEN_FAILURE)
    {
        return false;
    }
    shell.File.Sha256 = digest;
    error.clear();

    // Reach the byte boundary in a few dozen writes even on a busy host.
    // The independent no-output case below exercises the deadline.
    const std::wstring flood = L"\"for /L %n in (0,0,1) do @echo " + std::wstring(2048, L'x') + L"\"";
    if (RunProcessCapture(shell, directory, switches + flood, {}, 5,
        &output, &code, &error, 64 * 1024) || error != L"Process output exceeded capture limit")
    {
        return false;
    }
    const ULONGLONG started = GetTickCount64();
    return !RunProcessCapture(shell, directory, switches + L"\"for /L %n in (0,0,1) do @rem\"", {}, 1,
        &output, &code, &error) && error == L"Codex CLI timed out" &&
        GetTickCount64() - started < 5000;
}

static std::wstring RenderPrompt(const AiCompletionRequest& request)
{
    std::wstringstream stream;

    stream << L"# KnLiveDbg AI request\n\n";
    stream << L"You are assisting a Windows kernel live-memory debugging operator. ";
    stream << L"Do not invent addresses or claim that a write happened unless command output proves it. ";
    stream << L"For write-like requests, provide a preview, risk notes, backup command, and verification command before any mutation.\n\n";
    if (!Trim(request.System).empty())
    {
        stream << L"## Session context\n\n";
        stream << request.System << L"\n\n";
    }
    stream << L"## Operator request\n\n";
    stream << request.Prompt << L"\n";

    return stream.str();
}

AiProviderRuntime::AiProviderRuntime()
{
    settings_.Provider = AiProviderKind::Disabled;
    settings_.RemotePolicy = AiRemotePolicy::AllowRemote;
    settings_.TimeoutSeconds = 120;
    ReloadFromEnvironment();
}

const AiProviderSettings& AiProviderRuntime::Settings() const
{
    return settings_;
}

std::wstring AiProviderRuntime::ConfigValue(const wchar_t* name, std::wstring* source, bool keepEmpty) const
{
    std::wstring value;

    do
    {
        if (source != nullptr)
        {
            source->clear();
        }

        if (name == nullptr || name[0] == L'\0')
        {
            break;
        }

        bool present = false;
        value = GetEnvString(name, &present);
        if (!value.empty() || (keepEmpty && present))
        {
            if (source != nullptr)
            {
                *source = name;
            }
            break;
        }

        std::wstring key = name;
        for (const ConfigEntry& entry : dotEnvValues_)
        {
            if (entry.Name == key)
            {
                value = entry.Value;
                if (source != nullptr)
                {
                    *source = entry.Source;
                }
                break;
            }
        }
    } while (false);

    return value;
}

bool AiProviderRuntime::LoadDotEnvFiles(const std::vector<std::wstring>& paths, std::wstring* loadedPath, std::wstring* error)
{
    bool loaded = false;

    dotEnvValues_.clear();
    settings_.DotEnvPath.clear();
    unreadableDotEnv_.clear();

    do
    {
        for (const std::wstring& candidate : paths)
        {
            std::wstring path = Trim(candidate);
            if (path.empty())
            {
                continue;
            }

            std::wstring text;
            bool missing = false;
            if (!ReadTextFileUtf8OrWide(path, &text, &missing))
            {
                if (missing) { continue; }
                unreadableDotEnv_ = path;
                break;
            }

            size_t offset = 0;
            while (offset <= text.size())
            {
                size_t end = text.find_first_of(L"\r\n", offset);
                std::wstring line;
                if (end == std::wstring::npos)
                {
                    line = text.substr(offset);
                    offset = text.size() + 1;
                }
                else
                {
                    line = text.substr(offset, end - offset);
                    offset = end + 1;
                    if (offset < text.size() && text[end] == L'\r' && text[offset] == L'\n')
                    {
                        ++offset;
                    }
                }

                std::wstring name;
                std::wstring value;
                if (!ParseDotEnvLine(line, &name, &value))
                {
                    continue;
                }

                bool updated = false;
                for (ConfigEntry& entry : dotEnvValues_)
                {
                    if (entry.Name == name)
                    {
                        entry.Value = value;
                        entry.Source = name + L" from " + path;
                        updated = true;
                        break;
                    }
                }

                if (!updated)
                {
                    ConfigEntry entry = {};
                    entry.Name = name;
                    entry.Value = value;
                    entry.Source = name + L" from " + path;
                    dotEnvValues_.push_back(entry);
                }
            }

            settings_.DotEnvPath = path;
            loaded = true;
            break;
        }

        if (settings_.DotEnvWritePath.empty() && !paths.empty())
        {
            settings_.DotEnvWritePath = Trim(paths[0]);
        }

        ReloadFromEnvironment();
    } while (false);

    if (loadedPath != nullptr)
    {
        *loadedPath = settings_.DotEnvPath;
    }
    if (!loaded && error != nullptr)
    {
        *error = unreadableDotEnv_.empty() ? L"" : L"could not read AI settings from " + unreadableDotEnv_;
    }

    return loaded;
}

void AiProviderRuntime::StartDisclosureScope()
{
    disclosureScope_ = std::make_shared<AiDisclosureScope>();
}

void AiProviderRuntime::ReloadFromEnvironment()
{
    // A full reload reselects settings and credential sources.
    StartDisclosureScope();
    std::wstring provider = ConfigValue(L"KNLIVEDBG_AI_PROVIDER", nullptr);
    if (!provider.empty())
    {
        AiProviderKind kind = AiProviderKind::Disabled;
        std::wstring normalized;
        if (NormalizeProviderName(provider, &kind, &normalized))
        {
            settings_.Provider = kind;
        }
    }

    std::wstring policySource;
    const auto policyText = ConfigValue(kRemotePolicyVariable, &policySource, true);
    settings_.RemotePolicySource = policySource;
    settings_.RemotePolicy = AiRemotePolicy::AllowRemote;
    if (!policySource.empty() && !ParseRemotePolicy(policyText, settings_.RemotePolicy))
    {
        settings_.RemotePolicy = AiRemotePolicy::Offline;
        settings_.RemotePolicySource += L" (invalid value, using offline)";
    }
    else if (policySource.empty() && !unreadableDotEnv_.empty())
    {
        settings_.RemotePolicy = AiRemotePolicy::Offline;
        settings_.RemotePolicySource = L"unreadable settings file " + unreadableDotEnv_;
    }

    settings_.Model = ConfigValue(L"KNLIVEDBG_AI_MODEL", nullptr);
    settings_.BaseUrl = ConfigValue(L"KNLIVEDBG_AI_BASE_URL", nullptr);
    settings_.CodexCliPath = ConfigValue(L"KNLIVEDBG_CODEX_CLI_PATH", nullptr, true);
    std::replace(settings_.CodexCliPath.begin(), settings_.CodexCliPath.end(), L'/', L'\\');
    settings_.CodexCliSha256 = ConfigValue(L"KNLIVEDBG_CODEX_CLI_SHA256", nullptr, true);
    auto& workDir = settings_.CodexCliWorkDir;
    workDir = ConfigValue(L"KNLIVEDBG_CODEX_CLI_WORKDIR", nullptr, true);
    std::replace(workDir.begin(), workDir.end(), L'/', L'\\');
    if (workDir.size() > 3 && workDir.back() == L'\\') { workDir.pop_back(); }
    if (!cliDirectory_ || cliDirectory_->Path != workDir)
    {
        cliDirectory_ = std::make_shared<AiCliDirectoryBinding>(workDir);
    }
    settings_.CodexAuthFile = ConfigValue(L"KNLIVEDBG_CODEX_AUTH_FILE", nullptr);
    settings_.ReasoningEffort = ConfigValue(L"KNLIVEDBG_AI_REASONING_EFFORT", nullptr);

    std::wstring timeoutText = ConfigValue(L"KNLIVEDBG_AI_TIMEOUT_SECONDS", nullptr);
    if (!timeoutText.empty())
    {
        wchar_t* end = nullptr;
        unsigned long parsed = wcstoul(timeoutText.c_str(), &end, 10);
        if (end != nullptr && *end == L'\0' && parsed > 0 && parsed <= 3600)
        {
            settings_.TimeoutSeconds = static_cast<uint32_t>(parsed);
        }
    }

    ApplyProviderDefaults(true);
    LoadCredentials();
}

bool AiProviderRuntime::SetProvider(const std::wstring& provider, std::wstring* error)
{
    bool ok = false;
    AiProviderKind kind = AiProviderKind::Disabled;
    std::wstring normalized;

    do
    {
        if (!NormalizeProviderName(provider, &kind, &normalized))
        {
            if (error != nullptr)
            {
                *error = L"unsupported AI provider";
            }
            break;
        }

        if (const auto reason = ProviderBlockReason(kind))
        {
            if (error) { *error = reason; }
            break;
        }
        if (settings_.Provider == kind)
        {
            LoadCredentials();
            ok = true;
            break;
        }

        StartDisclosureScope();
        settings_.Provider = kind;
        ApplyProviderDefaults(false);
        LoadCredentials();
        ok = true;
    } while (false);

    return ok;
}

void AiProviderRuntime::SetModel(const std::wstring& model)
{
    auto next = Trim(model);
    if (settings_.Model != next) { StartDisclosureScope(); }
    settings_.Model = std::move(next);
    ApplyProviderDefaults(true);
}

void AiProviderRuntime::SetBaseUrl(const std::wstring& baseUrl)
{
    auto next = Trim(baseUrl);
    if (settings_.BaseUrl != next) { StartDisclosureScope(); }
    settings_.BaseUrl = std::move(next);
    ApplyProviderDefaults(true);
}

void AiProviderRuntime::SetReasoningEffort(const std::wstring& effort)
{
    auto next = Trim(effort);
    if (settings_.ReasoningEffort != next) { StartDisclosureScope(); }
    settings_.ReasoningEffort = std::move(next);
}

bool AiProviderRuntime::SetRemotePolicy(const std::wstring& policy, std::wstring* error)
{
    bool ok = false;
    AiRemotePolicy parsed = AiRemotePolicy::AllowRemote;

    do
    {
        if (!ParseRemotePolicy(policy, parsed))
        {
            if (error != nullptr)
            {
                *error = L"usage: ai config policy <allow-remote|local-only|offline>";
            }
            break;
        }

        if (settings_.RemotePolicy != parsed) { StartDisclosureScope(); }
        settings_.RemotePolicy = parsed;
        settings_.RemotePolicySource = L"session";
        LoadCredentials();
        ok = true;
    } while (false);

    return ok;
}

std::wstring AiProviderRuntime::ProviderName() const
{
    std::wstring name = L"disabled";

    switch (settings_.Provider)
    {
    case AiProviderKind::CodexCli:
        name = L"openai-codex-cli";
        break;
    case AiProviderKind::OpenAICodex:
        name = L"openai-codex-subscription";
        break;
    case AiProviderKind::DeepSeek:
        name = L"deepseek";
        break;
    case AiProviderKind::OpenRouter:
        name = L"openrouter";
        break;
    default:
        break;
    }

    return name;
}

std::wstring AiProviderRuntime::RemotePolicyName() const
{
    switch (settings_.RemotePolicy)
    {
    case AiRemotePolicy::AllowRemote: return L"allow-remote";
    case AiRemotePolicy::LocalOnly: return L"local-only";
    default: return L"offline";
    }
}

std::wstring AiProviderRuntime::CredentialStatus() const
{
    if (settings_.RemotePolicy == AiRemotePolicy::Offline) { return L"unused under offline policy"; }
    std::wstring status = L"not required";

    if (settings_.Provider == AiProviderKind::DeepSeek || settings_.Provider == AiProviderKind::OpenRouter)
    {
        status = settings_.ApiKey.empty() ? L"missing api key" : L"api key from " + settings_.ApiKeySource;
    }
    else if (settings_.Provider == AiProviderKind::OpenAICodex)
    {
        std::wstring access;
        std::wstring refresh;
        std::wstring source;
        if (ResolveCodexTokens(&access, &refresh, &source))
        {
            status = source.empty() ? L"token available" : L"token from " + source;
        }
        else
        {
            status = L"missing Codex OAuth token";
        }
    }
    else if (settings_.Provider == AiProviderKind::CodexCli)
    {
        status = L"uses external codex executable";
    }

    return status;
}

std::wstring AiProviderRuntime::StatusText() const
{
    std::wstringstream stream;

    stream << L"ai provider: " << ProviderName() << L"\n";
    stream << L"model: " << ai_display::Field(settings_.Model.empty() ? L"(default)" : settings_.Model) << L"\n";
    stream << L"base url: " << DescribeAiBaseUrl(settings_.BaseUrl) << L"\n";
    stream << L"remote policy: " << RemotePolicyName();
    if (!settings_.RemotePolicySource.empty())
    {
        stream << L" from " << ai_display::Field(settings_.RemotePolicySource);
    }
    stream << L"\n";
    stream << L"credential: " << ai_display::Field(CredentialStatus()) << L"\n";
    stream << L"dotenv: " << ai_display::Field(settings_.DotEnvPath.empty() ? L"(none)" : settings_.DotEnvPath) << L"\n";
    stream << L"codex cli: " << ai_display::Field(settings_.CodexCliPath.empty() ? L"(not set)" : settings_.CodexCliPath) << L"\n";
    if (settings_.Provider == AiProviderKind::CodexCli)
    {
        stream << L"codex cli working directory: " << ai_display::Field(AbsoluteCliDirectory(settings_.CodexCliWorkDir)
            ? settings_.CodexCliWorkDir : L"(missing or invalid)") << L"\n";
    }
    if (!settings_.ReasoningEffort.empty())
    {
        stream << L"reasoning effort: " << ai_display::Field(settings_.ReasoningEffort) << L"\n";
    }
    stream << L"timeout: " << settings_.TimeoutSeconds << L"s\n";
    if (AiModelCatalog::LiveModelCount() > 0)
    {
        stream << L"live models: " << AiModelCatalog::LiveModelCount() << L"\n";
    }

    return stream.str();
}

std::wstring AiProviderRuntime::HealthText() const
{
    std::wstringstream stream;
    const auto blocked = ProviderBlockReason(settings_.Provider);
    const bool missingKey =
        (settings_.Provider == AiProviderKind::DeepSeek ||
         settings_.Provider == AiProviderKind::OpenRouter) &&
        settings_.ApiKey.empty();
    const bool missingCodex =
        settings_.Provider == AiProviderKind::OpenAICodex &&
        CredentialStatus().find(L"missing") != std::wstring::npos;

    std::wstring state = L"ready";
    std::wstring next;
    std::wstring endpointError;
    if (settings_.Provider == AiProviderKind::OpenAICodex || settings_.Provider == AiProviderKind::DeepSeek ||
        settings_.Provider == AiProviderKind::OpenRouter) { CheckAiBaseUrl(settings_.BaseUrl, &endpointError); }
    if (settings_.Provider == AiProviderKind::Disabled)
    {
        state = L"off";
        next = settings_.RemotePolicy == AiRemotePolicy::Offline ? L"ai models" : L"ai use cloud";
        if (settings_.DotEnvPath.empty() && settings_.RemotePolicy != AiRemotePolicy::Offline)
        {
            next += L"  (put .env next to KnLiveDbg.exe, not the repo root)";
        }
    }
    else if (blocked)
    {
        state = L"blocked";
        next = settings_.RemotePolicy == AiRemotePolicy::Offline ? L"ai use off" : L"ai use private   or   ai config policy allow-remote";
    }
    else if (settings_.Provider == AiProviderKind::CodexCli)
    {
        const auto launchError = CliLaunchError(settings_);
        state = launchError ? L"blocked" : L"configured";
        next = launchError ? launchError : L"ai test (executable SHA-256 checked at launch)";
    }
    else if (!endpointError.empty())
    {
        state = L"invalid endpoint";
        next = endpointError + L". Use ai config base-url <url>";
    }
    else if (missingKey)
    {
        state = L"missing key";
        if (settings_.Provider == AiProviderKind::OpenRouter)
        {
            next = L"set KNLIVEDBG_OPENROUTER_API_KEY in the EXE-dir .env, then ai test";
        }
        else
        {
            next = L"set KNLIVEDBG_DEEPSEEK_API_KEY in the EXE-dir .env, then ai test";
        }
    }
    else if (missingCodex)
    {
        state = L"missing token";
        next = L"run codex login outside KnLiveDbg, then ai test";
    }
    else
    {
        next = L"ai test";
    }

    stream << L"AI: " << state << L"\n";

    AiPresetInfo preset = {};
    if (AiModelCatalog::DetectPreset(settings_.Provider, settings_.Model, &preset))
    {
        stream << L"  preset: " << preset.Name << L"\n";
    }

    stream << L"  using:  " << ProviderName();
    if (!settings_.Model.empty())
    {
        stream << L" / " << ai_display::Field(settings_.Model);
    }

    stream << L"\n";
    stream << L"  data:   " << RemotePolicyName() << L"\n";
    stream << L"  auth:   " << ai_display::Field(CredentialStatus()) << L"\n";
    stream << L"  env:    " << ai_display::Field(settings_.DotEnvPath.empty() ? L"(none next to KnLiveDbg.exe)" : settings_.DotEnvPath) << L"\n";
    if (AiModelCatalog::LiveModelCount() > 0)
    {
        stream << L"  live:   " << AiModelCatalog::LiveModelCount() << L" OpenRouter models cached\n";
    }

    stream << L"  next:   " << next << L"\n";
    return stream.str();
}

std::wstring AiProviderRuntime::ModelsText(const std::wstring& query) const
{
    return AiModelCatalog::ModelsText(settings_.Provider, settings_.Model, query);
}

bool AiProviderRuntime::ApplyUse(
    const std::wstring& spec,
    const std::wstring& modelOverride,
    std::wstring* error)
{
    bool ok = false;
    AiUseTarget target = {};

    do
    {
        if (!AiModelCatalog::Resolve(spec, &target, error))
        {
            break;
        }

        if (!Trim(modelOverride).empty())
        {
            AiUseTarget modelTarget = {};
            if (!AiModelCatalog::ResolveModel(modelOverride, &modelTarget, error))
            {
                break;
            }

            if (!AiModelCatalog::ModelFitsProvider(target.Provider, modelTarget, error))
            {
                break;
            }

            target.Model = modelTarget.Model;
            if (target.Preset.empty())
            {
                target.Provider = modelTarget.Provider;
            }
        }

        if (const auto reason = ProviderBlockReason(target.Provider))
        {
            if (error != nullptr)
            {
                *error = reason;
            }

            break;
        }

        if (settings_.Provider != target.Provider)
        {
            std::wstring providerName = AiModelCatalog::ProviderDisplayName(target.Provider);
            if (target.Provider == AiProviderKind::Disabled)
            {
                providerName = L"off";
            }

            if (!SetProvider(providerName, error))
            {
                break;
            }
        }

        if (target.Provider == AiProviderKind::Disabled)
        {
            settings_.Model.clear();
            settings_.BaseUrl.clear();
        }
        else if (!target.Model.empty())
        {
            SetModel(target.Model);
        }

        ok = true;
    } while (false);

    return ok;
}

bool AiProviderRuntime::SaveToDotEnv(std::wstring* savedPath, std::wstring* error)
{
    bool ok = false;
    std::wstring path = settings_.DotEnvWritePath.empty() ? settings_.DotEnvPath : settings_.DotEnvWritePath;

    do
    {
        if (path.empty())
        {
            std::wstring exeDir = ExecutableDirectory();
            if (exeDir.empty())
            {
                if (error != nullptr)
                {
                    *error = L"cannot locate KnLiveDbg.exe directory for .env";
                }

                break;
            }

            path = JoinPath(exeDir, L".env");
        }

        // Serialize the supported writer from its original read through publication.
        // The kernel removes this empty lock on close, including process termination.
        auto saveLock = OwnSettingsHandle(CreateFileW((path + L".kn-ai-save.lock").c_str(), DELETE, 0, nullptr,
            CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr));
        if (!saveLock)
        {
            if (error) { *error = L"AI settings are busy or the save lock could not be created"; }
            break;
        }
        std::wstring existing;
        bool missing = false;
        SettingsFileVersion original;
        if (!ReadTextFileUtf8OrWide(path, &existing, &missing, &original) && !missing)
        {
            if (error) { *error = L"could not read existing AI settings from " + path; }
            break;
        }

        std::wstring providerValue = ProviderName();
        if (providerValue == L"disabled")
        {
            providerValue = L"off";
        }

        std::vector<std::pair<std::wstring, std::wstring>> updates;
        updates.push_back({ L"KNLIVEDBG_AI_PROVIDER", providerValue });
        updates.push_back({ L"KNLIVEDBG_AI_MODEL", settings_.Model });
        updates.push_back({ kRemotePolicyVariable, RemotePolicyName() });

        std::vector<bool> written(updates.size(), false);
        std::wstring output;
        if (existing.empty())
        {
            output += L"# KnLiveDbg AI settings. This file is loaded from the EXE directory only.\n";
        }

        size_t offset = 0;
        while (offset <= existing.size())
        {
            size_t end = existing.find_first_of(L"\r\n", offset);
            std::wstring line;
            std::wstring newline = L"\n";
            if (end == std::wstring::npos)
            {
                line = existing.substr(offset);
                offset = existing.size() + 1;
            }
            else
            {
                line = existing.substr(offset, end - offset);
                if (end + 1 < existing.size() && existing[end] == L'\r' && existing[end + 1] == L'\n')
                {
                    newline = L"\r\n";
                    offset = end + 2;
                }
                else
                {
                    newline = existing.substr(end, 1);
                    offset = end + 1;
                }
            }

            std::wstring name;
            std::wstring value;
            bool replaced = false;
            if (ParseDotEnvLine(line, &name, &value))
            {
                for (size_t index = 0; index < updates.size(); ++index)
                {
                    if (updates[index].first == name)
                    {
                        output += name;
                        output += L"=";
                        output += EncodeDotEnvValue(updates[index].second);
                        output += newline;
                        written[index] = true;
                        replaced = true;
                        break;
                    }
                }
            }

            if (!replaced && !(offset > existing.size() && line.empty()))
            {
                output += line;
                if (offset <= existing.size())
                {
                    output += newline;
                }
            }
        }

        bool needLeadingNewline = !output.empty() && output.back() != L'\n';
        for (size_t index = 0; index < updates.size(); ++index)
        {
            if (written[index])
            {
                continue;
            }

            if (needLeadingNewline)
            {
                output += L"\n";
                needLeadingNewline = false;
            }

            output += updates[index].first;
            output += L"=";
            output += EncodeDotEnvValue(updates[index].second);
            output += L"\n";
        }

        if (!PublishSettings(path, output, missing ? nullptr : &original, error))
        {
            break;
        }

        for (const std::pair<std::wstring, std::wstring>& update : updates)
        {
            bool found = false;
            for (ConfigEntry& entry : dotEnvValues_)
            {
                if (entry.Name == update.first)
                {
                    entry.Value = update.second;
                    entry.Source = update.first + L" from " + path;
                    found = true;
                    break;
                }
            }

            if (!found)
            {
                ConfigEntry entry = {};
                entry.Name = update.first;
                entry.Value = update.second;
                entry.Source = update.first + L" from " + path;
                dotEnvValues_.push_back(entry);
            }
        }

        if (savedPath != nullptr)
        {
            *savedPath = path;
        }

        settings_.DotEnvPath = path;
        settings_.DotEnvWritePath = path;
        unreadableDotEnv_.clear();
        ok = true;
    } while (false);

    return ok;
}

bool AiProviderRuntime::RefreshCloudModels(std::wstring* error)
{
    bool ok = false;

    do
    {
        if (settings_.RemotePolicy != AiRemotePolicy::AllowRemote)
        {
            if (error != nullptr)
            {
                *error = L"ai models refresh is blocked by " + RemotePolicyName() + L" policy";
            }

            break;
        }

        std::wstring url = settings_.BaseUrl;
        if (settings_.Provider != AiProviderKind::OpenRouter || url.empty())
        {
            url = kDefaultOpenRouterBaseUrl;
        }

        url = EnsureScheme(url, L"https");

        std::wstring lowered = ToLowerString(url);
        const wchar_t* suffixes[] = { L"/chat/completions", L"/models" };
        for (const wchar_t* suffix : suffixes)
        {
            size_t suffixLen = wcslen(suffix);
            if (lowered.size() >= suffixLen &&
                lowered.compare(lowered.size() - suffixLen, suffixLen, suffix) == 0)
            {
                url.resize(url.size() - suffixLen);
                lowered = ToLowerString(url);
            }
        }

        if (!url.empty() && url.back() == L'/')
        {
            url.pop_back();
        }

        url += L"/models";

        std::wstring headers = L"Accept: application/json\r\nHTTP-Referer: https://github.com/kernullist/kn-live-dbg\r\nX-Title: KnLiveDbg\r\n";
        std::wstring openRouterKey = settings_.ApiKey;
        if (settings_.Provider != AiProviderKind::OpenRouter || openRouterKey.empty())
        {
            openRouterKey = ConfigValue(L"KNLIVEDBG_OPENROUTER_API_KEY", nullptr);
            if (openRouterKey.empty())
            {
                openRouterKey = ConfigValue(L"OPENROUTER_API_KEY", nullptr);
            }
        }

        if (!openRouterKey.empty())
        {
            headers += L"Authorization: Bearer " + openRouterKey + L"\r\n";
        }

        HttpResult result = {};
        if (!HttpGet(url, headers, 30, &result, error))
        {
            break;
        }

        if (result.StatusCode >= 300)
        {
            if (error != nullptr)
            {
                *error = L"OpenRouter models HTTP " + std::to_wstring(result.StatusCode);
            }

            break;
        }

        std::vector<AiCloudModel> models;
        if (!AiModelCatalog::ParseOpenRouterModelsJson(result.Body, &models, error))
        {
            break;
        }

        if (models.empty())
        {
            if (error != nullptr)
            {
                *error = L"OpenRouter returned no usable text models";
            }

            break;
        }

        AiModelCatalog::SetLiveModels(models);
        ok = true;
    } while (false);

    return ok;
}

std::wstring AiProviderRuntime::AuthHelpText() const
{
    std::wstringstream stream;

    stream << L"AI auth sources:\n";
    stream << L"  .env file is loaded only from the executable directory\n";
    stream << L"  Prefer: ai use cloud | ai use grok | ai models refresh\n";
    stream << L"  KNLIVEDBG_AI_PROVIDER=openai-codex-cli|openai-codex-subscription|deepseek|openrouter\n";
    stream << L"  KNLIVEDBG_AI_REMOTE_POLICY=allow-remote|local-only|offline\n";
    stream << L"  KNLIVEDBG_AI_MODEL=<model>\n";
    stream << L"  KNLIVEDBG_AI_BASE_URL=<provider base url>\n";
    stream << L"  KNLIVEDBG_DEEPSEEK_API_KEY or DEEPSEEK_API_KEY\n";
    stream << L"  KNLIVEDBG_OPENROUTER_API_KEY or OPENROUTER_API_KEY\n";
    stream << L"  KNLIVEDBG_CODEX_ACCESS_TOKEN or KERNFORGE_CODEX_ACCESS_TOKEN\n";
    stream << L"  KNLIVEDBG_CODEX_AUTH_FILE or KERNFORGE_CODEX_AUTH_FILE\n";
    stream << L"  default Codex auth files: %USERPROFILE%\\.kernforge\\codex_auth.json, %USERPROFILE%\\.codex\\auth.json\n";
    stream << L"  KNLIVEDBG_CODEX_CLI_PATH=<absolute local path to codex.exe>\n";
    stream << L"  KNLIVEDBG_CODEX_CLI_SHA256=<approved executable SHA-256>\n";
    stream << L"  KNLIVEDBG_CODEX_CLI_WORKDIR=<absolute local working directory>\n";
    stream << L"dotenv: " << (settings_.DotEnvPath.empty() ? L"(none loaded)" : settings_.DotEnvPath) << L"\n";
    stream << L"Run codex login outside KnLiveDbg when Codex OAuth credentials are missing.\n";

    return stream.str();
}

std::wstring AiProviderRuntime::PreviewText(const AiCompletionRequest& request) const
{
    std::wstringstream stream;

    stream << L"AI request preview\n";
    stream << L"provider: " << ProviderName() << L"\n";
    stream << L"model: " << ai_display::Field(settings_.Model.empty() ? L"(default)" : settings_.Model) << L"\n";
    stream << L"base url: " << DescribeAiBaseUrl(settings_.BaseUrl) << L"\n";
    stream << L"remote policy: " << RemotePolicyName() << L"\n";
    stream << L"credential: " << ai_display::Field(CredentialStatus()) << L"\n";
    stream << L"system-bytes: " << WideToUtf8(request.System).size() << L"\n";
    stream << L"prompt-bytes: " << WideToUtf8(request.Prompt).size() << L"\n";
    stream << L"no request was sent\n";

    return stream.str();
}

bool AiProviderRuntime::DisclosureDestination(std::wstring* destination, std::wstring* binding,
    std::wstring* access, std::wstring* refresh, std::wstring* error) const
{
    const auto fail = [&](const wchar_t* issue) { if (error) { *error = issue; } return false; };
    if (settings_.RemotePolicy != AiRemotePolicy::AllowRemote)
    {
        if (error) { *error = L"evidence disclosure is blocked by " + RemotePolicyName() + L" policy"; }
        return false;
    }
    if (settings_.Provider != AiProviderKind::OpenAICodex && settings_.Provider != AiProviderKind::DeepSeek && settings_.Provider != AiProviderKind::OpenRouter)
        { return fail(L"minimized evidence requires an HTTP provider; external CLI egress and file access are not confined"); }
    const auto url = settings_.Provider == AiProviderKind::OpenAICodex ? CodexApiUrl(settings_.BaseUrl) : OpenAICompatibleUrl(settings_.Provider, settings_.BaseUrl);
    if (url.size() > 4096 || mcpjson::SanitizeUtf16(url) != url)
        { return fail(L"invalid disclosure destination"); }
    URL_COMPONENTS parts{};
    if (!ParseAiHttpDestination(url, parts, error)) { return false; }
    if (parts.dwExtraInfoLength) { return fail(L"disclosure destination cannot contain a query or fragment"); }
    if (settings_.Model.empty() || settings_.Model.size() > 256 || settings_.ReasoningEffort.size() > 64 ||
        mcpjson::SanitizeUtf16(settings_.Model) != settings_.Model || ai_display::ContainsControl(settings_.Model) ||
        mcpjson::SanitizeUtf16(settings_.ReasoningEffort) != settings_.ReasoningEffort || ai_display::ContainsControl(settings_.ReasoningEffort))
        { return fail(L"invalid disclosure model settings"); }
    access->clear(); refresh->clear();
    if (settings_.Provider == AiProviderKind::OpenAICodex)
    {
        std::wstring source;
        if (!ResolveCodexTokens(access, refresh, &source)) { return fail(L"disclosure provider credentials are unavailable"); }
    }
    else if (settings_.ApiKey.empty()) { return fail(L"disclosure provider credentials are unavailable"); }
    const auto token = [](const std::wstring& value) {
        return value.size() <= 16384 && std::all_of(value.begin(), value.end(), [](wchar_t c) { return c > 32 && c < 127; });
    };
    if (!token(*access) || !token(*refresh) || !token(settings_.ApiKey))
        { return fail(L"disclosure credentials must be bounded ASCII tokens without whitespace or header controls"); }
    *destination = L"{\"provider\":" + mcpjson::Quote(ProviderName()) + L",\"endpoint\":" + mcpjson::Quote(url) +
        L",\"model\":" + mcpjson::Quote(settings_.Model) + L",\"reasoning_effort\":" + mcpjson::Quote(settings_.ReasoningEffort) +
        L",\"oauth_token_endpoint\":" + (settings_.Provider == AiProviderKind::OpenAICodex ? mcpjson::Quote(kCodexOAuthTokenUrl) : L"null") +
        L",\"oauth_network_route\":" + (settings_.Provider == AiProviderKind::OpenAICodex ? L"\"os_proxy_and_dns_configuration\"" : L"null") +
        L",\"redirects_permitted\":false,\"implicit_windows_authentication\":false,\"automatic_cookies\":false,"
        L"\"network_route\":" + (parts.nScheme == INTERNET_SCHEME_HTTP ? L"\"direct_numeric_loopback\"" : L"\"os_proxy_and_dns_configuration\"") +
        L",\"scope\":\"one_logical_completion\"}";
    // Never display or persist credential material or this private binding.
    *binding = DisclosureTextSha256(*destination + L"\n" + mcpjson::Quote(settings_.ApiKey) + L"\n" + mcpjson::Quote(*access) +
        L"\n" + mcpjson::Quote(*refresh) + L"\n" + std::to_wstring(settings_.TimeoutSeconds));
    return !binding->empty();
}

void AiProviderRuntime::RevokeEvidenceReview(AiEvidenceReview* review)
{
    if (!review) { return; }
    if (review->Grant) { review->Grant->State.store(2); }
    *review = {};
}

bool AiProviderRuntime::RevokeStaleEvidenceReview(AiEvidenceReview* review) const
{
    if (!review || !review->Grant || review->Grant->Scope == disclosureScope_) { return false; }
    RevokeEvidenceReview(review);
    return true;
}

bool AiProviderRuntime::PrepareEvidenceReview(const EvidenceDisclosurePackage& package, AiEvidenceReview* review, std::wstring* error) const
{
    if (!review) { return false; }
    RevokeEvidenceReview(review);
    // Reopen the actual package rather than accepting caller-asserted hashes or text.
    auto verified = LoadEvidenceDisclosure(package.Root);
    DisclosureFactsIdentity parsed;
    if (verified.Status != L"ready" || package.Status != L"ready" || !package.Lease ||
        verified.Facts != package.Facts || verified.ManifestSha256 != package.ManifestSha256 ||
        verified.FactsSha256 != package.FactsSha256 || !ParseDisclosureFacts(verified.Facts, &parsed))
    {
        if (error) { *error = L"evidence must be a canonical minimized package with a linked manifest"; }
        return false;
    }
    auto grant = std::make_shared<AiDisclosureGrant>();
    grant->Scope = disclosureScope_;
    if (!DisclosureDestination(&grant->Destination, &grant->Binding, &grant->Access, &grant->Refresh, error)) { return false; }
    grant->Id = NewDisclosureId(); grant->Facts = verified.Facts; grant->FactsSha = verified.FactsSha256;
    grant->ManifestSha = verified.ManifestSha256; grant->System = DisclosureExplanationInstructions(parsed.Family);
    grant->Package = std::move(verified);
    if (grant->Id.empty() || grant->FactsSha.empty()) { if (error) { *error = L"disclosure review identity unavailable"; } return false; }
    review->Id = grant->Id; review->Destination = grant->Destination; review->System = grant->System; review->Facts = grant->Facts;
    review->FactsSha256 = grant->FactsSha; review->ManifestSha256 = grant->ManifestSha; review->Grant = std::move(grant);
    return true;
}

bool AiProviderRuntime::ApproveEvidenceReview(const AiEvidenceReview& review, const std::wstring& confirmationId,
    AiCompletionRequest* request, std::wstring* error) const
{
    const auto fail = [&](const wchar_t* issue) { if (error) { *error = issue; } return false; };
    if (!request) { return false; }
    *request = {};
    const auto& grant = review.Grant;
    if (!grant || confirmationId != grant->Id || review.Id != grant->Id || review.Facts != grant->Facts ||
        review.Destination != grant->Destination || review.System != grant->System || review.FactsSha256 != grant->FactsSha || review.ManifestSha256 != grant->ManifestSha)
        { return fail(L"exact pending evidence review and confirmation ID required"); }
    if (grant->Scope != disclosureScope_) { return fail(L"provider session or settings changed; prepare a new review"); }
    std::wstring destination, binding, access, refresh;
    if (!DisclosureDestination(&destination, &binding, &access, &refresh, error)) { return false; }
    if (binding != grant->Binding) { return fail(L"provider settings or credentials changed; prepare a new review"); }
    unsigned expected = 0;
    if (!grant->State.compare_exchange_strong(expected, 3)) { return fail(L"evidence approval is already used or revoked"); }
    const auto intent = L"{\"schema\":\"kn.disclosure_transfer_intent.v1\",\"review_id\":" + mcpjson::Quote(grant->Id) +
        L",\"redaction_id\":" + mcpjson::Quote(grant->Package.Id) + L",\"facts_sha256\":" + mcpjson::Quote(grant->FactsSha) +
        L",\"manifest_sha256\":" + mcpjson::Quote(grant->ManifestSha) + L",\"system_sha256\":" + mcpjson::Quote(DisclosureTextSha256(grant->System)) +
        L",\"destination\":" + grant->Destination + L",\"operator_confirmation\":\"explicit_once\",\"outcome\":\"unknown_until_result\","
        L"\"automatic_retry_authorized\":false,\"operator_authenticated\":false,\"power_loss_durability_established\":false}";
    if (!SaveDisclosureTransferRecord(grant->Package, grant->Id, false, intent, error)) { grant->State.store(2); return false; }
    expected = 3;
    if (!grant->State.compare_exchange_strong(expected, 1)) { return fail(L"evidence review was revoked before dispatch"); }
    request->Origin = AiRequestOrigin::ReviewedEvidence;
    request->Prompt = grant->Facts; request->System = grant->System; request->Disclosure = grant;
    return true;
}

bool AiProviderRuntime::Complete(const AiCompletionRequest& request, AiCompletionResponse* response, std::wstring* error)
{
    bool ok = false;
    bool disclosureConsumed = false, dispatchAttempted = false;

    do
    {
        if (response == nullptr)
        {
            break;
        }

        response->Text.clear();
        response->RawBody.clear();
        response->StatusCode = 0;
        response->Truncated = false;
        response->DisclosureOutcome.clear();
        response->DisclosureAuditRecorded = false;

        if ((request.Origin != AiRequestOrigin::OperatorText && request.Origin != AiRequestOrigin::ReviewedEvidence) ||
            (request.Origin == AiRequestOrigin::OperatorText && request.Disclosure))
        {
            if (error) { *error = L"unreviewed collected output is not sent; prepare a minimized evidence package and use ai share preview/send"; }
            break;
        }
        if (request.Origin == AiRequestOrigin::ReviewedEvidence)
        {
            const auto& grant = request.Disclosure;
            unsigned expected = 1;
            if (!grant || !grant->State.compare_exchange_strong(expected, 2))
                { if (error) { *error = L"evidence transfer requires unused explicit approval and committed intent"; } break; }
            disclosureConsumed = true;
            // Consume first so a change after intent still gets a terminal record.
            if (grant->Scope != disclosureScope_)
            {
                if (error) { *error = L"provider session or settings changed before dispatch"; }
                break;
            }
            std::wstring destination, binding, access, refresh;
            DisclosureFactsIdentity facts;
            if (request.System != grant->System || request.Prompt != grant->Facts || !ParseDisclosureFacts(request.Prompt, &facts))
            {
                if (error) { *error = L"reviewed evidence request changed or lacks approval"; } break;
            }
            if (!DisclosureDestination(&destination, &binding, &access, &refresh, error)) { break; }
            if (binding != grant->Binding) { if (error) { *error = L"disclosure destination or credentials changed"; } break; }
        }

        if (Trim(request.Prompt).empty())
        {
            if (error != nullptr)
            {
                *error = L"empty AI prompt";
            }
            break;
        }

        if (const auto reason = ProviderBlockReason(settings_.Provider))
        {
            if (error != nullptr)
            {
                *error = reason;
            }
            break;
        }

        dispatchAttempted = true;
        switch (settings_.Provider)
        {
        case AiProviderKind::CodexCli:
            ok = CompleteWithCodexCli(request, response, error);
            break;
        case AiProviderKind::OpenAICodex:
            ok = CompleteWithOpenAICodex(request, response, error, request.Disclosure.get());
            break;
        case AiProviderKind::DeepSeek:
        case AiProviderKind::OpenRouter:
            ok = CompleteWithOpenAICompatible(request, response, error);
            break;
        default:
            if (error != nullptr)
            {
                *error = L"AI provider is disabled; run ai use cloud or set KNLIVEDBG_AI_PROVIDER";
            }
            break;
        }
    } while (false);

    if (disclosureConsumed)
    {
        const auto& grant = request.Disclosure;
        response->DisclosureOutcome = !dispatchAttempted ? L"not_dispatched" : (ok ? L"completion_received" : L"outcome_unknown");
        const auto record = L"{\"schema\":\"kn.disclosure_transfer_result.v1\",\"review_id\":" + mcpjson::Quote(grant->Id) +
            L",\"facts_sha256\":" + mcpjson::Quote(grant->FactsSha) + L",\"manifest_sha256\":" + mcpjson::Quote(grant->ManifestSha) +
            L",\"outcome\":" + mcpjson::Quote(response->DisclosureOutcome) + L",\"http_status\":\"" + std::to_wstring(response->StatusCode) +
            L"\",\"automatic_retry_authorized\":false,\"recipient_retention_known\":false}";
        std::wstring recordError;
        response->DisclosureAuditRecorded = SaveDisclosureTransferRecord(grant->Package, grant->Id, true, record, &recordError);
        if (!response->DisclosureAuditRecorded)
        {
            if (error) { *error = L"transfer outcome record failed; intent remains unresolved; do not retry automatically: " + recordError; }
            ok = false;
        }
    }
    return ok;
}

std::vector<std::wstring> AiProviderRuntime::SupportedProviderNames()
{
    return {
        L"openai-codex-cli",
        L"openai-codex-subscription",
        L"deepseek",
        L"openrouter"
    };
}

bool AiProviderRuntime::NormalizeProviderName(const std::wstring& value, AiProviderKind* provider, std::wstring* normalized)
{
    bool ok = false;
    std::wstring text = ToLowerString(Trim(value));

    do
    {
        if (provider == nullptr)
        {
            break;
        }

        if (text == L"off" || text == L"none" || text == L"disabled")
        {
            *provider = AiProviderKind::Disabled;
            if (normalized != nullptr)
            {
                *normalized = L"disabled";
            }
            ok = true;
        }
        else if (text == L"codex" || text == L"codex-cli" || text == L"codex_cli" ||
                 text == L"openai-codex-cli" || text == L"openai_codex_cli")
        {
            *provider = AiProviderKind::CodexCli;
            if (normalized != nullptr)
            {
                *normalized = L"openai-codex-cli";
            }
            ok = true;
        }
        else if (text == L"chatgpt" || text == L"openai-codex" || text == L"openai_codex" ||
                 text == L"openai-codex-subscription" || text == L"codex-subscription")
        {
            *provider = AiProviderKind::OpenAICodex;
            if (normalized != nullptr)
            {
                *normalized = L"openai-codex-subscription";
            }
            ok = true;
        }
        else if (text == L"deepseek" || text == L"deepseek-api" || text == L"deepseek_api")
        {
            *provider = AiProviderKind::DeepSeek;
            if (normalized != nullptr)
            {
                *normalized = L"deepseek";
            }
            ok = true;
        }
        else if (text == L"openrouter" || text == L"open-router" || text == L"open_router")
        {
            *provider = AiProviderKind::OpenRouter;
            if (normalized != nullptr)
            {
                *normalized = L"openrouter";
            }
            ok = true;
        }
    } while (false);

    return ok;
}

void AiProviderRuntime::ApplyProviderDefaults(bool preserveModel)
{
    if (settings_.Provider == AiProviderKind::Disabled)
    {
        settings_.Model.clear();
        settings_.BaseUrl.clear();
        return;
    }

    if (!preserveModel)
    {
        settings_.BaseUrl.clear();
    }

    if (!preserveModel || settings_.Model.empty())
    {
        switch (settings_.Provider)
        {
        case AiProviderKind::CodexCli:
            settings_.Model = L"default";
            break;
        case AiProviderKind::OpenAICodex:
            settings_.Model = L"gpt-5.5";
            break;
        case AiProviderKind::DeepSeek:
            settings_.Model = L"deepseek-chat";
            break;
        case AiProviderKind::OpenRouter:
            settings_.Model = L"anthropic/claude-opus-5";
            break;
        default:
            settings_.Model.clear();
            break;
        }
    }

    if (settings_.Provider == AiProviderKind::OpenAICodex && settings_.BaseUrl.empty())
    {
        settings_.BaseUrl = kDefaultCodexBaseUrl;
    }
    else if (settings_.Provider == AiProviderKind::DeepSeek && settings_.BaseUrl.empty())
    {
        settings_.BaseUrl = kDefaultDeepSeekBaseUrl;
    }
    else if (settings_.Provider == AiProviderKind::OpenRouter && settings_.BaseUrl.empty())
    {
        settings_.BaseUrl = kDefaultOpenRouterBaseUrl;
    }
}

void AiProviderRuntime::LoadCredentials()
{
    std::wstring key, source;
    if (settings_.RemotePolicy != AiRemotePolicy::Offline)
    {
        if (settings_.Provider == AiProviderKind::DeepSeek)
        {
            key = ConfigValue(L"KNLIVEDBG_DEEPSEEK_API_KEY", &source);
            if (key.empty()) { key = ConfigValue(L"DEEPSEEK_API_KEY", &source); }
        }
        else if (settings_.Provider == AiProviderKind::OpenRouter)
        {
            key = ConfigValue(L"KNLIVEDBG_OPENROUTER_API_KEY", &source);
            if (key.empty()) { key = ConfigValue(L"OPENROUTER_API_KEY", &source); }
        }
    }
    // Even reselecting the same provider can load a different key.
    if (settings_.ApiKey != key) { StartDisclosureScope(); }
    settings_.ApiKey = std::move(key);
    settings_.ApiKeySource = std::move(source);
}

bool AiProviderRuntime::CompleteWithCodexCli(const AiCompletionRequest& request, AiCompletionResponse* response, std::wstring* error) const
{
    bool ok = false;

    do
    {
        if (const auto launchError = CliLaunchError(settings_))
        {
            if (error) { *error = launchError; }
            break;
        }
        const auto input = WideToUtf8(RenderPrompt(request), WC_ERR_INVALID_CHARS);
        if (input.empty())
        {
            if (error) { *error = L"Could not encode the operator request as UTF-8"; }
            break;
        }

        disclosure_input::FollowupFile image;
        if (!image.Open(settings_.CodexCliPath, SIZE_MAX) || !image.File.PathNamesFile() ||
            _wcsicmp(image.File.Sha256.c_str(), settings_.CodexCliSha256.c_str()) != 0)
        {
            if (error) { *error = L"Could not verify the local Codex CLI executable and approved SHA-256"; }
            break;
        }

        std::wstring arguments = L" exec";
        if (!settings_.Model.empty() && settings_.Model != L"default")
        {
            arguments += L" -c ";
            arguments += QuoteCommandLineArg(L"model=" + settings_.Model);
        }
        arguments += L" -";

        std::wstring output;
        uint32_t exitCode = 1;
        if (!cliDirectory_ || cliDirectory_->Path != settings_.CodexCliWorkDir)
        {
            if (error) { *error = L"External CLI working directory configuration changed"; }
            break;
        }
        if (!RunProcessCapture(image, *cliDirectory_, arguments, input, settings_.TimeoutSeconds, &output, &exitCode, error))
        {
            break;
        }

        if (exitCode != 0)
        {
            if (error != nullptr)
            {
                *error = L"Codex CLI exited with code " + std::to_wstring(exitCode);
                if (!output.empty())
                {
                    *error += L": " + output;
                }
            }
            break;
        }

        response->Text = output;
        response->RawBody = output;
        response->StatusCode = 0;
        ok = true;
    } while (false);

    return ok;
}

bool AiProviderRuntime::CompleteWithOpenAICompatible(const AiCompletionRequest& request, AiCompletionResponse* response, std::wstring* error) const
{
    bool ok = false;

    do
    {
        if (settings_.ApiKey.empty())
        {
            if (error != nullptr)
            {
                *error = ProviderName() + L" API key is missing; run ai auth";
            }
            break;
        }

        std::ostringstream body;
        body << "{";
        body << "\"model\":\"" << JsonEscape(settings_.Model) << "\",";
        body << "\"messages\":[";
        body << "{\"role\":\"system\",\"content\":\"" << JsonEscape(request.System) << "\"},";
        body << "{\"role\":\"user\",\"content\":\"" << JsonEscape(request.Prompt) << "\"}";
        body << "],";
        body << "\"temperature\":0.2,";
        body << "\"max_tokens\":8192";
        if (settings_.Provider == AiProviderKind::OpenRouter)
        {
            // TUI reports should not dump chain-of-thought. Disable reasoning
            // unless the operator set an effort, and never return reasoning
            // tokens even when the model still thinks internally.
            body << ",\"reasoning\":{";
            if (!settings_.ReasoningEffort.empty())
            {
                body << "\"effort\":\"" << JsonEscape(settings_.ReasoningEffort) << "\",";
            }
            else
            {
                body << "\"enabled\":false,";
            }

            body << "\"exclude\":true}";
        }
        else if (settings_.Provider == AiProviderKind::DeepSeek && !settings_.ReasoningEffort.empty())
        {
            body << ",\"reasoning_effort\":\"" << JsonEscape(settings_.ReasoningEffort) << "\"";
            body << ",\"thinking\":{\"type\":\"enabled\"}";
        }
        body << "}";

        std::wstring headers = L"Content-Type: application/json\r\nAccept: application/json\r\nAuthorization: Bearer " + settings_.ApiKey + L"\r\n";
        if (settings_.Provider == AiProviderKind::OpenRouter)
        {
            headers += L"HTTP-Referer: https://github.com/kernullist/kn-live-dbg\r\nX-Title: KnLiveDbg\r\n";
        }

        HttpResult result = {};
        if (!HttpPost(OpenAICompatibleUrl(settings_.Provider, settings_.BaseUrl), headers, body.str(), settings_.TimeoutSeconds, &result, error))
        {
            break;
        }

        response->StatusCode = result.StatusCode;
        response->RawBody = result.Body;
        if (result.StatusCode >= 300)
        {
            if (error != nullptr)
            {
                *error = ProviderName() + L" API error " + std::to_wstring(result.StatusCode) + L": " + ExtractProviderError(result.Body);
            }
            break;
        }

        response->Text = ExtractAssistantText(result.Body, &response->Truncated);
        if (response->Text.empty())
        {
            if (error != nullptr)
            {
                if (response->Truncated)
                {
                    *error = ProviderName() + L" returned only truncated reasoning; try ai test or a non-reasoning model";
                }
                else
                {
                    *error = ProviderName() + L" returned no assistant text";
                }
            }
            break;
        }

        ok = true;
    } while (false);

    return ok;
}

bool AiProviderRuntime::CompleteWithOpenAICodex(const AiCompletionRequest& request, AiCompletionResponse* response, std::wstring* error,
    const AiDisclosureGrant* disclosure) const
{
    bool ok = false;

    do
    {
        // Reject the configured recipient before a missing access token could trigger a refresh.
        const std::wstring url = CodexApiUrl(settings_.BaseUrl);
        URL_COMPONENTS parts{};
        if (!ParseAiHttpDestination(url, parts, error)) { break; }
        std::wstring access;
        std::wstring refresh;
        std::wstring source;
        if (disclosure)
        {
            access = disclosure->Access; refresh = disclosure->Refresh;
        }
        if (!disclosure && !ResolveCodexTokens(&access, &refresh, &source))
        {
            if (error != nullptr)
            {
                *error = L"OpenAI Codex OAuth token is missing; run codex login outside KnLiveDbg or set KNLIVEDBG_CODEX_ACCESS_TOKEN";
            }
            break;
        }

        if (access.empty() && !RefreshCodexAccessToken(settings_, refresh, &access, error))
        {
            break;
        }

        std::ostringstream body;
        body << "{";
        body << "\"model\":\"" << JsonEscape(settings_.Model) << "\",";
        body << "\"instructions\":\"" << JsonEscape(request.System) << "\",";
        body << "\"input\":[{\"role\":\"user\",\"content\":[{\"type\":\"input_text\",\"text\":\"" << JsonEscape(request.Prompt) << "\"}]}],";
        body << "\"store\":false,";
        body << "\"stream\":false";
        if (!settings_.ReasoningEffort.empty())
        {
            body << ",\"reasoning\":{\"effort\":\"" << JsonEscape(settings_.ReasoningEffort) << "\"}";
        }
        body << "}";

        std::wstring headers = L"Content-Type: application/json\r\nAccept: application/json\r\nAuthorization: Bearer " + access + L"\r\nOriginator: codex_cli_rs\r\n";
        HttpResult result = {};
        if (!HttpPost(url, headers, body.str(), settings_.TimeoutSeconds, &result, error))
        {
            break;
        }

        if ((result.StatusCode == 401 || result.StatusCode == 403) && !refresh.empty())
        {
            std::wstring refreshed;
            if (RefreshCodexAccessToken(settings_, refresh, &refreshed, error))
            {
                headers = L"Content-Type: application/json\r\nAccept: application/json\r\nAuthorization: Bearer " + refreshed + L"\r\nOriginator: codex_cli_rs\r\n";
                result = {};
                if (!HttpPost(url, headers, body.str(), settings_.TimeoutSeconds, &result, error))
                {
                    break;
                }
            }
        }

        response->StatusCode = result.StatusCode;
        response->RawBody = result.Body;
        if (result.StatusCode >= 300)
        {
            if (error != nullptr)
            {
                *error = L"OpenAI Codex API error " + std::to_wstring(result.StatusCode) + L": " + ExtractProviderError(result.Body);
            }
            break;
        }

        response->Text = ExtractAssistantText(result.Body, &response->Truncated);
        if (response->Text.empty())
        {
            if (error != nullptr)
            {
                *error = L"OpenAI Codex returned no assistant text";
            }
            break;
        }

        ok = true;
    } while (false);

    return ok;
}

bool AiProviderRuntime::ParseAssistantSelfTest()
{
    bool ok = false;

    do
    {
        bool truncated = false;
        const std::wstring reasoningOnly =
            L"{\"choices\":[{\"finish_reason\":\"length\",\"native_finish_reason\":\"length\","
            L"\"message\":{\"role\":\"assistant\",\"content\":\"\","
            L"\"reasoning\":\"We need to explain the output\","
            L"\"reasoning_details\":[{\"type\":\"reasoning.text\",\"text\":\"We need to explain the output\"}]}}]}";
        std::wstring text = ExtractAssistantText(reasoningOnly, &truncated);
        if (!text.empty() || !truncated)
        {
            break;
        }

        const std::wstring mixed =
            L"{\"choices\":[{\"finish_reason\":\"stop\",\"message\":{\"role\":\"assistant\","
            L"\"content\":\"## Findings\\n- UCPD.sys\","
            L"\"reasoning\":\"We need to explain the output\","
            L"\"reasoning_details\":[{\"type\":\"reasoning.text\",\"text\":\"We need to explain\"}]}}]}";
        truncated = true;
        text = ExtractAssistantText(mixed, &truncated);
        if (truncated || text != L"## Findings\n- UCPD.sys" || text.find(L"We need to") != std::wstring::npos)
        {
            break;
        }

        const std::wstring normal =
            L"{\"choices\":[{\"finish_reason\":\"stop\",\"message\":{\"role\":\"assistant\","
            L"\"content\":\"## Findings\\n- UCPD.sys and WdFilter.sys registered Process callbacks.\"}}]}";
        truncated = true;
        text = ExtractAssistantText(normal, &truncated);
        if (truncated || text.find(L"UCPD.sys") == std::wstring::npos || text.find(L"We need to") != std::wstring::npos)
        {
            break;
        }

        const std::wstring arrayContent =
            L"{\"choices\":[{\"message\":{\"content\":["
            L"{\"type\":\"reasoning\",\"text\":\"ignore me\"},"
            L"{\"type\":\"thinking\",\"text\":\"also ignore\"},"
            L"{\"type\":\"text\",\"text\":\"Hello \"},"
            L"{\"type\":\"text\",\"text\":\"world\"}]}}]}";
        truncated = false;
        text = ExtractAssistantText(arrayContent, &truncated);
        if (text != L"Hello world" || truncated)
        {
            break;
        }

        const std::wstring legacy =
            L"{\"choices\":[{\"text\":\"legacy completion\",\"finish_reason\":\"stop\"}]}";
        truncated = true;
        text = ExtractAssistantText(legacy, &truncated);
        if (truncated || text != L"legacy completion")
        {
            break;
        }

        const std::wstring outputArray =
            L"{\"status\":\"completed\",\"output\":["
            L"{\"type\":\"reasoning\",\"content\":[{\"type\":\"reasoning.text\",\"text\":\"ignore\"}]},"
            L"{\"type\":\"message\",\"role\":\"assistant\",\"content\":["
            L"{\"type\":\"output_text\",\"text\":\"Codex report\"}]}]}";
        truncated = true;
        text = ExtractAssistantText(outputArray, &truncated);
        if (truncated || text != L"Codex report")
        {
            break;
        }

        ok = true;
    } while (false);

    return ok;
}
