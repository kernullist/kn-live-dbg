#pragma once

#include "McpJson.h"
#include <string_view>

// Render only at the display boundary. Never feed rendered text back into
// command validation, evidence, approval hashes or provider requests.
namespace ai_display
{
    inline bool IsControl(wchar_t ch)
    {
        return ch < 0x20 || (ch >= 0x7f && ch <= 0x9f) || ch == 0x061c ||
            (ch >= 0x200b && ch <= 0x200f) || (ch >= 0x2028 && ch <= 0x202e) ||
            (ch >= 0x2060 && ch <= 0x206f) || ch == 0xfeff;
    }

    // Never issue an approval for a destination that needs display escaping.
    inline bool ContainsControl(std::wstring_view value)
    {
        for (const wchar_t ch : value)
        {
            if (IsControl(ch)) { return true; }
        }
        return false;
    }

    inline std::wstring Field(std::wstring_view value, bool asciiOnly = false)
    {
        std::wstring out;
        out.reserve(value.size());
        for (const wchar_t ch : value)
        {
            if (IsControl(ch) || (asciiOnly && ch > 0x7e))
            {
                wchar_t escaped[8]{};
                swprintf_s(escaped, L"\\u%04x", static_cast<unsigned>(ch));
                out += escaped;
            }
            else { out += ch; }
        }
        return out;
    }

    // Redirected wcerr may stop at the first non-ASCII character in the CRT's
    // default locale. Keep diagnostics in its normal capture chain.
    inline std::wstring Diagnostic(std::wstring_view value)
    {
        const auto type = GetFileType(GetStdHandle(STD_ERROR_HANDLE));
        return Field(value, type == FILE_TYPE_PIPE || type == FILE_TYPE_DISK);
    }

    inline std::wstring Quoted(const std::wstring& value)
    {
        return Field(mcpjson::Quote(value));
    }

    inline std::wstring Block(std::wstring_view value)
    {
        std::wstring out;
        while (!value.empty())
        {
            const auto end = value.find(L'\n');
            auto line = value.substr(0, end);
            if (end != value.npos && !line.empty() && line.back() == L'\r') { line.remove_suffix(1); }
            out += L"| ";
            out += Field(line);
            out += L'\n';
            if (end == value.npos) { break; }
            value.remove_prefix(end + 1);
        }
        return out;
    }
}
