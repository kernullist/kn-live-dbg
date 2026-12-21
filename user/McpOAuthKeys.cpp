#include "McpOAuth.h"

#include <Windows.h>
#include <winhttp.h>
#include <atomic>

namespace
{
    constexpr DWORD DeadlineMs = 10000;

    struct Credential
    {
        std::wstring Value;
        ~Credential() { if (!Value.empty()) { SecureZeroMemory(Value.data(), Value.size() * sizeof(wchar_t)); } }
    };

    struct Internet
    {
        HINTERNET Value;
        ~Internet() { if (Value) { WinHttpCloseHandle(Value); } }
    };

    // WinHTTP may still issue callbacks after cancellation. Bind the event
    // and read buffer to the request handle, never to the listener's lifetime.
    struct Pending
    {
        HANDLE Event = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        std::atomic<DWORD> Status{0};
        DWORD Bytes = 0;
        char Buffer[8192]{};
        Credential Headers;
        std::string Form;
        ~Pending()
        {
            if (!Form.empty()) { SecureZeroMemory(Form.data(), Form.size()); }
            SecureZeroMemory(Buffer, sizeof(Buffer));
            if (Event) { CloseHandle(Event); }
        }

        bool Wait(HANDLE stop, uint64_t started, DWORD expected, DWORD deadline) const
        {
            const auto elapsed = GetTickCount64() - started;
            if (elapsed >= deadline) { return false; }
            const HANDLE events[]{stop, Event};
            return WaitForMultipleObjects(2, events, FALSE, deadline - static_cast<DWORD>(elapsed)) ==
                WAIT_OBJECT_0 + 1 && Status.load() == expected && GetTickCount64() - started < deadline;
        }
    };

    void CALLBACK Completed(HINTERNET, DWORD_PTR context, DWORD status, void*, DWORD size)
    {
        auto* state = reinterpret_cast<Pending*>(context);
        if (!state) { return; }
        if (status == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) { delete state; return; }
        if (status != WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE &&
            status != WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE && status != WINHTTP_CALLBACK_STATUS_READ_COMPLETE &&
            status != WINHTTP_CALLBACK_STATUS_REQUEST_ERROR) { return; }
        state->Bytes = size;
        state->Status.store(status);
        SetEvent(state->Event);
    }

    bool Header(HINTERNET request, DWORD name, std::wstring& value)
    {
        wchar_t text[128]{};
        DWORD size = sizeof(text), index = 0;
        value.clear();
        if (!WinHttpQueryHeaders(request, name, nullptr, text, &size, &index))
        {
            return GetLastError() == ERROR_WINHTTP_HEADER_NOT_FOUND;
        }
        value.assign(text, size / sizeof(wchar_t));
        if (value.empty()) { return false; }
        size = sizeof(text);
        return !WinHttpQueryHeaders(request, name, nullptr, text, &size, &index) &&
            GetLastError() == ERROR_WINHTTP_HEADER_NOT_FOUND;
    }

    bool Fetch(const std::wstring& url, HANDLE stop, std::string& body,
               const Credential* credential = nullptr, std::string_view token = {})
    {
        const auto started = GetTickCount64();
        const bool inspect = credential != nullptr;
        const DWORD deadline = inspect ? 5000 : DeadlineMs;
        const size_t maxBytes = inspect ? 16384 : mcpoauth::KeySet::MaxBytes;
        if (inspect && (token.empty() || token.size() > 8192 ||
            token.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-.") !=
                std::string_view::npos)) { return false; }
        URL_COMPONENTS parts{};
        parts.dwStructSize = sizeof(parts);
        parts.dwHostNameLength = parts.dwUrlPathLength = parts.dwExtraInfoLength = static_cast<DWORD>(-1);
        if (!WinHttpCrackUrl(url.c_str(), static_cast<DWORD>(url.size()), 0, &parts) ||
            parts.nScheme != INTERNET_SCHEME_HTTPS || parts.dwExtraInfoLength || !parts.dwUrlPathLength ||
            !parts.dwHostNameLength || WaitForSingleObject(stop, 0) != WAIT_TIMEOUT) { return false; }
        const std::wstring host(parts.lpszHostName, parts.dwHostNameLength);
        const std::wstring path(parts.lpszUrlPath, parts.dwUrlPathLength);
        Internet session{WinHttpOpen(L"KnLiveDbg-OAuth/1", WINHTTP_ACCESS_TYPE_NO_PROXY,
            WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, inspect ? WINHTTP_FLAG_SECURE_DEFAULTS : WINHTTP_FLAG_ASYNC)};
        if (!session.Value || !WinHttpSetTimeouts(session.Value, 5000, 5000, 5000, 5000)) { return false; }
        Internet connection{WinHttpConnect(session.Value, host.c_str(), parts.nPort, 0)};
        if (!connection.Value) { return false; }
        Internet request{WinHttpOpenRequest(connection.Value, inspect ? L"POST" : L"GET", path.c_str(), nullptr, WINHTTP_NO_REFERER,
            WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE | WINHTTP_FLAG_REFRESH)};
        const auto handle = request.Value;
        DWORD disabled = WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION | WINHTTP_DISABLE_REDIRECTS;
        DWORD redirects = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        DWORD auth = WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH;
        if (!handle ||
            !WinHttpSetOption(handle, WINHTTP_OPTION_DISABLE_FEATURE, &disabled, sizeof(disabled)) ||
            !WinHttpSetOption(handle, WINHTTP_OPTION_REDIRECT_POLICY, &redirects, sizeof(redirects)) ||
            !WinHttpSetOption(handle, WINHTTP_OPTION_AUTOLOGON_POLICY, &auth, sizeof(auth))) { return false; }
        auto pending = std::make_unique<Pending>();
        if (inspect)
        {
            // The verified compact JWT consists only of form-safe characters.
            // Hold both buffers until HANDLE_CLOSING, including cancellation.
            pending->Headers.Value = L"Accept: application/json\r\nCache-Control: no-store\r\n"
                L"Content-Type: application/x-www-form-urlencoded\r\nAuthorization: Bearer ";
            pending->Headers.Value.reserve(pending->Headers.Value.size() + credential->Value.size() + 2);
            pending->Headers.Value += credential->Value;
            pending->Headers.Value += L"\r\n";
            pending->Form = "token_type_hint=access_token&token=";
            pending->Form.append(token);
        }
        DWORD_PTR context = reinterpret_cast<DWORD_PTR>(pending.get());
        if (!pending->Event || WinHttpSetStatusCallback(handle, Completed, WINHTTP_CALLBACK_FLAG_SENDREQUEST_COMPLETE |
            WINHTTP_CALLBACK_FLAG_HEADERS_AVAILABLE | WINHTTP_CALLBACK_FLAG_READ_COMPLETE |
            WINHTTP_CALLBACK_FLAG_REQUEST_ERROR | WINHTTP_CALLBACK_FLAG_HANDLES, 0) == WINHTTP_INVALID_STATUS_CALLBACK ||
            !WinHttpSetOption(handle, WINHTTP_OPTION_CONTEXT_VALUE, &context, sizeof(context))) { return false; }
        auto* state = pending.release(); // released by HANDLE_CLOSING
        static constexpr wchar_t accept[] = L"Accept: application/jwk-set+json, application/json\r\n";
        const auto lengthSent = static_cast<DWORD>(state->Form.size());
        if (WaitForSingleObject(stop, 0) != WAIT_TIMEOUT || GetTickCount64() - started >= deadline ||
            !WinHttpSendRequest(handle, inspect ? state->Headers.Value.c_str() : accept,
                static_cast<DWORD>(-1), inspect ? state->Form.data() : nullptr, lengthSent, lengthSent, context) ||
            !state->Wait(stop, started, WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE, deadline) ||
            !WinHttpReceiveResponse(handle, nullptr) ||
            !state->Wait(stop, started, WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE, deadline)) { return false; }
        DWORD code = 0, size = sizeof(code);
        std::wstring type, length, transfer, encoding;
        if (!WinHttpQueryHeaders(handle, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, nullptr,
            &code, &size, nullptr) || code != 200 || !Header(handle, WINHTTP_QUERY_CONTENT_TYPE, type) ||
            !Header(handle, WINHTTP_QUERY_CONTENT_LENGTH, length) ||
            !Header(handle, WINHTTP_QUERY_TRANSFER_ENCODING, transfer) ||
            !Header(handle, WINHTTP_QUERY_CONTENT_ENCODING, encoding) || !encoding.empty()) { return false; }
        const auto media = type.substr(0, type.find(L';'));
        if (_wcsicmp(media.c_str(), L"application/json") != 0 &&
            (inspect || _wcsicmp(media.c_str(), L"application/jwk-set+json") != 0)) { return false; }
        if ((!transfer.empty() && (!length.empty() || _wcsicmp(transfer.c_str(), L"chunked") != 0)) ||
            (!length.empty() && (length.size() > 5 || length.find_first_not_of(L"0123456789") != std::wstring::npos ||
                std::stoul(length) > maxBytes))) { return false; }
        for (;;)
        {
            if (!WinHttpReadData(handle, state->Buffer, sizeof(state->Buffer), nullptr) ||
                !state->Wait(stop, started, WINHTTP_CALLBACK_STATUS_READ_COMPLETE, deadline)) { return false; }
            if (!state->Bytes) { return length.empty() || std::stoul(length) == body.size(); }
            if (state->Bytes > maxBytes - body.size()) { return false; }
            body.append(state->Buffer, state->Bytes);
        }
    }
}

mcpoauth::Lookup mcpoauth::IssuerLookup(const std::wstring& url, std::wstring_view credential, void* stopEvent)
{
    const auto end = credential.find_last_not_of(L'=');
    if (!stopEvent || url.empty() || credential.size() > 2048 || end == std::wstring_view::npos || end < 15 ||
        credential.substr(0, end + 1).find_first_not_of(
            L"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/") != std::wstring_view::npos)
    {
        return {};
    }
    auto secret = std::make_shared<Credential>();
    secret->Value.assign(credential);
    return [url, secret, stopEvent](std::string_view token, std::string& reply)
    {
        return Fetch(url, stopEvent, reply, secret.get(), token);
    };
}

bool mcpoauth::KeySet::Refresh(const std::wstring& url, void* stopEvent) noexcept
{
    try
    {
        std::string body;
        if (Fetch(url, stopEvent, body)) { return Install(body); }
    }
    catch (...) {}
    Clear();
    return false;
}
