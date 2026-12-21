#include <winsock2.h>
#include <ws2tcpip.h>
#include "McpOAuth.h"

#include "ContentHash.h"
#include "McpRequestProtocol.h"
#include "McpServer.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <ctime>
#include <set>
#include <vector>

namespace mcpoauth
{
    struct SigningKey
    {
        explicit SigningKey(std::wstring modulus) : Modulus(std::move(modulus)) {}
        const std::wstring Modulus;
        std::atomic<uint64_t> ValidUntil{0};
    };

    // One HTTP request, then at most one stream worker. Never share the
    // issuer's positive answer across requests, sessions or operations.
    struct TokenStatus
    {
        std::string Token;
        std::wstring Issuer, Resource, Subject, Client, Id;
        std::set<std::wstring> Scopes;
        uint64_t Issued = 0;
        uint64_t Until = 0;
        Denial Failure = Denial::None;
        ~TokenStatus() { if (!Token.empty()) { SecureZeroMemory(Token.data(), Token.size()); } }
    };
}

namespace
{
    using namespace mcpoauth;

    std::wstring Origin(const McpServerConfig& config)
    {
        return L"https://" + config.BindAddress + L":" + std::to_wstring(config.Port);
    }

    // The issuer is selected locally. Never parse a URL from a token or
    // perform a discovery request while handling a bearer.
    bool ValidIssuer(const std::wstring& uri)
    {
        if (uri.size() > 512 || uri.rfind(L"https://", 0) != 0) { return false; }
        const auto end = uri.find(L'/', 8);
        auto host = uri.substr(8, end - 8);
        const auto colon = host.find(L':');
        if (colon != std::wstring::npos)
        {
            const auto port = host.substr(colon + 1);
            if (port.empty() || port.size() > 5 || port.front() == L'0' ||
                port.find_first_not_of(L"0123456789") != std::wstring::npos || std::stoul(port) > 65535) { return false; }
            host.resize(colon);
        }
        constexpr wchar_t chars[] = L"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-";
        if (host.empty() || host.size() > 253 || host.back() == L'.') { return false; }
        for (size_t first = 0; first < host.size();)
        {
            const auto dot = host.find(L'.', first);
            const auto label = host.substr(first, dot - first);
            if (label.empty() || label.size() > 63 || label.front() == L'-' || label.back() == L'-' ||
                label.find_first_not_of(chars) != std::wstring::npos) { return false; }
            if (dot == std::wstring::npos) { break; }
            first = dot + 1;
        }
        if (end == std::wstring::npos) { return true; }
        const auto path = uri.substr(end);
        return path.find_first_not_of(std::wstring(chars) + L"/._~") == std::wstring::npos &&
            path.find(L"//") == std::wstring::npos && (path + L"/").find(L"/../") == std::wstring::npos &&
            (path + L"/").find(L"/./") == std::wstring::npos;
    }

    bool IssuerEndpoint(const McpOAuthConfig& oauth, const std::wstring& url)
    {
        const auto slash = url.find(L'/', 8);
        if (!ValidIssuer(url) || slash == std::wstring::npos || slash + 1 == url.size() ||
            url.substr(0, slash) != oauth.Issuer.substr(0, oauth.Issuer.find(L'/', 8))) { return false; }
        // WinHTTP can interpret abbreviated numeric hosts differently from
        // strict URL parsers. Require the canonical dotted form for IPv4.
        const auto host = url.substr(8, url.find_first_of(L":/", 8) - 8);
        const auto last = host.substr(host.rfind(L'.') + 1);
        if (last.find_first_not_of(L"0123456789") == std::wstring::npos ||
            _wcsnicmp(last.c_str(), L"0x", 2) == 0)
        {
            IN_ADDR address{};
            wchar_t text[INET_ADDRSTRLEN]{};
            return InetPtonW(AF_INET, host.c_str(), &address) == 1 &&
                InetNtopW(AF_INET, &address, text, INET_ADDRSTRLEN) && host == text;
        }
        return true;
    }

    bool Decode(std::string_view segment, std::string& output)
    {
        if (segment.empty() || segment.size() > 8192 || segment.size() % 4 == 1 ||
            segment.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") !=
                std::string_view::npos) { return false; }
        std::string text(segment);
        std::replace(text.begin(), text.end(), '-', '+');
        std::replace(text.begin(), text.end(), '_', '/');
        while (text.size() % 4) { text.push_back('='); }
        DWORD size = static_cast<DWORD>(text.size());
        output.resize(size);
        if (!CryptStringToBinaryA(text.data(), size, CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT,
            reinterpret_cast<BYTE*>(output.data()), &size, nullptr, nullptr)) { return false; }
        output.resize(size);
        std::string canonical(text.size() + 1, '\0');
        DWORD capacity = static_cast<DWORD>(canonical.size());
        return CryptBinaryToStringA(reinterpret_cast<const BYTE*>(output.data()), size,
            CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, canonical.data(), &capacity) &&
            capacity == text.size() && canonical.compare(0, capacity, text) == 0;
    }

    class IssuerKey
    {
    public:
        IssuerKey() = default;
        IssuerKey(const IssuerKey&) = delete;
        IssuerKey& operator=(const IssuerKey&) = delete;
        ~IssuerKey()
        {
            if (key_) { BCryptDestroyKey(key_); }
            if (algorithm_) { BCryptCloseAlgorithmProvider(algorithm_, 0); }
        }

        bool Import(const std::wstring& parameter)
        {
            std::string modulus;
            if (parameter.size() > 683 || !Decode(mcpjson::WideToUtf8(parameter), modulus) ||
                (modulus.size() != 256 && modulus.size() != 384 && modulus.size() != 512) ||
                !(static_cast<unsigned char>(modulus.front()) & 0x80) || !(modulus.back() & 1)) { return false; }
            bytes_ = static_cast<ULONG>(modulus.size());
            const BYTE exponent[] = {1, 0, 1};
            const BCRYPT_RSAKEY_BLOB header{BCRYPT_RSAPUBLIC_MAGIC, bytes_ * 8, sizeof(exponent), bytes_, 0, 0};
            std::vector<BYTE> blob(sizeof(header) + sizeof(exponent) + bytes_);
            std::memcpy(blob.data(), &header, sizeof(header));
            std::memcpy(blob.data() + sizeof(header), exponent, sizeof(exponent));
            std::memcpy(blob.data() + sizeof(header) + sizeof(exponent), modulus.data(), bytes_);
            return BCryptOpenAlgorithmProvider(&algorithm_, BCRYPT_RSA_ALGORITHM, nullptr, 0) >= 0 &&
                BCryptImportKeyPair(algorithm_, nullptr, BCRYPT_RSAPUBLIC_BLOB, &key_,
                    blob.data(), static_cast<ULONG>(blob.size()), 0) >= 0;
        }

        bool Verify(std::string_view signedBytes, std::string& signature) const
        {
            if (!key_ || signature.size() != bytes_) { return false; }
            BYTE digest[32]{};
            BCRYPT_PKCS1_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM};
            return BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0,
                reinterpret_cast<PUCHAR>(const_cast<char*>(signedBytes.data())), static_cast<ULONG>(signedBytes.size()),
                digest, sizeof(digest)) >= 0 &&
                BCryptVerifySignature(key_, &padding, digest, sizeof(digest),
                    reinterpret_cast<PUCHAR>(signature.data()), bytes_, BCRYPT_PAD_PKCS1) == 0;
        }

    private:
        BCRYPT_ALG_HANDLE algorithm_{};
        BCRYPT_KEY_HANDLE key_{};
        ULONG bytes_ = 0;
    };

    bool Identity(const std::wstring& claims, const wchar_t* name, std::wstring& value)
    {
        return mcpjson::GetString(claims, name, &value) && !value.empty() && value.size() <= 512 &&
            std::all_of(value.begin(), value.end(), [](wchar_t ch) { return ch >= 0x21 && ch <= 0x7e; });
    }

    bool NumericDate(const std::wstring& claims, const wchar_t* name, uint64_t& seconds)
    {
        std::wstring value;
        if (!mcpjson::FindRawValue(claims, name, &value) || value.empty() || value.size() > 12 ||
            value.find_first_not_of(L"0123456789") != std::wstring::npos) { return false; }
        seconds = std::stoull(value);
        return true;
    }

    bool SingleString(const std::wstring& value, const std::wstring& expected)
    {
        if (value.empty() || value.front() != L'[') { return false; }
        size_t pos = 1;
        mcpjson::SkipWhitespace(value, &pos);
        const size_t first = pos;
        if (!mcpjson::ScanString(value, &pos) || mcpjson::Unescape(value.substr(first, pos - first)) != expected) { return false; }
        mcpjson::SkipWhitespace(value, &pos);
        return pos + 1 == value.size() && value[pos] == L']';
    }

    bool Audience(const std::wstring& claims, const std::wstring& resource)
    {
        std::wstring value;
        if (mcpjson::GetString(claims, L"aud", &value)) { return value == resource; }
        return mcpjson::FindRawValue(claims, L"aud", &value) && SingleString(value, resource);
    }

    bool ReadSet(std::string_view document, std::map<std::wstring, std::shared_ptr<SigningKey>>& keys)
    {
        if (document.empty() || document.size() > KeySet::MaxBytes) { return false; }
        const auto set = mcpjson::Utf8ToWide(std::string(document));
        std::wstring list;
        if (!mcpjson::IsObject(set) || !mcprequest::OnlyKeys(set, {L"keys"}) ||
            !mcpjson::FindRawValue(set, L"keys", &list) || list.empty() || list.front() != L'[') { return false; }
        size_t pos = 1;
        mcpjson::SkipWhitespace(list, &pos);
        while (pos < list.size() && list[pos] != L']')
        {
            size_t end = pos;
            if (keys.size() >= 16 || list[pos] != L'{' || !mcpjson::ScanValue(list, pos, &end)) { return false; }
            const auto key = list.substr(pos, end - pos);
            std::wstring id, modulus, raw, value;
            // Certificate hints never supply a key or a network location.
            if (!mcprequest::OnlyKeys(key, {L"kty", L"kid", L"alg", L"use", L"key_ops", L"e", L"n",
                                          L"x5c", L"x5t", L"x5t#S256"}) ||
                !Identity(key, L"kid", id) || keys.count(id) ||
                !mcpjson::GetString(key, L"kty", &value) || value != L"RSA" ||
                !mcpjson::GetString(key, L"e", &value) || value != L"AQAB" ||
                !mcpjson::GetString(key, L"n", &modulus) || !IssuerKey().Import(modulus) ||
                (mcpjson::FindRawValue(key, L"alg", &raw) &&
                    (!mcpjson::GetString(key, L"alg", &value) || value != L"RS256")) ||
                (mcpjson::FindRawValue(key, L"use", &raw) &&
                    (!mcpjson::GetString(key, L"use", &value) || value != L"sig")) ||
                (mcpjson::FindRawValue(key, L"key_ops", &raw) && !SingleString(raw, L"verify"))) { return false; }
            keys.emplace(id, std::make_shared<SigningKey>(std::move(modulus)));
            pos = end;
            mcpjson::SkipWhitespace(list, &pos);
            if (pos < list.size() && list[pos] == L',') { ++pos; mcpjson::SkipWhitespace(list, &pos); }
        }
        return !keys.empty() && pos + 1 == list.size() && list[pos] == L']';
    }

    struct Verified
    {
        std::wstring Principal;
        Lifetime Access;
        bool ReadsEvidence = false;
        bool ReadsOperations = false;
    };

    bool ScopeSet(const std::wstring& scopes, std::set<std::wstring>& values)
    {
        if (scopes.empty() || scopes.back() == L' ') { return false; }
        for (size_t start = 0; start < scopes.size();)
        {
            const auto separator = scopes.find(L' ', start);
            const auto scope = scopes.substr(start, separator - start);
            if (scope.empty() || !std::all_of(scope.begin(), scope.end(),
                [](wchar_t c) { return c >= 0x21 && c <= 0x7e && c != L'"' && c != L'\\'; })) { return false; }
            values.insert(scope);
            if (separator == std::wstring::npos) { break; }
            start = separator + 1;
        }
        return true;
    }

    Denial CheckReply(const TokenStatus& expected, uint64_t expires, const std::string& bytes)
    {
        if (bytes.empty() || bytes.size() > 16384) { return Denial::Unavailable; }
        const auto reply = mcpjson::Utf8ToWide(bytes);
        std::wstring raw, value;
        if (!mcpjson::IsObject(reply) || !mcpjson::FindRawValue(reply, L"active", &raw)) { return Denial::Unavailable; }
        if (raw == L"false") { return Denial::Invalid; }
        if (raw != L"true") { return Denial::Unavailable; }
        // Require a response for this exact signed grant. An active bit alone
        // cannot establish the binding or authorize a different scope set.
        uint64_t date = 0;
        std::set<std::wstring> scopes;
        if (!mcpjson::GetString(reply, L"iss", &value) || value != expected.Issuer ||
            !Audience(reply, expected.Resource) ||
            !Identity(reply, L"sub", value) || value != expected.Subject ||
            !Identity(reply, L"client_id", value) || value != expected.Client ||
            !Identity(reply, L"jti", value) || value != expected.Id ||
            !NumericDate(reply, L"exp", date) || date != expires ||
            (mcpjson::FindRawValue(reply, L"iat", &raw) && (!NumericDate(reply, L"iat", date) || date != expected.Issued)) ||
            (mcpjson::FindRawValue(reply, L"nbf", &raw) &&
                (!NumericDate(reply, L"nbf", date) || date > static_cast<uint64_t>(std::time(nullptr)))) ||
            (mcpjson::FindRawValue(reply, L"token_type", &raw) &&
                (!Identity(reply, L"token_type", value) || _wcsicmp(value.c_str(), L"Bearer") != 0)) ||
            mcpjson::FindRawValue(reply, L"cnf", &raw) ||
            !mcpjson::GetString(reply, L"scope", &value) || !ScopeSet(value, scopes) || scopes != expected.Scopes)
        {
            return Denial::Invalid;
        }
        return Denial::None;
    }

    bool Verify(const McpServerConfig& config, std::string_view token, const KeySet& keys, Verified& verified)
    {
        const auto first = token.find('.');
        if (first == std::string_view::npos) { return false; }
        const auto last = token.find('.', first + 1);
        if (last == std::string_view::npos) { return false; }
        std::string bytes, signature;
        if (!Decode(token.substr(0, first), bytes) || !Decode(token.substr(last + 1), signature)) { return false; }
        const auto header = mcpjson::Utf8ToWide(bytes);
        std::wstring alg, type, raw, kid;
        if (!mcpjson::IsObject(header) || !mcprequest::OnlyKeys(header, {L"alg", L"typ", L"kid"}) ||
            !mcpjson::GetString(header, L"alg", &alg) || alg != L"RS256" ||
            !mcpjson::GetString(header, L"typ", &type) || (type != L"at+jwt" && type != L"application/at+jwt") ||
            (mcpjson::FindRawValue(header, L"kid", &raw) && !Identity(header, L"kid", kid))) { return false; }

        if (!config.OAuth.JwksUrl.empty())
        {
            verified.Access.Key = keys.Find(kid);
            if (!verified.Access.Key) { return false; }
        }
        const auto& modulus = verified.Access.Key ? verified.Access.Key->Modulus : config.OAuth.Modulus;
        IssuerKey key;
        if (!key.Import(modulus) || !key.Verify(token.substr(0, last), signature) ||
            !Decode(token.substr(first + 1, last - first - 1), bytes)) { return false; }
        const auto claims = mcpjson::Utf8ToWide(bytes);
        const auto resource = Origin(config) + L"/mcp/";
        std::wstring issuer, subject, client, jwtId, scopes;
        uint64_t exp = 0, issued = 0, notBefore = 0;
        const auto now = std::time(nullptr);
        if (now <= 0 || !mcpjson::IsObject(claims) || !mcpjson::GetString(claims, L"iss", &issuer) ||
            issuer != config.OAuth.Issuer || !Audience(claims, resource) ||
            !Identity(claims, L"client_id", client) || !Identity(claims, L"sub", subject) ||
            !Identity(claims, L"jti", jwtId) || mcpjson::FindRawValue(claims, L"cnf", &raw) ||
            !NumericDate(claims, L"exp", exp) || !NumericDate(claims, L"iat", issued) ||
            (mcpjson::FindRawValue(claims, L"nbf", &raw) && !NumericDate(claims, L"nbf", notBefore)) ||
            issued > static_cast<uint64_t>(now) || notBefore > static_cast<uint64_t>(now) ||
            exp <= static_cast<uint64_t>(now)) { return false; }

        std::set<std::wstring> scopeSet;
        if (mcpjson::FindRawValue(claims, L"scope", &raw))
        {
            if (!mcpjson::GetString(claims, L"scope", &scopes) || !ScopeSet(scopes, scopeSet)) { return false; }
            verified.ReadsEvidence = scopeSet.count(Evidence) != 0;
            verified.ReadsOperations = scopeSet.count(Operations) != 0;
        }
        const auto identity = mcpjson::WideToUtf8(L"kn.mcp_oauth.v1\n" + issuer + L"\n" + resource +
            L"\n" + client + L"\n" + subject);
        verified.Access.ExpiresUtc = exp;
        if (!config.OAuth.IntrospectionUrl.empty())
        {
            auto status = std::make_shared<TokenStatus>();
            status->Token.assign(token);
            status->Issuer = issuer;
            status->Resource = resource;
            status->Subject = subject;
            status->Client = client;
            status->Id = jwtId;
            status->Issued = issued;
            status->Scopes = std::move(scopeSet);
            verified.Access.Status = std::move(status);
        }
        verified.Principal = ContentHash::Bytes(std::vector<uint8_t>(identity.begin(), identity.end()));
        return !verified.Principal.empty() && verified.Access.Current();
    }
}

namespace mcpoauth
{
    bool Lifetime::Current() const
    {
        const auto now = std::time(nullptr);
        return now > 0 && static_cast<uint64_t>(now) < ExpiresUtc &&
            (!Key || GetTickCount64() < Key->ValidUntil.load());
    }

    bool Lifetime::Fresh() const
    {
        return Current() && (!Status || (Status->Failure == Denial::None && GetTickCount64() < Status->Until));
    }

    Denial Lifetime::Check(const Lookup& lookup) const noexcept
    {
        if (!Current()) { return Denial::Invalid; }
        if (!Status) { return Denial::None; }
        auto& status = *Status;
        if (status.Failure != Denial::None) { return status.Failure; }
        const auto started = GetTickCount64();
        if (started < status.Until) { return Denial::None; }
        status.Failure = Denial::Unavailable;
        try
        {
            std::string reply;
            if (lookup && lookup(status.Token, reply))
            {
                const auto result = CheckReply(status, ExpiresUtc, reply);
                if (!Current()) { return status.Failure = Denial::Invalid; }
                // Include the entire exchange in the freshness window.
                if (GetTickCount64() - started < 5000)
                {
                    status.Until = started + 5000;
                    status.Failure = result;
                }
            }
        }
        catch (...) {}
        return status.Failure;
    }

    void KeySet::Clear()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& item : keys_) { item.second->ValidUntil.store(0); }
        keys_.clear();
    }

    bool KeySet::Install(std::string_view document)
    {
        std::map<std::wstring, std::shared_ptr<SigningKey>> next;
        if (!ReadSet(document, next)) { Clear(); return false; }
        std::lock_guard<std::mutex> lock(mutex_);
        const auto now = GetTickCount64();
        for (const auto& [id, previous] : keys_)
        {
            const auto entry = next.find(id);
            if (entry != next.end() && entry->second->Modulus == previous->Modulus &&
                now < previous->ValidUntil.load())
            {
                entry->second = previous;
            }
            else { previous->ValidUntil.store(0); }
        }
        for (const auto& item : next) { item.second->ValidUntil.store(now + 2ULL * RefreshMs); }
        keys_.swap(next);
        return true;
    }

    std::shared_ptr<const SigningKey> KeySet::Find(const std::wstring& id) const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto entry = keys_.find(id);
        if (entry == keys_.end() || GetTickCount64() >= entry->second->ValidUntil.load()) { return {}; }
        return entry->second;
    }

    bool ValidConfiguration(const McpServerConfig& config)
    {
        const auto& oauth = config.OAuth;
        if (!oauth.Enabled()) { return true; }
        if (!config.Tls || !config.ObserveOnly || config.AllowWrite || !config.Port ||
            config.Principals.empty() || !ValidIssuer(oauth.Issuer)) { return false; }
        if (!oauth.IntrospectionUrl.empty())
        {
            const auto& url = oauth.IntrospectionUrl;
            if (!IssuerEndpoint(oauth, url)) { return false; }
            const auto path = url.substr(url.find(L'/', 8));
            const auto normalized = [](const std::wstring& endpoint)
            {
                return !endpoint.empty() && endpoint.back() == L'/' ? endpoint.substr(0, endpoint.size() - 1) : endpoint;
            };
            if (_wcsicmp(path.c_str(), L"/.well-known") == 0 || _wcsnicmp(path.c_str(), L"/.well-known/", 13) == 0 ||
                _wcsicmp(path.c_str(), L"/mcp") == 0 || _wcsnicmp(path.c_str(), L"/mcp/", 5) == 0 ||
                _wcsicmp(normalized(url).c_str(), normalized(oauth.JwksUrl).c_str()) == 0) { return false; }
        }
        return oauth.JwksUrl.empty() ? IssuerKey().Import(oauth.Modulus) :
            oauth.Modulus.empty() && IssuerEndpoint(oauth, oauth.JwksUrl);
    }

    std::wstring Metadata(const McpServerConfig& config)
    {
        return L"{\"resource\":" + mcpjson::Quote(Origin(config) + L"/mcp/") +
            L",\"authorization_servers\":[" + mcpjson::Quote(config.OAuth.Issuer) +
            L"],\"bearer_methods_supported\":[\"header\"],\"scopes_supported\":[" +
            mcpjson::Quote(Evidence) + L"," + mcpjson::Quote(Operations) + L"]}";
    }

    std::string Challenge(const McpServerConfig& config, const Decision& decision)
    {
        auto challenge = "Bearer resource_metadata=\"" + mcpjson::WideToUtf8(Origin(config) + MetadataPath) + "\"";
        if (decision.Error == Denial::Invalid) { challenge += ", error=\"invalid_token\""; }
        if (decision.Error == Denial::InsufficientScope)
        {
            challenge += ", error=\"insufficient_scope\", scope=\"" + mcpjson::WideToUtf8(decision.RequiredScope) + "\"";
        }
        return challenge;
    }

    bool AllowsGrant(const McpObserveGrant& registered, const McpObserveGrant& presented)
    {
        if ((!presented.ReadsEvidence() && !presented.ReadsOperations()) ||
            (presented.ReadsEvidence() && !registered.ReadsEvidence()) ||
            (presented.ReadsOperations() && !registered.ReadsOperations())) { return false; }
        auto expected = registered;
        expected.Access = presented.Access;
        return expected == presented;
    }

    Decision Authenticate(const McpServerConfig& config, std::string_view authorization, const KeySet& keys)
    {
        Decision result;
        if (authorization.empty()) { result.Error = Denial::Missing; return result; }
        if (!config.OAuth.Enabled() || !config.Tls || !config.ObserveOnly || config.AllowWrite ||
            authorization.size() <= 7 || authorization.size() > 8192 + 7 ||
            _strnicmp(authorization.data(), "Bearer ", 7) != 0) { return result; }
        Verified verified;
        if (!Verify(config, authorization.substr(7), keys, verified)) { return result; }
        for (const auto& registered : config.Principals)
        {
            if (registered.Fingerprint != verified.Principal) { continue; }
            const bool evidence = registered.ReadsEvidence() && verified.ReadsEvidence;
            const bool operations = registered.ReadsOperations() && verified.ReadsOperations;
            result.Principal = &registered;
            if (!evidence && !operations)
            {
                result.Error = Denial::InsufficientScope;
                result.RequiredScope = registered.ReadsEvidence() ? Evidence : Operations;
                return result;
            }
            result.Effective = registered;
            result.Access = verified.Access;
            result.Effective.Access = evidence && operations ? McpObserveAccess::Both :
                evidence ? McpObserveAccess::Evidence : McpObserveAccess::Operations;
            result.Error = Denial::None;
            return result;
        }
        result.Error = Denial::Forbidden;
        return result;
    }

    void RequireScope(Decision& decision, const std::wstring& method, const std::wstring& name, bool reserved)
    {
        if (!decision.Principal || (decision.Error != Denial::None && decision.Error != Denial::InsufficientScope)) { return; }
        const bool query = method == L"tools/call" && name == L"timeline.query";
        const bool ticket = (method == L"resources/read" && name == L"kn://operations/next") ||
            mcprequest::TaskMethod(method) || method == mcprequest::Listen;
        const bool evidence = query || ticket;
        const bool operations = ticket || (query && reserved) || (method == L"tools/call" && name == L"operations.get");
        if (!operations && !evidence) { return; }
        if (decision.Error == Denial::None && (!evidence || decision.Effective.ReadsEvidence()) &&
            (!operations || decision.Effective.ReadsOperations())) { return; }
        decision.RequiredScope.clear();
        if ((evidence && !decision.Principal->ReadsEvidence()) || (operations && !decision.Principal->ReadsOperations()))
        {
            decision.Error = Denial::Forbidden;
            return;
        }
        decision.Error = Denial::InsufficientScope;
        if (evidence) { decision.RequiredScope = Evidence; }
        if (operations)
        {
            if (evidence) { decision.RequiredScope += L" "; }
            decision.RequiredScope += Operations;
        }
    }
}
