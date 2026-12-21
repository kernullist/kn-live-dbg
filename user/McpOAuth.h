#pragma once

#include "McpObserveGrant.h"
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>

struct McpServerConfig;

// One issuer and either a fixed public key or an explicit HTTPS key set.
struct McpOAuthConfig
{
    std::wstring Issuer;
    std::wstring Modulus; // JWK n, with e = AQAB
    std::wstring JwksUrl;
    std::wstring IntrospectionUrl;
    bool Enabled() const { return !Issuer.empty() || !Modulus.empty() || !JwksUrl.empty() || !IntrospectionUrl.empty(); }
};

namespace mcpoauth
{
    inline constexpr wchar_t MetadataPath[] = L"/.well-known/oauth-protected-resource/mcp/";
    inline constexpr wchar_t Evidence[] = L"mcp:evidence";
    inline constexpr wchar_t Operations[] = L"mcp:operations";

    enum class Denial { None, Missing, Invalid, Forbidden, InsufficientScope, Unavailable };

    struct SigningKey;
    struct TokenStatus;
    using Lookup = std::function<bool(std::string_view, std::string&)>;
    Lookup IssuerLookup(const std::wstring& url, std::wstring_view credential, void* stopEvent);

    // A reader retains only the public key it actually verified. Removing
    // a key permanently invalidates that instance, even if its kid returns.
    struct Lifetime
    {
        uint64_t ExpiresUtc = 0;
        std::shared_ptr<const SigningKey> Key;
        std::shared_ptr<TokenStatus> Status;
        bool Current() const;
        // Check may contact the issuer. Fresh never waits for the network.
        Denial Check(const Lookup& lookup) const noexcept;
        bool Fresh() const;
    };

    class KeySet
    {
    public:
        static constexpr unsigned RefreshMs = 60000;
        static constexpr size_t MaxBytes = 65536;
        bool Refresh(const std::wstring& url, void* stopEvent) noexcept;
        bool Install(std::string_view document);
        void Clear();
        std::shared_ptr<const SigningKey> Find(const std::wstring& id) const;

    private:
        mutable std::mutex mutex_;
        std::map<std::wstring, std::shared_ptr<SigningKey>> keys_;
    };

    struct Decision
    {
        Denial Error = Denial::Invalid;
        // A registered identity may have no usable scope. Only None
        // means Effective is an authorized grant.
        const McpObserveGrant* Principal = nullptr;
        McpObserveGrant Effective{};
        Lifetime Access;
        std::wstring RequiredScope;
    };

    bool ValidConfiguration(const McpServerConfig& config);
    std::wstring Metadata(const McpServerConfig& config);
    std::string Challenge(const McpServerConfig& config, const Decision& decision);
    Decision Authenticate(const McpServerConfig& config, std::string_view authorization, const KeySet& keys);
    void RequireScope(Decision& decision, const std::wstring& method, const std::wstring& name, bool reserved);
    bool AllowsGrant(const McpObserveGrant& registered, const McpObserveGrant& presented);
}
