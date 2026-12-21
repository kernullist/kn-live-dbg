#pragma once

#include "McpObserveGrant.h"
#include <cstdint>
#include <string>
#include <string_view>

struct McpServerConfig;

// One operator-pinned issuer and RSA signing key per protected resource.
// No remote key discovery or secrets in the listener configuration.
struct McpOAuthConfig
{
    std::wstring Issuer;
    std::wstring Modulus; // JWK n, with e = AQAB
    bool Enabled() const { return !Issuer.empty() || !Modulus.empty(); }
};

namespace mcpoauth
{
    inline constexpr wchar_t MetadataPath[] = L"/.well-known/oauth-protected-resource/mcp/";
    inline constexpr wchar_t Evidence[] = L"mcp:evidence";
    inline constexpr wchar_t Operations[] = L"mcp:operations";

    enum class Denial { None, Missing, Invalid, Forbidden, InsufficientScope };

    struct Decision
    {
        Denial Error = Denial::Invalid;
        // A registered identity may have no usable scope. Only None
        // means Effective is an authorized grant.
        const McpObserveGrant* Principal = nullptr;
        McpObserveGrant Effective{};
        uint64_t ExpiresUtc = 0; // JWT NumericDate for long-lived response streams.
        std::wstring RequiredScope;
    };

    bool ValidConfiguration(const McpServerConfig& config);
    std::wstring Metadata(const McpServerConfig& config);
    std::string Challenge(const McpServerConfig& config, const Decision& decision);
    Decision Authenticate(const McpServerConfig& config, std::string_view authorization);
    void RequireScope(Decision& decision, const std::wstring& method, const std::wstring& name, bool reserved);
    bool AllowsGrant(const McpObserveGrant& registered, const McpObserveGrant& presented);
}
