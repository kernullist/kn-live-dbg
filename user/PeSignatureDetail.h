#pragma once

#include "PeEmbeddedSignature.h"
#include <Windows.h>
#include <wincrypt.h>
#include <map>
#include <optional>

namespace pe_signature::detail
{
    constexpr DWORD MaxCatalogMessage = 16u << 20;
    DWORD SequenceSize(const BYTE* data, DWORD size);
    std::wstring Hex(const BYTE* data, size_t size);
    std::wstring Oid(const char* value);
    std::wstring Sha(const BYTE* data, DWORD size);
    std::wstring String(const std::wstring& value);
    const wchar_t* Truth(std::optional<bool> value);

    struct FileDigest
    {
        std::wstring objectId, algorithm, signedHex, computed;
        std::optional<bool> matches, sipVerified;
        bool peObject = false;
    };

    class ImageDigests
    {
    public:
        explicit ImageDigests(const SchemaArtifact& input) : file(input) {}
        std::wstring Computed(const char* oid);
        FileDigest Check(const BYTE* der, DWORD size, bool verifyMismatches);
    private:
        const SchemaArtifact& file;
        std::map<std::wstring, std::wstring> digests;
        std::map<std::wstring, std::optional<bool>> signedContents;
    };

    Evidence CatalogSignatures(const SchemaArtifact& image, const CTL_CONTEXT& catalog);
}
