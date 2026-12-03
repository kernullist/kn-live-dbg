#pragma once

#include "ExecutableImage.h"
#include "SchemaArtifact.h"
#include <optional>

namespace pe_version
{
    inline std::wstring Text(uint64_t v)
    {
        return std::to_wstring(v >> 48) + L"." + std::to_wstring((v >> 32) & 65535) + L"." +
            std::to_wstring((v >> 16) & 65535) + L"." + std::to_wstring(v & 65535);
    }

    struct FixedVersion
    {
        const wchar_t* status = L"version_resource_absent";
        unsigned languages = 0;
        std::optional<WORD> firstLanguage, conflictLanguage;
        std::optional<uint64_t> first, conflict, version;
    };

    // Offsets in the resource directory are relative to its root. Leaf data uses an image RVA.
    class Directory
    {
    public:
        std::vector<BYTE> bytes;
        template<class T> bool Read(size_t offset, T& value) const
        {
            if (offset > bytes.size() || sizeof(T) > bytes.size() - offset) { return false; }
            std::memcpy(&value, bytes.data() + offset, sizeof(T));
            return true;
        }

        bool Entries(DWORD offset, std::vector<IMAGE_RESOURCE_DIRECTORY_ENTRY>& entries) const
        {
            IMAGE_RESOURCE_DIRECTORY header{};
            if ((offset & 3) || !Read(offset, header)) { return false; }
            const size_t count = size_t(header.NumberOfNamedEntries) + header.NumberOfIdEntries;
            const size_t start = size_t(offset) + sizeof(header);
            if (count > (bytes.size() - start) / sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY)) { return false; }
            entries.resize(count);
            if (count) { std::memcpy(entries.data(), bytes.data() + start, count * sizeof(entries[0])); }
            for (size_t i = 0; i < count; ++i)
            {
                const auto& e = entries[i];
                if (i < header.NumberOfNamedEntries) { if (!e.NameIsString) { return false; } }
                else if (e.Name > UINT16_MAX || (i > header.NumberOfNamedEntries && e.Id <= entries[i - 1].Id)) { return false; }
            }
            return true;
        }

        const wchar_t* Child(DWORD parent, WORD id, DWORD& child) const
        {
            std::vector<IMAGE_RESOURCE_DIRECTORY_ENTRY> entries;
            if (!Entries(parent, entries)) { return L"invalid_resource_directory"; }
            bool found = false;
            for (const auto& e : entries)
            {
                if (e.Name != id) { continue; }
                if (found || !e.DataIsDirectory || e.OffsetToDirectory == parent) { return L"ambiguous_resource_directory"; }
                found = true;
                child = e.OffsetToDirectory;
            }
            return found ? nullptr : L"version_resource_absent";
        }
    };

    inline std::optional<uint64_t> RootVersion(const std::vector<BYTE>& data)
    {
        static constexpr wchar_t key[] = L"VS_VERSION_INFO";
        WORD header[3]{};
        VS_FIXEDFILEINFO fixed{};
        constexpr size_t valueOffset = (sizeof(header) + sizeof(key) + 3) & ~size_t(3);
        if (data.size() < valueOffset + sizeof(fixed)) { return {}; }
        std::memcpy(header, data.data(), sizeof(header));
        const auto length = header[0];
        // The resource allocation can include zero-filled slack beyond the root's declared length.
        if (length < valueOffset + sizeof(fixed) || length > data.size() ||
            header[1] != sizeof(fixed) || header[2] || std::memcmp(data.data() + sizeof(header), key, sizeof(key)) ||
            std::any_of(data.begin() + length, data.end(), [](BYTE b) { return b != 0; })) { return {}; }
        std::memcpy(&fixed, data.data() + valueOffset, sizeof(fixed));
        if (fixed.dwSignature != VS_FFI_SIGNATURE || fixed.dwStrucVersion != 0x00010000) { return {}; }
        return (uint64_t(fixed.dwFileVersionMS) << 32) | fixed.dwFileVersionLS;
    }

    inline FixedVersion Read(const SchemaArtifact& file, const executable_image::DiskPeMetadata& pe)
    {
        FixedVersion result;
        const auto& table = pe.DataDirectories[IMAGE_DIRECTORY_ENTRY_RESOURCE];
        if (!table.Size && !table.VirtualAddress) { return result; }
        const auto readRva = [&](DWORD rva, DWORD size, std::vector<BYTE>& data) {
            uint64_t offset = 0;
            return executable_image::FileBackedRvaRange(pe, rva, size, offset) && offset <= file.Bytes() && size <= file.Bytes() - offset &&
                executable_image::ReadFileBytesAt(file.Handle(), offset, size, &data);
        };
        Directory dir;
        result.status = L"invalid_resource_directory";
        if (table.Size > 16u * 1024 * 1024) { result.status = L"resource_directory_limit"; return result; }
        if (!readRva(table.VirtualAddress, table.Size, dir.bytes)) { return result; }
        DWORD type = 0, name = 0;
        if (auto failure = dir.Child(0, 16, type)) { result.status = failure; return result; }
        if (auto failure = dir.Child(type, VS_VERSION_INFO, name)) { result.status = failure; return result; }
        std::vector<IMAGE_RESOURCE_DIRECTORY_ENTRY> entries;
        if (!name || !dir.Entries(name, entries) || entries.empty()) { return result; }
        if (entries.size() > 256) { result.status = L"version_language_limit"; return result; }
        for (const auto& e : entries)
        {
            IMAGE_RESOURCE_DATA_ENTRY leaf{};
            if (e.Name > UINT16_MAX || e.DataIsDirectory || (e.OffsetToData & 3) ||
                !dir.Read(e.OffsetToData, leaf) || leaf.Reserved || !leaf.Size || leaf.Size > UINT16_MAX + 3u) { return result; }
            std::vector<BYTE> data;
            if (!readRva(leaf.OffsetToData, leaf.Size, data)) { return result; }
            const auto fixed = RootVersion(data);
            if (!fixed) { result.status = L"invalid_fixed_file_version"; return result; }
            ++result.languages;
            if (!result.first) { result.first = fixed; result.firstLanguage = e.Id; }
            else if (result.first != fixed && !result.conflict) { result.conflict = fixed; result.conflictLanguage = e.Id; }
        }
        result.status = result.conflict ? L"conflicting_fixed_versions" : L"read";
        if (!result.conflict) { result.version = result.first; }
        return result;
    }
}
