#pragma once

#include "SchemaArtifact.h"
#include <cstddef>

namespace pdb_build
{
    struct Identity
    {
        GUID guid{};
        ULONG infoAge = 0, dbiAge = 0;
        USHORT machine = 0;
    };

    // Read only the MSF directory and the fixed Info/DBI headers from the
    // approved file handle. No symbol, type, path or executable data is loaded.
    inline const wchar_t* Read(const SchemaArtifact& file, Identity& result)
    {
        const auto read = [&](uint64_t offset, void* output, DWORD bytes) {
            DWORD got = 0;
            return offset <= file.Bytes() && bytes <= file.Bytes() - offset &&
                approved_file::ReadAt(file.Handle(), offset, output, bytes, &got) && got == bytes;
        };
        struct Superblock { char magic[32]; ULONG block, fpm, blocks, directoryBytes, reserved, map; } sb{};
        static constexpr char magic[] = "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS\0\0";
        static_assert(sizeof(magic) == sizeof(sb.magic) && sizeof(sb) == 56);
        result = {};
        if (!read(0, &sb, sizeof(sb)) || std::memcmp(sb.magic, magic, sizeof(magic))) { return L"unsupported_pdb_format"; }
        if ((sb.block != 512 && sb.block != 1024 && sb.block != 2048 && sb.block != 4096) ||
            (sb.fpm != 1 && sb.fpm != 2) || sb.blocks < 4 || uint64_t(sb.blocks) * sb.block != file.Bytes() ||
            file.Bytes() > (1ull << 30) || sb.directoryBytes < 20 || sb.directoryBytes % 4 ||
            sb.directoryBytes > sb.block * (sb.block / 4)) { return L"invalid_msf_directory"; }

        const auto offset = [&](ULONG block) { return uint64_t(block) * sb.block; };
        const auto blocksFor = [&](ULONG bytes) { return bytes / sb.block + (bytes % sb.block != 0); };
        std::vector<BYTE> freeMap((sb.blocks + 7) / 8), used(freeMap.size());
        for (size_t pos = 0; pos < freeMap.size(); pos += sb.block)
        {
            const ULONG page = sb.fpm + static_cast<ULONG>(pos / sb.block) * sb.block;
            const auto bytes = static_cast<DWORD>((std::min)(size_t(sb.block), freeMap.size() - pos));
            if (!read(offset(page), freeMap.data() + pos, bytes)) { return L"invalid_msf_directory"; }
        }
        const auto claim = [&](ULONG block) {
            if (!block || block >= sb.blocks || block % sb.block == 1 || block % sb.block == 2) { return false; }
            const BYTE mask = static_cast<BYTE>(1u << (block % 8));
            if ((used[block / 8] | freeMap[block / 8]) & mask) { return false; }
            used[block / 8] |= mask;
            return true;
        };
        std::vector<ULONG> map(blocksFor(sb.directoryBytes)), directory(sb.directoryBytes / 4);
        if (!claim(sb.map) || !read(offset(sb.map), map.data(), static_cast<DWORD>(map.size() * 4)))
        { return L"invalid_msf_directory"; }
        DWORD done = 0;
        for (ULONG block : map)
        {
            const DWORD bytes = (std::min)(sb.block, sb.directoryBytes - done);
            if (!claim(block) || !read(offset(block), directory.data() + done / 4, bytes)) { return L"invalid_msf_directory"; }
            done += bytes;
        }
        const ULONG streams = directory[0];
        if (streams < 4 || streams >= directory.size()) { return L"invalid_msf_directory"; }
        size_t cursor = 1u + streams;
        ULONG info = 0, dbi = 0;
        for (ULONG stream = 0; stream < streams; ++stream)
        {
            const ULONG size = directory[1 + stream];
            const ULONG pages = size == ULONG_MAX ? 0 : blocksFor(size);
            if (pages > directory.size() - cursor) { return L"invalid_msf_directory"; }
            // Stream zero describes the previous stream table. MSF uses the
            // superblock's current directory and can already have freed those pages.
            if (stream == 0) { cursor += pages; continue; }
            if (pages && stream == 1 && size >= 28) { info = directory[cursor]; }
            if (pages && stream == 3 && size >= 64) { dbi = directory[cursor]; }
            for (ULONG page = 0; page < pages; ++page)
            { if (!claim(directory[cursor++])) { return L"invalid_msf_directory"; } }
        }
        if (cursor != directory.size()) { return L"invalid_msf_directory"; }
        if (!info || !dbi) { return L"pdb_identity_stream_missing"; }
        struct InfoHeader { ULONG version, signature, age; GUID guid; } information{};
        struct DbiHeader { ULONG signature, version, age; BYTE fields[46]; USHORT machine; ULONG padding; } debug{};
        static_assert(sizeof(information) == 28 && sizeof(debug) == 64 && offsetof(DbiHeader, machine) == 58);
        if (!read(offset(info), &information, sizeof(information)) || !read(offset(dbi), &debug, sizeof(debug)) ||
            information.version != 20000404 || debug.signature != ULONG_MAX || debug.version != 19990903)
        { return L"unsupported_pdb_stream_header"; }
        if (IsEqualGUID(information.guid, GUID{}) || !information.age || !debug.age || !debug.machine)
        { return L"pdb_identity_incomplete"; }
        result = {information.guid, information.age, debug.age, debug.machine};
        return L"read";
    }
}
