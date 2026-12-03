#pragma once

#include "EtlBuildEvidence.h"
#include "EtlKernelPaths.h"
#include "EtlPlatform.h"
#include "McpJson.h"

namespace etl_platform
{
    inline std::wstring DriverLoaderJson(const etl_profile::ImageEvent& i, const ImageRecordWitness& row)
    {
        return L"{\"row\":" + row.Json() + L",\"raw_timestamp\":" + mcpjson::Quote(std::to_wstring(i.tick)) +
            L",\"payload_pid\":" + std::to_wstring(i.pid) + L",\"pointer_bytes\":" + std::to_wstring(i.width) +
            L",\"image_bytes\":" + std::to_wstring(i.size) + L",\"coff_stamp\":" + std::to_wstring(i.stamp) +
            L",\"pe_checksum\":" + std::to_wstring(i.checksum) + L",\"recorded_signature_level\":" +
            (i.version == 3 ? std::to_wstring(i.signatureLevel) : L"null") + L",\"recorded_signature_type\":" +
            (i.version == 3 ? std::to_wstring(i.signatureType) : L"null") + L"}";
    }

    struct DriverVersionRow
    {
        ImageRecordWitness witness;
        int64_t tick = 0;
        DWORD pid = 0, size = 0, stamp = 0;
        UCHAR width = 0;
        bool layout = false, nameMatches = false;
        std::optional<uint64_t> binaryVersion;
        std::wstring Json() const;
    };

    inline std::optional<uint64_t> ParseDriverVersion(std::wstring_view s)
    {
        if (s.empty() || s.size() > 23) { return {}; }
        uint64_t version = 0;
        for (unsigned i = 0; i < 4; ++i)
        {
            const auto dot = s.find(L'.');
            const auto part = s.substr(0, dot);
            if (part.empty() || part.size() > 5 || (dot == s.npos) != (i == 3)) { return {}; }
            unsigned number = 0;
            for (wchar_t c : part)
            {
                if (c < L'0' || c > L'9') { return {}; }
                number = number * 10 + (c - L'0');
            }
            if (number > UINT16_MAX) { return {}; }
            version = (version << 16) | number;
            if (dot != s.npos) { s.remove_prefix(dot + 1); }
        }
        return version;
    }

    inline DriverVersionRow DecodeDriverVersion(const EVENT_RECORD& e, ULONG ordinal, const std::wstring& name)
    {
        DriverVersionRow row;
        row.witness = ImageRecordWitness::Capture(e, ordinal);
        row.tick = e.EventHeader.TimeStamp.QuadPart;
        row.pid = e.EventHeader.ProcessId;
        if (!IsEqualGUID(e.EventHeader.ProviderId, etl_profile::ImageIdProvider) || e.EventHeader.EventDescriptor.Opcode != 64) { return row; }
        row.width = etl_profile::ClassicPointerWidth(e.EventHeader, 0);
        const auto* bytes = static_cast<const BYTE*>(e.UserData);
        if (!row.width || !bytes || e.UserDataLength < 28 || e.UserDataLength % 2) { return row; }
        std::memcpy(&row.size, bytes, 4);
        std::memcpy(&row.stamp, bytes + 4, 4);
        size_t start = 8;
        // The v0 marker contains ten consecutive UTF-16 strings. Only the original leaf and binary version take part in the join.
        for (unsigned i = 0; i < 10; ++i)
        {
            size_t end = start;
            while (end < e.UserDataLength && (bytes[end] || bytes[end + 1])) { end += 2; }
            if (end >= e.UserDataLength || !etl_profile::TerminatedUtf16(bytes + start, end + 2 - start)) { return row; }
            if (i == 0 || i == 3)
            {
                std::wstring value((end - start) / 2, L'\0');
                if (!value.empty()) { std::memcpy(value.data(), bytes + start, end - start); }
                if (i == 0) { row.nameMatches = kernel_records::EqualName(value, name); }
                else { row.binaryVersion = ParseDriverVersion(value); }
            }
            start = end + 2;
        }
        row.layout = start == e.UserDataLength;
        return row;
    }

    struct VersionLink
    {
        const wchar_t* status = L"merge_version_not_observed";
        size_t loaders = 0, candidates = 0;
        const DriverVersionRow* first = nullptr;
        const DriverVersionRow* second = nullptr;
        std::optional<uint64_t> version;
    };

    inline VersionLink LinkDriverVersion(const etl_profile::ImageEvent& image, const etl_profile::ImageIndex& images,
        const std::vector<DriverVersionRow>& versions, bool covered)
    {
        VersionLink link;
        for (const auto& other : images.events)
        {
            if (other.pid == image.pid && other.tick == image.tick && other.logger == image.logger &&
                other.size == image.size && other.stamp == image.stamp) { ++link.loaders; }
        }
        for (const auto& row : versions)
        {
            if ((row.pid != image.pid && row.pid != ULONG_MAX) || row.witness.logger != image.logger || row.tick != image.tick) { continue; }
            if (row.layout && !row.nameMatches && (row.size != image.size || row.stamp != image.stamp)) { continue; }
            ++link.candidates;
            if (!link.first) { link.first = &row; }
            else if (!link.second) { link.second = &row; }
        }
        const auto* v = link.first;
        if (!covered) { link.status = L"etl_coverage_unqualified"; }
        else if (image.tick <= 0 || !etl_profile::BuildStampPresent(image.stamp)) { link.status = L"loader_key_incomplete"; }
        else if (link.loaders != 1 || link.candidates > 1) { link.status = L"ambiguous_version_key"; }
        else if (v)
        {
            if (v->pid != image.pid) { link.status = L"merge_pid_unavailable"; }
            else if (!v->layout || v->width != image.width) { link.status = L"unsupported_merge_version_layout"; }
            else if (!v->nameMatches || v->size != image.size || v->stamp != image.stamp) { link.status = L"merge_version_fields_disagree"; }
            else if (!v->binaryVersion) { link.status = L"binary_version_unavailable"; }
            else { link.status = L"recorded_merge_version"; link.version = v->binaryVersion; }
        }
        return link;
    }
}
