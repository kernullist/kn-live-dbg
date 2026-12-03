#include "../user/EtlDriverRecords.h"
#include <cstdio>
#include <stdexcept>

#pragma comment(lib, "advapi32.lib")

namespace
{
    using namespace etl_platform;
    unsigned checked = 0;
    void Check(bool ok, const char* name)
    {
        if (!ok) { throw std::runtime_error(name); }
        ++checked;
    }

    std::vector<BYTE> Payload(const wchar_t* leaf, const wchar_t* version)
    {
        const DWORD key[2] = {0x18000, 0x4532};
        std::vector<BYTE> b(sizeof(key));
        std::memcpy(b.data(), key, sizeof(key));
        for (const auto* s : {leaf, L"description", L"1.2.3.4 (display)", version, L"lang", L"product", L"company", L"pv", L"file", L"program"})
        {
            const auto* first = reinterpret_cast<const BYTE*>(s);
            b.insert(b.end(), first, first + 2 * (wcslen(s) + 1));
        }
        return b;
    }

    void Run()
    {
        EVENT_RECORD event{};
        auto& h = event.EventHeader;
        for (const UCHAR width : std::array<UCHAR, 2>{4, 8})
        {
            h.ProviderId = etl_profile::ImageProvider;
            h.EventDescriptor.Opcode = 3;
            h.Flags = EVENT_HEADER_FLAG_CLASSIC_HEADER | (width == 8 ? EVENT_HEADER_FLAG_64_BIT_HEADER : EVENT_HEADER_FLAG_32_BIT_HEADER);
            std::vector<BYTE> payload(3u * width + 34);
            payload[width] = 1;
            payload[2u * width + 12] = 7;
            payload[2u * width + 13] = 3;
            event.UserData = payload.data();
            event.UserDataLength = static_cast<USHORT>(payload.size());
            for (const UCHAR version : std::array<UCHAR, 2>{2, 3})
            {
                h.EventDescriptor.Version = version;
                etl_profile::ImageEvent image;
                const BYTE* name = nullptr;
                Check(etl_profile::DecodeImage(event, 17, image, name) == etl_profile::Match::Decoded, "supported loader layout");
                const auto json = DriverLoaderJson(image, ImageRecordWitness::Capture(event, 17));
                const auto* fields = version == 3 ? L"\"recorded_signature_level\":7,\"recorded_signature_type\":3" :
                    L"\"recorded_signature_level\":null,\"recorded_signature_type\":null";
                Check(json.find(fields) != json.npos, "version-specific signing fields");
            }
        }
        h.EventDescriptor.Version = 0;
        h.ProviderId = etl_profile::ImageIdProvider;
        h.EventDescriptor.Opcode = 64;
        h.Flags = EVENT_HEADER_FLAG_CLASSIC_HEADER | EVENT_HEADER_FLAG_64_BIT_HEADER;
        h.TimeStamp.QuadPart = 1000;
        event.BufferContext.LoggerId = 7;
        const auto decode = [&](std::vector<BYTE> bytes) {
            event.UserData = bytes.data(); event.UserDataLength = static_cast<USHORT>(bytes.size());
            return DecodeDriverVersion(event, 16, L"Disk.SYS");
        };
        etl_profile::ImageEvent image{};
        image.pid = 0; image.record = 17; image.tick = 1000; image.size = 0x18000; image.stamp = 0x4532;
        image.width = 8; image.logger = 7;
        etl_profile::ImageIndex images;
        images.events.push_back(image);
        const auto v = decode(Payload(L"disk.sys", L"1.2.3.4"));
        const uint64_t expected = 0x0001000200030004ull;
        Check(v.layout && v.nameMatches && v.binaryVersion == expected && v.witness.record == 16 && v.witness.digest.size() == 64, "original v0 layout");
        const auto expect = [&](std::vector<DriverVersionRow> rows, const wchar_t* status, bool bound = true) {
            const auto link = LinkDriverVersion(image, images, rows, bound);
            Check(std::wstring_view(link.status) == status, "merge relation");
            Check((link.version == expected) == (std::wstring_view(status) == L"recorded_merge_version"), "version attribution");
        };
        expect({v}, L"recorded_merge_version");
        expect({}, L"merge_version_not_observed");
        expect({v}, L"etl_coverage_unqualified", false);
        auto other = v;
        other.tick++; expect({other}, L"merge_version_not_observed");
        other = v; other.witness.logger++; expect({other}, L"merge_version_not_observed");
        other = v; other.pid = 4; expect({other, v}, L"recorded_merge_version");
        other.pid = ULONG_MAX; expect({other}, L"merge_pid_unavailable");
        other = v; other.width = 4; expect({other}, L"unsupported_merge_version_layout");
        other = v; other.size++; expect({other}, L"merge_version_fields_disagree");
        other = v; other.stamp++; expect({other}, L"merge_version_fields_disagree");
        other = v; other.nameMatches = false; expect({other}, L"merge_version_fields_disagree");
        expect({other, v}, L"ambiguous_version_key");
        other.size++; expect({other, v}, L"recorded_merge_version");
        expect({v, v}, L"ambiguous_version_key");
        auto otherImage = image;
        otherImage.base = 0x1000;
        images.events.push_back(otherImage);
        expect({v}, L"ambiguous_version_key");
        images.events.back().pid = 4; expect({v}, L"recorded_merge_version");
        images.events.pop_back();
        image.stamp = UINT32_MAX; expect({v}, L"loader_key_incomplete"); image.stamp = v.stamp;
        for (const auto* s : {L"", L"1.2.3", L"1.2.3.", L"65536.2.3.4", L"-1.2.3.4", L"1.2.3.4.5", L"1.2.3.4 text"})
        { expect({decode(Payload(L"disk.sys", s))}, L"binary_version_unavailable"); }
        Check(ParseDriverVersion(L"65535.65535.65535.65535") == UINT64_MAX && ParseDriverVersion(L"0.0.0.0") == 0, "numeric boundaries");
        auto bytes = Payload(L"disk.sys", L"1.2.3.4");
        bytes.pop_back(); Check(!decode(bytes).layout, "odd payload");
        bytes.pop_back(); Check(!decode(bytes).layout, "missing terminator");
        bytes = Payload(L"disk.sys", L"1.2.3.4"); bytes.push_back(0); bytes.push_back(0);
        Check(!decode(bytes).layout, "unexpected field");
        bytes = Payload(L"disk.sys", L"1.2.3.4"); bytes[8] = 0; bytes[9] = 0xd8;
        Check(!decode(bytes).layout, "ill-formed UTF-16");
        h.EventDescriptor.Version = 1; expect({decode(Payload(L"disk.sys", L"1.2.3.4"))}, L"unsupported_merge_version_layout");
        h.EventDescriptor.Version = 0; h.Flags |= EVENT_HEADER_FLAG_32_BIT_HEADER;
        Check(!decode(Payload(L"disk.sys", L"1.2.3.4")).layout, "ambiguous pointer width");
    }
}

int main()
{
    try { Run(); std::printf("%u driver version record checks passed\n", checked); return 0; }
    catch (const std::exception& e) { std::fprintf(stderr, "%s after %u checks\n", e.what(), checked); return 1; }
}
