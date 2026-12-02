// Feed classic FileIo_Name payloads through the Windows TDH decoder.
#include "FileNameHistory.h"
#include <sstream>
#include <stdexcept>

namespace
{
    using etl_profile::FileNameHistory;

    void Require(bool passed, const char* reason)
    {
        if (!passed) { throw std::runtime_error(reason); }
    }

    void Select(FileNameHistory& history, uint8_t width)
    {
        EVENT_RECORD e{};
        etl_profile::OperationRecord r;
        r.number = 1;
        r.status = L"decoded";
        r.opcode = 10;
        r.width = width;
        r.logger = 7;
        r.object = 23;
        history.Select(&e, r);
    }

    void Observe(FileNameHistory& history, uint32_t n, uint8_t width, uint16_t logger, size_t units, bool terminated = true,
                 bool missingKey = false)
    {
        EVENT_RECORD e{};
        auto& h = e.EventHeader;
        h.Size = sizeof(h);
        h.Flags = EVENT_HEADER_FLAG_CLASSIC_HEADER | (width == 4 ? EVENT_HEADER_FLAG_32_BIT_HEADER : EVENT_HEADER_FLAG_64_BIT_HEADER);
        h.ProviderId = etl_profile::FileIoProvider;
        h.EventDescriptor.Version = 2;
        h.EventDescriptor.Opcode = 36;
        h.TimeStamp.QuadPart = n;
        e.BufferContext.LoggerId = logger;
        std::vector<uint8_t> bytes(width + 2*units + 2);
        bytes[0] = 23;
        for (size_t i = 0; i < units; ++i) { bytes[width+2*i] = 'A'; }
        e.UserData = bytes.data();
        e.UserDataLength = static_cast<USHORT>(bytes.size() - (terminated ? 0 : 2));
        if (missingKey) { e.UserData = nullptr; e.UserDataLength = 0; }
        history.Observe(&e, n);
    }

    std::wstring Report(const FileNameHistory& history)
    {
        std::wostringstream output;
        auto saved = std::wcout.rdbuf(output.rdbuf());
        history.Write({1}, true, 256, 1, 0);
        std::wcout.rdbuf(saved);
        return output.str();
    }

    void Bounds(uint8_t width)
    {
        FileNameHistory scoped;
        Select(scoped, width);
        Observe(scoped, 2, width, 6, 1);
        Observe(scoped, 3, width == 4 ? 8 : 4, 7, 1);
        Observe(scoped, 4, width, 7, 1);
        Observe(scoped, 5, width == 4 ? 8 : 4, 7, 0, true, true);
        const auto scopedReport = Report(scoped);
        Require(scoped.Complete({1}) && scopedReport.find(L"\"matching_records\":1") != std::wstring::npos &&
                scopedReport.find(L"\"name_utf16le\":\"4100\"") != std::wstring::npos, "logger, width or exact bytes");
        Observe(scoped, 6, width, 7, 0, true, true);
        Require(!scoped.Complete({1}) && Report(scoped).find(L"\"unresolved_keys\":1") != std::wstring::npos, "missing key in selected stream");

        FileNameHistory malformed;
        Select(malformed, width);
        Observe(malformed, 2, width, 7, 1, false);
        Require(!malformed.Complete({1}) && Report(malformed).find(L"\"unresolved_spellings\":1") != std::wstring::npos, "missing terminator");

        FileNameHistory total;
        Select(total, width);
        for (uint32_t i = 2; i < 10; ++i) { Observe(total, i, width, 7, 4096); }
        Observe(total, 10, width, 7, 0);
        Require(total.Complete({1}) && Report(total).find(L"\"spelling_bytes\":65536") != std::wstring::npos, "aggregate boundary");
        Observe(total, 11, width, 7, 1);
        Require(!total.Complete({1}) && Report(total).find(L"\"name_status\":\"name_byte_limit\"") != std::wstring::npos, "aggregate overflow");

        FileNameHistory longName;
        Select(longName, width);
        Observe(longName, 2, width, 7, 4097);
        Require(!longName.Complete({1}) && Report(longName).find(L"\"spelling_bytes\":0") != std::wstring::npos, "single name overflow");

        FileNameHistory rows;
        Select(rows, width);
        for (uint32_t i = 2; i < 130; ++i) { Observe(rows, i, width, 7, 0); }
        Require(rows.Complete({1}), "128 sightings");
        Observe(rows, 130, width, 7, 0);
        Require(!rows.Complete({1}) && Report(rows).find(L"\"omitted_records\":1") != std::wstring::npos, "129 sightings");
    }
}

int main()
{
    try { Bounds(4); Bounds(8); }
    catch (const std::exception& ex) { std::cerr << ex.what() << '\n'; return 1; }
    std::cout << "32-bit and 64-bit name field, termination, row and byte bounds passed\n";
    return 0;
}
