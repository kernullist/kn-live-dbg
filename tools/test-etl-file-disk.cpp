// Exercise the native three-pass reader with classic FileIo, DiskIo and Thread events.
#include "../user/EtlFileDisk.h"
#include "../user/EtlFileIoFields.h"
#include "../user/EtlDiskIo.h"
#include <iostream>
#include <stdexcept>

namespace
{
    using namespace etl_file_lifetime;
    struct Event
    {
        GUID provider;
        uint8_t opcode, width;
        int64_t tick;
        std::vector<uint8_t> data;
        uint16_t logger = 1;
        uint8_t version = 3;

        void Put(size_t pos, uint64_t value, size_t count = 4)
        {
            if (pos + count > data.size()) { throw std::runtime_error("event extent"); }
            std::memcpy(data.data() + pos, &value, count);
        }

        void Send(Study& file, FileDisk& disk, Pass pass, uint32_t n)
        {
            EVENT_RECORD e{};
            e.EventHeader.ProviderId = provider;
            e.EventHeader.Flags = EVENT_HEADER_FLAG_CLASSIC_HEADER |
                (width == 4 ? EVENT_HEADER_FLAG_32_BIT_HEADER : EVENT_HEADER_FLAG_64_BIT_HEADER);
            e.EventHeader.EventDescriptor.Version = version;
            e.EventHeader.EventDescriptor.Opcode = opcode;
            e.EventHeader.TimeStamp.QuadPart = tick;
            e.BufferContext.LoggerId = logger;
            e.UserData = data.data();
            e.UserDataLength = static_cast<USHORT>(data.size());
            file.Observe(pass, &e, n);
            disk.Observe(pass, &e, n, file);
        }
    };

    Event Thread(uint8_t w, uint8_t op, int64_t tick)
    {
        Event e{etl_profile::ThreadProvider, op, w, tick, std::vector<uint8_t>(16 + 7*w)};
        e.Put(0, 300); e.Put(4, 77);
        return e;
    }

    Event Disk(uint8_t w, uint8_t op, int64_t tick, uint64_t packet = 201)
    {
        Event e{etl_profile::DiskIoProvider, op, w, tick, {}};
        if (op == 10 || op == 11)
        {
            e.data.resize(36 + 2*w);
            e.Put(0, 3); e.Put(8, 4096); e.Put(24, 302, w); e.Put(24+w, packet, w);
            e.Put(24+2*w, 6, 8);
        }
        else if (op == 14)
        {
            e.data.resize(20+w);
            e.Put(0, 3); e.Put(8, 6, 8); e.Put(16, packet, w);
        }
        else { e.data.resize(w+4); e.Put(0, packet, w); }
        e.Put(e.data.size()-4, 77);
        return e;
    }

    using Rows = std::vector<Event>;
    Rows Case(uint8_t w, uint8_t op = 67)
    {
        const bool flush = op == 73;
        Event file{etl_profile::FileIoProvider, op, w, 40, std::vector<uint8_t>(3*w + (flush ? 4 : 20))};
        const size_t pos = flush ? 0 : 8;
        file.Put(pos, 101, w); file.Put(pos+w, 301, w); file.Put(pos+2*w, 302, w); file.Put(pos+3*w, 77);
        if (!flush) { file.Put(pos+3*w+4, 4096); }
        Event end{etl_profile::FileIoProvider, 76, w, 70, std::vector<uint8_t>(2*w+4)};
        end.Put(0, 101, w); end.Put(w, flush ? 0 : 4096, w);
        return {Thread(w, 1, 10), Disk(w, 12, 20), Disk(w, 10, 30), file, Disk(w, flush ? 15 : op == 67 ? 12 : 13, 50),
                Disk(w, flush ? 14 : op == 67 ? 10 : 11, 60), end, Disk(w, 13, 80), Disk(w, 11, 90), Thread(w, 2, 100)};
    }

    void Has(const std::wstring& json, const wchar_t* part)
    {
        if (json.find(part) == std::wstring::npos) { std::wcerr << part << L'\n'; throw std::runtime_error("field"); }
    }

    unsigned cases = 0;
    std::wstring Check(Rows rows, const wchar_t* expected, uint32_t selected = 5, bool covered = true, uint32_t drift = 0)
    {
        Study file(4);
        FileDisk disk(selected);
        for (auto pass : {Pass::Select, Pass::Boundaries, Pass::Packets})
        {
            if (pass == Pass::Packets && drift) { rows.at(drift-1).tick++; }
            uint32_t n = 0;
            for (auto& e : rows) { e.Send(file, disk, pass, ++n); }
            if (pass == Pass::Boundaries) { file.ChooseBoundaries(); disk.ChooseIssuer(file); }
        }
        const auto json = disk.Json(file, covered);
        if (std::wcscmp(disk.Result(file, covered), expected))
        {
            std::wcerr << L"case " << cases+1 << L" expected " << expected << L" got " << disk.Result(file, covered)
                << L" file " << file.Result(covered) << L'\n' << json.substr(0,180) << L'\n';
            throw std::runtime_error("comparison");
        }
        Has(json, L"\"same_request_established\":false,\"cause_established\":false");
        Has(json, std::wcscmp(expected, L"temporal_candidate") ? L"\"file_disk_candidate\":null" :
            L"\"file_disk_candidate\":{\"file_start_record\":4,\"disk_init_record\":5,\"disk_completion_record\":6,\"file_end_record\":7");
        ++cases;
        return json;
    }

    void Controls(uint8_t w)
    {
        auto base = Case(w);
        const auto success = L"temporal_candidate", missing = L"disk_completion_unconfirmed";
        const auto thread = L"issuer_lifetime_unconfirmed", time = L"containment_unconfirmed";
        const auto edge = Check(base, success);
        Has(edge, L"\"same_value_previous_end\":{\"record_ordinal\":3");
        Has(edge, L"\"same_value_next_init\":{\"record_ordinal\":8");
        Has(edge, L"\"packet_value\":\"different\",\"file_object_value\":\"different\",\"file_key_to_disk_object\":\"equal\"");
        Has(edge, L"\"before_disk_ticks\":\"10\",\"disk_elapsed_ticks\":\"10\",\"after_disk_ticks\":\"10\"");
        Check(Case(w, 68), success);
        Has(Check(Case(w, 73), success), L"\"file_key_to_disk_object\":\"unreported\"");
        auto change = base;
        change[3].Put(8, 201, w); change[6].Put(0, 201, w);
        change[3].Put(8+w, 302, w);
        Has(Check(change, success), L"\"packet_value\":\"equal\",\"file_object_value\":\"equal\"");
        Check(change, time, 2); // Same packet, same issuer, previous generation.
        Check(change, L"operation_conflict", 8);
        change = base; change[3].Put(8+2*w, 0, w);
        Has(Check(change, success), L"\"file_key_to_disk_object\":\"unreported\"");
        change = base; change[6].Put(2*w, 0xc0000001);
        Check(change, success); // A failed transfer can still have an observed terminal.
        Check(base, L"source_incomplete", 5, false);
        Check(base, thread, 5, true, 1);
        Check(base, missing, 5, true, 6);
        Check(base, L"file_completion_unconfirmed", 5, true, 4); // The file packet pass already vetoes start drift.
        Check(base, missing, 6);
        change = base; change[4].tick = 40; Check(change, time);
        change = base; change[5].tick = 71; Check(change, time);
        change = base; change[5].tick = 49; Check(change, missing);
        change = base; change[2].tick = 52; Check(change, missing);
        change = base; change[7].tick = 57; Check(change, missing);
        change = base; change[2] = Disk(w, 10, 30, 202); Check(change, missing);
        change = base; change[7] = Disk(w, 10, 80); Check(change, missing);
        change = base; change.insert(change.begin()+5, Disk(w, 13, 54)); Check(change, missing);
        change = base; change[5] = Disk(w, 11, 60); Check(change, missing);
        change = base; change[5].Put(change[5].data.size()-4, 78); Check(change, missing);
        change = base; change[4].logger = change[5].logger = 2; Check(change, L"source_scope_conflict");
        change = base; change[4].logger = 2; Has(Check(change, missing), L"completion_unobserved");
        change = base; change[4] = Disk(w == 4 ? 8 : 4, 12, 50);
        change[5] = Disk(change[4].width, 10, 60); Check(change, L"source_scope_conflict");
        change = base; change[5].data.pop_back(); Has(Check(change, missing), L"packet_unplaced");
        change = base; change[1].Put(0, 0, w); Has(Check(change, missing), L"packet_unplaced");
        change = base; change[4].Put(0, 0, w); Has(Check(change, missing), L"unsupported_disk_init");
        change = base; change[4].version = 2; Has(Check(change, missing), L"unsupported_disk_init");
        change = base; change[6].Put(2*w, 0x103); Check(change, L"file_completion_unconfirmed");
        change = base; change[3].Put(8+3*w, 78); Check(change, L"issuer_conflict");
        change = base; change.back().Put(0, 301); Check(change, thread);
        change = base; change.back().tick = 70; Check(change, thread);
        change = base; change.pop_back(); Check(change, thread);
        change = base; change.insert(change.begin()+5, {Thread(w, 2, 53), Thread(w, 1, 55)}); Check(change, thread);
        change = base; change[0].version = 2; Check(change, thread);
        change = base; change.resize(etl_profile::MaxThreadEvents + base.size(), Thread(w, 1, 110));
        Has(Check(std::move(change), thread), L"\"thread_bracket\":\"index_limit\"");
    }
}

int main()
{
    try { Controls(4); Controls(8); std::cout << cases << " file and disk controls passed\n"; return 0; }
    catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
