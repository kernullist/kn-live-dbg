// Feed original-format 32- and 64-bit classic events through the production TDH reader.
#include "../user/EtlFileLifetime.h"
#include "../user/EtlFileIoFields.h"
#include <algorithm>
#include <iostream>
#include <stdexcept>

namespace
{
    using etl_file_lifetime::Pass;
    struct Event
    {
        uint8_t opcode, width, version = 3;
        uint16_t logger = 1;
        int64_t tick;
        std::vector<uint8_t> body;

        void Put(size_t at, uint64_t value, size_t size) { std::memcpy(body.data() + at, &value, size); }

        Event(uint8_t op, uint8_t w, int64_t time, uint64_t packet, uint64_t object = 101) :
            opcode(op), width(w), tick(time), body(3 * w + 4)
        {
            if (op == 64)
            {
                body.resize(2 * w + 20);
                Put(0, packet, w); Put(w, object, w); Put(2 * w, 1, 4);
                Put(2 * w + 16, 0xd800, 2); // Preserve even an unpaired UTF-16 code unit.
            }
            else if (op == 67 || op == 68)
            {
                body.resize(3 * w + 20);
                Put(0, 4096, 8); Put(8, packet, w); Put(8 + w, object, w);
                Put(8 + 3 * w, 7, 4); Put(12 + 3 * w, 32, 4);
            }
            else if (op == 76)
            {
                body.resize(2 * w + 4);
                Put(0, packet, w); Put(w, 16, w);
            }
            else if (op == 72 || op == 77)
            {
                body.resize(3 * w + 20);
                Put(0, packet, w); Put(w, object, w); Put(3 * w, 7, 4);
                Put(3 * w + 4, 8, 4); Put(3 * w + 8, 1, 4); Put(3 * w + 12, 2, 4);
                Put(3 * w + 16, 0xd800, 2);
            }
            else
            {
                Put(0, packet, w); Put(w, object, w); Put(3 * w, 7, 4);
            }
        }

        void Send(etl_file_lifetime::Study& study, Pass pass, uint32_t n)
        {
            EVENT_RECORD e{};
            e.EventHeader.ProviderId = etl_profile::FileIoProvider;
            e.EventHeader.Flags = EVENT_HEADER_FLAG_CLASSIC_HEADER |
                (width == 4 ? EVENT_HEADER_FLAG_32_BIT_HEADER : EVENT_HEADER_FLAG_64_BIT_HEADER);
            e.EventHeader.EventDescriptor.Version = version;
            e.EventHeader.EventDescriptor.Opcode = opcode;
            e.EventHeader.TimeStamp.QuadPart = tick;
            e.BufferContext.LoggerId = logger;
            e.UserData = body.data();
            e.UserDataLength = static_cast<USHORT>(body.size());
            study.Observe(pass, &e, n);
        }
    };

    using Events = std::vector<Event>;
    Events Generation(uint8_t w, uint8_t io = 67)
    {
        return {{64,w,10,501}, {76,w,20,501}, {io,w,30,502}, {76,w,40,502}, {65,w,50,503}, {66,w,60,504}};
    }

    std::wstring Check(Events events, uint32_t selected, const wchar_t* expected, bool covered = true, bool directory = false)
    {
        etl_file_lifetime::Study study(selected, directory);
        for (auto pass : {Pass::Select, Pass::Boundaries, Pass::Packets})
        {
            uint32_t n = 0;
            for (auto& e : events) { e.Send(study, pass, ++n); }
            if (!study.HasOperation()) { break; }
            if (pass == Pass::Boundaries) { study.ChooseBoundaries(); }
        }
        if (std::wcscmp(study.Result(covered), expected))
        {
            std::wcerr << L"Expected " << expected << L", got " << study.Result(covered) << L'\n';
            throw std::runtime_error("lifetime status");
        }
        return study.Json(covered);
    }

    void Contains(const std::wstring& row, const std::wstring& field)
    {
        if (row.find(field) == row.npos) { std::wcerr << L"Missing " << field.substr(0, 64) << L'\n'; throw std::runtime_error("field"); }
    }

    void Controls(uint8_t w)
    {
        for (auto op : {uint8_t{72}, uint8_t{77}})
        {
            auto rows = Generation(w, op);
            Check(rows, 3, L"other_event");
            const auto select = [&](const wchar_t* expected) { return Check(rows, 3, expected, true, true); };
            auto r = select(L"bracketed");
            Contains(r, L"\"pattern_utf16le\":\"00d8\"");
            Contains(r, L"\"directory_info_class\":1,\"directory_file_index\":2");
            Contains(r, L"\"completion_extra_info\":\"16\",\"request_elapsed_qpc\":\"10\"");
            Contains(r, L"\"transferred_bytes\":null");
            rows[3].Put(2*w, 0x103, 4);
            Contains(select(L"io_completion_unconfirmed"), L"\"request_elapsed_qpc\":null");
            rows[3].Put(2*w, 0xc000000fu, 4);
            Contains(select(L"bracketed"), L"\"ntstatus\":3221225487");
            Contains(Check(rows, 3, L"source_incomplete", false, true), L"\"request_elapsed_qpc\":null");
            rows.insert(rows.begin()+3, Event(84,w,35,800));
            Contains(select(L"io_completion_unconfirmed"), L"\"packet_status\":\"packet_conflict\"");
            rows.erase(rows.begin()+3);
            rows[2].Put(0, 0, w);
            Contains(select(L"packet_unplaced"), L"\"request_elapsed_qpc\":null");
            rows[2].body.pop_back(); select(L"unsupported_directory_start");
            rows[2].body.pop_back(); select(L"unsupported_directory_start");
            rows[2].body.insert(rows[2].body.end(), {0,0,97,0}); select(L"unsupported_directory_start");
            rows[2].body.resize(3*w+16+8194+2);
            for (size_t i=3*w+16; i+2<rows[2].body.size(); i+=2) { rows[2].Put(i, 97, 2); }
            Contains(select(L"packet_unplaced"), L"\"pattern_status\":\"byte_limit\",\"pattern_utf16le\":null");
        }
        auto g = Generation(w);
        auto report = Check(g, 3, L"bracketed");
        Contains(report, L"\"open_path_utf16le\":\"00d8\"");
        Contains(report, L"\"cleanup_position\":\"after_io\"");
        Contains(report, L"\"transferred_bytes\":\"16\"");
        Contains(report, L"\"path_at_io\":null,\"wait_cause\":null");
        Contains(Check(g, 3, L"source_incomplete", false), L"\"packet_status\":\"source_incomplete\"");
        Check(Generation(w, 68), 3, L"bracketed");
        Check(Generation(w, 73), 3, L"bracketed");
        Check(g, 1, L"other_event"); Check(g, 7, L"record_not_observed");

        auto changed = g;
        changed[1].Put(2*w, 0xc0000001u, 4);
        Check(changed, 3, L"open_success_unconfirmed");
        changed = g; changed[3].Put(2*w, 0xc0000001u, 4);
        Contains(Check(changed, 3, L"bracketed"), L"\"ntstatus\":3221225473");
        changed[3].Put(2*w, 0x103, 4);
        Contains(Check(changed, 3, L"io_completion_unconfirmed"), L"\"packet_status\":\"status_pending\"");
        changed = g; changed[3].Put(w, 33, w);
        Contains(Check(changed, 3, L"io_completion_unconfirmed"), L"\"packet_status\":\"transfer_size_unconfirmed\"");
        changed = g; changed[3].body.resize(2*w+3);
        Contains(Check(changed, 3, L"io_completion_unconfirmed"), L"\"packet_status\":\"end_unreadable\"");
        changed = g; changed[2].body.resize(w);
        Check(changed, 3, L"unsupported_file_start");
        changed = g; changed[4].body.resize(1);
        Contains(Check(changed, 3, L"boundary_unplaced"), L"\"packet_status\":\"packet_unplaced\"");
        changed = g; changed[2].Put(8+w, 0, w);
        Check(changed, 3, L"object_unreported");
        changed = g; changed[2].Put(8, 0, w);
        Check(changed, 3, L"packet_unplaced");

        changed = g; changed.erase(changed.begin() + 3);
        Contains(Check(changed, 3, L"io_completion_unconfirmed"), L"\"packet_status\":\"end_not_observed\"");
        changed = g; changed.erase(changed.begin() + 4);
        Contains(Check(changed, 3, L"bracketed"), L"\"cleanup_position\":\"unobserved\"");
        changed = g; changed.pop_back(); Check(changed, 3, L"close_not_observed");
        changed = g; changed.erase(changed.begin(), changed.begin()+2); Check(changed, 1, L"create_not_observed");
        changed = g; changed[0].tick = 31;
        Check(changed, 3, L"boundary_order_unconfirmed");
        changed = g; changed[3].tick = 30;
        Contains(Check(changed, 3, L"io_completion_unconfirmed"), L"\"packet_status\":\"clock_order_unconfirmed\"");
        changed = g; changed[1].tick = 30; Check(changed, 3, L"lifetime_order_unconfirmed");
        changed = g; changed[3].tick = 65; std::rotate(changed.begin()+3, changed.begin()+4, changed.end());
        Check(changed, 3, L"lifetime_order_unconfirmed");
        changed = g; changed[4].tick = 35; std::swap(changed[3],changed[4]);
        Contains(Check(changed, 3, L"bracketed"), L"\"cleanup_position\":\"during_io\"");
        changed = g; changed[4].tick = 25; std::rotate(changed.begin()+2, changed.begin()+4, changed.begin()+5);
        Contains(Check(changed, 4, L"bracketed"), L"\"cleanup_position\":\"before_io\"");

        changed = g; changed.insert(changed.begin()+2, Event(64,w,25,505));
        Contains(Check(changed, 4, L"conflicting_boundaries"), L"\"create_record\":null,\"cleanup_record\":null,\"close_record\":null");
        changed = g; changed.insert(changed.end()-1, Event(65,w,55,505)); Check(changed, 3, L"conflicting_boundaries");
        changed = g; changed.insert(changed.begin()+3, Event(67,w,35,502));
        Contains(Check(changed, 3, L"io_completion_unconfirmed"), L"\"packet_status\":\"packet_conflict\"");
        changed = g; changed.insert(changed.begin(), Event(67,w,5,502)); Check(changed, 4, L"io_completion_unconfirmed");
        changed = g; changed.insert(changed.begin()+4, Event(76,w,45,502)); Check(changed, 3, L"io_completion_unconfirmed");
        changed = g; changed.insert(changed.begin()+3, Event(84,w,35,800)); Check(changed, 3, L"io_completion_unconfirmed");
        changed = g; changed.insert(changed.begin(), Event(84,w,1,502)); Check(changed, 4, L"io_completion_unconfirmed");
        changed = g; changed.push_back(Event(67,w,39,502));
        Contains(Check(changed, 3, L"io_completion_unconfirmed"), L"\"packet_status\":\"clock_order_unconfirmed\"");
        changed = g; changed.push_back(Event(67,w,70,502)); changed.push_back(Event(76,w,80,502)); Check(changed, 3, L"bracketed");
        changed = g; changed.insert(changed.begin()+3, Event(67,w,34,502)); changed[3].logger = 2;
        changed.insert(changed.begin()+4, Event(67, w == 4 ? 8 : 4,35,502)); Check(changed, 3, L"bracketed");

        changed = g;
        // Retire the cleanup/close packets, then recycle every pointer in a later generation.
        changed.push_back(Event(76,w,65,503)); changed.push_back(Event(76,w,66,504));
        for (auto e : g) { e.tick += 100; changed.push_back(e); }
        Contains(Check(changed, 11, L"bracketed"), L"\"create_record\":9,\"cleanup_record\":13,\"close_record\":14");
        changed = g; changed[0].body.pop_back(); changed[0].body.pop_back();
        Contains(Check(changed, 3, L"bracketed"), L"\"open_path_status\":\"unavailable\",\"open_path_utf16le\":null");
        changed = g; changed[0].body.insert(changed[0].body.end(), {97,0,0,0});
        Contains(Check(changed, 3, L"bracketed"), L"\"open_path_status\":\"unavailable\",\"open_path_utf16le\":null");
        for (size_t length : {8192u, 8194u})
        {
            changed = g;
            const size_t prefix = 2*w+16;
            changed[0].body.resize(prefix+length+2);
            for (size_t i = 0; i < length; i += 2) { changed[0].body[prefix+i] = 'a'; }
            report = Check(changed, 3, L"bracketed");
            Contains(report, length == 8192 ? L"\"open_path_status\":\"observed\"" : L"\"open_path_status\":\"byte_limit\"");
        }
        changed = g;
        for (int i = 0; i < 125; ++i) { changed.push_back(Event(66,w,70+i,600+i)); }
        Contains(Check(changed, 3, L"bracketed"), L"\"matching_boundaries\":128");
        changed.push_back(Event(66,w,200,1000));
        Contains(Check(changed, 3, L"boundary_limit"), L"\"matching_boundaries\":129");
    }
}

int main()
{
    try { Controls(4); Controls(8); std::cout << "32-bit and 64-bit file lifetime controls passed\n"; return 0; }
    catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
