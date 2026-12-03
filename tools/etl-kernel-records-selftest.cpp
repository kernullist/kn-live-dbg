// Exercise kernel-role selection over decoded loader and merge rows.
#include "../user/EtlKernelRecords.h"
#include <cstdio>

namespace
{
    using namespace etl_profile;
    struct Trace
    {
        ImageIndex images;
        BuildIndex builds;
        etl_platform::kernel_records::KernelPaths paths;
        etl_platform::PlatformOrigin origin{USHORT{3}, USHORT{PROCESSOR_ARCHITECTURE_AMD64}, 8, true};

        void PathRow(UCHAR op, std::wstring a, const std::wstring& b, USHORT logger = 3, bool terminate = true)
        {
            a.push_back(0); a += b;
            if (terminate) { a.push_back(0); }
            EVENT_RECORD event{};
            event.EventHeader.ProviderId = etl_platform::kernel_records::KernelPaths::Provider;
            event.EventHeader.Flags = EVENT_HEADER_FLAG_CLASSIC_HEADER | EVENT_HEADER_FLAG_64_BIT_HEADER;
            event.EventHeader.EventDescriptor.Opcode = op; event.BufferContext.LoggerId = logger;
            event.UserData = a.data(); event.UserDataLength = static_cast<USHORT>(a.size() * sizeof(wchar_t));
            paths.Observe(event, op + 100);
        }

        void Add(std::wstring_view path = L"\\SystemRoot\\System32\\ntoskrnl.exe", ULONG pid = 0)
        {
            ImageEvent image;
            image.record = static_cast<ULONG>(images.events.size() * 3 + 3);
            image.tick = image.record; image.logger = 3; image.width = 8; image.opcode = images.events.empty() ? 3 : 4;
            image.base = 4096; image.size = 8192; image.pid = pid; image.stamp = 7; image.checksum = 29;
            image.nameOffset = static_cast<ULONG>(images.names.size()); image.nameUnits = static_cast<USHORT>(path.size());
            images.names.insert(images.names.end(), path.begin(), path.end());
            images.events.push_back(image);
            BuildEvent info;
            info.tick = image.tick; info.base = image.base; info.size = image.size; info.width = image.width;
            info.pid = info.headerPid = pid; info.logger = image.logger; info.stamp = image.stamp; info.record = image.record - 2;
            builds.events.push_back(info);
            auto id = info;
            id.opcode = 36; id.age = 1; id.guid.Data1 = 42; ++id.record;
            builds.events.push_back(id);
        }

        bool Check(const wchar_t* reason, ULONG count = 1, ULONG other = 0, ULONG issue = 0)
        {
            images.decoded = static_cast<ULONG>(images.events.size());
            builds.decoded = static_cast<ULONG>(builds.events.size());
            builds.Sort(images);
            const auto r = etl_platform::kernel_records::Select(images, builds, paths, origin);
            return r.count == count && r.otherPid == other && ((!reason && !r.problem) ||
                (reason && r.problem && !wcscmp(reason, r.problem))) && (r.issue.image ? r.issue.image->record : 0) == issue;
        }
    };
}

int wmain()
{
    unsigned checks = 0, failures = 0;
    const auto test = [&](const wchar_t* name, bool pass) {
        ++checks;
        if (!pass) { std::fwprintf(stderr, L"failed: %ls\n", name); ++failures; }
    };
    { Trace t; t.Add(); test(L"one recorded endpoint", t.Check(nullptr)); }
    { Trace t; t.Add(); t.Add(L"\\SystemRoot\\SYSTEM32\\NTOSKRNL.EXE"); test(L"paired", t.Check(nullptr, 2)); }
    { Trace t; t.Add(L"\\Windows\\System32\\ntoskrnl.exe", 10); test(L"only user mapping", t.Check(nullptr, 0, 1)); }
    { Trace t; t.Add(); t.Add(L"\\Windows\\System32\\ntoskrnl.exe", 10); test(L"also mapped in user process", t.Check(nullptr, 1, 1)); }
    for (const auto path : {L"ntoskrnl.exe", L"relative\\System32\\ntoskrnl.exe", L"\\Temp\\ntoskrnl.exe", L"\\A\\..\\System32\\ntoskrnl.exe"})
    { Trace t; t.Add(path); test(L"unqualified path", t.Check(L"kernel_path_unqualified", 1, 0, 3)); }
    const std::wstring install = L"X:\\Test OS", system = install + L"\\System32", native = L"\\Device\\TraceVolume";
    const auto kernel = system + L"\\ntoskrnl.exe", device = native + L"\\Test OS\\System32\\ntoskrnl.exe";
    { Trace t; t.Add(L"X:\\Other\\System32\\ntoskrnl.exe"); test(L"same directory leaf only", t.Check(L"kernel_path_unqualified", 1, 0, 3)); }
    { Trace t; t.Add(kernel); t.PathRow(33, system, install); test(L"recorded DOS directory", t.Check(nullptr)); }
    { Trace t; t.Add(L"\\??\\" + kernel); t.PathRow(33, system, install); test(L"NT DOS prefix", t.Check(nullptr)); }
    { Trace t; t.Add(kernel); t.PathRow(33, system, install, 4); test(L"foreign system path", t.Check(L"kernel_path_unqualified", 1, 0, 3)); }
    { Trace t; t.Add(device); t.PathRow(33, system, install); t.PathRow(35, native, L"X:");
      test(L"recorded device mapping", t.Check(nullptr)); }
    { Trace t; t.Add(device); t.PathRow(33, system, install); t.PathRow(35, native, L"Y:");
      test(L"another volume", t.Check(L"kernel_path_unqualified", 1, 0, 3)); }
    { Trace t; t.Add(device); t.PathRow(33, system, install); t.PathRow(35, native, L"X:", 4);
      test(L"foreign volume mapping", t.Check(L"kernel_path_unqualified", 1, 0, 3)); }
    { Trace t; t.Add(device); t.PathRow(33, system, install); t.PathRow(35, native, L"X:"); t.PathRow(35, native, L"Y:");
      test(L"ambiguous volume mapping", t.Check(L"kernel_path_unqualified", 1, 0, 3)); }
    { Trace t; t.Add(kernel); t.PathRow(33, system, install); t.PathRow(33, L"X:\\Other\\System32", L"X:\\Other");
      test(L"conflicting recorded systems", t.Check(L"kernel_path_unqualified", 1, 0, 3)); }
    { Trace t; t.Add(device); t.PathRow(33, system, install); t.PathRow(35, native, L"X:", 3, false);
      test(L"truncated path row", t.Check(L"kernel_path_unqualified", 1, 0, 3)); }
    { Trace t; t.Add(); for (ULONG i = 0; i < 513; ++i) { t.PathRow(33, system, install); }
      test(L"path row limit", t.Check(L"kernel_path_unqualified", 1, 0, 3)); }
    { Trace t; t.Add(); t.origin.logger = USHORT{4}; test(L"different logger", t.Check(L"kernel_logger_or_width_unqualified", 1, 0, 3)); }
    { Trace t; t.Add(); t.origin.pointerBytes = 4; test(L"different width", t.Check(L"kernel_logger_or_width_unqualified", 1, 0, 3)); }
    { Trace t; t.Add(); t.builds.events.pop_back(); test(L"missing native ID", t.Check(L"markers_missing", 1, 0, 3)); }
    { Trace t; t.Add(); t.builds.events.push_back(t.builds.events.back()); test(L"duplicate native ID", t.Check(L"ambiguous_records", 1, 0, 3)); }
    { Trace t; t.Add(); auto none = t.builds.events.back(); none.opcode = 32; t.builds.events.push_back(none);
      test(L"simultaneous no-debug marker", t.Check(L"conflicting_debug_markers", 1, 0, 3)); }
    { Trace t; t.Add(); t.builds.events.back().age = 0; test(L"empty age", t.Check(L"empty_debug_age", 1, 0, 3)); }
    { Trace t; t.Add(); t.builds.events.back().guid = {}; test(L"empty GUID", t.Check(L"empty_debug_id", 1, 0, 3)); }
    { Trace t; t.Add(); t.Add(); ++t.builds.events.back().guid.Data1; test(L"conflicting IDs", t.Check(L"kernel_records_disagree", 2, 0, 6)); }
    { Trace t; t.Add(); t.Add(); ++t.images.events.back().checksum; test(L"conflicting checksum", t.Check(L"kernel_records_disagree", 2, 0, 6)); }
    { Trace t; t.Add(); t.Add(); ++t.images.events.back().base; ++t.builds.events[2].base; ++t.builds.events[3].base;
      test(L"two kernel bases", t.Check(L"kernel_records_disagree", 2, 0, 6)); }
    { Trace t; t.Add(); t.Add(); ++t.builds.events[2].stamp; test(L"merge stamp against loader", t.Check(L"loader_marker_conflict", 2, 0, 6)); }
    std::printf("%u kernel record selection controls, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
