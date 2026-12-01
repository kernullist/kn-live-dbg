#include "../user/DeviceClient.h"
#include "../user/SnapshotJson.h"
#include "../user/TimelineStore.h"
#include "../shared/TimelineImageFilePins.h"

#include <filesystem>
#include <memory>
#include <winternl.h>

namespace
{
    using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;
    using QueryFile = NTSTATUS (NTAPI*)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, FILE_INFORMATION_CLASS);
    static_assert(sizeof(KNDBG_TIMELINE_EVENT_RECORD) == 600 && sizeof(KNDBG_TIMELINE_FILE_EVENT) == 656);
    static_assert(sizeof(FILE_ID_INFO) == timeline_image_files::IdInformationBytes);

    uint64_t Now()
    {
        FILETIME ft{};
        GetSystemTimePreciseAsFileTime(&ft);
        return uint64_t(ft.dwHighDateTime) << 32 | ft.dwLowDateTime;
    }

    Handle Open(const std::filesystem::path& path)
    {
        const auto file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        return Handle(file == INVALID_HANDLE_VALUE ? nullptr : file, CloseHandle);
    }

    bool Query(HANDLE file, KNDBG_IMAGE_FILE_QUERY& result)
    {
        const auto query = reinterpret_cast<QueryFile>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationFile"));
        if (!query) { return false; }
        IO_STATUS_BLOCK io{};
        FILE_ID_INFO id{};
        result.State = KNDBG_IMAGE_FILE_QUERIED;
        result.BeginUtc = Now();
        result.NtStatus = query(file, &io, &id, sizeof(id), static_cast<FILE_INFORMATION_CLASS>(59)); // FileIdInformation
        result.EndUtc = Now();
        result.ReturnedBytes = static_cast<uint32_t>(io.Information);
        if (result.NtStatus || io.Information != sizeof(id)) { return false; }
        result.VolumeSerial = id.VolumeSerialNumber;
        memcpy(result.FileId, id.FileId.Identifier, sizeof(result.FileId));
        return true;
    }

    // Detach the newest handle after rollover. Keep it across a ring reset
    // and reuse the first slot and sequence while that handle is in flight.
    bool PinAcrossReset(HANDLE file, Handle& detached)
    {
        timeline_image_files::Pins<HANDLE> pins{};
        unsigned closed = 0, installed = 0;
        bool valid = true;
        auto close = [&](HANDLE owned) { ++closed; if (!CloseHandle(owned)) { valid = false; } };
        auto put = [&](unsigned sequence, unsigned& slot)
        {
            HANDLE duplicate = nullptr;
            if (!DuplicateHandle(GetCurrentProcess(), file, GetCurrentProcess(), &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS)) { return false; }
            ++installed;
            if (auto old = pins.Put(sequence, duplicate, slot)) { close(old); }
            return true;
        };
        unsigned first = 0, last = 0;
        for (unsigned sequence = 1; sequence <= timeline_image_files::MaxPins + 1; ++sequence)
        {
            if (!put(sequence, last)) { pins.Clear(close); return false; }
            if (sequence == 1) { first = last; }
        }
        valid = valid && first == last && closed == 1 && !pins.Take(1, first);
        detached.reset(pins.Take(installed, last));
        valid = valid && detached && !pins.Take(installed, last);
        pins.Clear(close);
        if (!put(1, last)) { return false; }
        valid = valid && first == last && !pins.Take(installed - 1, last);
        pins.Clear(close);
        pins.Clear(close);
        return valid && closed + 1 == installed;
    }

    int FileIds(const std::filesystem::path& parent)
    {
        const unsigned header = offsetof(KNDBG_TIMELINE_DRAIN_RESPONSE, Events);
        KNDBG_TIMELINE_DRAIN_RESPONSE wire{};
        wire.Size = header;
        if (!timeline_image_files::ValidDrain(wire, header, 1)) { return 20; }
        wire.Count = 1;
        wire.Size += sizeof(KNDBG_TIMELINE_FILE_EVENT);
        if (!timeline_image_files::ValidDrain(wire, wire.Size, 1) || timeline_image_files::ValidDrain(wire, wire.Size, 0) ||
            timeline_image_files::ValidDrain(wire, wire.Size - 1, 1)) { return 20; }
        ++wire.Size;
        if (timeline_image_files::ValidDrain(wire, wire.Size, 1)) { return 20; }
        wire.Size = header + sizeof(KNDBG_TIMELINE_EVENT_RECORD);
        if (timeline_image_files::ValidDrain(wire, wire.Size, 1)) { return 20; }
        wire.Size = header + sizeof(KNDBG_TIMELINE_FILE_EVENT);
        wire.Reserved = 1;
        if (timeline_image_files::ValidDrain(wire, wire.Size, 1)) { return 20; }
        // Rename only links in a directory freshly created by this writer.
        const auto root = parent / L"capture";
        if (!std::filesystem::create_directory(root)) { return 21; }
        const auto visible = root / L"visible.dll";
        if (!CreateHardLinkW(visible.c_str(), (parent / L"first.dll").c_str(), nullptr) ||
            !CreateHardLinkW((root / L"replacement.dll").c_str(), (parent / L"second.dll").c_str(), nullptr)) { return 22; }
        TimelineLiveEvent load{};
        load.Type = KNDBG_TIMELINE_EVENT_IMAGE_LOAD;
        load.Flags = KNDBG_TIMELINE_IMAGE_FLAG_EXTENDED | KNDBG_TIMELINE_IMAGE_FLAG_FILE_ID_REQUESTED;
        load.ProcessId = GetCurrentProcessId();
        load.Timestamp100ns = Now();
        load.FileObject = 0x2345;
        load.ImageBase = 0x10000;
        load.ImageSize = 4096;
        load.ImagePath = L"visible.dll";
        KNDBG_IMAGE_FILE_QUERY first{}, second{};
        DWORD before = 0, after = 0;
        if (!GetProcessHandleCount(GetCurrentProcess(), &before)) { return 10; }
        {
            auto original = Open(visible);
            Handle detached(nullptr, CloseHandle);
            if (!original || !PinAcrossReset(original.get(), detached)) { return 11; }
            Handle mapping(CreateFileMappingW(original.get(), nullptr, PAGE_READONLY | SEC_IMAGE_NO_EXECUTE, 0, 0, nullptr), CloseHandle);
            std::unique_ptr<void, decltype(&UnmapViewOfFile)> view(mapping ? MapViewOfFile(mapping.get(), FILE_MAP_READ, 0, 0, 0) : nullptr, UnmapViewOfFile);
            original.reset();
            MEMORY_BASIC_INFORMATION info{};
            if (!view || VirtualQuery(view.get(), &info, sizeof(info)) != sizeof(info) || info.Type != MEM_IMAGE ||
                !MoveFileExW(visible.c_str(), (root / L"held.dll").c_str(), 0) ||
                !MoveFileExW((root / L"replacement.dll").c_str(), visible.c_str(), 0)) { return 12; }
            auto replacement = Open(visible);
            if (!replacement || memcmp(view.get(), "MZ", 2) != 0 || !Query(detached.get(), first) ||
                !Query(replacement.get(), second) || !memcmp(first.FileId, second.FileId, sizeof(first.FileId))) { return 13; }
        }
        if (!GetProcessHandleCount(GetCurrentProcess(), &after) || before != after) { return 14; }
        std::vector<TimelineLiveEvent> native;
        auto add = [&](KNDBG_IMAGE_FILE_QUERY sample, auto change)
        {
            auto row = load;
            row.Sequence = native.size() + 1;
            row.ImageFile = sample;
            change(row);
            native.push_back(std::move(row));
        };
        auto keep = [](auto&) {};
        add(first, keep);
        add(second, keep);
        add(first, keep);
        add({}, [](auto& r) { r.FileObject = 0; r.ImageFile.State = KNDBG_IMAGE_FILE_NO_OBJECT; });
        add({}, [](auto& r) { r.ImageFile.State = KNDBG_IMAGE_FILE_NOT_RETAINED; });
        add({}, [](auto& r) { r.ImageFile.State = KNDBG_IMAGE_FILE_CLEANED_UP; });
        auto attempted = first;
        attempted.VolumeSerial = 0;
        memset(attempted.FileId, 0, sizeof(attempted.FileId));
        add(attempted, [](auto& r) { r.ImageFile.NtStatus = 0xc0000128u; r.ImageFile.ReturnedBytes = 0; });
        add(attempted, [](auto& r) { r.ImageFile.ReturnedBytes = 16; });
        add(first, [](auto& r) { r.ImageFile.VolumeSerial = 0; });
        add(first, [](auto& r) { memset(r.ImageFile.FileId, 0, sizeof(r.ImageFile.FileId)); });
        add(first, [](auto& r) { r.ImageFile.EndUtc = r.ImageFile.BeginUtc - 1; });
        add(first, [](auto& r) { r.ImageFile.Reserved = 1; });
        add(first, [](auto& r) { r.ImageFile.NtStatus = 0xc0000128u; });
        add({}, [](auto& r) { r.Flags &= ~KNDBG_TIMELINE_IMAGE_FLAG_FILE_ID_REQUESTED; });
        for (size_t i = 0; i < native.size(); ++i)
        {
            const auto& r = native[i];
            if (timeline_image_files::ValidSample(r.Type, r.Flags, r.FileObject, r.ImageFile) != (i != 11 && i != 12)) { return 15; }
        }
        if (timeline_image_files::ValidSample(KNDBG_TIMELINE_EVENT_THREAD_EXIT, load.Flags, load.FileObject, first) ||
            timeline_image_files::ValidSample(load.Type, load.Flags, 0, first) ||
            timeline_image_files::ValidSample(load.Type, 0, load.FileObject, first)) { return 16; }
        TimelineStore store;
        if (store.IngestKernelLive(native).Added != native.size() || store.IngestEvents({store.AllEvents().front()}).Added != 1) { return 17; }
        const auto graph = store.BuildGraph({});
        for (const auto& edge : graph.Edges)
        {
            if (!edge.ImageBacking) { continue; }
            auto receipt = (root / (std::to_wstring(edge.FirstEventId) + L".knimagemap")).wstring();
            if (store.SaveImageBackingReceipt(edge.FirstEventId, edge.ImageBacking->OriginalSha256, receipt) != L"recorded") { return 18; }
        }
        std::wstring error;
        return store.ExportJsonl((root / L"archive.jsonl").wstring(), &error) &&
            WriteSnapshotTextFile((root / L"graph.json").wstring(), BuildTimelineGraphJson(graph), &error) ? 0 : 19;
    }
}

// This test-only writer feeds fixed records into the production ring ingestion
// API. It never opens a device or accepts event data from the command line.
int wmain(int argc, wchar_t** argv)
{
    if (argc == 3 && std::wstring(argv[1]) == L"--file-ids") { return FileIds(argv[2]); }
    if (argc != 2) { return 2; }
    const std::filesystem::path root(argv[1]);
    if (!std::filesystem::create_directory(root)) { return 2; }
    TimelineStore store;
    TimelineLiveEvent load{};
    load.Type = KNDBG_TIMELINE_EVENT_IMAGE_LOAD;
    load.Flags = KNDBG_TIMELINE_IMAGE_FLAG_EXTENDED;
    load.ProcessId = 24;
    load.Sequence = 1;
    load.Timestamp100ns = 133000000000000001ull;
    load.ImageSize = 8192;
    load.ImageBase = 0x10000;
    load.FileObject = 0x2345;
    load.ImagePath = L"fixture-\uD55C.dll";
    std::vector<TimelineLiveEvent> native{load};
    auto add = [&](auto change)
    {
        auto item = load;
        item.Sequence += native.size();
        item.Timestamp100ns += native.size();
        change(item);
        native.push_back(item);
    };
    add([](auto& e) { e.Flags |= KNDBG_TIMELINE_IMAGE_FLAG_PARTIAL_MAP; });
    add([](auto& e) { e.Flags |= KNDBG_TIMELINE_IMAGE_FLAG_SYSTEM_MODE; e.ProcessId = 0; e.ImagePath.clear(); });
    add([](auto& e) { e.Flags = 0; });
    add([](auto& e) { e.FileObject = 0; });
    add([](auto& e) { e.ImageBase = 0; });
    add([](auto& e) { e.ImageSize = 0; });
    add([](auto& e) { e.Timestamp100ns = 0; });
    add([](auto& e) { e.Sequence = 0; });
    add([](auto& e) { e.ImageBase = UINT64_MAX - 1; });
    add([](auto& e) { e.ProcessId = 0; });
    add([](auto& e) { e.Type = KNDBG_TIMELINE_EVENT_THREAD_CREATE; });
    if (store.IngestKernelLive(native).Added != native.size()) { return 3; }
    auto spoof = store.AllEvents().front();
    if (store.IngestEvents({spoof}).Added != 1) { return 4; }
    const auto graph = store.BuildGraph({});
    std::wstring error, firstDigest;
    size_t count = 0;
    for (const auto& edge : graph.Edges)
    {
        if (!edge.ImageBacking) { continue; }
        const auto id = edge.FirstEventId;
        const auto& digest = edge.ImageBacking->OriginalSha256;
        if (id == 1) { firstDigest = digest; }
        const auto receipt = (root / (std::to_wstring(id) + L".knimagemap")).wstring();
        if (store.SaveImageBackingReceipt(id, digest, receipt) != L"recorded" ||
            store.SaveImageBackingReceipt(id, digest, receipt) != L"receipt_write_failed") { return 5; }
        ++count;
    }
    const auto withheld = (root / L"withheld.knimagemap").wstring();
    if (count != 3 || firstDigest.empty() ||
        store.SaveImageBackingReceipt(1, std::wstring(64, L'0'), withheld) != L"original_bytes_mismatch" ||
        store.SaveImageBackingReceipt(native.size() + 1, firstDigest, withheld) != L"unqualified_event") { return 6; }
    TimelineGraphQueryOptions options;
    options.HasProcessId = true;
    options.ProcessId = load.ProcessId;
    options.Limit = 1;
    options.NewestFirst = false;
    if (!store.ExportJsonl((root / L"archive.jsonl").wstring(), &error) ||
        !WriteSnapshotTextFile((root / L"graph.json").wstring(), BuildTimelineGraphJson(graph), &error) ||
        !WriteSnapshotTextFile((root / L"filtered.json").wstring(), BuildTimelineGraphJson(store.BuildGraph(options)), &error)) { return 7; }
    store.Clear();
    if (store.SaveImageBackingReceipt(1, firstDigest, withheld) != L"event_not_retained") { return 8; }
    ++load.Timestamp100ns;
    if (store.IngestKernelLive({load}).Added != 1 ||
        store.SaveImageBackingReceipt(1, firstDigest, withheld) != L"original_bytes_mismatch" ||
        std::filesystem::exists(withheld)) { return 9; }
    return 0;
}
