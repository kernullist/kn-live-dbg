#include "../user/DeviceClient.h"
#include "../user/SnapshotJson.h"
#include "../user/TimelineStore.h"
#include "../shared/KnLiveDbgIoctl.h"

#include <filesystem>

// This test-only writer feeds fixed records into the production ring ingestion
// API. It never opens a device or accepts event data from the command line.
int wmain(int argc, wchar_t** argv)
{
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
