#include "KernelMonitor.h"
#include "../shared/KnLiveDbgIoctl.h"
#include "KmonImageTestSupport.h"
#include "KmonCandidateTestSupport.h"
#include "HiddenProcessReads.h"
#include "ImagePermissionObservations.h"
#include "KmonWriterRuntime.h"
#include "KmonOwnedThreadState.h"
#include "KmonOwnedFlushObserver.h"
#include "KmonOwnedDispatch.h"
#include "KmonOwnedPriority.h"
#include "KmonOwnedPagePacing.h"
#include "ObservationReadRoutingJson.h"
#include "ContentHash.h"
#include "ImageSliceRecipe.h"
#include "ImageScopeClaimPublication.h"
#include "ImageSweepGraph.h"
#include "EvidencePrivacy.h"
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>

namespace
{
    constexpr uint64_t Base = 0x180000000ull;
    class Source final : public IObservationSource
    {
    public:
        ObservationSourceCapabilities Caps;
        std::vector<uint8_t> Bytes;
        std::vector<std::pair<uint64_t, uint32_t>> Calls;
        bool Partial = false, Fail = false, Unstable = false;
        uint64_t FailAddress = 0;
        size_t PageReads = 0;
        explicit Source(const wchar_t* id)
        {
            Caps.SourceId = id;
            Caps.Consistency = L"synthetic_non_atomic";
            Caps.AddressSpace = AddressSpaceDescriptor::FromPagingLevels(4);
            Caps.UserOnly = true;
        }
        const ObservationSourceCapabilities& Capabilities() const override { return Caps; }
    protected:
        ObservationReadResult ReadSpans(const ObservationReadRequest& request) override
        {
            Calls.emplace_back(request.Address, request.Length);
            ObservationReadResult result;
            result.NativeStatusDomain = L"win32";
            result.NativeStatus = Partial || Fail ? 299 : 0;
            if (Partial && request.Length > 16)
            {
                result.Spans = {{request.Address, 16, ObservationReadState::Complete, std::vector<uint8_t>(16, 0x41)},
                    {request.Address + 16, request.Length - 16, ObservationReadState::Failed, {}}};
            }
            else if (!Fail && request.Address != FailAddress && request.Address >= Base && request.Address - Base < Bytes.size() &&
                request.Length <= Bytes.size() - (request.Address - Base))
            {
                if (request.Address == Base + 0x1000 && ++PageReads == 2 && Unstable) { Bytes[0x1050] ^= 1; }
                const auto offset = static_cast<size_t>(request.Address - Base);
                result.Spans = {{request.Address, request.Length, ObservationReadState::Complete,
                    std::vector<uint8_t>(Bytes.begin() + offset, Bytes.begin() + offset + request.Length)}};
            }
            else { result.Spans = {{request.Address, request.Length, ObservationReadState::Failed, {}}}; }
            return result;
        }
    };

    std::vector<uint8_t> Fixture(std::vector<uint8_t>* memory)
    {
        std::vector<uint8_t> disk(0x1400);
        IMAGE_DOS_HEADER dos{}; dos.e_magic = IMAGE_DOS_SIGNATURE; dos.e_lfanew = 0x80;
        IMAGE_NT_HEADERS64 nt{};
        nt.Signature = IMAGE_NT_SIGNATURE;
        nt.FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
        nt.FileHeader.NumberOfSections = 1;
        nt.FileHeader.SizeOfOptionalHeader = sizeof(nt.OptionalHeader);
        nt.FileHeader.TimeDateStamp = 0x12345678;
        nt.OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
        nt.OptionalHeader.ImageBase = Base;
        nt.OptionalHeader.SizeOfImage = 0x2000;
        nt.OptionalHeader.SizeOfHeaders = 0x400;
        nt.OptionalHeader.SectionAlignment = 0x1000;
        nt.OptionalHeader.FileAlignment = 0x200;
        nt.OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
        IMAGE_SECTION_HEADER section{};
        std::memcpy(section.Name, ".text", 5);
        section.VirtualAddress = 0x1000;
        section.Misc.VirtualSize = section.SizeOfRawData = 0x1000;
        section.PointerToRawData = 0x400;
        section.Characteristics = IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
        std::memcpy(disk.data(), &dos, sizeof(dos));
        std::memcpy(disk.data() + 0x80, &nt, sizeof(nt));
        std::memcpy(disk.data() + 0x80 + sizeof(nt), &section, sizeof(section));
        std::fill(disk.begin() + 0x400, disk.end(), uint8_t{0x90});
        memory->assign(0x2000, 0);
        std::copy(disk.begin(), disk.begin() + 0x400, memory->begin());
        std::copy(disk.begin() + 0x400, disk.end(), memory->begin() + 0x1000);
        return disk;
    }
    std::vector<uint8_t> MultiPageFixture(const std::vector<uint8_t>& disk, std::vector<uint8_t>& memory, uint32_t pages)
    {
        if (pages < 2 || pages > 1024)
        {
            throw std::invalid_argument("invalid fixture length");
        }
        auto expanded = disk;
        const uint32_t sectionBytes = pages * 4096;
        const uint32_t imageBytes = sectionBytes + 4096;
        expanded.resize(sectionBytes + 0x400, 0x90);
        std::memcpy(expanded.data() + 0x80 + offsetof(IMAGE_NT_HEADERS64, OptionalHeader.SizeOfImage), &imageBytes, sizeof(imageBytes));
        const size_t section = 0x80 + sizeof(IMAGE_NT_HEADERS64);
        std::memcpy(expanded.data() + section + offsetof(IMAGE_SECTION_HEADER, Misc.VirtualSize), &sectionBytes, sizeof(sectionBytes));
        std::memcpy(expanded.data() + section + offsetof(IMAGE_SECTION_HEADER, SizeOfRawData), &sectionBytes, sizeof(sectionBytes));
        memory.assign(imageBytes, 0);
        std::copy(expanded.begin(), expanded.begin() + 0x400, memory.begin());
        std::copy(expanded.begin() + 0x400, expanded.end(), memory.begin() + 0x1000);
        return expanded;
    }
    bool Write(const std::filesystem::path& path, const std::vector<uint8_t>& bytes)
    {
        std::ofstream output(path, std::ios::binary);
        output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        output.close();
        return !output.fail();
    }
    std::wstring Raw(const std::wstring& json, const wchar_t* key)
    {
        std::wstring value;
        mcpjson::FindRawValue(json, key, &value);
        return value;
    }
    std::wstring Text(const std::wstring& json, const wchar_t* key)
    {
        std::wstring value;
        mcpjson::GetString(json, key, &value);
        return value;
    }
    std::vector<std::wstring> Array(const std::wstring& json, const wchar_t* key)
    {
        const auto raw = Raw(json, key);
        std::vector<std::wstring> rows;
        if (raw.empty() || raw.front() != L'[') { return rows; }
        for (size_t pos = 1, end = 0; pos < raw.size() && raw[pos] != L']'; pos = end + 1)
        {
            if (!mcpjson::ScanValue(raw, pos, &end)) { return {}; }
            rows.push_back(raw.substr(pos, end - pos));
            if (end == raw.size() || raw[end] != L',') { break; }
        }
        return rows;
    }
}

bool KmonImageReadIntegrationSelfTest()
{
    unsigned checks = 0, failures = 0;
    const auto check = [&](bool passed, const char* name)
    {
        ++checks;
        if (!passed) { ++failures; std::fprintf(stderr, "[kmon.image_reads] FAIL %s\n", name); }
        return passed;
    };
    wchar_t temporary[MAX_PATH]{}, unique[MAX_PATH]{};
    if (!GetTempPathW(MAX_PATH, temporary) || !GetTempFileNameW(temporary, L"knr", 0, unique)) { return false; }
    if (!DeleteFileW(unique) || !CreateDirectoryW(unique, nullptr)) { return false; }
    const std::filesystem::path root = std::filesystem::absolute(unique);
    try
    {
        {
            // Exercise the same coverage event and evidence map as a live
            // image scan, without using the host's page tables.
            const auto owner = std::make_unique<KernelMonitor>();
            ImagePermissionObservations permissions(9, 0, false);
            unsigned queued = 0;
            permissions.Scan(0x10000, 8192, [](uint64_t) { return false; },
                [](uint64_t pageRoot, uint64_t address, NativeTranslationObservation& reply)
            {
                PhysicalTranslationInfo result{};
                return ObserveNativeTranslation(pageRoot, address, 1, &result, nullptr, reply, 9, 9, true,
                    AddressSpaceDescriptor::FromPagingLevels(4),
                    [&](DWORD, void* data, DWORD, DWORD, DWORD* returned, DWORD* status)
                {
                    if (address == 0x10000)
                    {
                        *returned = 7;
                        *status = ERROR_ACCESS_DENIED;
                        return false;
                    }
                    *returned = 4;
                    static_cast<KNDBG_TRANSLATE_VIRTUAL_RESPONSE*>(data)->Size = 152;
                    return true;
                });
            }, [&](uint64_t) { ++queued; }, []() -> const wchar_t* { return nullptr; });
            KmonEvent coverage{};
            coverage.Kind = L"coverage.image_permissions";
            coverage.Observation.Source = L"image_pte_permissions";
            permissions.Attach(coverage.Evidence);
            owner->RecordEvent(std::move(coverage));
            const auto rows = owner->Recent(1, false);
            check(!queued && rows.size() == 1 && rows[0].Kind == L"coverage.image_permissions" &&
                rows[0].Evidence.at(L"pages_checked") == L"2" &&
                rows[0].Evidence.at(L"translations_unavailable") == L"2" &&
                rows[0].Evidence.at(L"cycle_finished") == L"true" &&
                rows[0].Evidence.at(L"image_permission_queries_json") == permissions.Json() &&
                permissions.Json().find(L"\"transport_win32\":5") != std::wstring::npos &&
                permissions.Json().find(L"translation_short") != std::wstring::npos,
                "permission-receipts-survive-event-retention-without-false-candidates");
        }
        const auto reference = root / L"fixture.exe";
        Source primary(L"synthetic:kmon:primary"), secondary(L"synthetic:kmon:secondary");
        primary.Partial = true;
        const auto disk = Fixture(&secondary.Bytes);
        if (!Write(reference, disk)) { throw std::runtime_error("fixture write failed"); }
        executable_image::DiskPeMetadata expectedReference;
        if (!executable_image::ReadDiskPeMetadata(reference.wstring(), &expectedReference, nullptr))
        {
            throw std::runtime_error("fixture metadata failed");
        }
        secondary.Bytes[0x1050] ^= 1;
        ObservationIdentity identity;
        identity.BootId = L"synthetic:boot"; identity.ProcessId = 42; identity.CreateTime = 1;
        ObservationReadRouting routing;
        routing.Primary = &primary;
        routing.Fallback = [&]() -> IObservationSource* { return &secondary; };
        routing.TargetId = L"synthetic:kmon:42:1";
        routing.AddressSpaceId = L"synthetic:kmon:42:1:user";
        routing.AllowFallback = true;
        const auto monitorOwner = std::make_unique<KernelMonitor>();
        auto& monitor = *monitorOwner;
        monitor.Options.LogDirectory = root.wstring();
        const auto verdict = KmonImageTestAccess::Scan(monitor, reference.wstring(), Base, identity, {}, 16, &routing);
        KernelMonitor::CapturedImageReads retained;
        if (!check(verdict == CodeOwnership::OwnedModified && monitor.CapturedImageReadSets.Pop(&retained),
            "actual-sweep-queues-original-modified-read-set")) { throw std::runtime_error("comparison failed"); }
        check(primary.Calls == secondary.Calls && secondary.PageReads == 2,
            "actual-page-comparison-and-stability-check-both-recorded");
        check(retained.HasReference && retained.Reference.Artifact != nullptr && retained.Reference.ContentRechecked &&
            retained.Reference.ContentStable && retained.Reference.Artifact->Bytes == disk &&
            retained.Reference.Artifact->Sha256 == ContentHash::Bytes(disk), "exact-reference-captured-and-rechecked-before-lease-release");
        ImageSliceRecipe slice;
        check(ParseImageSliceRecipe(retained.SliceJson, &slice) && slice.Slice.PageCount == 1 &&
            slice.Policy == ImageSliceDirectPolicy && monitor.ImageSlicesQueued.load() == 1,
            "actual-sweep-retains-original-routed-slice-recipe");
        const auto payload = Raw(retained.Json, L"payload");
        check(Text(Raw(payload, L"retention"), L"class") == L"first_difference",
            "actual-original-difference-uses-protected-admission-class");
        const auto routed = Raw(payload, L"reads");
        const auto attempts = Raw(routed, L"attempts");
        const auto reads = Array(attempts, L"reads"), parser = Array(routed, L"parser_reads");
        check(reads.size() == 2 * primary.Calls.size() && parser.size() == secondary.Calls.size(),
            "archive-denominator-includes-failed-and-selected-reads");
        bool linked = reads.size() == 2 * parser.size() && parser.size() == secondary.Calls.size();
        for (size_t i = 0; linked && i < parser.size(); ++i)
        {
            linked = Text(parser[i], L"primary_receipt") == std::to_wstring(2 * i + 1) &&
                Text(parser[i], L"returned_receipt") == std::to_wstring(2 * i + 2) &&
                Text(parser[i], L"address") == std::to_wstring(secondary.Calls[i].first) &&
                Text(parser[i], L"length") == std::to_wstring(secondary.Calls[i].second) && Raw(parser[i], L"accepted") == L"true" &&
                Raw(Raw(reads[2 * i], L"read"), L"native_status") == L"299" &&
                Text(Raw(reads[2 * i + 1], L"fallback"), L"from_receipt") == std::to_wstring(2 * i + 1);
            const auto spans = Array(Raw(reads[2 * i + 1], L"read"), L"spans");
            std::wstring expectedHex;
            const auto offset = static_cast<size_t>(secondary.Calls[i].first - Base);
            for (size_t j = 0; j < secondary.Calls[i].second; ++j)
            {
                const auto byte = secondary.Bytes[offset + j];
                expectedHex += L"0123456789abcdef"[byte >> 4];
                expectedHex += L"0123456789abcdef"[byte & 15];
            }
            linked &= spans.size() == 1 && Text(spans.front(), L"bytes_hex") == expectedHex;
        }
        check(linked, "parser-selection-matches-independent-source-call-log");
        bool findingLinked = false;
        for (const auto& stored : monitor.Ring)
        {
            const auto& event = *stored;
            const auto id = event.Evidence.find(L"read_set_queued_id");
            const auto operation = event.Evidence.find(L"read_operation_id");
            findingLinked |= event.Kind == L"finding.code_modified" && id != event.Evidence.end() &&
                id->second == std::to_wstring(retained.Id) && operation != event.Evidence.end() &&
                operation->second == Text(attempts, L"operation_id");
        }
        check(findingLinked, "finding-links-original-operation-and-queued-archive");
        // No source bytes or reference survive until the writer starts.
        primary.Bytes.clear(); secondary.Bytes.clear();
        const auto calls = secondary.Calls.size();
        check(DeleteFileW(reference.c_str()) != FALSE, "reference-removable-after-original-comparison");
        {
            ExecutableSweep stale;
            stale.Initialize(expectedReference);
            stale.Coverage.ComparedBytes = 4096;
            stale.Pages[0x1000] = CodeOwnership::OwnedVerified;
            ExecutableSweepReference unavailable;
            unsigned targetReads = 0;
            const auto results = AdvanceExecutableSweep(reference.wstring(), expectedReference, Base,
                [&](uint64_t, size_t, std::vector<uint8_t>*) { ++targetReads; return false; }, 1, 1, &stale, 0, &unavailable);
            check(results.empty() && targetReads == 0 && stale.Pages.empty() && stale.Coverage.ComparedBytes == 0 &&
                !stale.Coverage.InventoryAvailable && unavailable.Artifact == nullptr &&
                unavailable.CaptureStatus == L"reference_unavailable_or_changed", "missing-reference-denies-target-read-and-clears-stale-coverage");
        }
        check(monitor.CapturedImageReadSets.Push(retained), "writer-receives-original-queued-json");
        retained.Retention.reset(); // Only the requeued item owns the queue reservation.
        monitor.RequestWriterStop();
        monitor.CaptureWriterLoop();
        const auto path = root / L"image-reads" / (L"reads-" + retained.CollectionId + L"-" + std::to_wstring(retained.Id) + L".knreads");
        std::wstring persisted;
        check(ReadAnalystSnapshot(path.wstring(), &persisted, nullptr) &&
            Raw(Raw(persisted, L"payload"), L"reads") == routed && Text(persisted, L"schema") == L"kn.image_reads.v3" &&
            secondary.Calls.size() == calls && monitor.ImageReadsWritten.load() == 1 && monitor.ImageReadsFailed.load() == 0 &&
            monitor.ImageReadsLedgerFailed.load() == 0 && monitor.CapturedImageReadSets.Size() == 0 && monitor.CaptureWriterDone.load(),
            "shutdown-writer-persists-originals-after-source-disappearance");
        const auto storedReference = Raw(Raw(persisted, L"payload"), L"reference");
        check(Text(storedReference, L"persistence") == L"committed" && Text(storedReference, L"sha256") == ContentHash::Bytes(disk) &&
            monitor.ImageReferenceBlobsCreated.load() == 1 && monitor.ImageReferenceBytes.load() == disk.size() &&
            ContentHash::File((root / L"image-references" / (ContentHash::Bytes(disk) + L".knblob")).wstring()) == ContentHash::Bytes(disk),
            "writer-commits-exact-original-reference-before-referring-archive");
        auto recipePath = path;
        recipePath.replace_extension(L".knslice");
        const auto replayed = ReplayImageRecipe(recipePath.wstring(), false, nullptr);
        check(replayed.Status == L"replayed" && replayed.CurrentResult == slice.RecordedResult &&
            !replayed.Proof.empty() && replayed.OriginalClaimStatus == L"reproduced" &&
            monitor.ImageSliceClaimsWritten.load() == 1 && monitor.ImageSliceClaimsUnavailable.load() == 0 &&
            monitor.ImageSlicesWritten.load() == 1 && secondary.Calls.size() == calls,
            "actual-kmon-slice-replays-after-target-and-original-reference-removal");
        const auto sweepPath = root / L"image-sweeps" / (L"sweep-" + (retained.Sweep ? retained.Sweep->Sweep.SweepId : L"missing") + L".knsweep");
        const auto sweepReplay = ReplayImageRecipe(sweepPath.wstring(), false, nullptr);
        check(sweepReplay.Status == L"replayed" && Text(sweepReplay.Proof, L"changed_bytes") == L"1" &&
            sweepReplay.OriginalClaimStatus == L"reproduced" && monitor.ImageSweepClaimsWritten.load() == 1 &&
            monitor.ImageSweepClaimsUnavailable.load() == 0 &&
            Raw(sweepReplay.Proof, L"whole_sweep_complete") == L"true" &&
            Raw(sweepReplay.Proof, L"executable_ranges_match_retained_reference") == L"false" &&
            monitor.ImageSweepManifestsWritten.load() == 1 && monitor.ImageSweepManifestPending.load() == 0,
            "actual-kmon-manifest-binds-original-raw-reference-and-recipe");
        const auto sweepGraph = BuildImageSweepGraph(sweepPath.wstring());
        EvidenceGraphQuery graphQuery;
        graphQuery.Depth = 8; graphQuery.Limit = 128;
        const auto graphPage = QueryEvidenceGraph(sweepGraph.Facts, graphQuery);
        check(sweepGraph.Facts.Status == L"materialized" && graphPage.Status == L"ok" &&
            sweepGraph.Assessment == sweepReplay.Proof &&
            std::count_if(graphPage.Nodes.begin(), graphPage.Nodes.end(), [](const auto& node)
                { return node.Kind == L"executable_range_comparison" && node.State == L"changed_bytes_established"; }) == 1,
            "actual-kmon-changed-range-graph-derives-from-replayed-originals");
        std::wstring sweepJson;
        {
            const auto deniedOwner = std::make_unique<KernelMonitor>();
            auto& denied = *deniedOwner;
            denied.Options.PrivateLogRequired = true;
            denied.Options.LogDirectory = (root / L"missing-private-root").wstring();
            check(!denied.EnsureLogOpenLocked() && !std::filesystem::exists(denied.Options.LogDirectory),
                "private-log-denies-uninitialized-root-without-creating-output");
        }
        for (const bool efs : {false, true})
        {
            const auto folder = root / (efs ? L"private-efs" : L"private-acl");
            const auto initialized = InitializeEvidencePrivateStore(folder.wstring(), efs);
            if (efs && initialized.Status != L"ready")
            {
                check(initialized.EfsRequired && initialized.Issue.find(L"efs_initialization_failed_") == 0 &&
                    !std::filesystem::exists(folder), "unavailable-EFS-is-explicit-without-fallback");
                std::fprintf(stderr, "[kmon.privacy] efs=unavailable\n");
                continue;
            }
            check(initialized.Status == L"ready", "private-root-initialized");
            const auto secureOwner = std::make_unique<KernelMonitor>();
            auto& secure = *secureOwner;
            secure.Options.LogDirectory = folder.wstring(); secure.Options.PrivateLogRequired = true;
            check(secure.EnsureLogOpenLocked() && secure.LogPrivacy && secure.LogPrivacy->CheckFile(secure.LogHandle),
                "actual-KMON-log-handle-satisfies-private-policy");
            const auto previousHandle = secure.LogHandle;
            std::wstring startError;
            secure.Active.store(true);
            check(!secure.Start({}, nullptr, nullptr, nullptr, nullptr, &startError) && secure.LogHandle == previousHandle && secure.LogPrivacy,
                "rejected-start-preserves-existing-private-session-guard");
            secure.Active.store(false);
            KmonEvent event; event.Kind = L"privacy.fixture"; event.Summary = L"owned test event";
            const auto writePrivate = [&]()
            {
                KernelMonitor::LogTurn turn(secure);
                return secure.WriteLogLine(event, turn);
            };
            check(writePrivate(), "actual-private-JSONL-writer");
            secure.RotateLogLocked();
            check(secure.LogPrivacy && secure.EnsureLogOpenLocked() && writePrivate(), "rotation-retains-private-root-guard");
            Source owned(L"synthetic:kmon:privacy");
            const auto ownedDisk = Fixture(&owned.Bytes); owned.Bytes[0x1050] ^= 1;
            const auto ownedReference = folder / L"fixture.exe";
            check(Write(ownedReference, ownedDisk), "owned-private-reference");
            ObservationReadRouting route; route.Primary = &owned; route.TargetId = L"synthetic:privacy";
            route.AddressSpaceId = L"synthetic:privacy:user";
            check(KmonImageTestAccess::Scan(secure, ownedReference.wstring(), Base, identity, {}, 16, &route) == CodeOwnership::OwnedModified,
                "private-store-actual-image-comparison");
            check(DeleteFileW(ownedReference.c_str()) != FALSE, "private-original-source-removed-before-persistence");
            owned.Bytes.clear();
            secure.RequestWriterStop(); secure.CaptureWriterLoop();
            const auto collection = folder / L"collections" / std::to_wstring(secure.EvidenceCollectionEpoch.load());
            const auto recovery = RecoverEvidenceJournal(collection.wstring());
            check(secure.ImageReadsWritten.load() == 1 && secure.ImageReadsFailed.load() == 0 && recovery.Closed && recovery.SweepPaths.size() == 1,
                "private-raw-reference-recipe-and-closure-journal-committed");
            check(recovery.SweepPaths.size() == 1 && ReplayImageRecipe((folder / recovery.SweepPaths.front()).wstring(), false, nullptr).Status == L"replayed",
                "private-originals-replay-through-existing-reader-after-source-removal");
            std::wstring stopError;
            check(secure.Stop(&stopError) && !secure.LogPrivacy && secure.LogHandle == INVALID_HANDLE_VALUE,
                "stopped-private-session-releases-policy-root-and-log-handles");
            const auto privacy = InspectEvidencePrivacy(folder.wstring(), true);
            check(privacy.Status == L"ready" && privacy.AuditComplete && privacy.CheckedEntries >= 10 && privacy.EfsRequired == efs,
                "all-actual-KMON-descendants-inherit-selected-protection");
            const auto inventory = InspectEvidenceStore(folder.wstring());
            check(inventory.Status == L"verified" && inventory.MembershipComplete, "private-root-compatible-with-stopped-store-inventory");
            if (efs) { std::fprintf(stderr, "[kmon.privacy] efs=verified\n"); }
        }
        ImageSweepManifest sweepManifest;
        ImageScopeClaimPublication sweepPublication;
        check(ReadAnalystSnapshot(sweepPath.wstring(), &sweepJson, nullptr) &&
            UnwrapImageScopeClaimPublication(&sweepJson, &sweepPublication) && !sweepPublication.Sha256.empty() &&
            ParseImageSweepManifest(sweepJson, &sweepManifest),
            "actual-kmon-manifest-canonical-membership");
        {
            const auto missingOwner = std::make_unique<KernelMonitor>();
            auto& missing = *missingOwner;
            const auto destination = root / L"claim-missing-children";
            missing.Options.LogDirectory = destination.wstring();
            missing.PersistImageSweepManifest(sweepManifest);
            std::wstring legacy;
            ImageSweepManifest preserved;
            check(missing.ImageSweepManifestsWritten.load() == 1 && missing.ImageSweepClaimsWritten.load() == 0 &&
                missing.ImageSweepClaimsUnavailable.load() == 1 && missing.ImageJournalSweepsFailed.load() == 1 &&
                ReadAnalystSnapshot((destination / L"image-sweeps" / sweepPath.filename()).wstring(), &legacy, nullptr) &&
                ParseImageSweepManifest(legacy, &preserved), "missing-children-preserve-manifest-without-original-claim-or-collection-commit");
        }
        {
            const auto boundedOwner = std::make_unique<KernelMonitor>();
            auto& bounded = *boundedOwner;
            const auto destination = root / L"claim-recipe-budget";
            bounded.Options.LogDirectory = destination.wstring();
            const auto recipeBytes = mcpjson::WideToUtf8(retained.SliceJson).size();
            bounded.ImageRetention.Consume(ImageRetentionClass::Routine, ImageRetentionStream::Recipe, 32ull * 1024 * 1024 - recipeBytes);
            const auto id = bounded.QueueImageReadSet(slice.TargetReads, identity, L"synthetic", Base,
                &retained.Reference, retained.SliceJson, &slice.Slice);
            bounded.RequestWriterStop(); bounded.CaptureWriterLoop();
            const auto file = destination / L"image-reads" / (L"reads-" + std::to_wstring(bounded.EvidenceCollectionEpoch.load()) +
                L"-" + std::to_wstring(id) + L".knslice");
            const auto replay = ReplayImageRecipe(file.wstring(), false, nullptr);
            check(bounded.ImageSlicesWritten.load() == 1 && bounded.ImageSliceClaimsWritten.load() == 0 &&
                bounded.ImageSliceClaimsUnavailable.load() == 1 && replay.Status == L"replayed" &&
                replay.OriginalClaimStatus == L"not_recorded" && secondary.Calls.size() == calls,
                "claim-budget-failure-preserves-original-recipe-without-new-target-reads");
        }
        for (unsigned mode = 0; mode < 2; ++mode)
        {
            const auto deniedOwner = std::make_unique<KernelMonitor>();
            auto& denied = *deniedOwner;
            const auto destination = root / (L"manifest-failure-" + std::to_wstring(mode));
            denied.Options.LogDirectory = destination.wstring();
            const auto manifestFile = destination / L"image-sweeps" / sweepPath.filename();
            if (mode == 0) { denied.ImageSweepManifestBytes.store(128ull * 1024 * 1024); }
            else
            {
                std::filesystem::create_directories(manifestFile.parent_path());
                check(Write(manifestFile, {0x7B, 0x7D}), "owned-manifest-collision");
            }
            denied.PersistImageSweepManifest(sweepManifest);
            check(denied.ImageSweepManifestsWritten.load() == 0 && denied.ImageSweepManifestsFailed.load() == 1 &&
                (mode == 0 ? !std::filesystem::exists(manifestFile) : ContentHash::File(manifestFile.wstring()) == ContentHash::Bytes({0x7B, 0x7D})),
                "manifest-publication-budget-or-collision-is-explicit-and-nondestructive");
            if (mode == 0)
            {
                bool budgetReported = false;
                for (const auto& queued : denied.PipelineEvents.Drain(8))
                {
                    const auto& event = *queued;
                    const auto failure = event.Evidence.find(L"failure");
                    budgetReported |= event.Kind == L"coverage.image_sweep_manifest" && failure != event.Evidence.end() &&
                        failure->second == L"invalid_manifest_or_session_byte_budget";
                }
                check(budgetReported, "successful-store-admission-preserves-manifest-budget-reason");
            }
        }
        check(!Raw(Raw(persisted, L"payload"), L"slice_inputs").empty(), "raw-archive-retains-slice-inputs-separately-from-recipe");
        const auto payloadBytes = mcpjson::WideToUtf8(Raw(persisted, L"payload"));
        check(ContentHash::Bytes(std::vector<uint8_t>(payloadBytes.begin(), payloadBytes.end())) == Text(persisted, L"payload_sha256"),
            "payload-content-hash-matches-persisted-bytes");
        std::wstring ledger;
        check(ReadAnalystSnapshot((root / L"image-reads" / (L"session-" + retained.CollectionId + L".knreadledger")).wstring(), &ledger, nullptr) &&
            Raw(ledger, L"queued") == L"1" && Raw(ledger, L"written") == L"1" && Raw(ledger, L"failed") == L"0" &&
            Raw(ledger, L"pending") == L"0" && Raw(ledger, L"dropped") == L"0" &&
            Raw(ledger, L"reference_blobs_created") == L"1" && Raw(ledger, L"reference_blobs_failed") == L"0" &&
            Raw(ledger, L"reference_bytes") == std::to_wstring(disk.size()) && Raw(ledger, L"reference_reserved_bytes") == L"0",
            "final-image-read-ledger-balances");
        check(Raw(ledger, L"slice_recipes_queued") == L"1" && Raw(ledger, L"slice_recipes_written") == L"1" &&
            Raw(ledger, L"slice_recipes_failed") == L"0" && Raw(ledger, L"slice_recipes_unavailable") == L"0",
            "final-slice-ledger-balances-publication-separately");
        const auto recovered = RecoverEvidenceJournal((root / L"collections" / retained.CollectionId).wstring(), true);
        check(recovered.Status == L"verified_prefix" && recovered.Closed && !recovered.CanResume &&
            recovered.CommittedSegments == 3 && recovered.UniquePaths == 5 && recovered.SweepPaths.size() == 1 &&
            recovered.IndexStatus == L"ready" && monitor.ImageJournalClosed.load() && monitor.ImageJournalCloseFailed.load() == 0 &&
            monitor.ImageJournalReadsCommitted.load() == 1 && monitor.ImageJournalSweepsCommitted.load() == 1 &&
            Raw(ledger, L"journal_read_batches_committed") == L"1" && Raw(ledger, L"journal_sweeps_committed") == L"1",
            "actual-kmon-original-files-and-closure-recover-from-committed-journal");
        check(recovered.SweepPaths.size() == 1 && ReplayImageRecipe((root / recovered.SweepPaths.front()).wstring(), false, nullptr).Proof ==
            sweepReplay.Proof, "recovered-collection-root-replays-original-comparison-after-source-removal");
        monitor.DrainPipelineEvents(true);
        bool final = false;
        for (const auto& stored : monitor.Ring)
        {
            const auto& event = *stored;
            const auto value = event.Evidence.find(L"image_read_sets_written");
            final |= event.Kind == L"coverage.pipeline" && value != event.Evidence.end() && value->second == L"1";
        }
        check(final && Raw(monitor.HuntCasesJson({}), L"image_read_store").find(L"\"written\":1") != std::wstring::npos,
            "pipeline-and-hunt-report-separate-image-read-store");

        Fixture(&secondary.Bytes);
        check(Write(reference, disk), "restore-owned-reference");
        secondary.Calls.clear(); primary.Calls.clear(); secondary.PageReads = 0;
        const auto cleanOwner = std::make_unique<KernelMonitor>();
        auto& clean = *cleanOwner;
        clean.Options.LogDirectory = (root / L"clean").wstring();
        check(KmonImageTestAccess::Scan(clean, reference.wstring(), Base, identity, {}, 16, &routing) == CodeOwnership::OwnedVerified &&
            clean.ImageReadsQueued.load() == 1 && clean.ImageSlicesQueued.load() == 1, "clean-sweep-retains-original-matching-range-recipe");
        clean.RequestWriterStop(); clean.CaptureWriterLoop();
        const auto cleanBudget = InspectEvidenceStore(clean.Options.LogDirectory, true);
        check(cleanBudget.Budget.Observed && cleanBudget.Collections.size() == 1 &&
            cleanBudget.Collections.front().Retention.Priority == CollectionPriority::Routine &&
            cleanBudget.Collections.front().Retention.ExclusiveRoutineBytes != 0,
            "closed-clean-writer-charges-its-originals-to-the-routine-store-budget");
        std::filesystem::path cleanRecipe;
        size_t cleanRecipeCount = 0;
        for (const auto& entry : std::filesystem::directory_iterator(root / L"clean" / L"image-reads"))
        {
            if (entry.path().extension() == L".knslice") { cleanRecipe = entry.path(); ++cleanRecipeCount; }
        }
        const auto cleanReplay = ReplayImageRecipe(cleanRecipe.wstring(), false, nullptr);
        check(cleanRecipeCount == 1 && cleanReplay.Status == L"replayed" && Text(cleanReplay.Proof, L"changed_bytes") == L"0" &&
            Text(cleanReplay.Proof, L"compared_bytes") == L"4096", "clean-original-slice-publishes-and-replays-complete-matching-range");
        {
            // Two actual KMON scheduling turns share one sweep, without a
            // second acquisition after either original comparison.
            auto twoDisk = MultiPageFixture(disk, secondary.Bytes, 2);
            const auto twoPath = root / L"two-pages.exe";
            check(Write(twoPath, twoDisk), "multi-slice-owned-reference");
            secondary.PageReads = 0;
            const auto multipleOwner = std::make_unique<KernelMonitor>();
            auto& multiple = *multipleOwner;
            multiple.Options.LogDirectory = (root / L"multiple").wstring();
            const auto first = KmonImageTestAccess::Scan(multiple, twoPath.wstring(), Base, identity, {}, 1, &routing);
            const auto second = KmonImageTestAccess::Scan(multiple, twoPath.wstring(), Base, identity, {}, 1, &routing);
            const auto partialSweepOwner = std::make_unique<KernelMonitor>();
            auto& partialSweep = *partialSweepOwner;
            partialSweep.Options.LogDirectory = (root / L"partial-sweep").wstring();
            check(KmonImageTestAccess::Scan(partialSweep, twoPath.wstring(), Base, identity, {}, 1, &routing) == CodeOwnership::OwnedUnverified &&
                partialSweep.ImageReadsQueued.load() == 1, "stop-control-observes-one-original-slice");
            const auto partialId = partialSweep.ImageWork.empty() ? L"" : partialSweep.ImageWork.begin()->second.RecordingSweep.SweepId;
            check(first == CodeOwnership::OwnedUnverified && second == CodeOwnership::OwnedVerified &&
                multiple.ImageReadsQueued.load() == 2 && DeleteFileW(twoPath.c_str()), "multi-slice-originals-retained-before-reference-removal");
            secondary.Bytes.clear();
            multiple.RequestWriterStop(); multiple.CaptureWriterLoop();
            partialSweep.RequestWriterStop(); partialSweep.CaptureWriterLoop();
            const auto partialReplay = ReplayImageRecipe((root / L"partial-sweep" / L"image-sweeps" /
                (L"sweep-" + partialId + L".knsweep")).wstring(), false, nullptr);
            check(partialReplay.Status == L"replayed" && Raw(partialReplay.CurrentResult, L"tail_unknown") == L"true" &&
                Raw(partialReplay.Proof, L"whole_sweep_complete") == L"false" &&
                Text(partialReplay.Proof, L"unobserved_bytes") == L"4096" && partialSweep.ImageSweepManifestPending.load() == 0,
                "actual-writer-stop-publishes-incomplete-sweep-with-unknown-tail");
            std::wstring partialLedger;
            check(ReadAnalystSnapshot((root / L"partial-sweep" / L"image-reads" /
                (L"session-" + std::to_wstring(partialSweep.EvidenceCollectionEpoch.load()) + L".knreadledger")).wstring(), &partialLedger, nullptr) &&
                Raw(partialLedger, L"sweeps_started") == L"1" && Raw(partialLedger, L"sweep_terminals_observed") == L"0" &&
                Raw(partialLedger, L"sweep_manifests_written") == L"1" && Raw(partialLedger, L"reference_reserved_bytes") == L"0",
                "stopped-incomplete-sweep-has-final-ledger-with-no-reference-reservation");
            const auto partialCollection = RecoverEvidenceJournal((root / L"partial-sweep" / L"collections" /
                std::to_wstring(partialSweep.EvidenceCollectionEpoch.load())).wstring());
            check(partialCollection.Closed && partialCollection.CommittedSegments == 3 && partialCollection.SweepPaths.size() == 1 &&
                Raw(partialReplay.Proof, L"whole_sweep_complete") == L"false",
                "journal-closure-does-not-turn-incomplete-target-observation-into-complete-sweep");
            const auto partialBudget = InspectEvidenceStore(partialSweep.Options.LogDirectory, true);
            check(partialBudget.Budget.Observed && partialBudget.Collections.size() == 1 &&
                partialBudget.Collections.front().Retention.Priority == CollectionPriority::Gap &&
                partialBudget.Collections.front().Retention.ExclusiveRoutineBytes == 0,
                "stopped-partial-sweep-keeps-its-originals-out-of-routine-retirement");
            const auto multiCollection = RecoverEvidenceJournal((root / L"multiple" / L"collections" /
                std::to_wstring(multiple.EvidenceCollectionEpoch.load())).wstring());
            check(multiCollection.Closed && multiCollection.CommittedSegments == 4 && multiCollection.UniquePaths == 7 &&
                multiCollection.MemberReferences == 8 && multiCollection.LogicalBytes - multiCollection.UniqueContentBytes == twoDisk.size(),
                "actual-multislice-journal-retains-reference-reuse-denominator");
            std::filesystem::path manifest;
            size_t manifests = 0;
            for (const auto& entry : std::filesystem::directory_iterator(root / L"multiple" / L"image-sweeps"))
            {
                if (entry.path().extension() == L".knsweep") { manifest = entry.path(); ++manifests; }
            }
            const auto multipleReplay = ReplayImageRecipe(manifest.wstring(), false, nullptr);
            check(manifests == 1 && multipleReplay.Status == L"replayed" &&
                Raw(multipleReplay.Proof, L"whole_sweep_complete") == L"true" &&
                Raw(multipleReplay.Proof, L"executable_ranges_match_retained_reference") == L"true" &&
                Text(multipleReplay.Proof, L"compared_bytes") == L"8192" &&
                multiple.ImageReferenceBlobsCreated.load() == 1 && multiple.ImageReferenceBlobsReused.load() == 1,
                "multi-slice-manifest-replays-complete-original-sweep-with-one-shared-reference");
            const auto multipleGraph = BuildImageSweepGraph(manifest.wstring());
            const auto multiplePage = QueryEvidenceGraph(multipleGraph.Facts, graphQuery);
            check(multiplePage.Status == L"ok" && multipleGraph.Assessment == multipleReplay.Proof &&
                std::count_if(multiplePage.Nodes.begin(), multiplePage.Nodes.end(), [](const auto& node)
                    { return node.Kind == L"executable_range_comparison" && node.State == L"matches_retained_reference"; }) == 2,
                "actual-kmon-multiple-slices-have-separate-qualified-range-graph-nodes");
        }
        for (const uint32_t changes : {0u, 1u, 32u})
        {
            // The clean run alone exceeds 2 MiB with one receipt per page.
            // Exercise confirmation on the last page and on every page.
            const bool fallback = changes != 0;
            const uint32_t count = changes == 32 ? 32 : fallback ? 65 : 225;
            const auto name = L"large-pages-" + std::to_wstring(changes);
            const auto largePath = root / (name + L".exe");
            const auto folder = root / name;
            Source largeSource(L"synthetic:large");
            const auto fileBytes = MultiPageFixture(disk, largeSource.Bytes, count);
            if (!Write(largePath, fileBytes))
            {
                throw std::runtime_error("large fixture write failed");
            }
            for (uint32_t i = 0; i < changes; ++i)
            {
                largeSource.Bytes[largeSource.Bytes.size() - 1 - 4096 * i] ^= 1;
            }
            auto route = routing;
            route.Primary = fallback ? &primary : &largeSource;
            route.AllowFallback = fallback;
            route.Fallback = [&]() -> IObservationSource*
            {
                return &largeSource;
            };
            const auto owner = std::make_unique<KernelMonitor>();
            auto& trial = *owner;
            trial.Options.LogDirectory = folder.wstring();
            uint32_t next = 0;
            uint64_t ordinal = 0;
            std::wstring sweepId;
            while (next < count)
            {
                const size_t requested = changes == 1 && !next ? 3 : 1024;
                const auto result = KmonImageTestAccess::Scan(trial, largePath.wstring(), Base, identity, {}, requested, &route);
                KernelMonitor::CapturedImageReads item;
                if (!check(trial.CapturedImageReadSets.Pop(&item) && item.Sweep && item.Retention,
                    "one-ticket-per-recorded-slice"))
                {
                    break;
                }
                const auto& current = item.Sweep->Slice;
                if (!ordinal)
                {
                    sweepId = item.Sweep->Sweep.SweepId;
                }
                ++ordinal;
                if (!check(!sweepId.empty() && item.Sweep->Sweep.SweepId == sweepId && current.Ordinal == ordinal &&
                    current.StartRange == next && current.RangeCount > 0 && current.RangeCount <= 32 &&
                    current.RangeCount <= requested && current.RangeCount <= count - next,
                    "recording-resumes-at-the-next-unread-range"))
                {
                    break;
                }
                next += current.RangeCount;
                const bool terminal = next == count;
                const bool difference = next > count - changes;
                check(current.Terminal == terminal && current.TraversalComplete == terminal &&
                    result == (difference ? CodeOwnership::OwnedModified :
                        terminal ? CodeOwnership::OwnedVerified : CodeOwnership::OwnedUnverified) &&
                    item.Retention->Class == (difference ? ImageRetentionClass::FirstDifference : ImageRetentionClass::Routine),
                    "recorded-slice-retains-terminal-and-difference-priority");
                check(!item.Json.empty() && !item.SliceJson.empty() &&
                    mcpjson::WideToUtf8(item.Json).size() <= EvidenceBundleMaxJsonBytes &&
                    mcpjson::WideToUtf8(item.SliceJson).size() <= ImageRecipeMaxBytes,
                    "large-slice-raw-and-recipe-fit-existing-file-limits");
                trial.PersistImageReadSet(item);
            }
            trial.RequestWriterStop();
            trial.CaptureWriterLoop();
            check(next == count && ordinal >= (count + 31) / 32 && !trial.ImageReadDrops.Snapshot().Total() &&
                trial.ImageReadsWritten.load() == ordinal && trial.ImageSlicesWritten.load() == ordinal &&
                trial.ImageJournalReadsCommitted.load() == ordinal && trial.ImageJournalSweepsCommitted.load() == 1 &&
                trial.ImageReferenceBlobsCreated.load() == 1 && trial.ImageReferenceBlobsReused.load() + 1 == ordinal &&
                trial.ImageJournalClosed.load() && !trial.ImageRetention.ReferenceHeld(),
                "all-recorded-ranges-committed-with-one-reference-and-no-held-ticket");
            const auto recordedCalls = largeSource.Calls.size();
            largeSource.Bytes.clear();
            const auto closed = RecoverEvidenceJournal((folder / L"collections" /
                std::to_wstring(trial.EvidenceCollectionEpoch.load())).wstring());
            if (check(closed.Closed && closed.SweepPaths.size() == 1, "bounded-sweep-journal-recovered"))
            {
                const auto report = ReplayImageRecipe((folder / closed.SweepPaths.front()).wstring(), false, nullptr);
                check(report.Status == L"replayed" && report.OriginalClaimStatus == L"reproduced" &&
                    Raw(report.Proof, L"whole_sweep_complete") == L"true" &&
                    Text(report.Proof, L"compared_bytes") == std::to_wstring(count * 4096ull) &&
                    Text(report.Proof, L"changed_bytes") == std::to_wstring(changes) && largeSource.Calls.size() == recordedCalls,
                    "bounded-replay-counts-every-original-byte-without-reacquisition");
            }
        }
        Fixture(&secondary.Bytes);
        secondary.Bytes[0x1050] ^= 1; secondary.Unstable = true; secondary.PageReads = 0;
        const auto unstableOwner = std::make_unique<KernelMonitor>();
        auto& unstable = *unstableOwner;
        unstable.Options.LogDirectory = (root / L"unstable").wstring();
        check(KmonImageTestAccess::Scan(unstable, reference.wstring(), Base, identity, {}, 16, &routing) == CodeOwnership::OwnedUnverified &&
            unstable.ImageReadsQueued.load() == 1, "unstable-page-keeps-inconclusive-originals");
        secondary.Unstable = false; secondary.Fail = true;
        const auto failedOwner = std::make_unique<KernelMonitor>();
        auto& failed = *failedOwner;
        failed.Options.LogDirectory = (root / L"failed").wstring();
        check(KmonImageTestAccess::Scan(failed, reference.wstring(), Base, identity, {}, 16, &routing) == CodeOwnership::OwnedUnverified &&
            failed.ImageReadsQueued.load() == 1, "failed-identity-reads-are-retained");

        // Exercise the same publication queue with a small completed read set.
        secondary.Fail = false;
        auto operation = std::make_shared<ObservationReadOperation>(L"synthetic:store-controls", routing.TargetId, routing.AddressSpaceId);
        ObservationReadRouter router(routing, operation);
        std::vector<uint8_t> bytes;
        check(router.ReadExact(Base, 32, &bytes), "publication-control-original-read");
        const auto set = router.Snapshot();
        {
            const auto incompleteOwner = std::make_unique<KernelMonitor>();
            auto& incomplete = *incompleteOwner;
            incomplete.Options.LogDirectory = (root / L"incomplete-secondary").wstring();
            ExecutableSliceTrace trace;
            trace.Entered = trace.SecondaryNeeded = trace.SecondaryOpened = true;
            trace.SecondaryViewBase = Base;
            trace.SecondaryReads = set;
            trace.SecondaryReads.UnrecordedParserCalls = 1; // Raw evidence remains useful even when replay is denied.
            const auto id = incomplete.QueueImageReadSet(set, identity, L"synthetic", Base, &retained.Reference, L"", &trace);
            incomplete.RequestWriterStop(); incomplete.CaptureWriterLoop();
            std::wstring archive;
            const auto file = root / L"incomplete-secondary" / L"image-reads" /
                (L"reads-" + std::to_wstring(incomplete.EvidenceCollectionEpoch.load()) + L"-" + std::to_wstring(id) + L".knreads");
            check(ReadAnalystSnapshot(file.wstring(), &archive, nullptr) &&
                Raw(Raw(Raw(archive, L"payload"), L"slice_inputs"), L"secondary_reads") == ObservationRoutedReadSetJson(trace.SecondaryReads) &&
                incomplete.ImageSlicesUnavailable.load() == 1 && incomplete.ImageSlicesWritten.load() == 0,
                "ineligible-secondary-inputs-still-survive-in-raw-archive");
        }
        {
            const auto blockedJournalOwner = std::make_unique<KernelMonitor>();
            auto& blockedJournal = *blockedJournalOwner;
            const auto folder = root / L"journal-unavailable";
            blockedJournal.Options.LogDirectory = folder.wstring();
            std::filesystem::create_directories(folder);
            check(Write(folder / L"collections", {0x78}), "owned-journal-directory-blocker");
            blockedJournal.QueueImageReadSet(set, identity, L"synthetic", Base);
            blockedJournal.RequestWriterStop(); blockedJournal.CaptureWriterLoop();
            check(blockedJournal.ImageReadsWritten.load() == 1 && blockedJournal.ImageReadsFailed.load() == 0 &&
                blockedJournal.ImageReadsLedgerFailed.load() == 0 && blockedJournal.ImageJournalReadsCommitted.load() == 0 &&
                blockedJournal.ImageJournalReadsFailed.load() == 1 && !blockedJournal.ImageJournalClosed.load() &&
                blockedJournal.ImageJournalCloseFailed.load() == 1 && blockedJournal.ImageJournal == nullptr,
                "original-file-publication-is-distinct-from-failed-collection-commit-and-closure");
        }
        {
            const auto folder = root / L"store-busy";
            std::wstring issue;
            {
                EvidenceStoreLease audit;
                check(audit.Acquire(folder.wstring(), true, &issue, true), "owned-exclusive-store-barrier");
                const auto blockedOwner = std::make_unique<KernelMonitor>();
                auto& blocked = *blockedOwner;
                blocked.Options.LogDirectory = folder.wstring();
                blocked.QueueImageReadSet(set, identity, L"synthetic", Base);
                blocked.RequestWriterStop(); blocked.CaptureWriterLoop();
                check(blocked.ImageReadsWritten.load() == 0 && blocked.ImageReadsFailed.load() == 1 &&
                    blocked.ImageReadsLedgerFailed.load() == 1 && blocked.ImageStoreAdmissionFailed.load() == 2 &&
                    blocked.ImageStoreLease == nullptr && !std::filesystem::exists(folder / L"image-reads"),
                    "store-barrier-denial-counted-without-original-file-publication");
                blocked.PersistImageSweepManifest(sweepManifest);
                check(blocked.ImageStoreAdmissionFailed.load() == 3 && blocked.ImageSweepManifestsFailed.load() == 1 &&
                    !std::filesystem::exists(folder / L"image-sweeps"), "store-barrier-also-precedes-sweep-publication");
            }
            const auto resumedOwner = std::make_unique<KernelMonitor>();
            auto& resumed = *resumedOwner;
            resumed.Options.LogDirectory = folder.wstring();
            resumed.QueueImageReadSet(set, identity, L"synthetic", Base);
            resumed.RequestWriterStop(); resumed.CaptureWriterLoop();
            const auto inventory = InspectEvidenceStore(folder.wstring());
            check(inventory.Status == L"verified" && inventory.ClosedCollections == 1 && inventory.UnattributedFiles == 0 &&
                resumed.ImageStoreAdmissionFailed.load() == 0 && resumed.ImageStoreLease == nullptr,
                "actual-writer-closes-and-releases-store-for-exact-inventory");
        }
        for (unsigned mode = 0; mode < 3; ++mode)
        {
            const auto blockedOwner = std::make_unique<KernelMonitor>();
            auto& blocked = *blockedOwner;
            const auto directory = root / (L"slice-failure-" + std::to_wstring(mode));
            blocked.Options.LogDirectory = directory.wstring();
            if (mode == 0) { blocked.ImageRetention.Consume(ImageRetentionClass::Routine, ImageRetentionStream::Recipe, 32ull * 1024 * 1024); }
            if (mode == 2) { blocked.ImageRetention.Consume(ImageRetentionClass::Routine, ImageRetentionStream::Reference, 64ull * 1024 * 1024); }
            const auto id = blocked.QueueImageReadSet(slice.TargetReads, identity, L"synthetic", Base,
                &retained.Reference, retained.SliceJson, &slice.Slice);
            const auto blockedSlicePath = directory / L"image-reads" /
                (L"reads-" + std::to_wstring(blocked.EvidenceCollectionEpoch.load()) + L"-" + std::to_wstring(id) + L".knslice");
            if (mode == 1)
            {
                std::filesystem::create_directories(blockedSlicePath.parent_path());
                check(Write(blockedSlicePath, {0x7B, 0x7D}), "create-owned-slice-collision");
            }
            blocked.RequestWriterStop(); blocked.CaptureWriterLoop();
            check(blocked.ImageReadsWritten.load() == 1 && blocked.ImageSlicesQueued.load() == 1 &&
                blocked.ImageSlicesWritten.load() == 0 && blocked.ImageSlicesFailed.load() == 1 &&
                (mode == 1 ? ContentHash::File(blockedSlicePath.wstring()) == ContentHash::Bytes({0x7B, 0x7D}) : !std::filesystem::exists(blockedSlicePath)),
                "slice-publication-failure-does-not-erase-raw-evidence-or-replace-existing-file");
            std::wstring finalLedger;
            check(ReadAnalystSnapshot((directory / L"image-reads" /
                (L"session-" + std::to_wstring(blocked.EvidenceCollectionEpoch.load()) + L".knreadledger")).wstring(), &finalLedger, nullptr) &&
                Raw(finalLedger, L"slice_recipes_failed") == L"1" && Raw(finalLedger, L"reference_reserved_bytes") == L"0",
                "final-ledger-retains-slice-failure-and-releases-reference-reservation");
        }
        const auto pressureOwner = std::make_unique<KernelMonitor>();
        auto& pressure = *pressureOwner;
        pressure.Options.LogDirectory = (root / L"pressure").wstring();
        for (unsigned i = 0; i < 9; ++i) { pressure.QueueImageReadSet(set, identity, L"synthetic", Base, &retained.Reference); }
        check(pressure.ImageReadsQueued.load() == 2 && pressure.ImageReadDrops.Snapshot().Total() == 7 &&
            pressure.CapturedImageReadSets.Size() == 2, "queue-pressure-counts-rejected-original-set");
        check(!pressure.ImageRetention.RoutineSlotAvailable(), "routine-slots-held-before-rejected-scan");
        const auto pressured = KmonImageTestAccess::Scan(pressure, reference.wstring(), Base, identity, {}, 16, &routing);
        check(pressured == CodeOwnership::OwnedVerified && pressure.ImageReadsQueued.load() == 2,
            "verified-comparison-can-lose-recording-under-pressure");
        check(pressure.ImageSweepsStarted.load() == 1 && pressure.ImageSweepTerminalsObserved.load() == 1 &&
            pressure.ImageReadDrops.Snapshot().Total() == 8, "entirely-dropped-sweep-remains-in-session-denominators");
        pressure.RequestWriterStop(); pressure.CaptureWriterLoop();
        check(pressure.ImageRetention.RoutineSlotAvailable(), "routine-capacity-released-by-writer");
        check(pressure.ImageReadsWritten.load() == 2 && pressure.ImageReadsFailed.load() == 0 &&
            pressure.CapturedImageReadSets.Size() == 0, "shutdown-drains-full-image-read-queue");
        check(pressure.ImageReferenceBlobsCreated.load() == 1 && pressure.ImageReferenceBlobsReused.load() == 1 &&
            pressure.ImageReferenceBytes.load() == disk.size() && pressure.ImageRetention.ReferenceHeld() == 0,
            "slice-archives-share-one-content-addressed-reference-and-release-reservations");
        std::wstring pressureLedger;
        check(ReadAnalystSnapshot((root / L"pressure" / L"image-reads" /
            (L"session-" + std::to_wstring(pressure.EvidenceCollectionEpoch.load()) + L".knreadledger")).wstring(), &pressureLedger, nullptr) &&
            Raw(pressureLedger, L"sweeps_started") == L"1" && Raw(pressureLedger, L"sweep_terminals_observed") == L"1" &&
            Raw(pressureLedger, L"sweep_manifests_written") == L"0" && Raw(pressureLedger, L"dropped") == L"8",
            "final-ledger-exposes-sweep-with-no-retained-slices");
        const auto pressureDrops = Raw(pressureLedger, L"drop_stages");
        check(Text(pressureDrops, L"retention_denied") == L"8" &&
            pressureDrops == Raw(Raw(pressure.HuntCasesJson({}), L"image_read_store"), L"drop_stages"),
            "ticket-denials-agree-across-final-ledger-and-hunt");
        pressure.DrainPipelineEvents(true);
        bool matchingDrops = false;
        for (const auto& row : pressure.Ring)
        {
            if (row->Kind == L"coverage.pipeline")
            {
                matchingDrops = row->Evidence.at(L"image_read_drop_stages_json") == pressureDrops &&
                    row->Evidence.at(L"image_read_sets_dropped") == L"8";
            }
        }
        check(matchingDrops, "ticket-denials-agree-with-final-pipeline");
        {
            const auto priorityOwner = std::make_unique<KernelMonitor>();
            auto& priority = *priorityOwner;
            const auto folder = root / L"priority";
            priority.Options.LogDirectory = folder.wstring();
            priority.QueueImageReadSet(set, identity, L"synthetic", Base, &retained.Reference);
            priority.QueueImageReadSet(set, identity, L"synthetic", Base, &retained.Reference);
            auto gap = set;
            gap.UnrecordedParserCalls = 1;
            priority.QueueImageReadSet(gap, identity, L"synthetic", Base, &retained.Reference);
            priority.QueueImageReadSet(gap, identity, L"synthetic", Base, &retained.Reference);
            for (const auto stream : {ImageRetentionStream::Reads, ImageRetentionStream::Reference, ImageRetentionStream::Recipe})
            {
                check(priority.ImageRetention.Consume(ImageRetentionClass::Routine, stream,
                    priority.ImageRetention.Remaining(ImageRetentionClass::Routine, stream)), "exhaust-only-routine-file-budget");
            }
            secondary.Bytes[0x1050] ^= 1;
            check(KmonImageTestAccess::Scan(priority, reference.wstring(), Base, identity, {}, 16, &routing) == CodeOwnership::OwnedModified &&
                priority.ImageReadsQueued.load() == 5 && priority.ImageReadDrops.Snapshot().Total() == 0,
                "routine-and-gap-queue-pressure-cannot-consume-first-difference-reserve");
            priority.RequestWriterStop(); priority.CaptureWriterLoop();
            std::wstring finalLedger;
            check(ReadAnalystSnapshot((folder / L"image-reads" / (L"session-" + std::to_wstring(priority.EvidenceCollectionEpoch.load()) +
                L".knreadledger")).wstring(), &finalLedger, nullptr), "priority-final-ledger-persisted-outside-data-budgets");
            const auto classes = Array(Raw(finalLedger, L"retention"), L"classes");
            check(classes.size() == 3 && Text(classes[0], L"complete") == L"1" && Text(classes[0], L"in_flight") == L"0" &&
                Text(classes[1], L"finished") == L"2" && Text(classes[2], L"finished") == L"2" &&
                Text(classes[2], L"complete") == L"0" && Raw(finalLedger, L"failed") == L"2" &&
                priority.ImageRetention.ReferenceHeld() == 0, "partition-outcomes-and-failure-denominators-survive-shutdown");
            bool replayedPriority = false;
            for (const auto& entry : std::filesystem::directory_iterator(folder / L"image-reads"))
            {
                if (entry.path().extension() == L".knslice")
                {
                    const auto replay = ReplayImageRecipe(entry.path().wstring(), false, nullptr);
                    replayedPriority |= replay.Status == L"replayed" && Text(replay.Proof, L"changed_bytes") == L"1";
                }
            }
            check(replayedPriority && InspectEvidenceStore(folder.wstring()).Status == L"verified",
                "protected-first-difference-is-journaled-and-replays-despite-routine-budget-exhaustion");
            secondary.Bytes[0x1050] ^= 1;
        }
        {
            const auto repeatedOwner = std::make_unique<KernelMonitor>();
            auto& repeated = *repeatedOwner;
            repeated.Options.LogDirectory = (root / L"priority-retry").wstring();
            secondary.Bytes[0x1050] ^= 1;
            auto target = identity;
            for (unsigned attempt = 0; attempt < 6; ++attempt)
            {
                if (attempt == 3) { secondary.Bytes[0x1051] ^= 1; }
                if (attempt == 4) { ++target.CreateTime; }
                if (attempt == 5) { repeated.ImageWork.clear(); }
                for (auto& work : repeated.ImageWork) { work.second.NextSweepDueMs = 0; }
                KmonImageTestAccess::Scan(repeated, reference.wstring(), Base, target, {}, 16, &routing);
                KernelMonitor::CapturedImageReads item;
                check(repeated.CapturedImageReadSets.Pop(&item) && item.Retention &&
                    item.Retention->Class == (attempt == 2 ? ImageRetentionClass::Routine : ImageRetentionClass::FirstDifference),
                    "failed-first-retries-repeat-demotes-new-bytes-lifetime-or-work-episode-remain-first");
                if (attempt == 0)
                {
                    const auto collision = std::filesystem::path(repeated.Options.LogDirectory) / L"image-reads" /
                        (L"reads-" + item.CollectionId + L"-" + std::to_wstring(item.Id) + L".knreads");
                    std::filesystem::create_directories(collision.parent_path());
                    check(Write(collision, {0x51}), "owned-first-publication-failure");
                }
                repeated.PersistImageReadSet(item);
            }
            repeated.RequestWriterStop(); repeated.CaptureWriterLoop();
            check(repeated.ImageReadsWritten.load() == 5 && repeated.ImageReadsFailed.load() == 1 &&
                repeated.ImageJournalReadsCommitted.load() == 6 && repeated.ImageRetention.ReferenceHeld() == 0,
                "partial-journal-batch-does-not-spend-first-difference-priority");
            secondary.Bytes[0x1050] ^= 1; secondary.Bytes[0x1051] ^= 1;
        }
        {
            const auto busyOwner = std::make_unique<KernelMonitor>();
            auto& busy = *busyOwner;
            const auto occupied = busy.ImageRetention.Acquire({}, 64ull * 1024 * 1024);
            check(busy.QueueImageReadSet(set, identity, L"synthetic", Base, &retained.Reference) == 0 &&
                busy.ImageReadDrops.Snapshot().Total() == 1 && busy.CapturedImageReadSets.Size() == 0 &&
                busy.ImageRetention.ReferenceHeld() == 64ull * 1024 * 1024, "reference-memory-pressure-is-counted-in-its-own-class");
        }
        for (unsigned mode = 0; mode < 4; ++mode)
        {
            const auto missingOwner = std::make_unique<KernelMonitor>();
            auto& missing = *missingOwner;
            const auto folder = root / (L"reference-failure-" + std::to_wstring(mode));
            missing.Options.LogDirectory = folder.wstring();
            auto capture = retained.Reference;
            if (mode == 0) { missing.ImageRetention.Consume(ImageRetentionClass::Routine, ImageRetentionStream::Reference, 64ull * 1024 * 1024); }
            if (mode == 1)
            {
                std::filesystem::create_directories(folder / L"image-references");
                check(Write(folder / L"image-references" / (capture.Artifact->Sha256 + L".knblob"), {0x51}), "create-owned-corrupt-blob-control");
            }
            if (mode == 2)
            {
                capture = {};
                capture.CaptureStatus = L"retention_unavailable";
            }
            if (mode == 3)
            {
                const auto emptyPath = root / L"empty-reference.bin";
                std::ofstream emptyFile(emptyPath, std::ios::binary);
                emptyFile.close();
                ExecutableReferenceLease sourceLease;
                const std::atomic<bool> stopRequested{false};
                if (!check(!emptyFile.fail() && sourceLease.Open(emptyPath.wstring(), stopRequested), "open-owned-empty-reference"))
                {
                    throw std::runtime_error("empty file fixture");
                }
                capture = {};
                sourceLease.Capture(&capture);
            }
            const auto id = missing.QueueImageReadSet(set, identity, L"synthetic", Base, &capture);
            missing.RequestWriterStop(); missing.CaptureWriterLoop();
            std::wstring archive;
            const auto file = folder / L"image-reads" / (L"reads-" + std::to_wstring(missing.EvidenceCollectionEpoch.load()) +
                L"-" + std::to_wstring(id) + L".knreads");
            const bool saved = ReadAnalystSnapshot(file.wstring(), &archive, nullptr);
            const auto recorded = Raw(Raw(archive, L"payload"), L"reference");
            check(saved && missing.ImageReadsWritten.load() == 1 &&
                Text(recorded, L"persistence") == (mode >= 2 ? L"not_captured" : L"failed") &&
                missing.ImageReferenceBlobsFailed.load() == (mode >= 2 ? 0u : 1u) &&
                missing.ImageReferencesMissing.load() == (mode >= 2 ? 1u : 0u), "reference-gaps-preserve-raw-archive-without-replay-claim");
            if (mode >= 2)
            {
                const auto expected = mode == 2 ? L"" : L"stage=read status=empty_file file_bytes=0 limit_bytes=67108864 read_bytes=0";
                check(Text(recorded, L"capture") == L"retention_unavailable" &&
                    Raw(recorded, L"capture_failure") == mcpjson::Quote(expected) &&
                    Raw(recorded, L"original_path") == L"\"\"" && Raw(recorded, L"original_file_identity") == L"\"\"" &&
                    Raw(recorded, L"bytes") == L"0" && Raw(recorded, L"sha256") == L"\"\"" &&
                    Raw(recorded, L"content_rechecked") == L"false" && Raw(recorded, L"content_stable") == L"false",
                    "archive-separates-unexplained-and-measured-retention-failures");
            }
            if (mode == 1)
            {
                check(ContentHash::File((folder / L"image-references" / (capture.Artifact->Sha256 + L".knblob")).wstring()) ==
                    ContentHash::Bytes({0x51}), "corrupt-existing-blob-is-never-replaced");
            }
        }
        for (unsigned mode = 0; mode < 3; ++mode)
        {
            const auto rejectedOwner = std::make_unique<KernelMonitor>();
            auto& rejected = *rejectedOwner;
            rejected.Options.LogDirectory = mode == 1 ? reference.wstring() : (root / (L"rejected-" + std::to_wstring(mode))).wstring();
            if (mode == 0) { rejected.ImageRetention.Consume(ImageRetentionClass::Routine, ImageRetentionStream::Reads, 32ull * 1024 * 1024); }
            rejected.QueueImageReadSet(set, identity, L"synthetic", Base);
            std::filesystem::path collision;
            if (mode == 2)
            {
                KernelMonitor::CapturedImageReads item;
                if (!rejected.CapturedImageReadSets.Pop(&item)) { throw std::runtime_error("missing collision control"); }
                collision = std::filesystem::path(rejected.Options.LogDirectory) / L"image-reads" /
                    (L"reads-" + item.CollectionId + L"-" + std::to_wstring(item.Id) + L".knreads");
                std::filesystem::create_directories(collision.parent_path());
                check(Write(collision, {0x51}), "create-owned-output-collision");
                rejected.CapturedImageReadSets.Push(std::move(item));
            }
            rejected.RequestWriterStop(); rejected.CaptureWriterLoop();
            check(rejected.ImageReadsWritten.load() == 0 && rejected.ImageReadsFailed.load() == 1 &&
                rejected.CapturedImageReadSets.Size() == 0 && rejected.ImageReadsLedgerFailed.load() == (mode == 1 ? 1u : 0u),
                "byte-budget-filesystem-and-collision-failures-are-counted");
            if (mode == 1)
            {
                bool reported = false;
                for (const auto& queued : rejected.PipelineEvents.Drain(8))
                {
                    const auto& event = *queued;
                    const auto reason = event.Evidence.find(L"failure");
                    const auto admission = event.Evidence.find(L"store_admission_failure");
                    reported |= event.Kind == L"coverage.image_reads" && reason != event.Evidence.end() &&
                        reason->second == L"read_set_directory_unavailable" && admission != event.Evidence.end() &&
                        (admission->second == L"store_directory_creation_failed" || admission->second == L"store_directory_missing_or_reparse");
                }
                check(reported, "directory-failure-is-not-reported-as-byte-budget");
            }
            if (mode == 2) { check(ContentHash::File(collision.wstring()) == ContentHash::Bytes({0x51}), "existing-output-preserved"); }
        }
        {
            const auto owner = std::make_unique<KernelMonitor>();
            auto& blocked = *owner;
            check(blocked.QueueImageReadSet(set, identity, std::wstring(EvidenceBundleMaxJsonBytes, L'x'), Base) == 0 &&
                blocked.ImageReadDrops.Snapshot().Total() == 1 && blocked.CapturedImageReadSets.Size() == 0,
                "oversize-archive-rejected-before-queue");
            ExecutableSliceTrace trace;
            trace.RejectionReason.assign(EvidenceBundleMaxJsonBytes, L'x');
            check(!blocked.QueueImageReadSet(set, identity, L"synthetic", Base, &retained.Reference, L"", &trace),
                "oversize-slice-inputs-rejected-before-archive");
            auto large = set;
            large.Attempts.Reads.resize(1);
            auto& spans = large.Attempts.Reads.front().Result.Spans;
            spans.resize(1);
            spans.front().Bytes.resize((EvidenceBundleMaxJsonBytes - 1400) / 2 + 1);
            check(!blocked.QueueImageReadSet(large, identity, L"synthetic", Base, &retained.Reference),
                "estimate-above-limit-releases-ticket");
            spans.front().Bytes.resize(EvidenceBundleMaxJsonBytes / 2);
            check(!blocked.QueueImageReadSet(large, identity, L"synthetic", Base, &retained.Reference),
                "estimate-maximum-tracks-largest-drop");

            // Force a full queue independently of this monitor's ticket pool.
            ImageRetentionPolicy other;
            for (unsigned i = 0; i < 2; ++i)
            {
                KernelMonitor::CapturedImageReads item;
                item.Retention = other.Acquire({}, 0);
                check(blocked.CapturedImageReadSets.Push(std::move(item)), "independent-queue-control");
            }
            check(!blocked.QueueImageReadSet(set, identity, L"synthetic", Base, &retained.Reference),
                "queue-rejection-after-ticket");
            blocked.CapturedImageReadSets.Reset();
            const auto drops = blocked.ImageReadDrops.Snapshot();
            const auto stages = drops.Json();
            check(drops.Total() == 5 && Text(stages, L"payload_limit") == L"1" &&
                Text(stages, L"slice_inputs_unavailable") == L"1" && Text(stages, L"queue_rejected") == L"1" &&
                Text(stages, L"estimate_limit") == L"2" && Text(stages, L"retention_denied") == L"0" &&
                drops.MaxRejectedEstimate == EvidenceBundleMaxJsonBytes + 1400 && drops.MaxRejectedPayload > EvidenceBundleMaxJsonBytes &&
                !blocked.ImageRetention.ReferenceHeld() && !blocked.ImageReadsQueued.load(),
                "one-reason-per-drop-and-no-leaked-ticket-or-queued-read");
            blocked.ResetPipeline();
            check(blocked.ImageReadDrops.Snapshot().Json() == ImageReadDropReport{}.Json(),
                "session-reset-clears-drop-stages-and-maxima");
        }
        {
            const auto restartingOwner = std::make_unique<KernelMonitor>();
            auto& restarting = *restartingOwner;
            std::atomic<bool> observed{false}, stopping{false}, valid{true};
            std::atomic<uint64_t> queries{0};
            std::thread reader([&]
            {
                while (!stopping.load())
                {
                    const auto json = restarting.HuntCasesJson({});
                    const auto retention = Raw(Raw(json, L"image_read_store"), L"retention");
                    if (!mcpjson::ValidateDocument(json) || Text(retention, L"schema") != L"kn.image_retention.v1" ||
                        Array(retention, L"classes").size() != 3) { valid.store(false); }
                    queries.fetch_add(1); observed.store(true);
                }
            });
            while (!observed.load()) { std::this_thread::yield(); }
            for (unsigned i = 0; i < 100; ++i) { restarting.ResetPipeline(); }
            stopping.store(true); reader.join();
            check(valid.load() && queries.load() != 0 && restarting.ImageRetention.ReferenceHeld() == 0,
                "live-hunt-reader-overlaps-session-policy-reset-without-stale-state-access");
        }
    }
    catch (const std::exception&)
    {
        check(false, "integration-fixture-exception");
    }
    std::error_code ec;
    // This absolute directory was exclusively created by this invocation.
    std::filesystem::remove_all(root, ec);
    check(!ec && !std::filesystem::exists(root), "owned-fixture-and-pending-files-cleaned");
    std::fprintf(stderr, "[kmon.image_reads] checks=%u failed=%u\n", checks, failures);
    return failures == 0;
}

bool KmonImagePreparationIntegrationSelfTest(std::wstring* diagnostics)
{
    unsigned checks = 0, failures = 0;
    const auto check = [&](bool ok, const char* name)
    { ++checks; if (!ok) { ++failures; std::fprintf(stderr, "[image.preparation] FAIL %s\n", name); } return ok; };
    const auto wait = [](const auto& ready)
    {
        const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (!ready() && std::chrono::steady_clock::now() < end) { std::this_thread::sleep_for(std::chrono::milliseconds(1)); }
        return ready();
    };
    wchar_t temporary[MAX_PATH]{}, unique[MAX_PATH]{};
    if (!GetTempPathW(MAX_PATH, temporary) || !GetTempFileNameW(temporary, L"knp", 0, unique)) { return false; }
    if (!DeleteFileW(unique) || !CreateDirectoryW(unique, nullptr)) { return false; }
    const std::filesystem::path root = std::filesystem::absolute(unique);
    std::wstring pending, beforeStop, stopped, completed;
    std::wstring contentPending, contentCompleted, contentBeforeStop, contentStopped, handoff, workerHandoff;
    std::wstring routedRecheck;
    try
    {
        Source source(L"synthetic:reference-preparation");
        auto disk = Fixture(&source.Bytes);
        const auto slowPath = (root / L"held.exe").wstring(), fastPath = (root / L"fast.exe").wstring();
        if (!check(Write(slowPath, disk) && Write(fastPath, disk), "owned-reference-files")) { throw std::runtime_error("fixture"); }
        // Declare gates before owners: every exceptional exit joins the workers
        // while their captures are still alive. Cancellation releases the gate.
        std::atomic<bool> entered{false}, release{false};
        const auto owner = std::make_unique<KernelMonitor>();
        auto& monitor = *owner;
        monitor.ImageReferences = std::make_unique<ImageReferencePreparation>([&](const auto& request, const auto& cancel, auto& value, auto& error)
        {
            if (request.Path == slowPath)
            {
                entered.store(true);
                while (!release.load() && !cancel.load()) { std::this_thread::yield(); }
            }
            return ImageReferencePreparation::LoadNative(request, cancel, value, error);
        });
        ObservationIdentity identity; identity.BootId = L"synthetic:preparation"; identity.ProcessId = 42; identity.CreateTime = 1;
        auto fastIdentity = identity; fastIdentity.ProcessId = 43;
        ObservationReadRouting routing;
        routing.Primary = &source; routing.TargetId = L"synthetic:preparation:43"; routing.AddressSpaceId = L"synthetic:preparation:user";
        check(monitor.ScanExecutableImage(slowPath, Base, identity, {}, 1, &routing) == CodeOwnership::OwnedUnverified &&
            wait([&] { return entered.load(); }), "actual-preparation-returned-while-worker-held");
        auto& held = monitor.ImageWork.begin()->second;
        const auto originalId = held.PreparationId, queued = held.PreparationQueuedMs, seen = held.Scheduling.FirstSeen;
        check(originalId != 0 && !held.Loaded && !held.PreparationFailed && source.Calls.empty() &&
            !held.Scheduling.Attempted && !held.Scheduling.Successful, "pending-is-neither-file-failure-nor-target-read");
        monitor.ScanExecutableImage(slowPath, Base, identity, {}, 1, &routing);
        check(held.PreparationId == originalId && held.PreparationQueuedMs == queued && held.Scheduling.FirstSeen == seen,
            "rediscovery-keeps-original-admission-and-no-duplicate-job");
        const auto aliasPath = (root / L".\\held.exe").wstring();
        monitor.ScanExecutableImage(aliasPath, Base, identity, {}, 1, &routing);
        check(monitor.ImageWork.size() == 1 && held.PreparationId == originalId && held.PreparationQueuedMs == queued &&
            Text(monitor.ImageReferences->Json(), L"admitted") == L"1" && source.Calls.empty(),
            "full-file-identity-alias-shares-pending-job-without-qualifying-target");
        monitor.ScanExecutableImage(fastPath, Base, fastIdentity, {}, 1, &routing);
        check(wait([&] { return Text(monitor.ImageReferences->Json(), L"ready") == L"1"; }), "second-worker-prepares-other-subject");
        pending = monitor.ImageReferences->Json();
        // A ready result can become stale before the consumer reaches it.
        // Change the actual file and synthetic target together, then require a
        // new preparation episode before any target observation is admitted.
        ++disk[0x80 + offsetof(IMAGE_NT_HEADERS64, FileHeader.TimeDateStamp)];
        ++source.Bytes[0x80 + offsetof(IMAGE_NT_HEADERS64, FileHeader.TimeDateStamp)];
        check(Write(fastPath, disk), "replace-reference-after-worker-ready");
        check(monitor.ScanExecutableImage(fastPath, Base, fastIdentity, {}, 1, &routing) == CodeOwnership::OwnedUnverified &&
            source.Calls.empty(), "changed-file-rejects-prepared-metadata-before-target-read");
        auto fast = KmonImageTestAccess::Find(monitor, fastPath, Base, fastIdentity);
        if (fast != nullptr) { KmonImageTestAccess::PrepareContent(monitor, *fast); }
        check(fast != nullptr && monitor.ScanExecutableImage(fastPath, Base, fastIdentity, {}, 1, &routing) == CodeOwnership::OwnedVerified &&
            !source.Calls.empty() && !release.load() && !held.Loaded, "unrelated-observation-completes-while-first-preparation-held");
        if (fast == nullptr) { throw std::runtime_error("fast reference"); }
        const auto priorPreparation = fast->PreparationSuccessMs, priorEpisode = fast->PreparationSuccessEpisode;
        const auto priorRead = fast->Scheduling.LastSuccess;
        check(DeleteFileW(fastPath.c_str()) != FALSE, "remove-prior-successful-reference");
        fast->LastReferenceCheckMs = 0;
        bool failedAgain = false;
        check(KmonImageTestAccess::Find(monitor, fastPath, Base, fastIdentity, &failedAgain) == nullptr && failedAgain &&
            fast->PreparationSuccessMs == priorPreparation && fast->PreparationSuccessEpisode == priorEpisode &&
            fast->RetentionEpisode != priorEpisode && fast->Scheduling.LastSuccess == priorRead,
            "later-preparation-failure-preserves-original-success-and-episode");
        // Force the exact stale-completion race without cancelling it early.
        ++held.RetentionEpisode; held.PreparationId = 0;
        release.store(true);
        check(wait([&] { return Text(monitor.ImageReferences->Json(), L"ready") == L"1"; }), "old-episode-completion-observed");
        monitor.ApplyImageReferenceResults();
        check(!held.Loaded && Text(monitor.ImageReferences->Json(), L"stale_completions") == L"1" && held.Scheduling.FirstSeen == seen,
            "old-episode-result-cannot-overwrite-current-work");
        const auto missing = (root / L"absent.exe").wstring();
        bool unavailable = false;
        check(KmonImageTestAccess::Find(monitor, missing, Base + 0x10000, identity, &unavailable) == nullptr && unavailable,
            "actual-open-failure-remains-unavailable");
        completed = monitor.ImageReferences->Json();
        check(Text(Raw(completed, L"normal"), L"failed") == L"2" && Text(Raw(completed, L"normal"), L"prepared") == L"3",
            "preparation-success-and-failure-counted-separately-from-application");

        std::atomic<unsigned> active{0};
        const auto stoppingOwner = std::make_unique<KernelMonitor>();
        auto& stopping = *stoppingOwner;
        stopping.ImageReferences = std::make_unique<ImageReferencePreparation>([&](const auto&, const auto& cancel, auto&, auto&)
        {
            active.fetch_add(1);
            while (!cancel.load()) { std::this_thread::yield(); }
            return ImageReferencePreparation::Outcome::Cancelled;
        });
        for (unsigned i = 0; i < 8; ++i)
        { auto subject = identity; subject.ProcessId += i; stopping.FindImageWork(fastPath, Base + i * 4096, subject); }
        check(wait([&] { return active.load() == 2; }), "two-inflight-workers-observed-before-stop");
        beforeStop = stopping.ImageReferences->Json();
        check(Text(beforeStop, L"queued") == L"6" && Text(beforeStop, L"running") == L"2", "owned-queued-and-inflight-overlap");
        check(stopping.Stop(nullptr), "actual-monitor-stop-joins-preparation-workers");
        stopped = stopping.ImageReferences->Json();
        check(Text(stopped, L"resident") == L"0" && Text(stopped, L"running") == L"0" && Text(stopped, L"ready") == L"0" &&
            Text(stopped, L"cancelled_queued") == L"6" && Text(Raw(stopped, L"shutdown"), L"cancelled") == L"2",
            "queued-cancellation-and-inflight-shutdown-populations-close");
        bool tokensCleared = true;
        for (const auto& work : stopping.ImageWork)
        { tokensCleared &= work.second.PreparationId == 0 && work.second.LastPreparationId != 0 &&
            work.second.PreparationCancelled && !work.second.Scheduling.Successful; }
        stopping.FindImageWork(slowPath, Base, identity);
        check(tokensCleared && active.load() == 2, "stop-clears-owned-tokens-and-never-starts-new-preparation");

        // Content has its own observed admission and source-handle lifetime.
        auto contentDisk = Fixture(&source.Bytes);
        source.Calls.clear();
        check(Write(slowPath, contentDisk) && Write(fastPath, contentDisk), "owned-content-reference-files");
        std::atomic<bool> contentEntered{false}, contentRelease{false};
        std::atomic<unsigned> fastContentEntered{0}, fastContentReleased{0};
        const auto contentOwner = std::make_unique<KernelMonitor>();
        auto& content = *contentOwner;
        content.Options.LogDirectory = (root / L"content-output").wstring();
        content.ImageContents = std::make_unique<ImageReferencePreparation>(ImageReferencePreparation::Kind::Content,
            [&](const auto& request, const auto& cancel, auto& value, auto& error)
        {
            if (request.Path == slowPath)
            { contentEntered.store(true); while (!contentRelease.load() && !cancel.load()) { std::this_thread::yield(); } }
            if (request.Path == fastPath)
            {
                const auto generation = fastContentEntered.fetch_add(1) + 1;
                while (fastContentReleased.load() < generation && !cancel.load()) { std::this_thread::yield(); }
            }
            return ImageReferencePreparation::LoadContent(request, cancel, value, error);
        });
        auto contentSlow = KmonImageTestAccess::Find(content, slowPath, Base, identity);
        auto contentFast = KmonImageTestAccess::Find(content, fastPath, Base, fastIdentity);
        if (!contentSlow || !contentFast) { throw std::runtime_error("content metadata"); }
        check(content.ScanExecutableImage(slowPath, Base, identity, {}, 1, &routing) == CodeOwnership::OwnedUnverified &&
            wait([&] { return contentEntered.load(); }) && source.Calls.empty() && !contentSlow->Scheduling.Attempted,
            "content-worker-held-without-blocking-analysis-or-starting-target-read");
        const auto contentTicket = contentSlow->ContentPreparationId, contentQueued = contentSlow->ContentQueuedMs;
        content.ScanExecutableImage(slowPath, Base, identity, {}, 1, &routing);
        check(contentSlow->ContentPreparationId == contentTicket && contentSlow->ContentQueuedMs == contentQueued &&
            Text(content.ImageContents->Json(), L"admitted") == L"1", "pending-content-keeps-original-ticket-and-clock");
        // A fast worker may otherwise complete and be consumed by this very
        // Scan call, clearing the ticket before IsReady can observe it. Hold
        // each native load until admission and the pending return are observed.
        check(content.ScanExecutableImage(fastPath, Base, fastIdentity, {}, 1, &routing) == CodeOwnership::OwnedUnverified &&
            wait([&] { return fastContentEntered.load() == 1; }) && contentFast->ContentPreparationId != 0 &&
            !contentFast->LastReferenceCheckMs,
            "fast-content-admission-observed-before-native-load-release");
        fastContentReleased.store(1);
        check(wait([&] { return content.ImageContents->IsReady(contentFast->ContentPreparationId); }), "other-content-subject-prepares-beside-held-worker");
        contentPending = content.ImageContents->Json();
        HANDLE deniedWriter = CreateFileW(fastPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, 0, nullptr);
        const auto deniedError = GetLastError();
        if (deniedWriter != INVALID_HANDLE_VALUE) { CloseHandle(deniedWriter); }
        check(deniedWriter == INVALID_HANDLE_VALUE && deniedError == ERROR_SHARING_VIOLATION,
            "ready-content-lease-denies-source-mutation-until-consumed");
        const auto borrowedBefore = content.ImageTimings.Snapshot().BorrowedFirstPage;
        const auto overrunBefore = content.ImageTimings.Snapshot().OverBudget;
        // Model native setup already consuming the caller's allowance. The
        // actual prepared comparison must still make its minimum page progress.
        const auto expiredOrigin = GetTickCount64() - KmonImageTurnBudgetMs - 1;
        check(content.ScanExecutableImage(fastPath, Base, fastIdentity, {}, 1, &routing, false, 1, expiredOrigin) == CodeOwnership::OwnedVerified &&
            contentFast->LastReferenceCheckMs && !contentRelease.load() && !source.Calls.empty(),
            "ready-content-rechecked-before-actual-observation-beside-held-worker");
        check(content.ImageTimings.Snapshot().BorrowedFirstPage == borrowedBefore + 1 &&
            content.ImageTimings.Snapshot().OverBudget == overrunBefore + 1,
            "expired-caller-allowance-preserves-minimum-progress-and-original-turn-clock");
        KernelMonitor::CapturedImageReads retained;
        check(content.CapturedImageReadSets.Pop(&retained) && retained.Reference.Artifact &&
            retained.Reference.Artifact->Bytes == contentDisk && retained.Reference.Artifact->Sha256 == ContentHash::Bytes(contentDisk) &&
            retained.Reference.ContentRechecked && retained.Reference.ContentStable,
            "worker-prepared-original-bytes-and-final-content-fence-reach-publication-queue");
        const auto contentSuccess = contentFast->ContentSuccessMs, targetSuccess = contentFast->Scheduling.LastSuccess;
        check(DeleteFileW(fastPath.c_str()) != FALSE && retained.Reference.Artifact && retained.Reference.Artifact->Bytes == contentDisk,
            "source-lease-released-before-publication-while-original-bytes-remain");
        contentFast->NextSweepDueMs = 0; contentFast->LastReferenceCheckMs = GetTickCount64();
        const auto callsBeforeContentFailure = source.Calls.size();
        check(content.ScanExecutableImage(fastPath, Base, fastIdentity, {}, 1, &routing) == CodeOwnership::OwnedUnverified &&
            wait([&] { return fastContentEntered.load() == 2; }) && contentFast->ContentPreparationId != 0,
            "fast-content-failure-admission-observed-before-native-load-release");
        fastContentReleased.store(2);
        check(wait([&] { return content.ImageContents->IsReady(contentFast->ContentPreparationId); }), "actual-content-open-failure-completes");
        contentFast->LastReferenceCheckMs = GetTickCount64(); // Exercise content failure without the independent cache refresh.
        content.ScanExecutableImage(fastPath, Base, fastIdentity, {}, 1, &routing);
        check(contentFast->ContentOutcome == ImageReferencePreparation::Outcome::Unavailable &&
            contentFast->ContentSuccessMs == contentSuccess && contentFast->Scheduling.LastSuccess == targetSuccess &&
            source.Calls.size() == callsBeforeContentFailure, "content-failure-cannot-renew-success-or-read-target");
        ++contentSlow->RetentionEpisode;
        contentRelease.store(true);
        check(wait([&] { return content.ImageContents->IsReady(contentSlow->ContentPreparationId); }), "old-content-episode-ready");
        content.ScanExecutableImage(slowPath, Base, identity, {}, 1, &routing);
        check(Text(content.ImageContents->Json(), L"stale_completions") == L"1" && contentSlow->ContentSuccessMs == 0 &&
            source.Calls.size() == callsBeforeContentFailure, "stale-content-lease-never-qualifies-new-episode");
        contentCompleted = content.ImageContents->Json();

        std::atomic<unsigned> contentActive{0};
        const auto contentStopOwner = std::make_unique<KernelMonitor>();
        auto& contentStop = *contentStopOwner;
        contentStop.ImageContents = std::make_unique<ImageReferencePreparation>(ImageReferencePreparation::Kind::Content,
            [&](const auto&, const auto& cancel, auto&, auto&)
        { ++contentActive; while (!cancel.load()) { std::this_thread::yield(); } return ImageReferencePreparation::Outcome::Cancelled; });
        for (unsigned i = 0; i < 8; ++i)
        {
            auto subject = identity; subject.ProcessId += i;
            auto work = KmonImageTestAccess::Find(contentStop, slowPath, Base + i * 4096, subject);
            if (!work) { throw std::runtime_error("stop metadata"); }
            contentStop.QueueImageReferenceContent(*work);
        }
        check(wait([&] { return contentActive.load() == 2; }), "observed-content-workers-before-stop");
        contentBeforeStop = contentStop.ImageContents->Json();
        contentStop.StopRequested.store(true);
        contentStop.ImageContents->RequestStop();
        bool pendingCancellationPreserved = true;
        for (auto& work : contentStop.ImageWork)
        {
            const auto ticket = work.second.ContentPreparationId;
            contentStop.QueueImageReferenceContent(work.second);
            pendingCancellationPreserved &= ticket != 0 && work.second.ContentPreparationId == ticket && work.second.ContentExpired == 0;
        }
        check(pendingCancellationPreserved && Text(contentBeforeStop, L"running") == L"2" &&
            Text(contentBeforeStop, L"queued") == L"6" && contentStop.Stop(nullptr),
            "actual-stop-closes-content-admission-and-joins-two-running-six-queued");
        contentStopped = contentStop.ImageContents->Json();
        bool contentTokensCleared = true;
        for (auto& work : contentStop.ImageWork)
        {
            contentTokensCleared &= work.second.ContentPreparationId == 0 && work.second.ContentCancelled && work.second.ContentSuccessMs == 0;
            contentStop.QueueImageReferenceContent(work.second);
        }
        check(contentTokensCleared && contentActive.load() == 2 && Text(contentStopped, L"resident") == L"0" &&
            Text(contentStopped, L"cancelled_queued") == L"6" && Text(Raw(contentStopped, L"shutdown"), L"cancelled") == L"2",
            "content-stop-leaves-no-owners-tickets-or-late-restart");

        using Prep = ImageReferencePreparation;
        {
            // Deny a synchronous open while the content worker is parked.
            // Replace the file before allowing the worker to read it. The
            // ready lease must not qualify the previous metadata episode.
            Source target(L"synthetic:routed-recheck");
            auto bytes = Fixture(&target.Bytes);
            const auto copy = (root / L"recheck.exe").wstring();
            if (!Write(copy, bytes)) { throw std::runtime_error("recheck file"); }
            ObservationReadRouting route;
            route.Primary = &target; route.TargetId = L"synthetic:routed-recheck";
            route.AddressSpaceId = L"synthetic:routed-recheck:user";
            std::atomic<bool> parked{false}, resume{false};
            const auto run = std::make_unique<KernelMonitor>();
            run->ImageContents = std::make_unique<Prep>(Prep::Kind::Content,
                [&](const auto& request, const auto& cancel, auto& value, auto& error)
                {
                    parked.store(true);
                    while (!resume.load() && !cancel.load()) { std::this_thread::sleep_for(std::chrono::milliseconds(1)); }
                    return Prep::LoadContent(request, cancel, value, error);
                });
            auto* cached = KmonImageTestAccess::Find(*run, copy, Base, identity);
            if (!cached) { throw std::runtime_error("initial recheck metadata"); }
            const auto episode = cached->RetentionEpisode;
            const auto first = cached->Scheduling.FirstSeen;
            const auto scan = [&] { return run->ScanExecutableImage(copy, Base, identity, {}, 1, &route); };
            const auto handle = CreateFileW(copy.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
            if (handle == INVALID_HANDLE_VALUE) { throw std::runtime_error("exclusive copy"); }
            std::unique_ptr<void, decltype(&CloseHandle)> exclusive(handle, &CloseHandle);
            if (!check(scan() == CodeOwnership::OwnedUnverified && cached->ContentPreparationId &&
                wait([&] { return parked.load(); }), "routed-admission-without-synchronous-open"))
            { throw std::runtime_error("content not parked"); }
            const auto ticket = cached->ContentPreparationId;
            check(scan() == CodeOwnership::OwnedUnverified && cached->ContentPreparationId == ticket &&
                !cached->LastReferenceCheckMs && cached->RetentionEpisode == episode && cached->Loaded &&
                !cached->Scheduling.Attempted && target.Calls.empty() && !run->ImageReadsQueued.load(),
                "pending-rediscovery-cannot-refresh-metadata-or-read-target");
            exclusive.reset();
            bytes.push_back(0);
            if (!Write(copy, bytes)) { throw std::runtime_error("replace before content"); }
            resume.store(true);
            if (!wait([&] { return run->ImageContents->IsReady(ticket); }))
            { throw std::runtime_error("recheck content not ready"); }
            check(scan() == CodeOwnership::OwnedUnverified && !cached->Loaded && !cached->ContentPreparationId &&
                cached->PreparationId && cached->RetentionEpisode != episode && cached->PreparationSuccessEpisode == episode &&
                cached->Scheduling.FirstSeen == first && !cached->Scheduling.Attempted && !cached->ContentSuccessMs &&
                target.Calls.empty() && !run->ImageReadsQueued.load(), "changed-lease-discarded-before-any-target-read");
            check(KmonImageTestAccess::Scan(*run, copy, Base, identity, {}, 1, &route) == CodeOwnership::OwnedVerified &&
                cached->PreparationSuccessEpisode == cached->RetentionEpisode && cached->ContentSuccessEpisode == cached->RetentionEpisode &&
                cached->LastReferenceCheckMs && !target.Calls.empty() && run->ImageReadsQueued.load() == 1,
                "only-fresh-metadata-and-rechecked-content-admit-the-first-read");
            routedRecheck = run->ImageContents->Json();
        }

        // Only an explicitly routed comparison may ask a later diagnostic
        // drain to overlap file I/O. Observe worker entry before racing other
        // submissions, and keep its cancellation gate alive through teardown.
        const auto path = (root / L"handoff.exe").wstring();
        Source local(L"synthetic:handoff");
        auto owned = Fixture(&local.Bytes);
        if (!check(Write(path, owned), "handoff-file")) { throw std::runtime_error("write"); }
        ObservationReadRouting localRoute;
        localRoute.Primary = &local; localRoute.TargetId = L"synthetic:handoff";
        localRoute.AddressSpaceId = L"synthetic:handoff:user";
        const auto issue = [&](KernelMonitor& run, uint32_t pid, bool recorded = true)
            -> KernelMonitor::ImageVerificationWork&
        {
            auto subject = identity;
            subject.ProcessId = pid;
            const auto result = run.ScanExecutableImage(path, Base, subject, {}, 1, recorded ? &localRoute : nullptr);
            if (result != CodeOwnership::OwnedUnverified) { throw std::runtime_error("first admission"); }
            for (auto& entry : run.ImageWork)
            {
                auto& work = entry.second;
                if (work.Identity.ProcessId != pid) { continue; }
                const auto pendingId = work.PreparationId;
                if (!check(pendingId && work.ContentForMetadata == (recorded ? pendingId : 0) &&
                    wait([&] { return run.ImageReferences->IsReady(pendingId); }), "exact-pending-metadata-intent"))
                { throw std::runtime_error("pending"); }
                return work;
            }
            throw std::runtime_error("admitted image");
        };
        std::atomic<bool> started{false}, allow{false};
        const auto earlyOwner = std::make_unique<KernelMonitor>();
        auto& early = *earlyOwner;
        early.ImageContents = std::make_unique<Prep>(Prep::Kind::Content,
            [&](const auto& request, const auto& cancel, auto& value, auto& error)
            {
                started.store(true);
                while (!allow.load() && !cancel.load()) { std::this_thread::sleep_for(std::chrono::milliseconds(1)); }
                return Prep::LoadContent(request, cancel, value, error);
            });
        const auto drain = [&](uint64_t budget = UINT64_MAX)
        { early.DispatchAnalysisStage(KmonAnalysisStage::Events, budget, L"owned_handoff"); };
        auto& a = issue(early, 180);
        const auto priorTurn = a.LastSweepMs;
        drain();
        const auto id = a.ContentPreparationId;
        check(id && a.Loaded && !a.ContentForMetadata && wait([&] { return started.load(); }) &&
            !a.Scheduling.Attempted && !a.Scheduling.Successful && a.LastSweepMs == priorTurn &&
            !early.SelectImageSweepWork(GetTickCount64()), "drain-queues-lease-without-selecting-or-reading");
        auto& b = issue(early, 181);
        drain();
        drain();
        check(b.Loaded && !b.ContentPreparationId && !b.ContentForMetadata && early.ContentHandoff.Busy == 1 &&
            a.ContentPreparationId == id && early.SelectImageSweepWork(GetTickCount64()) == &b &&
            local.Calls.empty(), "occupied-pool-keeps-ordinary-image-turn");
        allow.store(true);
        check(wait([&] { return early.ImageContents->IsReady(id); }), "early-lease-ready");
        check(early.ScanExecutableImage(path, Base, a.Identity, {}, 1, &localRoute, false) == CodeOwnership::OwnedVerified &&
            a.LastContentPreparationId == id && !a.ContentPreparationId && !local.Calls.empty() &&
            early.ImageReadsQueued.load() == 1, "only-ordinary-comparison-consumes-early-lease");
        const auto observed = local.Calls.size();
        KmonImageTestAccess::PrepareContent(early, b);
        check(early.ScanExecutableImage(path, Base, b.Identity, {}, 1, &localRoute, false) == CodeOwnership::OwnedVerified &&
            local.Calls.size() > observed && early.ImageReadsQueued.load() == 2,
            "deferred-content-uses-existing-comparison");
        auto& full = issue(early, 182);
        drain();
        check(!early.ImageRetention.RoutineSlotAvailable() && full.Loaded && !full.ContentPreparationId &&
            early.ContentHandoff.NoSlot == 1, "no-lease-against-full-routine-lane");
        KernelMonitor::CapturedImageReads popped;
        check(early.CapturedImageReadSets.Pop(&popped), "release-routine-ticket");
        popped.Retention.reset();
        check(early.CapturedImageReadSets.Pop(&popped), "release-second-routine-ticket");
        popped.Retention.reset();
        auto& later = issue(early, 183);
        later.NextSweepDueMs = UINT64_MAX;
        drain();
        auto& cooldown = issue(early, 184);
        cooldown.ContentRetryAfterMs = UINT64_MAX;
        drain();
        auto& spent = issue(early, 185);
        drain(0);
        auto& plain = issue(early, 186, false);
        drain();
        auto& stale = issue(early, 187);
        ++stale.RetentionEpisode;
        drain();
        check(!plain.ContentPreparationId && plain.Loaded && !stale.Loaded && !later.ContentPreparationId &&
            !cooldown.ContentPreparationId && !spent.ContentPreparationId && early.ContentHandoff.NotDue == 2 &&
            early.ContentHandoff.NoBudget == 1 && early.ContentHandoff.Candidates == 6 &&
            early.ContentHandoff.Queued == 1 && early.ImageContents->IdleForHandoff(),
            "no-handoff-on-metadata-only-stale-future-retry-or-exhausted-budget");
        handoff = early.ContentHandoff.Json();
        auto& closing = issue(early, 188);
        early.DrainPipelineEvents(true);
        check(!closing.ContentPreparationId && early.ContentHandoff.Candidates == 6,
            "final-drain-never-starts-content");
        early.Stop(nullptr);
        early.ResetPipeline();
        check(!early.ContentHandoff.Candidates && !early.ContentHandoff.Queued, "handoff-session-reset");

        // A zero-budget diagnostic call has already consumed the result.
        // Drive the real wait using the original notification, then stop
        // during the extra callback instead of relying on a timing sleep.
        {
            const auto retryOwner = std::make_unique<KernelMonitor>();
            auto& retry = *retryOwner;
            auto& pendingWork = issue(retry, 191);
            const auto ticket = pendingWork.PreparationId;
            const auto priorReads = local.Calls.size();
            retry.DispatchAnalysisStage(KmonAnalysisStage::Events, 0, L"owned_deferred");
            const KmonAnalysisIdle::Notice writer{KmonAnalysisIdle::Pressure, 0, 0};
            check(pendingWork.Loaded && !pendingWork.ContentPreparationId && retry.ContentHandoff.NoBudget == 1 &&
                !retry.ImageReferences->HasReady() && retry.AnalysisIdle->MetadataPending() &&
                !retry.CheckAnalysisIdle(writer).DeferredMetadata && retry.DeferredContent.Ticket == ticket,
                "budget-deferral-retains-only-the-original-metadata-opportunity");
            uint64_t claimed = 0;
            retry.AnalysisIdle->Window(10000, 0, true, [&](const KmonAnalysisIdle::Notice& hint)
            {
                const auto ready = retry.CheckAnalysisIdle(hint);
                claimed = ready.DeferredMetadata;
                check(ready.File && !ready.Page && claimed == ticket &&
                    !retry.CheckAnalysisIdle(hint).File, "deferred-claim-once-with-no-queued-result");
                return ready.File;
            }, [&](uint64_t)
            {
                // Mirror the pressure fixture's poll. Readiness itself
                // cannot queue a file or access the observation source.
                check(!pendingWork.ContentPreparationId, "no-submission-from-the-notice");
                retry.QueueImageReferenceContent(pendingWork);
                retry.AnalysisIdle->RequestStop();
                return true;
            });
            const auto stats = retry.AnalysisIdle->Read();
            check(claimed == ticket && pendingWork.ContentPreparationId && stats.Turns == 1 &&
                stats.Claims == 1 && stats.MetadataSignals == 1 && !retry.DeferredContent.Ticket &&
                local.Calls.size() == priorReads && !pendingWork.Scheduling.Attempted,
                "deferred-metadata-uses-one-turn-without-a-target-read");
            retry.Stop(nullptr);
        }
        {
            const auto rejectOwner = std::make_unique<KernelMonitor>();
            auto& reject = *rejectOwner;
            const KmonAnalysisIdle::Notice hint{KmonAnalysisIdle::Metadata, 0, 0};
            const auto defer = [&](uint32_t pid) -> KernelMonitor::ImageVerificationWork&
            {
                auto& work = issue(reject, pid);
                reject.DispatchAnalysisStage(KmonAnalysisStage::Events, 0, L"owned_deferred");
                check(reject.DeferredContent.Ticket == work.LastPreparationId &&
                    reject.DeferredContent.Ticket != 0, "deferred-ticket-bound");
                return work;
            };
            ++defer(192).RetentionEpisode;
            check(!reject.CheckAnalysisIdle(hint).File, "deferred-episode-replaced");
            ++defer(193).LastPreparationId;
            check(!reject.CheckAnalysisIdle(hint).File, "deferred-ticket-replaced");
            defer(194).ContentRetryAfterMs = UINT64_MAX;
            check(!reject.CheckAnalysisIdle(hint).File, "deferred-retry-delay");
            defer(195).NextSweepDueMs = UINT64_MAX;
            check(!reject.CheckAnalysisIdle(hint).File, "deferred-sweep-not-due");
            defer(196);
            reject.ImageWork.erase(reject.DeferredContent.Key);
            check(!reject.CheckAnalysisIdle(hint).File, "deferred-eviction");
            auto& earlier = defer(197);
            auto& newer = defer(198);
            check(reject.DeferredContent.Ticket == newer.LastPreparationId &&
                earlier.LastPreparationId != newer.LastPreparationId, "coalesced-latest-deferral");
            reject.QueueImageReferenceContent(earlier);
            check(!reject.CheckAnalysisIdle(hint).File && earlier.ContentPreparationId &&
                !newer.ContentPreparationId, "busy-content-pool-rejects-deferral");
            reject.Stop(nullptr);
        }
        {
            const auto resetOwner = std::make_unique<KernelMonitor>();
            auto& reset = *resetOwner;
            auto& first = issue(reset, 200);
            reset.DispatchAnalysisStage(KmonAnalysisStage::Events, 0, L"owned_deferred");
            check(reset.DeferredContent.Ticket && reset.DeferredContent.Ticket == first.LastPreparationId,
                "deferred-before-stop");
            reset.Stop(nullptr);
            check(!reset.DeferredContent.Ticket && !reset.AnalysisIdle->MetadataPending(),
                "stop-retires-deferred-ticket");
            reset.ResetPipeline();
            check(!reset.DeferredContent.Ticket && !reset.AnalysisIdle->MetadataPending(),
                "reset-without-deferred-ticket");
        }
        {
            const auto ordinaryOwner = std::make_unique<KernelMonitor>();
            auto& ordinary = *ordinaryOwner;
            auto& work = issue(ordinary, 199);
            ordinary.DispatchAnalysisStage(KmonAnalysisStage::Events, 0, L"owned_deferred");
            ordinary.QueueImageReferenceContent(work);
            check(work.ContentPreparationId && !ordinary.DeferredContent.Ticket &&
                !ordinary.CheckAnalysisIdle({KmonAnalysisIdle::Metadata, 0, 0}).File,
                "ordinary-submission-retires-deferred-ticket");
            ordinary.Stop(nullptr);
        }

        // Exercise the real worker with an unbound image and a due diagnostic
        // callback. A loaded host can exhaust its 25 ms allowance at entry.
        // Observe the first completed interval before joining and reading state.
        const auto liveOwner = std::make_unique<KernelMonitor>();
        auto& live = *liveOwner;
        auto& waiting = issue(live, 190);
        KmonEvent marker; marker.Kind = L"coverage.owned_handoff_control";
        check(live.QueueDiagnostic(std::move(marker)), "worker-diagnostic-marker");
        const auto readsBefore = local.Calls.size();
        live.Worker = std::thread(&KernelMonitor::WorkerLoop, &live);
        check(wait([&] { return live.AnalysisIdle->Read().Completed != 0; }), "observe-worker-cycle");
        check(live.Stop(nullptr) && !live.Worker.joinable() && live.ContentHandoff.Candidates == 1 &&
            live.ContentHandoff.Queued + live.ContentHandoff.NoBudget == 1 &&
            !waiting.ContentForMetadata && !waiting.ContentPreparationId && !waiting.Scheduling.Successful &&
            local.Calls.size() == readsBefore && !live.ImageReadsQueued.load() &&
            Text(live.ImageContents->Json(), L"resident") == L"0", "worker-does-not-authorize-unbound-source");
        workerHandoff = live.ContentHandoff.Json();
    }
    catch (...) { check(false, "fixture-exception"); }
    std::error_code cleanupError;
    std::filesystem::remove_all(root, cleanupError);
    check(!cleanupError && !std::filesystem::exists(root), "owned-fixture-cleanup");
    if (diagnostics != nullptr)
    {
        *diagnostics = L"{\"schema\":\"kn.image_preparation_test.v1\",\"passed\":" + std::wstring(failures == 0 ? L"true" : L"false") +
            L",\"checks\":" + std::to_wstring(checks) + L",\"driver_loaded\":false,\"corpus\":\"owned_reference_files_controlled_worker_gates_synthetic_target\","
            L"\"pending\":" + (pending.empty() ? L"null" : pending) + L",\"completed\":" + (completed.empty() ? L"null" : completed) +
            L",\"before_stop\":" + (beforeStop.empty() ? L"null" : beforeStop) + L",\"stopped\":" + (stopped.empty() ? L"null" : stopped) +
            L",\"content_pending\":" + (contentPending.empty() ? L"null" : contentPending) +
            L",\"content_completed\":" + (contentCompleted.empty() ? L"null" : contentCompleted) +
            L",\"routed_recheck\":" + (routedRecheck.empty() ? L"null" : routedRecheck) +
            L",\"content_before_stop\":" + (contentBeforeStop.empty() ? L"null" : contentBeforeStop) +
            L",\"handoff\":" + (handoff.empty() ? L"null" : handoff) +
            L",\"worker_handoff\":" + (workerHandoff.empty() ? L"null" : workerHandoff) +
            L",\"content_stopped\":" + (contentStopped.empty() ? L"null" : contentStopped) + L"}";
    }
    std::fprintf(stderr, "[image.preparation] checks=%u failed=%u\n", checks, failures);
    return failures == 0;
}

bool KmonAnalysisIdleSelfTest(std::wstring* diagnostics)
{
    if (!diagnostics) { return false; }
    diagnostics->clear();
    wchar_t temp[MAX_PATH]{}, file[MAX_PATH]{};
    if (!GetTempPathW(MAX_PATH, temp) || !GetTempFileNameW(temp, L"kni", 0, file)) { return false; }
    const auto n = [](uint64_t v) { return mcpjson::Quote(std::to_wstring(v)); };
    const auto require = [](bool ok, const char* name) { if (!ok) { throw std::runtime_error(name); } };
    const auto wait = [&](const auto& observed, const char* name)
    {
        const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (!observed())
        {
            require(std::chrono::steady_clock::now() < end, name);
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    };
    using Queue = ImageReferencePreparation;
    using Stage = KmonAnalysisStage;
    std::wstring trials, delivery, dispatch, status, stopped, reset, worker, pressureReport, backlogReport, fillReport;
    std::wstring entryTrials;
    bool passed = false;
    try
    {
        const std::wstring path(file);
        Source source(L"synthetic:idle");
        require(Write(path, Fixture(&source.Bytes)), "write-owned-reference");
        ObservationIdentity identity;
        identity.BootId = L"synthetic:idle"; identity.ProcessId = 42; identity.CreateTime = 1;
        const auto request = [&]()
        {
            Queue::Request work;
            work.Path = path; work.Key = L"owned:idle"; work.Base = Base;
            work.Identity = identity; work.Episode = 1; work.FirstSeen = GetTickCount64();
            return work;
        };

        // Run the real worker without a device or symbols. Only the file
        // producer is active. A ready lease must never create a live binding.
        {
            const auto owner = std::make_unique<KernelMonitor>();
            auto& run = *owner;
            run.Worker = std::thread(&KernelMonitor::WorkerLoop, &run);
            wait([&] { return run.AnalysisIdle->Read().Waiting; }, "observe-worker-wait");
            const auto ticket = run.ImageContents->Submit(request());
            require(ticket.Id != 0, "worker-content-admission");
            wait([&] { return run.AnalysisIdle->Read().Service.Samples != 0; }, "worker-turn");
            require(run.ImageContents->IsReady(ticket.Id) && !run.ImageReadsQueued.load(), "no-live-binding");
            require(run.Stop(nullptr) && !run.Worker.joinable(), "worker-joined");
            worker = run.AnalysisIdle->Json();
        }

        // Exercise the same idle routine with enough room to observe each
        // transition directly even on a loaded machine. There is no live
        // image work. A normal diagnostic callback consumes the metadata.
        {
            const auto owner = std::make_unique<KernelMonitor>();
            auto& run = *owner;
            run.Worker = std::thread([&run] { run.WaitForAnalysis(10000, true); });
            wait([&] { return run.AnalysisIdle->Read().Waiting; }, "consumer-waiting");
            KmonEvent marker; marker.Kind = L"coverage.owned_idle_control";
            require(run.QueueDiagnostic(std::move(marker)), "owned-marker");
            require(run.ImageReferences->Submit(request()).Id != 0, "metadata-admission");
            wait([&]
            {
                const auto s = run.AnalysisIdle->Read();
                return s.Service.Samples == 1 && s.Waiting;
            }, "observe-remainder");
            const auto next = run.ImageContents->Submit(request());
            wait([&] { return run.ImageContents->IsReady(next.Id); }, "second-result-in-same-window");
            require(run.Stop(nullptr) && !run.Worker.joinable(), "interrupt-and-join");
            const auto snapshot = run.AnalysisIdle->Read();
            require(snapshot.Turns == 1 && snapshot.Interrupted == 1 && snapshot.Completed == 0 &&
                snapshot.MetadataSignals == 1 && snapshot.ContentSignals == 1 && !snapshot.Faults &&
                run.ImageReferences->LastDeliveryForTest().Id != 0, "one-turn-consumed-metadata");
            delivery = run.ImageReferences->Json();
            dispatch = run.AnalysisScheduling.Json(GetTickCount64());
            for (const auto& stored : run.Ring)
            {
                const auto& event = *stored;
                if (event.Kind == L"coverage.pipeline")
                {
                    const auto found = event.Evidence.find(L"analysis_idle_json");
                    if (found != event.Evidence.end() && status.empty()) { status = found->second; }
                }
            }
            require(!status.empty(), "pipeline-snapshot");
            stopped = run.AnalysisIdle->Json();
            run.ResetPipeline();
            run.WaitForAnalysis(20, true);
            reset = run.AnalysisIdle->Json();
            require(!run.AnalysisIdle->Read().Claims && run.AnalysisIdle->Read().Completed == 1,
                "reset-discards-previous-hints");
        }

        // Hold one real page report at the throttle. Observe the consumer
        // inside its ordinary wait before starting the sole page writer.
        {
            const auto directory = std::filesystem::path(path + L".writer");
            require(std::filesystem::create_directory(directory), "new-owned-writer-directory");
            struct Cleanup
            {
                std::filesystem::path Folder;
                ~Cleanup() { if (!Folder.empty()) { std::error_code ec; std::filesystem::remove_all(Folder, ec); } }
            } cleanup{directory};
            const auto owner = std::make_unique<KernelMonitor>();
            auto& run = *owner;
            run.Options.LogDirectory = directory.wstring();
            run.NextPipelineStatusMs = UINT64_MAX;
            run.NextImageSweepMs = UINT64_MAX; // No file hint can interrupt this wait.
            KernelMonitor::CapturedPage page;
            page.Id = 1; page.Context.Identity = identity; page.Role = L"owned_pressure";
            page.Bytes = {0x31}; page.RequestedBytes = 1;
            for (size_t i = 0; i < KmonDiagnosticThrottle; ++i)
            {
                KmonEvent event; event.Kind = L"coverage.owned_pressure";
                require(run.QueueDiagnostic(std::move(event)), "fill-to-throttle");
            }
            std::atomic<bool> returned{false};
            bool saved = false;
            const auto finish = [&]
            {
                run.RequestPipelineStop();
                run.AnalysisIdle->RequestStop();
                if (run.CaptureWriter.joinable()) { run.CaptureWriter.join(); }
                if (run.Worker.joinable()) { run.Worker.join(); }
            };
            try
            {
                run.Worker = std::thread([&run] { run.WaitForAnalysis(10000, true); });
                wait([&] { return run.AnalysisIdle->Read().Waiting; }, "pressure-consumer-waiting");
                run.CaptureWriter = std::thread([&]
                {
                    saved = run.PersistCapturedPage(page).Complete;
                    returned.store(true);
                });
                wait([&]
                {
                    const auto s = run.AnalysisIdle->Read();
                    return returned.load() && s.Waiting && s.Service.Samples == 1;
                }, "resumed-writer-and-consumer");
                finish();
            }
            catch (...) { finish(); throw; }
            const auto s = run.AnalysisIdle->Read();
            const auto& report = page.Io.Reporting;
            require(saved && report.Waits == 1 && !run.PipelineEvents.WaitingForSpace() &&
                report.Accepted.value_or(false) && !report.StopObserved && report.WaitStart &&
                report.PushStart && report.Consumer.Valid(*report.WaitStart, *report.PushStart, report.WaitUs,
                    report.WaitPeak, false) && report.Consumer.End.ReliefPop == 1 &&
                s.PageSignals == 1 && s.PageClaims == 1 && s.PageOnlyTurns == 1 && s.Turns == 1 &&
                !s.Faults && s.Interrupted == 1 && !run.PipelineEvents.Loss() &&
                !run.PublicationTimings.PageWait(), "page-notice-released-actual-writer");
            pressureReport = L"{\"idle\":" + run.AnalysisIdle->Json() + L",\"first_wait_us\":" +
                n(*report.WaitStart) + L",\"push_us\":" + n(*report.PushStart) +
                L",\"consumer_wait\":" + report.Consumer.Json() + L"}";
            require(run.CapturedFiles.size() == 1 && std::filesystem::remove(run.CapturedFiles.front()) &&
                std::filesystem::remove(directory / L"captures") && std::filesystem::remove(directory),
                "owned-writer-cleanup");
            cleanup.Folder.clear();
        }

        // After the ordinary poll the worker can spend time in discovery.
        // A fill here happened too early for an armed notice wait, even
        // when the ordinary rotation saw an empty queue or drained it.
        const size_t fillDepths[] = {KmonDiagnosticCapacity / 4, KernelMonitor::DiagnosticRetryDepth};
        for (const size_t threshold : fillDepths)
        for (const bool drained : {false, true})
        {
            for (const size_t depth : {threshold - 1, threshold, threshold + 1})
            {
                const auto owner = std::make_unique<KernelMonitor>();
                auto& run = *owner;
                run.DiagnosticFillDepth = threshold;
                run.NextPipelineStatusMs = run.NextImageSweepMs = UINT64_MAX;
                const auto push = [&]
                {
                    KmonEvent event; event.Kind = L"coverage.owned_entry";
                    require(run.QueueDiagnostic(std::move(event)), "entry-queue-admission");
                };
                if (drained) { push(); }
                run.ServicePendingAnalysis(L"ordinary_before_idle");
                const auto initial = run.DiagnosticCursor.Pops;
                require(!run.PipelineEvents.Size() && initial == (drained ? 1u : 0u), "entry-ordinary-empty");
                for (size_t i = 0; i < depth; ++i) { push(); }
                const auto finish = [&]
                {
                    run.AnalysisIdle->RequestStop();
                    if (run.Worker.joinable()) { run.Worker.join(); }
                };
                try
                {
                    run.Worker = std::thread([&run] { run.WaitForAnalysis(10000, true); });
                    // No signal can start a later turn. The first wait
                    // is either for a fresh notice or for stop after service.
                    wait([&] { return run.AnalysisIdle->Read().Waiting; }, "observe-entry-wait");
                    finish();
                }
                catch (...) { finish(); throw; }
                const auto s = run.AnalysisIdle->Read();
                const auto removed = run.DiagnosticCursor.Pops - initial;
                const uint64_t eligible = depth >= threshold ? 1 : 0;
                require(s.BacklogWindows == eligible && s.BacklogTurns == eligible &&
                    s.Turns == eligible && s.Service.Samples == eligible &&
                    s.Blocking.ForEnd == eligible && s.Blocking.ForNotice == 1 - eligible &&
                    s.Interrupted == 1 && !s.Faults && !s.FillWindows && !s.Claims && !s.PageSignals &&
                    !run.PipelineEvents.Loss() && removed + run.PipelineEvents.Size() == depth &&
                    (removed != 0) == (eligible != 0),
                    "fill-before-idle-lost-service");
                if (threshold != KernelMonitor::DiagnosticRetryDepth) { continue; } // Preserve the default receipt.
                if (!entryTrials.empty()) { entryTrials += L","; }
                entryTrials += L"{\"ordinary_pops\":" + n(initial) + L",\"before\":" + n(depth) +
                    L",\"after\":" + n(run.PipelineEvents.Size()) + L",\"removed\":" + n(removed) +
                    L",\"idle\":" + run.AnalysisIdle->Json() + L"}";
            }
        }

        // Keep the budget-exit path and the one-shot entry sample.
        // No writer or file hint is needed for a local turn.
        {
            const auto owner = std::make_unique<KernelMonitor>();
            auto& run = *owner;
            run.NextPipelineStatusMs = UINT64_MAX;
            run.NextImageSweepMs = UINT64_MAX;
            constexpr size_t threshold = KmonDiagnosticCapacity / 2;
            for (size_t i = 1; i < threshold; ++i)
            {
                KmonEvent event; event.Kind = L"coverage.owned_backlog";
                require(run.QueueDiagnostic(std::move(event)), "fill-below-retry");
            }
            const auto exhaust = [&]
            {
                KmonDiagnosticTrace trace;
                run.ServiceAnalysisBoundary([] { return GetTickCount64(); },
                    [&] { return run.AnalysisPending(GetTickCount64()); },
                    [&](Stage stage, uint64_t)
                    {
                        require(stage == Stage::Events, "only-events-before-retry");
                        run.DrainPipelineEvents(false, 0, false, &trace);
                    });
                require(trace.Batches.size() == 1 && trace.Batches.front().Reason == KmonDiagnosticBatch::Exit::Budget &&
                    run.DiagnosticRetryArmed, "zero-budget-ordinary-exit");
            };
            exhaust();
            require(!run.TakeDiagnosticRetry(run.PipelineEvents.Size()) &&
                run.QueueDiagnostic(KmonEvent{}) && !run.TakeDiagnosticRetry(run.PipelineEvents.Size()),
                "no-retry-below-half-or-on-later-refill");
            exhaust();
            run.WaitForAnalysis(0, false);
            require(!run.DiagnosticRetryArmed && run.AnalysisIdle->Read().Suppressed == 1 &&
                !run.AnalysisIdle->Read().BacklogWindows, "failed-boundary-does-not-retry");
            run.AnalysisIdle->Reset();
            exhaust();
            bool threw = false;
            try
            {
                run.ServiceAnalysisBoundary([] { return GetTickCount64(); },
                    [&] { return run.AnalysisPending(GetTickCount64()); },
                    [](Stage, uint64_t) { throw std::runtime_error("owned-entry-fault"); });
            }
            catch (const std::runtime_error& e) { threw = !std::strcmp(e.what(), "owned-entry-fault"); }
            require(threw && !run.ServicingAnalysis && !run.TakeDiagnosticRetry(threshold),
                "throw-discards-earlier-entry");
            exhaust();
            run.RequestWriterStop();
            require(!run.TakeDiagnosticRetry(threshold), "stopping-writer-suppresses-entry");
            run.WriterStopping.store(false);
            exhaust();
            require(run.DiagnosticRetryArmed && !run.DiagnosticCursor.Pops, "retry-after-zero-budget");
            const auto finish = [&]
            {
                run.AnalysisIdle->RequestStop();
                if (run.Worker.joinable()) { run.Worker.join(); }
            };
            try
            {
                run.Worker = std::thread([&run] { run.WaitForAnalysis(10000, true); });
                wait([&]
                {
                    const auto s = run.AnalysisIdle->Read();
                    return s.Service.Samples == 1 && s.Waiting;
                }, "backlog-turn-and-stop-only-wait");
                finish();
            }
            catch (...) { finish(); throw; }
            const auto stats = run.AnalysisIdle->Read();
            const auto remaining = run.PipelineEvents.Size();
            require(stats.BacklogWindows == 1 && stats.BacklogTurns == 1 && stats.Turns == 1 &&
                stats.Interrupted == 1 && !stats.Claims && !stats.PageSignals && !stats.Faults &&
                !run.DiagnosticRetryArmed && remaining < threshold && !run.PipelineEvents.Loss() &&
                remaining + run.DiagnosticCursor.Pops == threshold, "one-backlog-turn-without-signals");
            backlogReport = L"{\"idle\":" + run.AnalysisIdle->Json() + L",\"before\":" + n(threshold) +
                L",\"after\":" + n(remaining) + L",\"removed\":" + n(run.DiagnosticCursor.Pops) + L"}";
            run.ServicePendingAnalysis(L"ordinary_before_reset");
            require(run.DiagnosticRetryArmed, "ordinary-before-entry-reset");
            run.ResetPipeline();
            require(!run.DiagnosticRetryArmed && !run.AnalysisIdle->Read().BacklogWindows &&
                !run.AnalysisIdle->Read().BacklogTurns, "reset-clears-diagnostic-retry");
        }

        // Cross after the consumer is waiting. Refilling cannot buy another turn.
        for (const size_t threshold : fillDepths)
        {
            const auto owner = std::make_unique<KernelMonitor>();
            auto& run = *owner;
            run.NextPipelineStatusMs = run.NextImageSweepMs = UINT64_MAX;
            run.DiagnosticFillDepth = threshold;
            const auto push = [&]
            {
                KmonEvent event; event.Kind = L"coverage.owned_fill";
                require(run.QueueDiagnostic(std::move(event)), "fill-admission");
            };
            for (size_t i = 1; i < threshold; ++i) { push(); }
            const auto finish = [&]
            {
                run.AnalysisIdle->RequestStop();
                if (run.Worker.joinable()) { run.Worker.join(); }
            };
            size_t after = 0;
            try
            {
                run.Worker = std::thread([&run] { run.WaitForAnalysis(10000, true); });
                wait([&] { return run.AnalysisIdle->Read().Waiting; }, "waiting-below-fill-depth");
                require(!run.AnalysisIdle->Read().Turns, "no-premature-fill-turn");
                push();
                wait([&]
                {
                    const auto s = run.AnalysisIdle->Read();
                    return s.Service.Samples == 1 && s.Waiting;
                }, "fill-serviced-before-stop");
                after = run.PipelineEvents.Size();
                require(after < threshold, "fill-made-progress");
                for (size_t i = after; i < threshold; ++i) { push(); }
                finish();
            }
            catch (...) { finish(); throw; }
            const auto s = run.AnalysisIdle->Read();
            require(s.FillWindows == 1 && s.FillTurns == 1 && s.Blocking.FillWakes == 1 &&
                s.Turns == 1 && s.Interrupted == 1 && !s.Claims && !s.BacklogWindows && !s.Faults &&
                !run.DiagnosticRetryArmed && !run.PipelineEvents.Loss() &&
                after + run.DiagnosticCursor.Pops == threshold && run.PipelineEvents.Size() == threshold,
                "one-turn-on-two-crossings");
            if (threshold == KernelMonitor::DiagnosticRetryDepth)
            {
                fillReport = L"{\"idle\":" + run.AnalysisIdle->Json() + L",\"before\":" + n(threshold - 1) +
                    L",\"after\":" + n(after) + L",\"removed\":" + n(run.DiagnosticCursor.Pops) +
                    L",\"refilled\":" + n(run.PipelineEvents.Size()) + L"}";
            }
            run.ResetPipeline();
            require(!run.AnalysisIdle->Read().FillTurns && !run.AnalysisIdle->Read().FillWindows &&
                !run.AnalysisIdle->Read().Blocking.FillWakes &&
                run.DiagnosticFillDepth == KernelMonitor::DiagnosticRetryDepth, "clear-fill-on-reset");
        }

        // The layout producer commits the source and its leads together.
        // No intermediate single insertion is visible to the worker.
        for (const size_t threshold : fillDepths)
        {
            const auto owner = std::make_unique<KernelMonitor>();
            auto& run = *owner;
            run.NextPipelineStatusMs = run.NextImageSweepMs = UINT64_MAX;
            run.DiagnosticFillDepth = threshold;
            const size_t initial = threshold - 2;
            for (size_t i = 0; i < initial; ++i)
            {
                KmonEvent event; event.Kind = L"coverage.owned_fill";
                require(run.QueueDiagnostic(std::move(event)), "fill-below-layout");
            }
            ProcessLayoutNotice notice;
            notice.Identity = identity;
            notice.Status = L"complete";
            notice.Cycle = 1;
            notice.ChangedRanges = notice.CandidateRanges = 16;
            notice.Changes.resize(16);
            for (auto& change : notice.Changes) { change.Flags = process_layout::BecameExecutable; }
            const auto finish = [&]
            {
                run.AnalysisIdle->RequestStop();
                if (run.Worker.joinable()) { run.Worker.join(); }
            };
            try
            {
                run.Worker = std::thread([&run] { run.WaitForAnalysis(10000, true); });
                wait([&] { return run.AnalysisIdle->Read().Waiting; }, "waiting-before-layout");
                require(!run.AnalysisIdle->Read().Turns && run.QueueLayoutNotice(notice), "layout-admission");
                wait([&]
                {
                    const auto s = run.AnalysisIdle->Read();
                    return s.Service.Samples == 1 && s.Waiting;
                }, "layout-serviced-before-stop");
                finish();
            }
            catch (...) { finish(); throw; }
            const auto s = run.AnalysisIdle->Read();
            require(s.FillWindows == 1 && s.FillTurns == 1 && s.Blocking.FillWakes == 1 &&
                s.Turns == 1 && s.Interrupted == 1 && !s.Claims && !s.BacklogWindows && !s.Faults &&
                !run.PipelineEvents.Loss() && run.PipelineEvents.Peak() == initial + 17 &&
                run.DiagnosticCursor.Pops && run.PipelineEvents.Size() + run.DiagnosticCursor.Pops == initial + 17,
                "one-turn-on-layout-batch-crossing");
            run.ResetPipeline();
            require(!run.AnalysisIdle->Read().FillTurns && !run.PipelineEvents.Size() &&
                !run.DiagnosticCursor.Pops, "clear-layout-on-reset");
        }

        // Exercise both orders of registration and post, including an
        // older delayed producer, priority and an unused stale claim.
        {
            using Idle = KmonAnalysisIdle;
            for (unsigned scenario = 0; scenario < 7; ++scenario)
            {
                Idle idle;
                Idle::WaitTrace trace;
                const bool stale = scenario == 0, resetFill = scenario == 1;
                const bool writer = scenario == 2 || scenario == 3;
                const bool suppressed = scenario == 4, fileReady = scenario == 5;
                if (!stale) { idle.NotifyFill(5, ObservationPublicationNowUs()); }
                idle.NotifyFill(4, ObservationPublicationNowUs());
                if (resetFill) { idle.Reset(); }
                if (writer) { idle.NotifyPageWait(1); }
                if (fileReady) { idle.Notify(true); }
                const bool offered = !stale && !resetFill && !suppressed;
                unsigned calls = 0;
                idle.Window(offered ? 3000 : 15, 0, !suppressed, [&](const Idle::Notice& notice)
                {
                    require(notice.Mask == (writer ? Idle::Pressure : Idle::Content), "fill-notice-priority");
                    return scenario != 3;
                }, [&](uint64_t end)
                {
                    ++calls;
                    require(end == trace.StartMs + 3000, "fill-keeps-original-deadline");
                    idle.RequestStop();
                    return true;
                }, &trace, false, 5);
                const auto stats = idle.Read();
                const bool local = scenario == 3 || scenario == 6;
                require(calls == (offered ? 1u : 0u) && trace.ObservedFill.has_value() == offered &&
                    (!offered || trace.ObservedFill->Pops == 5) && trace.BacklogTurn == local &&
                    stats.FillTurns == (local ? 1u : 0u) && stats.FillWindows == calls &&
                    stats.Claims == (writer || fileReady ? 1u : 0u) && !stats.Blocking.FillWakes,
                    "fill-requires-same-pop-count-and-unused-turn");
            }
            KmonWorkQueue<int> single(1);
            size_t before = 0, accepted = 0;
            const auto observe = [&](size_t) noexcept { ++accepted; };
            require(single.PushObserved(1, before, observe) && !before &&
                !single.PushObserved(2, before, observe) && before == 1 && accepted == 1 && single.Loss() == 1,
                "no-observation-on-rejected-push");
        }

        // Eligible claims win. A stale claim can still leave the local
        // work a turn. Neither path claims a file before its due time.
        {
            using Idle = KmonAnalysisIdle;
            for (unsigned scenario = 0; scenario < 5; ++scenario)
            {
                Idle idle;
                Idle::WaitTrace trace;
                const bool writer = scenario == 1 || scenario == 2;
                const bool future = scenario == 3;
                const bool closed = scenario == 4;
                if (writer) { idle.NotifyPageWait(1); }
                else { idle.Notify(false); }
                if (closed) { idle.RequestStop(); }
                unsigned calls = 0, claims = 0;
                idle.Window(3000, future ? UINT64_MAX : 0, true, [&](const Idle::Notice& hint)
                {
                    ++claims;
                    require(hint.Mask == (writer ? Idle::Pressure : Idle::Metadata), "priority-claim");
                    return scenario != 2;
                }, [&](uint64_t end)
                {
                    ++calls;
                    require(end == trace.StartMs + 3000, "same-retry-deadline");
                    if (future) { require(idle.MetadataPending(), "future-file-not-consumed"); }
                    idle.RequestStop();
                    return true;
                }, &trace, true);
                const auto stats = idle.Read();
                const bool local = scenario == 2 || future;
                require(calls == (closed ? 0u : 1u) && claims == (future || closed ? 0u : 1u) &&
                    stats.Claims == claims && stats.Turns == calls && stats.BacklogTurns == (local ? 1u : 0u) &&
                    trace.BacklogTurn == local && stats.Stale == (scenario == 2 ? 1u : 0u) &&
                    stats.SignalToClaim.Samples == claims, "retry-never-counts-as-a-signal");
            }
        }

        // Even a full queue cannot revive a notice from before a relief pop.
        {
            const auto owner = std::make_unique<KernelMonitor>();
            auto& run = *owner;
            for (size_t i = 0; i < KmonDiagnosticThrottle; ++i)
            { require(run.QueueDiagnostic(KmonEvent{}), "fill-stale"); }
            const KmonAnalysisIdle::Notice old{KmonAnalysisIdle::Pressure, 0, ObservationPublicationNowUs()};
            require(run.CheckAnalysisIdle(old).Page, "current-pressure");
            std::shared_ptr<KmonEvent> item;
            require(run.PipelineEvents.PopObserved(&item, [&](size_t depth) noexcept
                { run.DiagnosticCursor.Removed(depth, ObservationPublicationNowUs()); }) &&
                run.QueueDiagnostic(KmonEvent{}) && !run.CheckAnalysisIdle(old).Page,
                "refill-does-not-authorize-old-notice");
        }

        // The same synthetic source, page, queue, rotation and 50 ms due
        // check on both sides. Only content notification differs. A late
        // opportunity falls through to the ordinary turn and stays visible.
        for (const bool notify : {false, true})
        {
            const auto owner = std::make_unique<KernelMonitor>();
            auto& run = *owner;
            run.ImageReferences = std::make_unique<Queue>();
            if (!notify) { run.ImageContents = std::make_unique<Queue>(Queue::Kind::Content); }
            run.NextPipelineStatusMs = UINT64_MAX;
            auto* work = KmonImageTestAccess::Find(run, path, Base, identity);
            require(work && work->Loaded, "owned-metadata");
            run.QueueImageReferenceContent(*work);
            require(work->ContentPreparationId != 0, "content-admission");
            wait([&] { return run.ImageContents->IsReady(work->ContentPreparationId); }, "owned-content");
            ObservationReadRouting route;
            route.Primary = &source; route.TargetId = L"synthetic:idle"; route.AddressSpaceId = L"synthetic:idle:user";
            uint64_t selected = 0, allowance = 0;
            bool pending = true;
            const auto start = ObservationPublicationNowUs();
            const auto begin = GetTickCount64();
            run.NextImageSweepMs = begin + 50;
            const auto service = [&](uint64_t end)
            {
                run.ServiceAnalysisBoundary([] { return GetTickCount64(); }, [&]
                {
                    const auto now = GetTickCount64();
                    auto inputs = run.AnalysisPending(now);
                    auto& images = inputs[static_cast<size_t>(Stage::Images)];
                    require(!images.Ready(), "absent-binding");
                    if (pending && now >= run.NextImageSweepMs) { images = {1, KmonAnalysisDependency::None, 25}; }
                    return inputs;
                }, [&](Stage stage, uint64_t slice)
                {
                    require(stage == Stage::Images && pending, "single-owned-image");
                    selected = GetTickCount64();
                    allowance = slice;
                    require(run.ScanExecutableImage(path, Base, identity, {}, 1, &route, false, slice) ==
                        CodeOwnership::OwnedVerified, "owned-comparison");
                    pending = false;
                }, end);
                return true;
            };
            uint64_t deadline = 0;
            run.AnalysisIdle->Window(200, run.NextImageSweepMs, true,
                [&](const KmonAnalysisIdle::Notice& hint)
                { return hint.Mask == KmonAnalysisIdle::Content && run.ImageContents->HasReady(); },
                [&](uint64_t end) { deadline = end; return service(end); });
            const auto after = GetTickCount64();
            const auto ordinary = ObservationPublicationNowUs();
            const bool fallback = pending;
            if (pending) { service(UINT64_MAX); }
            KernelMonitor::CapturedImageReads image;
            require(!pending && selected >= run.NextImageSweepMs && after >= begin + 200 &&
                run.CapturedImageReadSets.Pop(&image) && image.Io.Queued && image.Io.Reads.First && image.Io.Reads.Last &&
                !image.Io.Reads.Invalid && !run.ImageReadDrops.Snapshot().Total(), "complete-read-and-original-deadline");
            const auto lease = run.ImageContents->LastDeliveryForTest();
            require(lease.Id == work->LastContentPreparationId && lease.Episode == work->RetentionEpisode &&
                lease.ReadyUs <= start && start <= lease.TakenUs && lease.TakenUs <= *image.Io.Reads.First,
                "ordered-live-lease-and-read");
            if (!trials.empty()) { trials += L","; }
            trials += L"{\"notify\":" + std::wstring(notify ? L"true" : L"false") +
                L",\"ordinary\":" + (fallback ? L"true" : L"false") + L",\"begin_ms\":" + n(begin) +
                L",\"due_ms\":" + n(run.NextImageSweepMs) + L",\"deadline_ms\":" + n(deadline) +
                L",\"selected_ms\":" + n(selected) + L",\"allowance_ms\":" + n(allowance) + L",\"return_ms\":" + n(after) +
                L",\"ready_us\":" + n(lease.ReadyUs) + L",\"start_us\":" + n(start) + L",\"ordinary_us\":" + n(ordinary) +
                L",\"taken_us\":" + n(lease.TakenUs) + L",\"first_read_us\":" + n(*image.Io.Reads.First) +
                L",\"last_read_us\":" + n(*image.Io.Reads.Last) + L",\"queued_us\":" + n(*image.Io.Queued) +
                L",\"idle\":" + run.AnalysisIdle->Json() + L",\"scheduler\":" + run.AnalysisScheduling.Json(GetTickCount64()) + L"}";
        }
        passed = true;
    }
    catch (const std::exception& e) { std::fprintf(stderr, "[analysis.idle] FAIL %s\n", e.what()); }
    if (!DeleteFileW(file)) { passed = false; }
    if (!passed) { return false; }
    *diagnostics = L"{\"schema\":\"kn.analysis_idle_test.v4\",\"driver_loaded\":false,\"owned_pages_only\":true,"
        L"\"entry_backlog_idle\":[" + entryTrials + L"]," +
        L"\"fill_idle\":" + fillReport + L",\"backlog_idle\":" + backlogReport + L",\"writer_idle\":" + pressureReport + L",\"worker\":" + worker + L",\"metadata\":" + delivery +
        L",\"dispatch\":" + dispatch + L",\"pipeline\":" +
        status + L",\"stopped\":" + stopped + L",\"reset\":" + reset + L",\"trials\":[" + trials + L"]}";
    return true;
}

bool KmonImageSchedulingIntegrationSelfTest(std::wstring* diagnostics)
{
    unsigned checks = 0, failures = 0;
    const auto check = [&](bool passed, const char* name)
    {
        ++checks;
        if (!passed) { ++failures; std::fprintf(stderr, "[image.scheduler] FAIL %s\n", name); }
        return passed;
    };
    wchar_t temporary[MAX_PATH]{}, unique[MAX_PATH]{};
    if (!GetTempPathW(MAX_PATH, temporary) || !GetTempFileNameW(temporary, L"kni", 0, unique)) { return false; }
    if (!DeleteFileW(unique) || !CreateDirectoryW(unique, nullptr)) { return false; }
    const std::filesystem::path root = std::filesystem::absolute(unique);
    std::wstring pipeline = L"null", cancelled = L"null", unavailable = L"null", bounded = L"null", scenarios;
    try
    {
        // Actual production lookup, cursor, comparison and pipeline publication,
        // with owned reference files and a synthetic nonexecuting address space.
        Source source(L"synthetic:image-scheduler");
        auto disk = Fixture(&source.Bytes);
        disk.resize(0x2400, 0x90);
        uint32_t size = 0x3000;
        std::memcpy(disk.data() + 0x80 + offsetof(IMAGE_NT_HEADERS64, OptionalHeader.SizeOfImage), &size, sizeof(size));
        size = 0x2000;
        const size_t section = 0x80 + sizeof(IMAGE_NT_HEADERS64);
        std::memcpy(disk.data() + section + offsetof(IMAGE_SECTION_HEADER, Misc.VirtualSize), &size, sizeof(size));
        std::memcpy(disk.data() + section + offsetof(IMAGE_SECTION_HEADER, SizeOfRawData), &size, sizeof(size));
        const auto load = [&]()
        {
            source.Bytes.assign(0x3000, 0);
            std::copy(disk.begin(), disk.begin() + 0x400, source.Bytes.begin());
            std::copy(disk.begin() + 0x400, disk.end(), source.Bytes.begin() + 0x1000);
        };
        load();
        const auto path = root / L"two-pages.exe";
        if (!check(Write(path, disk), "owned-two-page-reference")) { throw std::runtime_error("fixture"); }
        ObservationIdentity identity; identity.BootId = L"synthetic:image-scheduler:boot"; identity.ProcessId = 42; identity.CreateTime = 1;
        ObservationReadRouting routing;
        routing.Primary = &source; routing.TargetId = L"synthetic:42:1"; routing.AddressSpaceId = L"synthetic:42:1:user";
        const auto owner = std::make_unique<KernelMonitor>();
        auto& monitor = *owner;
        monitor.Options.LogDirectory = (root / L"capture").wstring();
        check(KmonImageTestAccess::Scan(monitor, path.wstring(), Base, identity, {}, 1, &routing) == CodeOwnership::OwnedUnverified,
            "first-slice-leaves-tail-unknown");
        auto& work = monitor.ImageWork.begin()->second;
        const auto first = work.Scheduling;
        check(first.Seen && first.Pending && first.Attempted && first.Successful && first.ParserAttempted && first.ExactRead &&
            !first.Traversed && !first.GapFree && work.Sweep.NextRange == 1, "successful-slice-is-not-successful-traversal");
        check(KmonImageTestAccess::Scan(monitor, path.wstring(), Base, identity, {}, 1, &routing, false) == CodeOwnership::OwnedVerified,
            "continuation-completes-original-cursor");
        const auto complete = work.Scheduling;
        check(complete.GapFree && !complete.Pending && complete.FirstSeen == first.FirstSeen && complete.LastSeen == first.LastSeen &&
            complete.LastGapFreeEpisode == work.RetentionEpisode, "continuation-preserves-discovery-and-closes-qualified-debt");
        KmonImageTestAccess::Scan(monitor, path.wstring(), Base, identity, {}, 1, &routing);
        check(work.Scheduling.LastAttempt == complete.LastAttempt && work.Scheduling.FirstSeen == complete.FirstSeen &&
            !work.Scheduling.Pending && monitor.ImageTimings.Snapshot().DeferredTurn.Samples == 1, "rediscovery-does-not-renew-attempt-or-revisit");
        work.NextSweepDueMs = 0;
        source.FailAddress = Base + 0x1000;
        KmonImageTestAccess::Scan(monitor, path.wstring(), Base, identity, {}, 1, &routing, false);
        check(work.Scheduling.Pending && work.Scheduling.LastSuccess == complete.LastSuccess &&
            work.Scheduling.LastGapFree == complete.LastGapFree && work.Sweep.NextRange == 1, "failed-page-does-not-renew-success");
        source.FailAddress = 0;
        KmonImageTestAccess::Scan(monitor, path.wstring(), Base, identity, {}, 1, &routing, false);
        check(work.Sweep.Coverage.TraversalComplete && !work.Sweep.Coverage.Complete() && work.Scheduling.Pending &&
            work.Scheduling.LastGapFree == complete.LastGapFree, "traversed-with-gap-keeps-observation-debt");
        // Replacing the reference must preserve history but separate episodes.
        const auto oldEpisode = work.RetentionEpisode;
        ++disk[0x80 + offsetof(IMAGE_NT_HEADERS64, FileHeader.TimeDateStamp)];
        load();
        check(Write(path, disk), "replace-owned-reference");
        work.LastReferenceCheckMs = 0; work.NextSweepDueMs = 0;
        KmonImageTestAccess::Scan(monitor, path.wstring(), Base, identity, {}, 1, &routing, false);
        check(work.RetentionEpisode != oldEpisode && work.Scheduling.LastGapFreeEpisode == oldEpisode &&
            work.Scheduling.FirstSeen == first.FirstSeen && work.Scheduling.Pending && work.Sweep.NextRange == 1,
            "new-reference-cannot-inherit-old-episode-completion");
        KmonImageTestAccess::PrepareContent(monitor, work);
        monitor.StopRequested.store(true);
        const auto callsBeforeStop = source.Calls.size();
        const auto successBeforeStop = work.Scheduling.LastSuccess;
        const auto contentSuccessBeforeStop = work.ContentSuccessMs, contentFinishedBeforeStop = work.ContentFinishedMs;
        KmonImageTestAccess::Scan(monitor, path.wstring(), Base, identity, {}, 1, &routing, false);
        check(work.Scheduling.LastGapFreeEpisode == oldEpisode && work.Scheduling.Pending &&
            work.Scheduling.LastSuccess == successBeforeStop && source.Calls.size() == callsBeforeStop &&
            work.ContentCancelled && work.ContentSuccessMs == contentSuccessBeforeStop && work.ContentFinishedMs == contentFinishedBeforeStop &&
            monitor.ImageTimings.Snapshot(true).SuccessfulTurn.Samples == 0 && monitor.ImageTimings.Snapshot(true).FailedTurn.Samples == 1,
            "shutdown-cancellation-cannot-renew-success-or-call-target");
        cancelled = monitor.ImageSchedulingJson(GetTickCount64());
        // Controlled fixture restart: cancellation invalidated the partial
        // cursor, so two newly acquired pages are required for this episode.
        monitor.StopRequested.store(false); work.NextSweepDueMs = 0;
        check(work.Sweep.NextRange == 0, "cancelled-identity-invalidates-partial-cursor");
        KmonImageTestAccess::Scan(monitor, path.wstring(), Base, identity, {}, 1, &routing, false);
        check(work.Sweep.NextRange == 1 && work.Scheduling.Pending && work.Scheduling.LastGapFreeEpisode == oldEpisode,
            "first-recovery-slice-is-not-complete");
        KmonImageTestAccess::Scan(monitor, path.wstring(), Base, identity, {}, 1, &routing, false);
        check(work.Scheduling.LastGapFreeEpisode == work.RetentionEpisode && !work.Scheduling.Pending,
            "new-episode-completes-only-after-entire-recovery-traversal");
        monitor.DrainPipelineEvents(true);
        for (const auto& stored : monitor.Ring)
        {
            const auto& event = *stored;
            const auto found = event.Evidence.find(L"image_scheduling_json");
            if (event.Kind == L"coverage.pipeline" && found != event.Evidence.end()) { pipeline = found->second; }
        }
        check(pipeline != L"null" && mcpjson::ValidateDocument(pipeline) &&
            monitor.ImageTimings.Snapshot().FirstGapFreeAge.Samples == 1 &&
            monitor.ImageTimings.Snapshot().FirstExactReadAge.Samples == 1, "pipeline-publishes-once-only-discovery-milestones");

        const auto missingOwner = std::make_unique<KernelMonitor>();
        auto& missing = *missingOwner;
        const auto missingPath = root / L"missing.exe";
        KmonImageTestAccess::Scan(missing, missingPath.wstring(), Base, identity, {}, 1);
        auto& absent = missing.ImageWork.begin()->second;
        const auto failedAt = absent.LastAttemptMs;
        const auto pendingAt = absent.Scheduling.PendingSince;
        check(absent.Scheduling.Attempted && !absent.Scheduling.Successful && !absent.Scheduling.ParserAttempted &&
            missing.SelectImageSweepWork(absent.ReferenceRetryAfterMs - 1) == nullptr &&
            missing.SelectImageSweepWork(absent.ReferenceRetryAfterMs) == &absent, "failed-reference-retries-after-cooldown-without-rediscovery");
        KmonImageTestAccess::Scan(missing, missingPath.wstring(), Base, identity, {}, 1);
        check(absent.LastAttemptMs == failedAt && absent.Scheduling.PendingSince == pendingAt,
            "cooldown-rediscovery-keeps-old-pending-and-attempt");
        unavailable = missing.ImageSchedulingJson(GetTickCount64());
        check(Write(missingPath, disk), "reference-appears-after-initial-failure");
        absent.ReferenceRetryAfterMs = 0;
        const auto discoveryBeforeRetry = absent.Scheduling.LastSeen;
        check(missing.SelectImageSweepWork(GetTickCount64()) == &absent, "recovered-reference-selected-without-rediscovery");
        KmonImageTestAccess::Scan(missing, missingPath.wstring(), Base, identity, {}, 1, &routing, false);
        check(absent.Loaded && absent.Sweep.NextRange == 1 && absent.Scheduling.Successful &&
            absent.Scheduling.LastSeen == discoveryBeforeRetry && absent.Scheduling.PendingSince == pendingAt,
            "actual-retry-loads-and-advances-original-pending-work");

        // Controlled time models exercise the production selector. Old failures
        // remain old while successful observations renew their own debt origin.
        for (unsigned scenario = 0; scenario < 3; ++scenario)
        {
            const auto scheduledOwner = std::make_unique<KernelMonitor>();
            auto& scheduled = *scheduledOwner;
            std::wstring operations;
            const auto append = [&](const std::wstring& row) { if (!operations.empty()) { operations += L","; } operations += row; };
            const auto put = [&](unsigned id, uint64_t generation, uint64_t now)
            {
                const auto key = std::to_wstring(id);
                scheduled.ImageWork.erase(key);
                KernelMonitor::ImageVerificationWork entry;
                entry.Loaded = true; entry.Base = 0x10000 + id * 4096;
                entry.Identity.BootId = L"synthetic:scheduling";
                entry.Identity.ProcessId = 100 + id % 3; entry.Identity.CreateTime = generation;
                entry.Path = L"synthetic-image-" + key;
                entry.Sweep.LastCompleteMs = 1;
                entry.Scheduling.Discover(now);
                scheduled.WatchPids.insert(entry.Identity.ProcessId);
                scheduled.ImageWork.emplace(key, std::move(entry));
                append(L"{\"op\":\"put\",\"id\":" + key + L",\"generation\":" + std::to_wstring(generation) + L",\"now\":" + std::to_wstring(now) + L"}");
            };
            for (unsigned id = 0; id < 6; ++id) { put(id, 1, 100 + id); }
            std::set<uint32_t> served;
            for (unsigned turn = 0; turn < 96; ++turn)
            {
                const uint64_t now = 100000 + turn;
                if (scenario == 1 && turn % 3 == 0) { put(6 + turn / 3, 1, now); }
                if (scenario == 2 && turn % 5 == 0) { put(1 + (turn / 5) % 5, 2 + turn / 5, now); }
                auto* selected = scheduled.SelectImageSweepWork(now);
                if (!check(selected != nullptr, "nonempty-selector-makes-progress")) { break; }
                const auto id = static_cast<unsigned>((selected->Base - 0x10000) / 4096);
                served.insert(selected->Identity.ProcessId);
                selected->LastSweepMs = now;
                selected->Scheduling.Begin(now);
                selected->Scheduling.Finish(now, id == 0 ? KmonImageAttemptOutcome::Gaps : KmonImageAttemptOutcome::Observed,
                    id != 0, id != 0, 1);
                append(L"{\"op\":\"select\",\"now\":" + std::to_wstring(now) + L",\"id\":" + std::to_wstring(id) + L"}");
            }
            check(served.size() == 3 && scheduled.ImageDebtPriorityTurns == 24 &&
                !scheduled.ImageWork.at(L"0").Scheduling.Successful, "permanent-old-failure-cannot-consume-ordinary-rotation");
            if (!scenarios.empty()) { scenarios += L","; }
            scenarios += L"{\"name\":" + mcpjson::Quote(scenario == 0 ? L"fixed" : scenario == 1 ? L"growing" : L"delete_reuse") +
                L",\"operations\":[" + operations + L"],\"report\":" + scheduled.ImageSchedulingJson(100096) + L"}";
        }

        const auto boundedOwner = std::make_unique<KernelMonitor>();
        auto& limited = *boundedOwner;
        for (unsigned i = 0; i < 70; ++i)
        {
            KernelMonitor::ImageVerificationWork entry;
            entry.Identity = identity; entry.Base = 0x10000 + i * 4096;
            entry.Path = i == 0 ? std::wstring(70000, L'x') : L"synthetic:bounded-" + std::to_wstring(i);
            entry.Scheduling.Discover(10 + i);
            limited.ImageWork.emplace(std::to_wstring(i), std::move(entry));
        }
        bounded = limited.ImageSchedulingJson(1000);
        check(Array(bounded, L"details").size() == 64 && Text(bounded, L"details_omitted") == L"6" &&
            Raw(bounded, L"details").size() <= 65538 && bounded.find(std::wstring(70000, L'x')) == std::wstring::npos,
            "bounded-json-omits-exact-long-scope-with-denominator");
        const auto invalid = limited.ImageSchedulingJson(0);
        check(Text(invalid, L"snapshot_invalid_clocks") == L"70" && Text(invalid, L"max_resident_observation_debt_ms") == L"0",
            "future-discovery-cannot-underflow-debt");

        KmonImageObservationDebt history;
        check(!history.Begin(0) && history.Discover(0) && history.Begin(1) &&
            history.Finish(2, KmonImageAttemptOutcome::Gaps, true, false, 1) && history.Traversed && !history.Successful &&
            !history.GapFree && history.Pending && history.DebtSince() == 0, "zero-clock-origin-and-gapped-traversal");
        check(history.Discover(10) && !history.Discover(9) && !history.Begin(9) && history.Begin(11) &&
            !history.Finish(10, KmonImageAttemptOutcome::Observed, true, true, 1) && !history.Successful,
            "invalid-clock-cannot-create-success");
        history.Finish(12, KmonImageAttemptOutcome::Observed, true, true, 1);
        history.Begin(13); history.Finish(14, KmonImageAttemptOutcome::Fault, true, true, 2);
        check(history.LastSuccess == 12 && history.LastTraversal == 12 && history.LastGapFree == 12 && history.Pending &&
            history.LastGapFreeEpisode == 1, "fault-cannot-renew-prior-completed-sweep");
        KmonImageTimings clocked;
        ExecutableSweepTiming invalidTiming; invalidTiming.InvalidBudgetClock = true;
        clocked.Turn(4, 5, invalidTiming, KmonImageAttemptOutcome::Gaps, false);
        clocked.Lookup(6, 5, false, false);
        check(clocked.Snapshot().InvalidClocks == 2 && clocked.Snapshot().FailedTurn.Samples == 0,
            "invalid-clock-samples-excluded");
        clocked.Reset();
        check(clocked.Snapshot().InvalidClocks == 0, "new-session-resets-owned-histograms");
    }
    catch (const std::exception&) { check(false, "owned-fixture-exception"); }
    std::error_code ec;
    // Exclusively created absolute fixture root; never a supplied directory.
    std::filesystem::remove_all(root, ec);
    check(!ec && !std::filesystem::exists(root), "owned-fixture-cleanup");
    if (diagnostics != nullptr)
    {
        *diagnostics = L"{\"schema\":\"kn.image_scheduler_test.v1\",\"corpus\":\"owned_files_synthetic_target_and_time\","
            L"\"driver_loaded\":false,\"passed\":" + std::wstring(failures == 0 ? L"true" : L"false") +
            L",\"checks\":" + std::to_wstring(checks) + L",\"pipeline\":" + pipeline + L",\"cancelled\":" + cancelled + L",\"unavailable\":" + unavailable +
            L",\"bounded\":" + bounded + L",\"scenarios\":[" + scenarios + L"]}";
    }
    std::fprintf(stderr, "[image.scheduler] checks=%u failed=%u\n", checks, failures);
    return failures == 0;
}

bool KmonPublicationSchedulingIntegrationSelfTest(std::wstring* diagnostics)
{
    unsigned checks = 0, failures = 0;
    const auto check = [&](bool ok, const char* name)
    { ++checks; if (!ok) { ++failures; std::fprintf(stderr, "[publication.writer] FAIL %s\n", name); } return ok; };
    wchar_t temporary[MAX_PATH]{}, unique[MAX_PATH]{};
    if (!GetTempPathW(MAX_PATH, temporary) || !GetTempFileNameW(temporary, L"knw", 0, unique)) { return false; }
    if (!DeleteFileW(unique) || !CreateDirectoryW(unique, nullptr)) { return false; }
    const std::filesystem::path root = std::filesystem::absolute(unique);
    std::wstring normal = L"null", stopped = L"null", receipts, pageRuns, initialPages = L"null", initialIo;
    std::wstring collection = L"null", failedCollection = L"null", openCollection = L"null", emptyCollection = L"null";
    std::wstring closedWithFailure = L"null", noFilesCollection = L"null";
    std::wstring auxiliaryCollection = L"null", idleWriter = L"null";
    bool recoveredClosed = false;
    std::wstring artifactRuns, sweepRuns, openArtifacts = L"null";
    try
    {
        const auto owner = std::make_unique<KernelMonitor>();
        auto& monitor = *owner;
        const auto store = root / L"private";
        if (!check(InitializeEvidencePrivateStore(store.wstring(), false).Initialized, "owned-private-store")) { throw std::runtime_error("store"); }
        monitor.Options.LogDirectory = store.wstring();
        Source source(L"synthetic:publication-writer");
        const auto disk = Fixture(&source.Bytes);
        const auto reference = root / L"reference.exe";
        if (!check(Write(reference, disk), "owned-reference")) { throw std::runtime_error("reference"); }
        ObservationIdentity synthetic; synthetic.BootId = L"synthetic:writer:boot"; synthetic.ProcessId = 42; synthetic.CreateTime = 1;
        ObservationReadRouting routing;
        routing.Primary = &source; routing.TargetId = L"synthetic:42:1"; routing.AddressSpaceId = L"synthetic:42:1:user";
        check(KmonImageTestAccess::Scan(monitor, reference.wstring(), Base, synthetic, {}, 16, &routing) == CodeOwnership::OwnedVerified,
            "actual-image-acquisition-queued");

        auto* allocation = static_cast<uint8_t*>(VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        const auto release = [](uint8_t* memory) { if (memory) { VirtualFree(memory, 0, MEM_RELEASE); } };
        std::unique_ptr<uint8_t, decltype(release)> memory(allocation, release);
        if (allocation == nullptr) { throw std::runtime_error("memory"); }
        std::fill(allocation, allocation + 4096, uint8_t{0x31});
        const auto identity = ObserveProcessIdentity(GetCurrentProcessId(), GetCurrentProcess());
        check(monitor.QueueCapture(L"owned_writer_page", reinterpret_cast<uint64_t>(allocation), 4096, identity, 0, nullptr),
            "actual-native-page-admitted");
        monitor.CaptureStopping.store(true); monitor.CaptureLoop();
        check(monitor.CapturedPages.Size() == 1 && monitor.CaptureReadBytes.load() == 4096, "actual-page-acquisition-finished");
        ObservationContext context; context.Identity = identity;
        check(monitor.QueueCapturedBytes(L"owned_historical_bytes", reinterpret_cast<uint64_t>(allocation), context, {0x31, 0x31}) != 0,
            "opaque-existing-bytes-admitted-with-unknown-acquisition");

        EvidenceBundle bundle;
        bundle.Acquisition = L"local_user_reader";
        bundle.CaptureStartedMs = GetTickCount64();
        KmonHuntReference target;
        target.Context.Identity = identity; target.Context.MonotonicMs = GetTickCount64();
        target.Context.Timestamp = ObservationFileTime(); target.Context.Source = L"owned_writer_fixture";
        target.Context.DependencyGroup = L"owned_fixture_memory"; target.Context.Ownership = CodeOwnership::UnownedExecutable;
        target.Address = target.Root = reinterpret_cast<uint64_t>(allocation);
        const auto pointer = target.Address; target.Slot = reinterpret_cast<uint64_t>(&pointer);
        target.Role = L"manifest_vtable"; target.SlotStable = true;
        std::vector<uint8_t> head(32), slot(8); SIZE_T headRead = 0, slotRead = 0;
        KmonArtifactReads nativeReads;
        check(nativeReads.Observe(head.size(), [&]
            { return ReadProcessMemory(GetCurrentProcess(), allocation, head.data(), head.size(), &headRead) && headRead == head.size(); }) &&
            nativeReads.Observe(slot.size(), [&]
            { return ReadProcessMemory(GetCurrentProcess(), &pointer, slot.data(), slot.size(), &slotRead) && slotRead == slot.size(); }),
            "owned-native-bundle-inputs");
        bundle.Spans = {{target.Address, 32, L"target_head", L"valid", head}, {target.Slot, 8, L"pointer_slot", L"valid", slot}};
        bundle.CaptureEndedMs = GetTickCount64(); bundle.ReferenceConsistent = true;
        check(monitor.HuntIndex.Observe(target, GetTickCount64(), &bundle.Receipt) != 0, "owned-bundle-receipt");
        check(monitor.QueueEvidenceBundle(bundle, {bundle.CaptureStartedMs, bundle.CaptureEndedMs, true}, {}, {}, {}, nativeReads) != 0, "live-bundle-acquisition-window");
        auto artifact = std::make_shared<PendingIrpEvidenceArtifact>();
        const std::string raw = "{\"schema\":\"kn.irp_capture.v2\",\"owned_writer_fixture\":true}";
        artifact->Bytes.assign(raw.begin(), raw.end()); artifact->Sha256 = ContentHash::Bytes(artifact->Bytes);
        // This is a serialization/publication control, not a live IRP read.
        check(monitor.QueueIrpCapture(artifact), "synthetic-raw-irp-with-unknown-acquisition");
        check(DeleteFileW(reference.c_str()) != FALSE, "reference-source-removed-before-writer");
        memory.reset();
        const auto before = monitor.PublicationPending(GetTickCount64());
        check(before[0].Count == 1 && before[1].Count == 1 && before[2].Count == 1 && before[3].Count == 2,
            "all-four-production-queues-ready-before-writer");
        monitor.CaptureWriter = std::thread(&KernelMonitor::CaptureWriterLoop, &monitor);
        const auto deadline = GetTickCount64() + 10000;
        bool completed = false;
        do
        {
            uint64_t attempts = 0;
            for (size_t i = 0; i < 4; ++i) { attempts += monitor.PublicationTimings.Snapshot(static_cast<KmonPublicationFamily>(i)).Attempts; }
            completed = attempts == 5;
            if (!completed) { std::this_thread::yield(); }
        } while (!completed && GetTickCount64() < deadline);
        openArtifacts = monitor.PublicationTimings.ArtifactJson(monitor.EvidenceCollectionEpoch.load());
        openCollection = monitor.PublicationTimings.CollectionJson(std::to_wstring(monitor.EvidenceCollectionEpoch.load()), GetTickCount64());
        check(openCollection.find(L"\"publication_outcome\":\"incomplete\"") != std::wstring::npos &&
            openCollection.find(L"\"writer_end_ms\":null") != std::wstring::npos, "finished-jobs-are-not-a-closed-collection");
        monitor.RequestWriterStop(); monitor.CaptureWriter.join();
        check(completed && monitor.CaptureWriterDone.load(), "writer-completion-observed-before-stop");
        // Reopen primary files and the exact journal member after the writer
        // drops its leases. No path is taken from serialized test output.
        const auto artifacts = [&](const wchar_t* name, KernelMonitor& run, size_t expected)
        {
            run.DrainPipelineEvents(true);
            const auto directory = std::filesystem::path(run.Options.LogDirectory);
            const auto collectionId = std::to_wstring(run.EvidenceCollectionEpoch.load());
            const auto journal = directory / L"collections" / collectionId;
            std::wstring summary, io;
            size_t count = 0, reopened = 0, members = 0;
            for (const auto& stored : run.Ring)
            {
                const auto& event = *stored;
                const auto totals = event.Evidence.find(L"artifact_publication_json");
                if (totals != event.Evidence.end()) { summary = totals->second; }
                const auto find = event.Evidence.find(L"artifact_io_json");
                if (find == event.Evidence.end()) { continue; }
                const auto& row = find->second;
                const auto& receipt = event.Evidence.at(L"publication_timing_json");
                const auto id = Text(receipt, L"id");
                const auto family = Text(receipt, L"family");
                const bool image = family == L"image_reads";
                ++count;
                if (!io.empty()) { io += L","; }
                io += row;
                check(!id.empty() && Text(row, L"collection_id") == collectionId && Text(row, L"id") == id &&
                    Text(row, L"family") == family && Raw(row, L"timeline_valid") == L"true" &&
                    Raw(row, L"writer_shutdown") == Raw(receipt, L"shutdown") &&
                    (Raw(receipt, L"complete") == L"true") == (Text(row, L"outcome") == L"complete") &&
                    (Raw(receipt, L"file_ms") != L"null") == (Raw(row, L"file_published") == L"true") &&
                    (Raw(receipt, L"journal_ms") != L"null") == (Raw(row, L"journal_committed") == L"true"),
                    "artifact-matches-original-job-receipt");
                if (Raw(row, L"file_published") != L"true") { continue; }
                const auto filename = image ? L"reads-" + collectionId + L"-" + id + L".knreads" :
                    L"case-" + collectionId + L"-" + id + L".kncase";
                const auto file = directory / (image ? L"image-reads" : L"cases") / filename;
                std::ifstream input(file, std::ios::binary);
                const std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
                const auto digest = ContentHash::Bytes(bytes);
                check(input.is_open() && !input.bad() && !bytes.empty() && digest.size() == 64 &&
                    digest == Text(row, L"file_sha256"), "artifact-physical-file-hash");
                input.close();
                ++reopened;
                if (!image)
                {
                    EvidenceBundle parsed;
                    check(LoadEvidenceBundle(file.wstring(), &parsed, nullptr) && parsed.CollectionId == collectionId &&
                        parsed.Spans.size() == 2 && parsed.Spans[0].Bytes == head && parsed.Spans[1].Bytes == slot,
                        "reopened-bundle-retains-owned-reads");
                    continue;
                }
                std::wstring archive;
                check(ReadAnalystSnapshot(file.wstring(), &archive, nullptr) && !Raw(Raw(archive, L"payload"), L"reads").empty(),
                    "reopened-image-retains-read-set");
                if (Raw(row, L"journal_committed") != L"true") { continue; }
                const auto sequence = Text(row, L"segment_sequence");
                if (sequence.empty() || sequence.size() > 20) { throw std::runtime_error("segment sequence"); }
                const auto segment = journal / L"journal-segments" / (std::wstring(20 - sequence.size(), L'0') + sequence + L".knjseg");
                std::wstring record;
                check(ReadAnalystSnapshot(segment.wstring(), &record, nullptr), "reopen-committed-segment");
                const auto payload = Raw(record, L"payload");
                const auto transaction = Raw(payload, L"transaction");
                size_t matches = 0;
                for (const auto& member : Array(transaction, L"members"))
                {
                    if (Text(member, L"path") == L"image-reads/" + filename && Text(member, L"sha256") == digest) { ++matches; }
                }
                check(Text(payload, L"collection_id") == collectionId && Text(payload, L"sequence") == sequence &&
                    Text(transaction, L"kind") == family && Text(transaction, L"id") == id && matches == 1,
                    "reopened-journal-transaction-contains-this-physical-file-once");
                members += matches;
            }
            check(!summary.empty() && run.CaptureWriterDone.load() && count == expected && !run.CollectionLost.load(),
                "artifact-summary-and-receipts-after-join");
            const bool closed = run.ImageJournalClosed.load();
            if (closed) { check(RecoverEvidenceJournal(journal.wstring(), false).Closed, "artifact-closed-journal-recovery"); }
            if (!artifactRuns.empty()) { artifactRuns += L","; }
            artifactRuns += L"{\"name\":" + mcpjson::Quote(name) + L",\"summary\":" + summary +
                L",\"io\":[" + io + L"],\"reopened\":" + std::to_wstring(reopened) +
                L",\"verified_members\":" + std::to_wstring(members) + L",\"journal_closed\":" + (closed ? L"true" : L"false") + L"}";
        };
        artifacts(L"mixed", monitor, 2);
        for (const auto& stored : monitor.Ring)
        {
            const auto& event = *stored;
            const auto pageSummary = event.Evidence.find(L"page_publication_json");
            if (pageSummary != event.Evidence.end()) { initialPages = pageSummary->second; }
            const auto pageTime = event.Evidence.find(L"page_io_json");
            if (pageTime != event.Evidence.end()) { if (!initialIo.empty()) { initialIo += L","; } initialIo += pageTime->second; }
            const auto summary = event.Evidence.find(L"publication_scheduling_json");
            if (summary != event.Evidence.end()) { normal = summary->second; }
            const auto closure = event.Evidence.find(L"collection_timing_json");
            if (closure != event.Evidence.end()) { collection = closure->second; }
            const auto receipt = event.Evidence.find(L"publication_timing_json");
            if (receipt != event.Evidence.end()) { if (!receipts.empty()) { receipts += L","; } receipts += receipt->second; }
        }
        check(normal != L"null" && Array(L"{\"rows\":[" + receipts + L"]}", L"rows").size() == 5,
            "actual-writer-publishes-summary-and-per-job-times");
        const auto recovery = RecoverEvidenceJournal((store / L"collections" / std::to_wstring(monitor.EvidenceCollectionEpoch.load())).wstring(), false);
        recoveredClosed = recovery.Closed;
        check(recoveredClosed && monitor.ImageJournalClosed.load() && monitor.IrpJournalLedgerCommitted.load() &&
            collection.find(L"\"publication_outcome\":\"complete\"") != std::wstring::npos &&
            collection.find(L"\"acquisition_to_successful_close_ms\":null") != std::wstring::npos,
            "actual-closed-journal-does-not-invent-unknown-acquisition-times");
        for (size_t i = 0; i < 4; ++i)
        {
            const auto count = monitor.PublicationTimings.Snapshot(static_cast<KmonPublicationFamily>(i));
            check(count.Attempts == (i == 3 ? 2u : 1u) && count.Complete == count.Attempts && count.Partial == 0 && count.Failed == 0 &&
                count.Files == count.Attempts && count.Journals == (i == 0 || i == 2 ? 1u : 0u) && count.InvalidClocks == 0,
                "family-specific-file-and-journal-completion");
        }
        check(monitor.PublicationTimings.Snapshot(KmonPublicationFamily::Page).UnknownAcquisition == 1 &&
            monitor.PublicationTimings.Snapshot(KmonPublicationFamily::Irp).UnknownAcquisition == 1 && monitor.CapturedFiles.size() == 2,
            "unknown-origins-remain-unknown-after-success");
        for (const auto& file : monitor.CapturedFiles)
        {
            std::ifstream input(file, std::ios::binary);
            const std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
            check((bytes.size() == 4096 || bytes.size() == 2) && std::all_of(bytes.begin(), bytes.end(), [](uint8_t value) { return value == 0x31; }),
                "durable-page-bytes-survive-original-memory-removal");
        }

        // Keep the same writer and destination through collisions, a
        // missing directory and a non-directory blocking its replacement.
        {
            const auto probeOwner = std::make_unique<KernelMonitor>();
            auto& probe = *probeOwner;
            const auto location = root / L"page-directory" / L"nested";
            const auto folder = location / L"captures";
            probe.Options.LogDirectory = location.wstring();
            const auto publish = [&](uint64_t id, uint8_t value, bool expected)
            {
                KernelMonitor::CapturedPage page;
                page.Context = context;
                page.Id = id;
                page.RequestedBytes = 1;
                page.Bytes.push_back(value);
                const auto result = probe.PersistCapturedPage(page);
                std::shared_ptr<KmonEvent> event;
                if (!check(result.Complete == expected && result.FilePublished == expected &&
                    page.Io.Outcome == (expected ? KmonPageWriteOutcome::Published : KmonPageWriteOutcome::Create) &&
                    page.Io.WriteOk == expected && page.Io.FlushOk == expected && page.Io.CloseOk == expected &&
                    probe.PipelineEvents.Pop(&event) && event && event->Kind == L"coverage.capture" &&
                    event->Evidence.at(L"persistence") == (expected ? L"complete" : L"failed") &&
                    event->Evidence.at(L"capture_path").empty() == !expected,
                    "page-create-result-and-consumer-agree")) { throw std::runtime_error("create control"); }
                return std::filesystem::path(event->Evidence.at(L"capture_path"));
            };
            const auto original = publish(1, 0x21, true);
            const auto next = publish(2, 0x22, true);
            publish(1, 0x7f, false);
            const auto matches = [](const std::filesystem::path& path, int value)
            {
                std::ifstream input(path, std::ios::binary);
                return input.is_open() && input.get() == value && input.peek() == std::char_traits<char>::eof() && !input.bad();
            };
            check(original.parent_path() == folder && next.parent_path() == folder &&
                matches(original, 0x21) && matches(next, 0x22) && probe.CapturedBytes == 2 &&
                probe.CapturedFiles.size() == 2 && probe.CaptureFailed.load() == 1, "collision-preserves-first-page");
            std::filesystem::rename(folder, location / L"earlier");
            const auto recreated = publish(3, 0x23, true);
            check(recreated.parent_path() == folder && matches(recreated, 0x23), "recreate-removed-page-directory");
            std::filesystem::rename(folder, location / L"moved");
            if (!Write(folder, {0x55})) { throw std::runtime_error("page blocker"); }
            publish(4, 0x24, false);
            check(matches(folder, 0x55) && probe.CapturedBytes == 3 && probe.CaptureFailed.load() == 2,
                "directory-blocker-unchanged-and-reservation-released");
            if (!std::filesystem::remove(folder)) { throw std::runtime_error("remove owned blocker"); }
            check(matches(publish(4, 0x24, true), 0x24) && probe.CapturedBytes == 4 && probe.CapturedFiles.size() == 4 &&
                probe.CaptureFailed.load() == 2 && !probe.PipelineEvents.Size(), "retry-after-page-directory-recovery");
        }

        // Each offset has its own content. Check the actual files against
        // those bytes after giving up the original virtual memory.
        const auto pages = [&](const wchar_t* name, bool concurrent, bool drain, bool block, bool budget)
        {
            const auto pageOwner = std::make_unique<KernelMonitor>();
            auto& run = *pageOwner;
            const auto directory = root / name;
            run.Options.LogDirectory = directory.wstring();
            std::filesystem::create_directories(directory);
            if (block && !Write(directory / L"captures", {0x41})) { throw std::runtime_error("page blocker"); }
            const size_t count = drain ? 2 : 32;
            std::unique_ptr<uint8_t, decltype(release)> bytes(static_cast<uint8_t*>(VirtualAlloc(nullptr,
                count * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)), release);
            if (!bytes) { throw std::runtime_error("page allocation"); }
            for (size_t i = 0; i < count; ++i)
            { std::fill_n(bytes.get() + i * 4096, 4096, static_cast<uint8_t>(0x41 + i)); }
            if (!run.QueueCapture(L"owned_page_publication", reinterpret_cast<uint64_t>(bytes.get()),
                count * 4096, identity, 0, nullptr)) { throw std::runtime_error("page request"); }

            const auto waitUntil = [](auto completed)
            {
                const auto until = GetTickCount64() + 15000;
                while (!completed() && GetTickCount64() < until) { std::this_thread::yield(); }
                return completed();
            };
            if (concurrent) { run.CaptureWriter = std::thread(&KernelMonitor::CaptureWriterLoop, &run); }
            bool acquired = false;
            try
            {
                if (drain)
                {
                    run.CaptureStopping.store(true);
                    run.CaptureLoop();
                    acquired = run.CaptureTraversed.load() == 1;
                }
                else
                {
                    run.CaptureWorker = std::thread(&KernelMonitor::CaptureLoop, &run);
                    acquired = waitUntil([&] { return run.CaptureTraversed.load() == 1; });
                    run.CaptureStopping.store(true);
                    run.CaptureWorker.join();
                }
            }
            catch (...)
            {
                run.CaptureStopping.store(true);
                if (run.CaptureWorker.joinable()) { run.CaptureWorker.join(); }
                run.RequestWriterStop();
                if (run.CaptureWriter.joinable()) { run.CaptureWriter.join(); }
                throw;
            }
            bytes.reset();
            const bool queued = acquired && run.CaptureReadBytes.load() == count * 4096 &&
                (concurrent || run.CapturedPages.Size() == count);
            bool finished = false;
            if (drain)
            {
                // Simulate a competing reservation after admission, before dispatch.
                if (budget) { run.CapturedBytes = 256ull * 1024 * 1024; }
                run.RequestWriterStop();
                run.CaptureWriterLoop();
                finished = run.PublicationTimings.Snapshot(KmonPublicationFamily::Page, true).Attempts == count;
            }
            else
            {
                if (!concurrent) { run.CaptureWriter = std::thread(&KernelMonitor::CaptureWriterLoop, &run); }
                finished = waitUntil([&]
                { return run.PublicationTimings.Snapshot(KmonPublicationFamily::Page).Attempts == count; });
                run.RequestWriterStop();
                run.CaptureWriter.join();
            }
            check(queued && finished && run.CaptureWriterDone.load() && run.CapturedPages.Size() == 0,
                "page-work-observed-and-drained");
            run.DrainPipelineEvents(true);
            std::wstring io, summary = L"null", files;
            size_t witnesses = 0, captures = 0;
            const bool expected = !block && !budget;
            for (const auto& stored : run.Ring)
            {
                const auto& event = *stored;
                const auto& fields = event.Evidence;
                const auto totals = fields.find(L"page_publication_json");
                if (totals != fields.end()) { summary = totals->second; }
                const auto timing = fields.find(L"page_io_json");
                if (timing != fields.end())
                {
                    if (!io.empty()) { io += L","; }
                    io += timing->second;
                    ++witnesses;
                }
                if (event.Kind != L"coverage.capture" || fields.count(L"capture_path") == 0) { continue; }
                ++captures;
                const auto& path = fields.at(L"capture_path");
                const auto& offset = fields.at(L"chunk_offset");
                const auto index = std::stoull(offset) / 4096;
                const auto id = fields.at(L"capture_id") + L":" + offset;
                const std::vector<uint8_t> original(4096, static_cast<uint8_t>(0x41 + index));
                const auto hash = ContentHash::Bytes(original);
                check(index < count && hash.size() == 64 && hash == fields.at(L"capture_sha256") &&
                    fields.at(L"capture_collection_id") == std::to_wstring(run.EvidenceCollectionEpoch.load()) &&
                    fields.at(L"persistence") == (expected ? L"complete" : L"failed") && path.empty() != expected,
                    "page-identity-content-and-outcome");
                if (expected)
                {
                    std::ifstream input(path, std::ios::binary);
                    const std::vector<uint8_t> actual((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
                    check(input.is_open() && !input.bad() && actual == original, "reopened-page-matches-original-offset");
                }
                if (!files.empty()) { files += L","; }
                files += L"{\"id\":" + mcpjson::Quote(id) + L",\"sha256\":" + mcpjson::Quote(hash) +
                    L",\"persisted\":" + (path.empty() ? L"false" : L"true") + L"}";
            }
            check(summary != L"null" && witnesses == count && captures == count &&
                run.CapturedFiles.size() == (expected ? count : 0) && run.CollectionLost.load() == 0 &&
                run.CapturedBytes == (budget ? 256ull * 1024 * 1024 : expected ? count * 4096 : 0) &&
                run.CaptureFailed.load() == (expected ? 0 : count) &&
                (!budget || std::filesystem::is_empty(directory / L"captures")) &&
                (!block || std::filesystem::is_regular_file(directory / L"captures")),
                "page-events-and-files-reconcile");
            if (!pageRuns.empty()) { pageRuns += L","; }
            pageRuns += L"{\"name\":" + mcpjson::Quote(name) + L",\"summary\":" + summary +
                L",\"io\":[" + io + L"],\"captures\":[" + files + L"]}";
        };
        pages(L"concurrent", true, false, false, false);
        pages(L"deferred", false, false, false, false);
        pages(L"drain", false, true, false, false);
        pages(L"blocked", false, true, true, false);
        pages(L"budget", false, true, false, true);

        const auto failedOwner = std::make_unique<KernelMonitor>();
        auto& failed = *failedOwner;
        const auto failureStore = root / L"partial";
        failed.StopRequested.store(true); // Partial startup has not joined producers yet.
        const auto emptyBeforeShutdown = failed.PublicationPending(GetTickCount64());
        check(std::all_of(emptyBeforeShutdown.begin(), emptyBeforeShutdown.end(), [](const auto& item) { return item.Count == 0; }) &&
            !failed.PublicationDrainComplete(), "stop-request-before-producer-join-cannot-close-empty-writer");
        std::filesystem::create_directories(failureStore);
        check(Write(failureStore / L"collections", {0x78}), "block-journal-with-owned-file");
        failed.Options.LogDirectory = failureStore.wstring();
        auto operation = std::make_shared<ObservationReadOperation>(L"synthetic:writer-gap", routing.TargetId, routing.AddressSpaceId);
        ObservationReadRouter router(routing, operation); std::vector<uint8_t> observed;
        KmonArtifactReads failedReads;
        failedReads.Shutdown = true;
        const auto failedStart = GetTickCount64();
        check(failedReads.Observe(32, [&] { return router.ReadExact(Base, 32, &observed); }) &&
            failed.QueueImageReadSet(router.Snapshot(), synthetic, L"synthetic", Base, nullptr, L"", nullptr, nullptr, nullptr,
                0, {failedStart, GetTickCount64(), true}, failedReads) != 0,
            "raw-image-queued-before-journal-failure");
        failed.CapturedBytes = 256ull * 1024 * 1024;
        check(failed.QueueCapturedBytes(L"owned_budget_failure", Base, context, {0x31}) != 0, "queue-page-before-budget-failure");
        failed.RequestWriterStop();
        check(!failed.PublicationDrainComplete(), "stale-empty-dispatch-snapshot-cannot-discard-final-enqueue");
        failed.CaptureWriterLoop();
        artifacts(L"blocked_journal", failed, 1);
        check(failed.PublicationDrainComplete(), "joined-producers-and-fresh-empty-queues-permit-close");
        const auto partial = failed.PublicationTimings.Snapshot(KmonPublicationFamily::Image, true);
        const auto rejected = failed.PublicationTimings.Snapshot(KmonPublicationFamily::Page, true);
        check(partial.Attempts == 1 && partial.Partial == 1 && partial.Files == 1 && partial.Journals == 0 && partial.Complete == 0,
            "raw-file-success-cannot-be-counted-as-journal-success");
        check(rejected.Failed == 1 && rejected.Files == 0 && rejected.Complete == 0 &&
            failed.PublicationTimings.Snapshot(KmonPublicationFamily::Page).Attempts == 0, "failed-shutdown-does-not-enter-normal-success");
        stopped = failed.PublicationTimings.Json(failed.PublicationPending(GetTickCount64()), GetTickCount64());
        failedCollection = failed.PublicationTimings.CollectionJson(std::to_wstring(failed.EvidenceCollectionEpoch.load()), GetTickCount64());
        check(!failed.ImageJournalClosed.load() && failedCollection.find(L"\"publication_outcome\":\"partial\"") != std::wstring::npos,
            "files-preserved-with-failed-journal-close-remain-partial");

        const auto emptyOwner = std::make_unique<KernelMonitor>();
        auto& empty = *emptyOwner;
        empty.Options.LogDirectory = (root / L"empty").wstring();
        std::filesystem::create_directories(empty.Options.LogDirectory);
        empty.RequestWriterStop(); empty.CaptureWriterLoop();
        emptyCollection = empty.PublicationTimings.CollectionJson(std::to_wstring(empty.EvidenceCollectionEpoch.load()), GetTickCount64());
        check(empty.ImageJournalClosed.load() && emptyCollection.find(L"\"publication_outcome\":\"empty\"") != std::wstring::npos &&
            emptyCollection.find(L"\"acquisition_to_successful_close_ms\":null") != std::wstring::npos,
            "empty-writer-has-closure-without-a-successful-acquisition-sample");

        const auto gapOwner = std::make_unique<KernelMonitor>();
        auto& gap = *gapOwner;
        gap.Options.LogDirectory = (root / L"closed-gap").wstring();
        std::filesystem::create_directories(gap.Options.LogDirectory);
        gap.CapturedBytes = 256ull * 1024 * 1024;
        check(gap.QueueCapturedBytes(L"owned_closed_gap", Base, context, {0x31}) != 0, "admit-job-before-failed-write-and-successful-close");
        gap.RequestWriterStop(); gap.CaptureWriterLoop();
        closedWithFailure = gap.PublicationTimings.CollectionJson(std::to_wstring(gap.EvidenceCollectionEpoch.load()), GetTickCount64());
        const auto gapRecovered = RecoverEvidenceJournal((std::filesystem::path(gap.Options.LogDirectory) / L"collections" /
            std::to_wstring(gap.EvidenceCollectionEpoch.load())).wstring(), false);
        check(gapRecovered.Closed && gap.CaptureFailed.load() == 1 &&
            closedWithFailure.find(L"\"publication_outcome\":\"partial\"") != std::wstring::npos &&
            closedWithFailure.find(L"\"closure_outcome\":\"complete\"") != std::wstring::npos, "recovered-closure-does-not-erase-failed-job");

        const auto blockedOwner = std::make_unique<KernelMonitor>();
        auto& blocked = *blockedOwner;
        blocked.Options.LogDirectory = (root / L"blocked-directory").wstring();
        check(Write(blocked.Options.LogDirectory, {0x78}) && blocked.QueueCapturedBytes(L"owned_failed", Base, context, {0x31}) != 0,
            "owned-file-blocks-all-publication-directories");
        blocked.RequestWriterStop(); blocked.CaptureWriterLoop();
        noFilesCollection = blocked.PublicationTimings.CollectionJson(std::to_wstring(blocked.EvidenceCollectionEpoch.load()), GetTickCount64());
        check(!blocked.ImageJournalClosed.load() && noFilesCollection.find(L"\"publication_outcome\":\"failed\"") != std::wstring::npos,
            "no-preserved-publication-is-a-failed-collection");

        const auto auxiliaryOwner = std::make_unique<KernelMonitor>();
        auto& auxiliary = *auxiliaryOwner;
        const auto auxiliaryStore = root / L"auxiliary-only";
        std::filesystem::create_directories(auxiliaryStore / L"image-reads");
        auxiliary.Options.LogDirectory = auxiliaryStore.wstring();
        check(Write(reference, disk) && KmonImageTestAccess::Scan(auxiliary, reference.wstring(), Base, synthetic, {}, 16, &routing) ==
            CodeOwnership::OwnedVerified, "acquire-original-and-reference-before-selective-write-failures");
        check(auxiliary.CapturedImageReadSets.Size() == 1 && Write(auxiliaryStore / L"collections", {0x78}) &&
            Write(auxiliaryStore / L"cases", {0x78}), "owned-files-block-both-collection-ledger-locations");
        auxiliary.CapturedImageReadSets.Inspect([&](const auto& item)
        { std::filesystem::create_directories(auxiliaryStore / L"image-reads" / (L"reads-" + item.CollectionId + L"-" + std::to_wstring(item.Id) + L".knreads")); });
        std::filesystem::create_directories(auxiliaryStore / L"image-reads" /
            (L"session-" + std::to_wstring(auxiliary.EvidenceCollectionEpoch.load()) + L".knreadledger"));
        auxiliary.RequestWriterStop(); auxiliary.CaptureWriterLoop();
        auxiliaryCollection = auxiliary.PublicationTimings.CollectionJson(std::to_wstring(auxiliary.EvidenceCollectionEpoch.load()), GetTickCount64());
        check(auxiliary.ImageReferenceBlobsCreated.load() == 1 && auxiliary.ImageReadsWritten.load() == 0 &&
            auxiliary.ImageJournalReadsCommitted.load() == 0 && !auxiliary.ImageJournalClosed.load() &&
            auxiliaryCollection.find(L"\"publication_outcome\":\"partial\"") != std::wstring::npos &&
            auxiliaryCollection.find(L"\"closure_outcome\":\"failed\"") != std::wstring::npos,
            "reference-survives-original-and-ledger-failures-without-a-false-empty-failure");
        artifacts(L"auxiliary", auxiliary, 1);
        const auto controlsOwner = std::make_unique<KernelMonitor>();
        auto& controls = *controlsOwner;
        const auto controlStore = root / L"artifact-controls";
        controls.Options.LogDirectory = controlStore.wstring();
        std::filesystem::create_directories(controlStore / L"cases");
        check(controls.QueueEvidenceBundle(bundle) != 0 &&
            controls.QueueImageReadSet(router.Snapshot(), synthetic, L"historical", Base) != 0,
            "requeued-bundle-and-image-have-no-fresh-read-time");
        const auto conflict = controls.QueueEvidenceBundle(bundle);
        const auto prior = controlStore / L"cases" / (L"case-" + std::to_wstring(controls.EvidenceCollectionEpoch.load()) +
            L"-" + std::to_wstring(conflict) + L".kncase");
        check(conflict && Write(prior, {0x78}), "preexisting-case-at-destination");
        for (const bool gapInput : {false, true})
        {
            auto testOperation = std::make_shared<ObservationReadOperation>(gapInput ? L"synthetic:gap" : L"synthetic:missing-recipe",
                routing.TargetId, routing.AddressSpaceId);
            ObservationReadRouter testRouter(routing, testOperation);
            KmonArtifactReads inputReads;
            const auto started = GetTickCount64();
            check(inputReads.Observe(32, [&] { return testRouter.ReadExact(Base, 32, &observed); }),
                "control-actual-source-input");
            if (gapInput)
            { check(!testRouter.ReadExact(Base, 0, &observed), "control-rejected-input-is-a-gap"); }
            ExecutableSliceTrace trace;
            check(controls.QueueImageReadSet(testRouter.Snapshot(), synthetic, L"control", Base, nullptr, L"",
                gapInput ? nullptr : &trace, nullptr, nullptr, 0, {started, GetTickCount64(), true}, inputReads) != 0,
                "admit-control-with-raw-inputs");
        }
        controls.RequestWriterStop();
        controls.CaptureWriterLoop();
        artifacts(L"controls", controls, 5);
        std::ifstream priorFile(prior, std::ios::binary);
        check(priorFile.is_open() && priorFile.get() == 0x78 && priorFile.get() == std::char_traits<char>::eof() &&
            controls.EvidenceWritten.load() == 1 && controls.EvidenceFailed.load() == 1 &&
            controls.ImageJournalReadsCommitted.load() == 3 && controls.ImageJournalClosed.load(),
            "create-new-conflict-preserves-prior-case-and-image-journal");
        // Same producer, picker and writer in both schedules. In the repeated
        // case release the next pair only after observing the prior pair and
        // its manifest. Only the bound on intervening work changes.
        const auto sweepTrial = [&](const std::wstring& name, bool interleave, size_t waves)
        {
            auto trialOwner = std::make_unique<KernelMonitor>();
            auto& trial = *trialOwner;
            const auto location = root / (L"sweep-" + name);
            std::filesystem::create_directories(location);
            trial.Options.LogDirectory = location.wstring();
            const auto cid = std::to_wstring(trial.EvidenceCollectionEpoch.load());
            const auto sourcePath = root / (name + L".exe");
            const bool incomplete = name == L"incomplete";
            const bool drain = incomplete || name == L"drain";
            const bool blocked = name == L"blocked_manifest";
            const bool conflict = name == L"blocked_case";
            const bool pageOnly = name == L"page_inline" || name == L"page_interleaved";
            Source trialSource(L"synthetic:sweep-test");
            const auto fileBytes = incomplete ? MultiPageFixture(disk, trialSource.Bytes, 2) : Fixture(&trialSource.Bytes);
            if (!Write(sourcePath, fileBytes)) { throw std::runtime_error("sweep fixture"); }
            const auto stop = [&]
            {
                trial.RequestWriterStop();
                if (trial.CaptureWriter.joinable()) { trial.CaptureWriter.join(); }
            };
            size_t bundles = 0, pagesQueued = 0;
            try
            {
                for (size_t wave = 0; wave < waves; ++wave)
                {
                    auto subject = synthetic;
                    subject.CreateTime += wave;
                    auto route = routing;
                    route.Primary = &trialSource;
                    route.TargetId = L"synthetic:42:" + std::to_wstring(subject.CreateTime);
                    route.AddressSpaceId = route.TargetId + L":user";
                    const auto verdict = KmonImageTestAccess::Scan(trial, sourcePath.wstring(), Base, subject, {}, 1, &route);
                    check(verdict == (incomplete ? CodeOwnership::OwnedUnverified : CodeOwnership::OwnedVerified) &&
                        trial.ImageReadsQueued.load() == wave + 1, "sweep-real-read-admission");
                    if (blocked)
                    {
                        trial.CapturedImageReadSets.Inspect([&](const auto& input)
                        {
                            if (input.Sweep) { std::filesystem::create_directories(location / L"image-sweeps" /
                                (L"sweep-" + input.Sweep->Sweep.SweepId + L".knsweep")); }
                        });
                    }
                    if (!pageOnly && wave != 1)
                    {
                        const auto caseId = trial.QueueEvidenceBundle(bundle);
                        if (!caseId) { throw std::runtime_error("case admission"); }
                        ++bundles;
                        if (conflict)
                        {
                            std::filesystem::create_directories(location / L"cases");
                            check(Write(location / L"cases" / (L"case-" + cid + L"-" + std::to_wstring(caseId) + L".kncase"),
                                {0x51}), "occupy-only-independent-case");
                        }
                    }
                    if (wave == 1 || waves == 1)
                    {
                        if (!trial.QueueCapturedBytes(L"owned_sweep_page", Base, context, {0x33, 0x35}))
                        { throw std::runtime_error("page admission"); }
                        ++pagesQueued;
                    }
                    if (drain)
                    {
                        trial.RequestWriterStop();
                        trial.CaptureWriterLoop();
                        break;
                    }
                    if (!wave)
                    {
                        trial.CaptureWriter = std::thread([&]
                        {
                            if (interleave) { trial.CaptureWriterLoop(); }
                            else { trial.RunCaptureWriter(false); }
                        });
                    }
                    const auto until = GetTickCount64() + 20000;
                    const auto completed = [&]
                    {
                        return trial.PublicationTimings.Snapshot(KmonPublicationFamily::Image).Attempts == wave + 1 &&
                            trial.PublicationTimings.Snapshot(KmonPublicationFamily::Evidence).Attempts == bundles &&
                            trial.PublicationTimings.Snapshot(KmonPublicationFamily::Page).Attempts == pagesQueued &&
                            trial.ImageJournalSweepsCommitted.load() + trial.ImageJournalSweepsFailed.load() == wave + 1 &&
                            !trial.PublicationTimings.SweepPending();
                    };
                    while (!completed() && GetTickCount64() < until) { std::this_thread::sleep_for(std::chrono::milliseconds(1)); }
                    if (!completed()) { throw std::runtime_error("sweep completion not observed"); }
                }
                stop();
            }
            catch (...) { stop(); throw; }
            check(trial.CaptureWriterDone.load() && trial.PublicationDrainComplete() &&
                trial.ImageSweepManifestPending.load() == 0 && trial.ImageRetention.ReferenceHeld() == 0 &&
                trial.ImageJournalReadsCommitted.load() == waves && trial.ImageJournalSweepsCommitted.load() == (blocked ? 0 : waves) &&
                trial.ImageJournalSweepsFailed.load() == (blocked ? 1 : 0) &&
                trial.EvidenceWritten.load() == bundles - (conflict ? 1 : 0) && trial.CapturedFiles.size() == pagesQueued,
                "all-original-and-intervening-work-accounted-after-join");
            check(DeleteFileW(sourcePath.c_str()) != FALSE, "release-original-before-sweep-replay");
            trialSource.Bytes.clear();
            trial.DrainPipelineEvents(true);
            const auto recoveredJournal = RecoverEvidenceJournal((location / L"collections" / cid).wstring(), false);
            check(recoveredJournal.Closed && recoveredJournal.CommittedSegments == waves * 2 + (blocked ? 0 : 1) &&
                recoveredJournal.SweepPaths.size() == (blocked ? 0 : waves), "recover-verified-manifest-dependencies-before-closure");
            std::wstring sweeps, jobs, stats = L"null", state = L"null";
            size_t receiptsSeen = 0, manifestsSeen = 0, replayed = 0;
            const auto append = [](std::wstring& list, const std::wstring& row)
            { if (!list.empty()) { list += L","; } list += row; };
            for (const auto& stored : trial.Ring)
            {
                const auto& event = *stored;
                const auto& fields = event.Evidence;
                if (fields.count(L"sweep_publication_json")) { stats = fields.at(L"sweep_publication_json"); }
                if (fields.count(L"collection_timing_json")) { state = fields.at(L"collection_timing_json"); }
                for (const auto key : {L"artifact_io_json", L"page_io_json"})
                {
                    if (fields.count(key)) { ++receiptsSeen; append(jobs, fields.at(key)); }
                }
                if (event.Kind == L"coverage.evidence_bundle")
                {
                    const auto path = location / L"cases" / (L"case-" + cid + L"-" + fields.at(L"evidence_id") + L".kncase");
                    if (conflict)
                    {
                        std::ifstream prior(path, std::ios::binary);
                        check(prior.get() == 0x51 && prior.get() == std::char_traits<char>::eof() &&
                            fields.at(L"evidence_path").empty(), "intervening-failure-preserves-prior-file");
                    }
                    else
                    {
                        EvidenceBundle parsed;
                        check(LoadEvidenceBundle(path.wstring(), &parsed, nullptr) && parsed.CollectionId == cid &&
                            parsed.Spans.size() == 2 && parsed.Spans[0].Bytes == head && parsed.Spans[1].Bytes == slot,
                            "reopened-intervening-bundle");
                    }
                }
                if (!fields.count(L"sweep_io_json")) { continue; }
                ++manifestsSeen;
                const auto& row = fields.at(L"sweep_io_json");
                append(sweeps, row);
                check(Text(row, L"sweep_id") == fields.at(L"image_sweep_id") && Raw(row, L"timeline_valid") == L"true" &&
                    fields.at(L"collection_commit") == (blocked ? L"failed" : L"committed") &&
                    fields.at(L"terminal_observed") == (incomplete ? L"false" : L"true"), "sweep-clock-and-terminal-state");
                const auto path = location / L"image-sweeps" / (L"sweep-" + fields.at(L"image_sweep_id") + L".knsweep");
                if (blocked)
                {
                    check(fields.at(L"manifest_path").empty() && std::filesystem::is_directory(path),
                        "failed-manifest-preserves-collision-and-reports-no-path");
                    continue;
                }
                const auto replay = ReplayImageRecipe(path.wstring(), false, nullptr);
                const bool match = replay.Status == L"replayed" &&
                    Raw(replay.Proof, L"whole_sweep_complete") == (incomplete ? L"false" : L"true") &&
                    Text(replay.Proof, L"compared_bytes") == L"4096" &&
                    Text(replay.Proof, L"unobserved_bytes") == (incomplete ? L"4096" : L"0");
                check(match, "matching-sweep-or-explicit-tail-after-original-removal");
                if (match) { ++replayed; }
            }
            for (const auto& path : trial.CapturedFiles)
            {
                std::ifstream input(path, std::ios::binary);
                check(input.get() == 0x33 && input.get() == 0x35 && input.get() == std::char_traits<char>::eof(),
                    "reopen-interleaved-page");
            }
            check(receiptsSeen == waves + bundles + pagesQueued && manifestsSeen == waves && trial.CollectionLost.load() == 0 &&
                stats != L"null" && state != L"null", "sweep-denominators-and-summary-after-drain");
            append(sweepRuns, L"{\"name\":" + mcpjson::Quote(name) + L",\"jobs\":[" + jobs + L"],\"sweeps\":[" + sweeps +
                L"],\"summary\":" + stats + L",\"collection\":" + state + L",\"segments\":" +
                std::to_wstring(recoveredJournal.CommittedSegments) + L",\"replayed\":" + std::to_wstring(replayed) + L"}");
        };
        sweepTrial(L"fixed_inline", false, 1);
        sweepTrial(L"fixed_interleaved", true, 1);
        sweepTrial(L"arrivals_interleaved", true, 3);
        sweepTrial(L"arrivals_inline", false, 3);
        sweepTrial(L"blocked_manifest", true, 1);
        sweepTrial(L"blocked_case", true, 1);
        sweepTrial(L"drain", true, 1);
        sweepTrial(L"incomplete", true, 1);
        sweepTrial(L"page_inline", false, 1);
        sweepTrial(L"page_interleaved", true, 1);
        // Exercise the real queues separately. A long test-only timeout makes
        // a missed notice observable even on a busy host. Never use a delay
        // as evidence that the writer registered or completed a job.
        {
            const auto idleOwner = std::make_unique<KernelMonitor>();
            auto& idle = *idleOwner;
            const auto idleStore = root / L"idle";
            if (!InitializeEvidencePrivateStore(idleStore.wstring(), false).Initialized)
            { throw std::runtime_error("writer-idle-store"); }
            idle.Options.LogDirectory = idleStore.wstring();
            auto& timings = idle.PublicationTimings;
            const auto waitForIdle = [&](uint64_t notifications)
            {
                const auto until = GetTickCount64() + 10000;
                do
                {
                    const auto s = timings.WriterWaits();
                    if (s.TimedOut || s.BeforeWait || s.Notified > notifications) { break; }
                    if (s.Waiting && s.Notified == notifications) { return; }
                    std::this_thread::yield();
                } while (GetTickCount64() < until);
                throw std::runtime_error("writer-idle-registration");
            };
            idle.CaptureWriter = std::thread([&] { idle.RunCaptureWriter(true, std::chrono::seconds(30)); });
            try
            {
                waitForIdle(0);
                const auto token = timings.WriterToken();
                check(!idle.QueueCapturedBytes(L"empty", Base, context, {}) && token == timings.WriterToken(),
                    "rejected-page-keeps-writer-asleep");
                check(idle.QueueCapturedBytes(L"idle", Base, context, {0x33, 0x57}) != 0, "wake-page-writer");
                waitForIdle(1);
                check(idle.QueueEvidenceBundle(bundle) != 0, "wake-evidence-writer");
                waitForIdle(2);
                check(idle.QueueImageReadSet(router.Snapshot(), synthetic, L"historical", Base) != 0, "wake-image-writer");
                waitForIdle(3);
                check(idle.QueueIrpCapture(artifact), "wake-serialized-claim-writer");
                waitForIdle(4);
            }
            catch (...)
            {
                idle.RequestWriterStop();
                idle.CaptureWriter.join();
                throw;
            }
            idle.RequestWriterStop();
            idle.CaptureWriter.join();
            const auto s = timings.WriterWaits();
            check(!s.Waiting && s.Notified == 5 && !s.BeforeWait && !s.TimedOut &&
                idle.CaptureWriterDone.load() && idle.PublicationDrainComplete(), "stop-woke-drained-writer");
            for (size_t i = 0; i < KmonPublicationFamilies; ++i)
            {
                const auto family = static_cast<KmonPublicationFamily>(i);
                const auto jobs = timings.Snapshot(family);
                check(jobs.Attempts == 1 && jobs.Complete == 1 && !timings.Snapshot(family, true).Attempts,
                    "one-normal-publication-per-idle-wakeup");
            }
            std::ifstream file(std::filesystem::path(idle.CapturedFiles.at(0)), std::ios::binary);
            check(idle.CapturedFiles.size() == 1 && file.get() == 0x33 && file.get() == 0x57 &&
                file.get() == std::char_traits<char>::eof() && file.eof(), "idle-writer-page-reopened");
            idleWriter = L"{\"notifications\":" + std::to_wstring(s.Notified) +
                L",\"before_wait\":" + std::to_wstring(s.BeforeWait) + L",\"timeouts\":" + std::to_wstring(s.TimedOut) +
                L",\"publications\":" + timings.Json(idle.PublicationPending(GetTickCount64()), GetTickCount64()) + L"}";
        }
    }
    catch (const std::exception&) { check(false, "owned-publication-fixture-exception"); }
    std::error_code ec;
    // Exclusively created absolute root. No caller-supplied path is removed.
    std::filesystem::remove_all(root, ec);
    check(!ec && !std::filesystem::exists(root), "owned-publications-and-fixtures-cleaned");
    if (diagnostics != nullptr)
    {
        *diagnostics = L"{\"schema\":\"kn.publication_writer_test.v1\",\"driver_loaded\":false,"
            L"\"corpus\":\"owned_files_native_page_and_bundle_synthetic_image_and_irp\",\"passed\":" +
            std::wstring(failures == 0 ? L"true" : L"false") + L",\"checks\":" + std::to_wstring(checks) +
            L",\"normal\":" + normal + L",\"shutdown\":" + stopped + L",\"receipts\":[" + receipts + L"],\"collection\":" + collection +
            L",\"open_collection\":" + openCollection + L",\"failed_collection\":" + failedCollection + L",\"empty_collection\":" + emptyCollection +
            L",\"closed_with_failure\":" + closedWithFailure + L",\"no_files_collection\":" + noFilesCollection +
            L",\"sweep_runs\":[" + sweepRuns + L"]" +
            L",\"artifact_runs\":[" + artifactRuns + L"],\"open_artifacts\":" + openArtifacts +
            L",\"initial_pages\":" + initialPages + L",\"initial_io\":[" + initialIo + L"],\"page_runs\":[" + pageRuns + L"]" +
            L",\"auxiliary_collection\":" + auxiliaryCollection +
            L",\"idle_writer\":" + idleWriter +
            L",\"recovered_closed\":" + (recoveredClosed ? L"true" : L"false") + L"}";
    }
    std::fprintf(stderr, "[publication.writer] checks=%u failed=%u\n", checks, failures);
    return failures == 0;
}

// Private records of the real rotation. The scheduler's millisecond
// samples decide budgets. Never subtract them from publication clocks.
struct AnalysisLoadTurn
{
    struct Decision
    {
        uint64_t AtUs, Live, Ti, Events, Images;
        bool StatusDue;
        KmonAnalysisStage Stage = KmonAnalysisStage::None;
        uint64_t Allowance = 0, PeerLeft = 0;
        std::optional<uint64_t> ImageCheckMs = std::nullopt;
    };
    uint64_t BeginUs = 0, EndUs = 0, Pages = 0;
    std::vector<Decision> Decisions;
    std::vector<uint64_t> Clocks;

    std::wstring Json() const
    {
        const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
        std::wstring clocks, decisions;
        for (const auto tick : Clocks)
        {
            if (!clocks.empty()) { clocks += L","; }
            clocks += n(tick);
        }
        for (const auto& d : Decisions)
        {
            if (!decisions.empty()) { decisions += L","; }
            decisions += L"{\"at_us\":" + n(d.AtUs) + L",\"live\":" + n(d.Live) + L",\"ti\":" + n(d.Ti) +
                L",\"events\":" + n(d.Events) + L",\"images\":" + n(d.Images) +
                (d.ImageCheckMs ? L",\"image_check_ms\":" + n(*d.ImageCheckMs) : L"") +
                L",\"status_due\":" + (d.StatusDue ? L"true" : L"false") + L",\"selected\":" +
                (d.Stage == KmonAnalysisStage::None ? L"null" :
                    mcpjson::Quote(KmonAnalysisStageName(static_cast<size_t>(d.Stage)))) +
                L",\"allowance_ms\":" + n(d.Allowance) + L",\"peer_left\":" + n(d.PeerLeft) + L"}";
        }
        return L"{\"begin_us\":" + n(BeginUs) + L",\"end_us\":" + n(EndUs) + L",\"pages\":" + n(Pages) +
            L",\"selection_ms\":[" + clocks + L"],\"decisions\":[" + decisions + L"]}";
    }
};

// Per-interval record for the owned mixed-load fixture only. A turn
// count links the wait to its preceding ordinary turn without assuming
// a unique timestamp. Deadlines belong to the scheduler clock.
struct AnalysisLoadWait
{
    struct QueueSample
    {
        size_t Calls, Depth;
        uint64_t Pops, Tick;
    };
    QueueSample Entry{};
    bool EntryBacklog = false;
    struct Claim
    {
        KmonAnalysisIdle::Notice Hint;
        uint64_t Tick, CheckedUs, Depth, Pops, Crossings;
        uint64_t DeferredMetadata;
        bool File, Page;
    };
    std::vector<Claim> Claims;
    KmonAnalysisIdle::WaitTrace Trace;
    uint64_t AfterTurn = 0, StartUs = 0, StartMs = 0, ReturnMs = 0, ReturnUs = 0, DeadlineMs = 0;

    std::wstring Json(const std::wstring& entry) const
    {
        const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
        std::wstring rows;
        for (const auto& claim : Claims)
        {
            if (!rows.empty()) { rows += L","; }
            rows += L"{\"hint\":" + n(claim.Hint.Mask) +
                L",\"claimed_ms\":" + n(claim.Hint.ClaimedMs) +
                L",\"held_file_hints\":" + n(claim.Hint.HeldFileHints) + L",\"checked_ms\":" + n(claim.Tick) +
                L",\"deferred_metadata_ticket\":" + n(claim.DeferredMetadata) +
                L",\"current\":" + (claim.File || claim.Page ? L"true" : L"false");
            if (claim.Hint.Mask & KmonAnalysisIdle::Pressure)
            {
                rows += L",\"writer_check\":{\"wait_crossings\":" + n(claim.Hint.WaitCrossings) +
                    L",\"raised_us\":" + n(claim.Hint.RaisedUs) + L",\"checked_us\":" + n(claim.CheckedUs) +
                    L",\"depth\":" + n(claim.Depth) + L",\"pops\":" + n(claim.Pops) +
                    L",\"crossings\":" + n(claim.Crossings) + L",\"file_ready\":" +
                    (claim.File ? L"true" : L"false") + L"}";
            }
            rows += L"}";
        }
        std::wstring requests;
        for (size_t i = 0; i < Trace.Count; ++i)
        {
            using Reason = KmonAnalysisIdle::Action;
            using Wake = KmonAnalysisIdle::Wake;
            const auto& item = Trace.Samples[i];
            const auto reason = item.Reason == Reason::WaitForDue ? L"due" :
                item.Reason == Reason::WaitForNotice ? L"notice" : L"end";
            const auto wake = item.Outcome == Wake::Timeout ? L"timeout" : item.Outcome == Wake::Notice ? L"notice" :
                item.Outcome == Wake::FillReady ? L"fill" : item.Outcome == Wake::Writer ? L"writer" :
                item.Outcome == Wake::Stop ? L"stop" : L"expired";
            std::wstring handoff;
            if (item.Reason != Reason::WaitForEnd && item.Outcome != Wake::Expired)
            {
                using Post = KmonAnalysisIdle::Post;
                const auto& post = item.First;
                std::wstring first = L"null";
                if (post.Kind != Post::None)
                {
                    const auto kind = post.Kind == Post::Writer ? L"writer" : post.Kind == Post::Fill ? L"fill" : L"file";
                    first = L"{\"kind\":" + mcpjson::Quote(kind) + L",\"posted_us\":" + n(post.PostedUs) +
                        L",\"notify_us\":" + n(post.NotifyUs) +
                        (post.Kind == Post::Writer ? L",\"wait_crossings\":" + n(post.Crossings) : L"") + L"}";
                }
                handoff = L",\"notice_handoff\":{\"wake_us\":" + n(item.NoticeWakeUs) +
                    L",\"observed_at_wake\":" + (item.ObservedAtWake ? L"true" : L"false") +
                    L",\"first_post\":" + first + L"}";
            }
            if (!requests.empty()) { requests += L","; }
            requests += L"{\"reason\":" + mcpjson::Quote(reason) + L",\"wake\":" + mcpjson::Quote(wake) +
                L",\"checks_before\":" + n(item.ClaimsBefore) + L",\"decided_ms\":" + n(item.DecidedMs) +
                L",\"until_ms\":" + n(item.UntilMs) + L",\"return_ms\":" + n(item.ReturnMs) +
                L",\"decided_us\":" + n(item.DecidedUs) + L",\"entry_us\":" + n(item.EnterUs) +
                L",\"deadline_us\":" + n(item.DeadlineUs()) +
                (item.Reason == Reason::WaitForEnd && item.Outcome != Wake::Expired ?
                    L",\"end_wake_us\":" + n(item.EndWakeUs) : handoff) +
                L",\"return_us\":" + n(item.ReturnUs);
            if (Trace.MeasureGate && item.Outcome != Wake::Expired)
            {
                requests += L",\"wait_gate\":{\"gate_request_us\":" + n(item.GateRequestUs) +
                    L",\"gate_acquired_us\":" + n(item.GateAcquiredUs) +
                    L",\"posted_at_entry\":" + (item.PostedAtEntry ? L"true" : L"false") +
                    L",\"notify_return_us\":" + (item.First.Kind == KmonAnalysisIdle::Post::None ?
                        L"null" : n(item.First.NotifyReturnUs));
                if (Trace.MeasurePredicate)
                {
                    requests += L",\"predicate_checks\":" + n(item.PredicateChecks) +
                        L",\"predicate_first_us\":" + n(item.FirstCheckUs) +
                        L",\"predicate_last_us\":" + n(item.LastCheckUs);
                }
                if (Trace.MeasureRelease)
                {
                    requests += L",\"gate_released_us\":" + (item.First.Kind == KmonAnalysisIdle::Post::None ?
                        std::wstring(L"null") : n(item.First.GateReleasedUs));
                }
                requests += L"}";
            }
            requests += L"}";
        }
        const auto& fill = Trace.ObservedFill;
        const std::wstring crossing = fill ?
            L"{\"pops\":" + n(fill->Pops) + L",\"inserted_us\":" + n(fill->InsertedUs) +
            L",\"posted_us\":" + n(fill->PostedUs) + L",\"seen_us\":" + n(Trace.FillSeenUs) + L"}" : L"null";
        return L"{\"after_turn\":" + n(AfterTurn) + L",\"idle_entry_queue\":" + entry +
            L",\"entry_backlog\":" + (EntryBacklog ? L"true" : L"false") +
            L",\"queue_fill\":" + crossing +
            L",\"backlog_turn_ms\":" + (Trace.BacklogTurn ? n(Trace.BacklogMs) : L"null") +
            L",\"start_us\":" + n(StartUs) +
            L",\"window_tick_ms\":" + n(Trace.StartMs) + L",\"wait_requests\":[" + requests + L"]" +
            L",\"start_ms\":" + n(StartMs) + L",\"return_ms\":" + n(ReturnMs) +
            L",\"return_us\":" + n(ReturnUs) + L",\"deadline_ms\":" +
            (DeadlineMs ? n(DeadlineMs) : L"null") + L",\"checks\":[" + rows + L"]}";
    }
};

// Replay the captured intervals against the actual pipeline event. The
// collector accumulates on return, while this check clips the trace later.
static bool AnalysisWaitLagMatches(const std::vector<AnalysisLoadWait>& windows,
    const std::wstring& idle, const std::wstring& lag)
{
    using Action = KmonAnalysisIdle::Action;
    if (!mcpjson::ValidateDocument(lag) || Text(lag, L"schema") != L"kn.analysis_wait_lag.v1" ||
        Text(lag, L"clock_domain") != L"collector_steady_us") { return false; }
    uint64_t count = 0, peak = 0;
    for (const auto reason : {Action::WaitForNotice, Action::WaitForDue, Action::WaitForEnd})
    {
        const auto row = Raw(lag, reason == Action::WaitForNotice ? L"notice" :
            reason == Action::WaitForDue ? L"due" : L"end");
        uint64_t requests = 0, late = 0, sum = 0, maximum = 0;
        uint64_t skipped = 0, noPost = 0, before = 0, after = 0, relock = 0;
        for (const auto& window : windows)
        {
            const auto& trace = window.Trace;
            if (trace.Overflow) { return false; }
            for (size_t i = 0; i < trace.Count; ++i)
            {
                const auto& call = trace.Samples[i];
                if (call.Reason != reason) { continue; }
                ++requests;
                const auto deadline = call.DecidedUs + 1000 * (call.UntilMs - call.DecidedMs);
                const auto clip = [deadline](uint64_t tick) { return tick > deadline ? tick - deadline : 0; };
                const auto elapsed = clip(call.ReturnUs);
                sum += elapsed;
                maximum = (std::max)(maximum, elapsed);
                if (elapsed) { ++late; }
                if (call.EnterUs >= deadline) { skipped += elapsed; continue; }
                const auto gate = reason == Action::WaitForEnd ? call.EndWakeUs : call.NoticeWakeUs;
                if (gate < call.EnterUs || gate > call.ReturnUs) { return false; }
                relock += elapsed - clip(gate);
                if (!call.ObservedAtWake) { noPost += clip(gate); continue; }
                if (call.First.Kind == KmonAnalysisIdle::Post::None || call.First.NotifyUs > gate) { return false; }
                before += clip(call.First.NotifyUs);
                after += clip(gate) - clip(call.First.NotifyUs);
            }
        }
        if (sum != skipped + noPost + before + after + relock ||
            Text(row, L"requests") != std::to_wstring(requests) || Text(row, L"late_returns") != std::to_wstring(late) ||
            Text(row, L"total_lag_us") != std::to_wstring(sum) || Text(row, L"max_lag_us") != std::to_wstring(maximum) ||
            Text(row, L"skipped_lag_us") != std::to_wstring(skipped) || Text(row, L"no_post_lag_us") != std::to_wstring(noPost) ||
            Text(row, L"before_notify_lag_us") != std::to_wstring(before) ||
            Text(row, L"after_notify_lag_us") != std::to_wstring(after) ||
            Text(row, L"relock_lag_us") != std::to_wstring(relock)) { return false; }
        count += requests;
        peak = (std::max)(peak, maximum);
    }
    const auto histogram = Raw(Raw(idle, L"blocking_waits"), L"return_lag_us");
    return Text(histogram, L"samples") == std::to_wstring(count) && Text(histogram, L"max_us") == std::to_wstring(peak);
}

// Only the single consumer in the fixed fixture reads these clocks.
struct PreparationWave
{
    ImageReferencePreparation::Delivery Metadata, Content;
    ImageReferencePreparation::MetadataApplication Application;
    uint64_t EligibleUs = 0, CompareStartUs = 0, CompareEndUs = 0;
    bool HandoffNoBudget = false;
    // One lookup in the first poll with metadata, before the normal slot check.
    struct Recheck
    {
        uint64_t Begin = 0, End = 0, Open = 0, Opened = 0, Compared = 0, Closed = 0;
        bool Prequeued = false;
    } Lookup;
    // Only scheduled waves in the owned phase study have an admission.
    uint64_t AdmissionPoll = 0, PeerBeginUs = 0, PeerEndUs = 0, SubmitBeginUs = 0, SubmitEndUs = 0;
    struct Slot { uint64_t Begin, End; bool Available; };
    std::vector<Slot> SlotChecks;

    bool Offer(const ImageRetentionPolicy& policy)
    {
        const auto begin = ObservationPublicationNowUs();
        const bool available = policy.RoutineSlotAvailable();
        const auto end = ObservationPublicationNowUs();
        SlotChecks.push_back({begin, end, available});
        if (available) { EligibleUs = end; }
        return available;
    }

    std::wstring Json(size_t wave, bool idle) const
    {
        const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
        const auto trace = [&](const ImageReferencePreparation::Delivery& d)
        {
            return L"{\"ticket\":" + n(d.Id) + L",\"episode\":" + n(d.Episode) +
                L",\"queued_us\":" + n(d.QueuedUs) + L",\"started_us\":" + n(d.StartedUs) +
                L",\"finished_us\":" + n(d.FinishedUs) + L",\"ready_us\":" + n(d.ReadyUs) +
                L",\"taken_us\":" + n(d.TakenUs) + L"}";
        };
        std::wstring slots;
        for (const auto& check : SlotChecks)
        {
            if (!slots.empty()) { slots += L","; }
            slots += L"{\"begin_us\":" + n(check.Begin) + L",\"end_us\":" + n(check.End) +
                L",\"available\":" + (check.Available ? L"true" : L"false") + L"}";
        }
        const std::wstring budget = !idle ? L"" : HandoffNoBudget ?
            L",\"handoff_no_budget\":true" : L",\"handoff_no_budget\":false";
        std::wstring application;
        if (idle)
        {
            const auto& a = Application;
            application = L",\"metadata_apply\":{\"ticket\":" + n(a.Id) + L",\"episode\":" + n(a.Episode) +
                L",\"take_return_us\":" + n(a.TakeReturn) + L",\"matched_us\":" + n(a.Matched) +
                L",\"disposition_us\":" + n(a.Disposition) + L",\"installed_us\":" + n(a.Installed) +
                L",\"slot_checked_us\":" + (a.SlotChecked ? n(*a.SlotChecked) : L"null") +
                L",\"slot_open\":" + (a.SlotChecked ? a.SlotOpen ? L"true" : L"false" : L"null") +
                L",\"handoff_elapsed_ms\":" + (a.HandoffElapsedMs ? n(*a.HandoffElapsedMs) : L"null") +
                L",\"apply_end_us\":" + n(a.End) + L"}";
        }
        std::wstring admission;
        if (AdmissionPoll)
        {
            admission = L",\"admission_phases\":{\"admission_poll\":" + n(AdmissionPoll) +
                L",\"peer_push_begin_us\":" + n(PeerBeginUs) + L",\"peer_push_end_us\":" + n(PeerEndUs) +
                L",\"metadata_submit_begin_us\":" + n(SubmitBeginUs) + L",\"metadata_submit_end_us\":" + n(SubmitEndUs) + L"}";
        }
        std::wstring lookup;
        if (Lookup.Begin)
        {
            const auto& r = Lookup;
            const auto check = r.Open ? L"{\"open_begin_us\":" + n(r.Open) + L",\"open_end_us\":" + n(r.Opened) +
                L",\"compared_us\":" + n(r.Compared) + L",\"closed_us\":" + n(r.Closed) + L"}" : std::wstring(L"null");
            lookup = L",\"reference_recheck\":{\"lookup_begin_us\":" + n(r.Begin) +
                L",\"lookup_end_us\":" + n(r.End) + L",\"prequeued\":" + (r.Prequeued ? L"true" : L"false") +
                L",\"cached_open\":" + check + L"}";
        }
        return L"{\"wave\":" + n(wave) + budget + application + admission + lookup +
            L",\"slot_checks\":[" + slots + L"],\"metadata\":" + trace(Metadata) +
            L",\"content\":" + trace(Content) + L",\"eligible_us\":" + (EligibleUs ? n(EligibleUs) : L"null") +
            L",\"compare_start_us\":" + n(CompareStartUs) + L",\"compare_end_us\":" + n(CompareEndUs) + L"}";
    }
};

std::wstring DispatchReadingJson(const KmonOwnedDispatch::Reading& v)
{
    const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
    return L"{\"start_us\":" + n(v.Start) + L",\"end_us\":" + n(v.End) +
        L",\"win32_status\":" + n(v.Status) + L",\"context_switches\":" +
        (v.Status ? L"null" : n(v.Switches)) + L"}";
}

// Opt-in mixed workload only. A separate thread samples the retained
// consumer handle. Neither side of the sampling loop takes a queue lock.
class ConsumerCycleProbe
{
    static constexpr size_t Capacity = 8192;
    static constexpr DWORD PeriodMs = 5;
    struct Reading
    {
        uint64_t Start = 0, End = 0;
        ULONG64 Cycles = 0;
        DWORD Status = ERROR_SUCCESS;
    };
    HANDLE Consumer = nullptr;
    DWORD OpenStatus = ERROR_SUCCESS;
    uint64_t Started = 0, Finished = 0;
    std::mutex Mutex;
    std::condition_variable Stop;
    bool Done = false;
    std::thread Worker;
    std::vector<Reading> Samples;
    struct StateReading
    {
        uint64_t Start = 0, End = 0;
        KmonOwnedThreadState::Result Value{};
        KmonOwnedThreadState::Timing Call;
    };
    struct SamplerWait
    {
        uint64_t Begin = 0, Return = 0;
        bool Waited = false, Stopped = false;

        std::wstring Json() const
        {
            if (!Waited) { return L"null"; }
            return L"{\"start_us\":" + mcpjson::Quote(std::to_wstring(Begin)) +
                L",\"return_us\":" + mcpjson::Quote(std::to_wstring(Return)) +
                L",\"stopped\":" + (Stopped ? L"true" : L"false") + L"}";
        }
    };
    std::vector<SamplerWait> Waits;
    std::optional<KmonOwnedThreadState> StateProbe;
    std::vector<StateReading> States;
    KmonOwnedDispatch* Dispatch = nullptr;
    std::vector<KmonOwnedDispatch::Reading> Switches;

    void Observe()
    {
        std::unique_lock<std::mutex> lock(Mutex);
        while (Samples.size() < Capacity && !Done)
        {
            auto& reading = Samples.emplace_back();
            reading.Start = ObservationPublicationNowUs();
            if (!QueryThreadCycleTime(Consumer, &reading.Cycles))
            {
                reading.Status = GetLastError();
                if (!reading.Status) { reading.Status = ERROR_GEN_FAILURE; }
            }
            reading.End = ObservationPublicationNowUs();
            if (StateProbe)
            {
                auto& state = States.emplace_back();
                state.Start = ObservationPublicationNowUs();
                state.Value = StateProbe->Sample(state.Call);
                state.End = ObservationPublicationNowUs();
            }
            // Both sampled pressure modes share the last-record profile.
            // Counter-only attempts skip the system state query entirely.
            if (Dispatch && Dispatch->Active()) { Switches.push_back(Dispatch->Read()); }
            auto* wait = Dispatch ? &Waits.emplace_back() : nullptr;
            if (Samples.size() < Capacity)
            {
                if (wait)
                {
                    wait->Waited = true;
                    wait->Begin = ObservationPublicationNowUs();
                }
                const bool stopped = Stop.wait_for(lock, std::chrono::milliseconds(PeriodMs), [&] { return Done; });
                if (wait)
                {
                    wait->Return = ObservationPublicationNowUs();
                    wait->Stopped = stopped;
                }
            }
        }
    }

public:
    ConsumerCycleProbe() = default;
    ConsumerCycleProbe(const ConsumerCycleProbe&) = delete;
    ConsumerCycleProbe& operator=(const ConsumerCycleProbe&) = delete;
    ~ConsumerCycleProbe() { Close(); }

    void Start(KmonOwnedDispatch* dispatch, bool withStates)
    {
        Samples.reserve(Capacity);
        Dispatch = dispatch;
        if (Dispatch)
        {
            Waits.reserve(Capacity);
            Switches.reserve(Capacity);
            if (withStates)
            {
                States.reserve(Capacity);
                StateProbe.emplace();
            }
        }
        Started = ObservationPublicationNowUs();
        HANDLE handle = nullptr;
        if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
            &handle, THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0))
        {
            OpenStatus = GetLastError();
            if (!OpenStatus) { OpenStatus = ERROR_GEN_FAILURE; }
            return;
        }
        Consumer = handle;
        Worker = std::thread(&ConsumerCycleProbe::Observe, this);
    }

    bool Close()
    {
        if (Worker.joinable())
        {
            {
                std::lock_guard<std::mutex> lock(Mutex);
                Done = true;
            }
            Stop.notify_one();
            Worker.join();
        }
        if (Consumer && !CloseHandle(Consumer)) { return false; }
        Consumer = nullptr;
        if (!Finished) { Finished = ObservationPublicationNowUs(); }
        return true;
    }

    std::wstring DispatchJson() const
    {
        std::wstring rows;
        for (const auto& item : Switches)
        {
            if (!rows.empty()) { rows += L","; }
            rows += DispatchReadingJson(item);
        }
        return L"{\"schema\":\"kn.consumer_dispatch.v1\",\"dispatch_readings\":[" + rows + L"]}";
    }

    std::wstring WaitsJson() const
    {
        std::wstring rows;
        for (const auto& wait : Waits)
        {
            if (!rows.empty()) { rows += L","; }
            rows += wait.Json();
        }
        return L"[" + rows + L"]";
    }

    std::wstring StateJson() const
    {
        const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
        std::wstring rows;
        size_t attempt = 0;
        for (const auto& item : States)
        {
            if (!rows.empty()) { rows += L","; }
            const auto& call = item.Call;
            rows += L"{\"start_us\":" + n(item.Start) + L",\"end_us\":" + n(item.End) +
                L",\"win32_status\":" + n(item.Value.Status) + L",\"scheduler_state\":" +
                (item.Value.Status ? L"null" : n(item.Value.State)) + L",\"state_call\":";
            rows += call.Attempted ?
                L"{\"request_us\":" + n(call.Request) + L",\"response_us\":" + n(call.Response) +
                L",\"clear_us\":" + n(call.Clear) + L",\"cleared_us\":" + n(call.Cleared) + L"}" : L"null";
            rows += L",\"sampler_wait\":" + Waits.at(attempt++).Json();
            rows += L"}";
        }
        return L"{\"schema\":\"kn.consumer_states.v2\",\"state_readings\":[" + rows + L"]}";
    }

    std::wstring Json() const
    {
        const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
        std::wstring rows;
        for (const auto& item : Samples)
        {
            if (!rows.empty()) { rows += L","; }
            rows += L"{\"start_us\":" + n(item.Start) + L",\"end_us\":" + n(item.End) +
                L",\"win32_status\":" + n(item.Status) + L",\"consumer_cycles\":" +
                (item.Status ? L"null" : n(item.Cycles)) + L"}";
        }
        return L"{\"schema\":\"kn.consumer_cycles.v1\",\"open_win32\":" + n(OpenStatus) +
            L",\"close_win32\":" + (OpenStatus ? L"null" : n(0)) +
            L",\"start_us\":" + n(Started) + L",\"end_us\":" + n(Finished) +
            L",\"interval_ms\":" + n(PeriodMs) + L",\"capacity\":" + n(Capacity) +
            L",\"capacity_reached\":" + (Samples.size() == Capacity ? L"true" : L"false") +
            L",\"samples\":[" + rows + L"]}";
    }
};

// Only the mixed pressure fixture profiles its own consumer thread. The
// terminal pop isn't known until the call returns. Keep one pair per
// nonempty extra drain and do no allocation while reading the counters.
class LastRecordDispatch final : private KmonDiagnosticTrace::Observer
{
    using Reading = KmonOwnedDispatch::Reading;
    struct Pair
    {
        uint64_t Pop = 0;
        Reading Before, After;
    };
    KmonOwnedDispatch& Counter;
    Pair Current;
    std::vector<Pair> Saved;

    void Read(uint64_t pop, bool after) noexcept override
    {
        Current.Pop = pop;
        auto& sample = after ? Current.After : Current.Before;
        sample = Counter.Read();
    }

public:
    explicit LastRecordDispatch(KmonOwnedDispatch& counter) : Counter(counter) {}
    LastRecordDispatch(const LastRecordDispatch&) = delete;
    LastRecordDispatch& operator=(const LastRecordDispatch&) = delete;

    template<class F>
    void Observe(KmonDiagnosticTrace& trace, bool extra, F drain)
    {
        if (!extra || !Counter.Active()) { drain(); return; }
        Current = {};
        struct Reset
        {
            KmonDiagnosticTrace& Trace;
            ~Reset() { Trace.RecordObserver = nullptr; }
        } reset{trace};
        trace.RecordObserver = this;
        drain();
        if (Current.Pop) { Saved.push_back(Current); }
    }

    std::wstring Json() const
    {
        const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
        const auto enable = Counter.EnableStatus();
        std::wstring rows;
        for (const auto& pair : Saved)
        {
            if (!rows.empty()) { rows += L","; }
            rows += L"{\"pop_number\":" + n(pair.Pop) + L",\"before\":" + DispatchReadingJson(pair.Before) +
                L",\"after\":" + DispatchReadingJson(pair.After) + L"}";
        }
        return L"{\"schema\":\"kn.last_record_dispatch.v1\",\"enable_win32\":" + n(enable) +
            L",\"disable_win32\":" + (enable ? L"null" : n(0)) + L",\"samples\":[" + rows + L"]}";
    }
};

// These spans describe the private fixture's own calling thread only.
// The batch count disambiguates actions and drain calls at equal ticks.
class DiagnosticCallerTrace
{
public:
    explicit DiagnosticCallerTrace(const KmonDiagnosticTrace& trace) : Trace(trace) {}

    template<class F>
    uint64_t Measure(const wchar_t* task, F operation, KmonAnalysisIdle* idle = nullptr, bool extra = false)
    {
        const auto before = ObservationPublicationNowUs();
        if (idle) { idle->ObservePoll(extra, before); }
        operation();
        const auto after = ObservationPublicationNowUs();
        Actions.push_back({task, Trace.Batches.size(), before, after});
        return before;
    }

    std::wstring Json(const KmonEventStorage<KmonEvent>& ring) const
    {
        const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
        std::wstring result = L",\"consumer_activities\":[";
        bool first = true;
        for (const auto& row : Actions)
        {
            if (!first) { result += L","; }
            first = false;
            result += L"{\"task\":" + mcpjson::Quote(row.Task) + L",\"after_drains\":" + n(row.After) +
                L",\"begin_us\":" + n(row.Start) + L",\"end_us\":" + n(row.End) + L"}";
        }
        result += L"],\"pipeline_status_events\":[";
        first = true;
        for (const auto& stored : ring)
        {
            const auto& event = *stored;
            if (event.Kind != L"coverage.pipeline") { continue; }
            if (!first) { result += L","; }
            first = false;
            result += L"{\"event_sequence\":" + n(event.Sequence) + L",\"interval_end_ms\":" +
                mcpjson::Quote(event.Evidence.at(L"interval_end_ms")) + L"}";
        }
        return result + L"]";
    }
private:
    struct Action
    {
        const wchar_t* Task;
        size_t After;
        uint64_t Start, End;
    };
    const KmonDiagnosticTrace& Trace;
    std::vector<Action> Actions;
};

// The product exposes bounded summaries. Keep raw, per-removal clocks
// only in the controlled self-test documents.
static std::wstring DiagnosticTraceJson(const KmonDiagnosticTrace& trace, const std::wstring& summary)
{
    const auto number = [](uint64_t v) { return mcpjson::Quote(std::to_wstring(v)); };
    const auto lockJson = [&](const KmonDiagnosticPopLock& sample)
    {
        return L"{\"lock_request_us\":" + number(sample.Requested) +
            L",\"lock_acquired_us\":" + number(sample.Acquired) + L"}";
    };
    std::wstring out = L",\"pop_handoff_schema\":\"kn.pop_handoff.v2\""
        L",\"classification_schema\":\"kn.record_classification.v2\",\"drain_summary\":" +
        summary + L",\"drain_batches\":[";
    bool first = true;
    for (const auto& batch : trace.Batches)
    {
        if (!first) { out += L","; }
        first = false;
        const auto reason = batch.Reason == KmonDiagnosticBatch::Exit::Limit ? L"limit" :
            batch.Reason == KmonDiagnosticBatch::Exit::Budget ? L"budget" : L"empty";
        out += L"{\"drain_start_us\":" + number(batch.Start) + L",\"prepared_us\":" + number(batch.Prepared) +
            L",\"first_check_us\":" + number(batch.FirstCheckUs) + L",\"first_check_ms\":" + number(KmonDiagnosticElapsedMs(batch.Start, batch.FirstCheckUs)) +
            L",\"drain_end_us\":" + number(batch.End) + L",\"budget_ms\":" + number(batch.BudgetMs) +
            L",\"drain_tail\":" + batch.Tail.Json(batch.Entry) +
            L",\"exit_space_notice\":" + (batch.ExitNotice ? L"true" : L"false") +
            L",\"empty_pop_lock\":" + (batch.EmptyLock ? lockJson(*batch.EmptyLock) : L"null") +
            L",\"exit_check_us\":" + (batch.ExitCheckUs ? number(*batch.ExitCheckUs) : L"null") +
            L",\"exit_check_ms\":" + (batch.ExitCheckUs ?
                number(KmonDiagnosticElapsedMs(batch.Start, *batch.ExitCheckUs)) : L"null") +
            L",\"exit_reason\":" + mcpjson::Quote(reason) + L",\"shutdown\":" + (batch.Shutdown ? L"true" : L"false") +
            L",\"final\":" + (batch.Final ? L"true" : L"false") + L",\"removals\":[";
        bool firstItem = true;
        for (const auto& item : batch.Trace)
        {
            if (!firstItem) { out += L","; }
            firstItem = false;
            const auto& wake = item.Wake;
            using Notice = KmonDiagnosticRemoval::Handoff::Notice;
            const auto sent = wake.Sent == Notice::Pop ? L"pop" : wake.Sent == Notice::Entry ? L"entry" :
                wake.Sent == Notice::Completion ? L"completion" : L"none";
            out += L"{\"pop_number\":" + number(item.Ordinal) + L",\"depth_before_pop\":" + number(item.Before) +
                L",\"pop_lock\":" + lockJson(item.PopLock) +
                L",\"pop_handoff\":{\"unlocked_us\":" + number(wake.Unlocked) +
                L",\"pop_return_us\":" + number(wake.PopReturn) + L",\"entry_check_us\":" + number(wake.EntryCheck) +
                L",\"completion_check_us\":" + number(wake.CompletionCheck) +
                L",\"completion_return_us\":" + number(wake.CompletionReturn) +
                L",\"deferred_crossing\":" + (wake.DeferredCrossing ? L"true" : L"false") +
                L",\"space_notice\":" + mcpjson::Quote(sent) + L"}" +
                L",\"pop_check_us\":" + number(item.CheckUs) +
                L",\"removed_us\":" + number(item.Removed) + L",\"record_begin_us\":" + number(item.Begin) +
                L",\"record_end_us\":" + number(item.End) + L",\"record_cost\":" + item.Cost.Json() + L"}";
        }
        out += L"]}";
    }
    return out + L"]";
}

// Exercise the real consumer with one producer, known byte content and no
// collector workers. Only test-owned files can be opened or rotated.
namespace
{
    // Supply fixed discovery publications for the three CID-only inputs.
    // No Windows inventory APIs or device reads run in this fixture.
    void SetCandidateRecordingInputs(HiddenProcessScanResult& result)
    {
        auto& d = result.Discovery;
        d.Measured = d.KernelComplete = d.SpiComplete = d.ToolhelpComplete = d.HandlesComplete = d.CidComplete = true;
        d.Observed = 4;
        d.Reserved = d.ReservedByMask[7] = 1;
        d.CidPids = d.Candidates = d.EligibleByMask[8] = 3;
        ObservationSourceCapabilities caps;
        caps.SourceId = L"synthetic-candidate-recording";
        caps.Consistency = L"synthetic_non_atomic";
        auto log = std::make_shared<HiddenProcessReadLog>(caps, result.Scheduling.SourceEpoch, false);
        log->Budget.Begin([]() -> uint64_t
        {
            return 0;
        }, nullptr);
        const auto add = [&](ProcessInventoryKind kind, ProcessReadPhase phase, uint64_t published)
        {
            auto& row = log->Inventories.emplace_back();
            row.Kind = kind;
            row.Phase = phase;
            row.CollectorSucceeded = row.CollectorComplete = true;
            row.Observed = row.Published = published;
        };
        add(ProcessInventoryKind::SystemInformation, ProcessReadPhase::Discovery, 1);
        add(ProcessInventoryKind::Toolhelp, ProcessReadPhase::Discovery, 1);
        add(ProcessInventoryKind::HandleOwners, ProcessReadPhase::Discovery, 0);
        add(ProcessInventoryKind::Cid, ProcessReadPhase::Discovery, 3);
        auto& cid = log->Inventories.back().Cid.emplace();
        cid.Setup = ProcessCidSetup::Ready;
        auto& attempt = cid.Begin();
        attempt.Outcome = ProcessCidOutcome::Complete;
        attempt.Counts = ProcessCidCounts{5, 4, 1, 0, true};
        add(ProcessInventoryKind::SystemInformation, ProcessReadPhase::Comparison, 1);
        add(ProcessInventoryKind::Toolhelp, ProcessReadPhase::Comparison, 1);
        log->Budget.Finish();
        result.ReadLog = std::move(log);
    }
}

bool KmonRecordEventSelfTest(std::wstring* diagnostics)
{
    if (!diagnostics) { return false; }
    diagnostics->clear();
    wchar_t temp[MAX_PATH]{}, unique[MAX_PATH]{};
    if (!GetTempPathW(MAX_PATH, temp) || !GetTempFileNameW(temp, L"knr", 0, unique) ||
        !DeleteFileW(unique) || !CreateDirectoryW(unique, nullptr)) { return false; }
    const std::filesystem::path root = std::filesystem::absolute(unique);
    const auto require = [](bool ok, const char* reason) { if (!ok) { throw std::runtime_error(reason); } };
    const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
    const auto read = [&](const std::filesystem::path& path)
    {
        std::ifstream input(path, std::ios::binary);
        std::string bytes((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
        require(input.is_open() && !input.bad(), "reopen-jsonl");
        return bytes;
    };
    const auto digest = [&](const std::string& bytes)
    {
        const auto sha = ContentHash::Bytes(std::vector<uint8_t>(bytes.begin(), bytes.end()));
        require(sha.size() == 64, "jsonl-digest");
        return mcpjson::Quote(sha);
    };
    const auto hex = [](const std::string& bytes)
    {
        constexpr wchar_t alphabet[] = L"0123456789abcdef";
        std::wstring out;
        for (const unsigned char c : bytes)
        {
            out.push_back(alphabet[c >> 4]);
            out.push_back(alphabet[c & 15]);
        }
        return out;
    };

    bool passed = false;
    std::wstring liveSourceCases;
    std::wstring candidateSessions;
    std::wstring results;
    try
    {
        // Hold the real watch lock until unconditional publication completes.
        // On failure the lock must unwind before the future joins.
        {
            const auto owner = std::make_unique<KernelMonitor>();
            auto& run = *owner;
            run.WatchPids.insert(71);
            run.WatchNamesLower = {L"fixture-target.exe"};
            run.WatchDriversLower = {L"fixture-driver.sys"};
            const auto record = [&](KmonEvent item, bool snapshot, uint64_t sequence)
            {
                KmonRecordCost cost;
                const auto begin = ObservationPublicationNowUs();
                run.RecordEventImpl(item, {}, &cost);
                cost.Mark(KmonRecordCost::Return);
                require(cost.Ordered(begin, *cost.End[KmonRecordCost::Return]) &&
                    cost.WatchSnapshot == snapshot && cost.Sequence == sequence, "watch-filter-path");
            };
            std::future<void> direct;
            std::unique_lock<std::mutex> held(run.WatchMutex);
            direct = std::async(std::launch::async, [&]
            {
                KmonEvent item;
                item.Kind = L"coverage.capture";
                item.Evidence = {{L"event_category", L"stale"}, {L"maliciousness", L""},
                    {L"assessment_policy", L"stale"}, {L"unrelated", L"preserved"}};
                record(std::move(item), false, 1);
            });
            require(direct.wait_for(std::chrono::seconds(15)) == std::future_status::ready,
                "coverage-blocked-on-watch");
            held.unlock();
            direct.get();
            const auto savedEvent = run.Recent(1, true).at(0);
            require(savedEvent.Kind == L"coverage.capture", "watch-independent-publication");
            require(savedEvent.Evidence.at(L"event_category") == L"coverage" &&
                savedEvent.Evidence.at(L"maliciousness") == L"not_established" &&
                savedEvent.Evidence.at(L"assessment_policy") == L"evidence_v1" &&
                savedEvent.Evidence.at(L"unrelated") == L"preserved", "replace-previous-classification");

            KmonEvent window;
            window.Kind = L"hook.window";
            window.Image = L"fixture-source.exe";
            window.TargetImage = L"fixture-other.exe";
            window.ProcessId = 7;
            window.TargetProcessId = 8;
            record(window, true, 0);
            window.TargetProcessId = 71;
            record(window, true, 2);
            window.TargetProcessId = 8;
            window.TargetImage = L"FIXTURE-TARGET.EXE";
            record(window, true, 3);
            run.WatchNamesLower.clear();
            record(window, true, 0);

            run.MapperWatchId = L"fixture-watch";
            run.MapperWatchUntilMs.store(UINT64_MAX);
            KmonEvent tagged;
            tagged.Kind = L"coverage.publication";
            tagged.Task = L"WriteVM";
            tagged.TargetProcessId = 71;
            record(tagged, false, 4);
            require(run.Recent(1, true).at(0).Evidence.at(L"watch_id") == L"fixture-watch" &&
                run.MapperWatchTiWritePids.count(71) == 1, "watch-tag-and-accounting");
            tagged.Evidence[L"watch_id"] = L"producer";
            record(tagged, false, 5);
            require(run.Recent(1, true).at(0).Evidence.at(L"watch_id") == L"producer" &&
                run.EventsKept.load() == 5 && run.EventsWatchMatched.load() == 5, "watch-id-precedence");
        }
        // Test every combination of producer hints in both compact kinds
        // and a neighboring kind that still stores its fields eagerly.
        {
            const auto owner = std::make_unique<KernelMonitor>();
            auto& run = *owner;
            run.Options.RingCapacity = 32;
            run.Options.ThrottlePerSecond = 32;
            run.LiveOutput.store(true);
            std::string jsonl;
            for (const auto kind : {L"coverage.capture", L"coverage.publication", L"coverage.other"})
            {
                for (unsigned mask = 0; mask < 8; ++mask)
                {
                    KmonEvent item;
                    item.Kind = kind;
                    item.Timestamp = item.Observation.Timestamp = 116444736000000000ull;
                    item.Observation.Identity.BootId = L"fixed";
                    item.Evidence[L"arrival_sequence"] = L"custom";
                    item.Evidence[L"assessment_policy!"] = L"after";
                    item.Evidence[L"event_categor"] = L"before";
                    item.Evidence[std::wstring(L"event_category\0", 15)] = L"suffix";
                    item.Evidence[L"maliciousness-"] = L"last";
                    if (mask & 1) { item.Evidence[L"event_category"] = L"lead"; }
                    if (mask & 2) { item.Evidence[L"maliciousness"] = L""; }
                    if (mask & 4) { item.Evidence[L"assessment_policy"] = L"producer"; }
                    auto expected = item.Evidence;
                    AppendObservationEvidence(item.Observation, &expected);
                    expected[L"event_category"] = L"coverage";
                    expected[L"maliciousness"] = L"not_established";
                    expected[L"assessment_policy"] = L"evidence_v1";
                    run.RecordEvent(std::move(item));
                    const auto stored = run.RingSnapshot(1).at(0);
                    const auto retained = stored->Evidence;
                    for (const auto key : {L"event_category", L"maliciousness", L"assessment_policy"})
                    {
                        require(retained.count(key) == (stored->Kind == L"coverage.other" ? 1u : 0u),
                            "only-compact-kinds-defer-classification");
                    }
                    const auto prints = run.DrainPrintQueue(0);
                    require(run.Recent(1, true).at(0).Evidence == expected && prints.size() == 1 &&
                        prints[0].Evidence == expected, "authoritative-classification-precedence");
                    uint64_t oldUs = 0, newUs = 0;
                    std::string line;
                    require(KmonCompareEventFormat(*stored, true, &oldUs, &newUs, &line) &&
                        stored->Evidence == retained, "immutable-sorted-classification");
                    jsonl += line;
                }
            }
            std::wstring error;
            const auto file = root / L"classification.jsonl";
            require(run.SaveTo(file.wstring(), &error) && read(file) == jsonl, "classification-save");
        }
        // The ring retains the frozen context once. Test the map and JSONL
        // consumers on both sides of colliding producer keys, including
        // optional defaults that are absent on ordinary page receipts.
        {
            const auto owner = std::make_unique<KernelMonitor>();
            auto& run = *owner;
            run.Options.RingCapacity = 8;
            run.Options.ThrottlePerSecond = 8;
            run.LiveOutput.store(true);
            std::string expected;
            for (const auto kind : {L"coverage.capture", L"coverage.publication", L"coverage.other"})
            {
                KmonEvent item;
                item.Kind = kind;
                item.Timestamp = 116444736000000000ull;
                auto& context = item.Observation;
                context.Timestamp = item.Timestamp;
                context.Identity.BootId = L"test";
                context.ArrivalSequence = 9;
                context.ArrivalMonotonicMs = 8;
                context.MappingGeneration = 2;
                context.Mapping.Catalog = std::wstring(32, L'a');
                context.Mapping.Range = {4096, 4096};
                context.Source = std::wstring(L"a\0b", 3);
                context.Coverage.Attempted = true;
                context.Coverage.RequestedBytes = 32;
                context.Coverage.Compared = {{16, 16}, {8, 16}};
                context.Coverage.Failed = {{0, 8}};
                item.Evidence[L""] = L"first";
                item.Evidence[L"address_space_legacy_assumed"] = L"producer";
                item.Evidence[L"mapping_generation"] = L"custom";
                item.Evidence[L"requested_bytes"] = L"4096";
                item.Evidence[L"virtual_address_bits"] = L"last";
                item.Evidence[std::wstring(L"source\0x", 8)] = L"suffix";
                item.Evidence[L"z"] = L"end";
                const bool compact = item.Kind != L"coverage.other";
                run.RecordEvent(std::move(item));
                const auto stored = run.RingSnapshot(1).at(0);
                require((stored->Evidence.count(L"source") == 0) == compact, "ring-observation-storage");
                const auto copy = run.Recent(1, true).at(0);
                const auto& fields = copy.Evidence;
                require(fields.at(L"source") == std::wstring(L"a\0b", 3) && fields.at(L"arrival_tick_ms") == L"8" &&
                    fields.at(L"mapping_range_size") == L"4096" && fields.at(L"mapping_generation") == L"custom" &&
                    fields.at(L"requested_bytes") == L"4096" && fields.at(L"unique_compared_bytes") == L"24" &&
                    fields.at(L"compared_ranges") == L"16:16,8:16" && fields.at(L"failed_ranges") == L"0:8" &&
                    fields.at(L"virtual_address_bits") == L"last" &&
                    fields.at(L"address_space_legacy_assumed") == L"producer", "expanded-observation");
                const auto prints = run.DrainPrintQueue(0);
                require(prints.size() == 1 && prints[0].Evidence == fields, "display-full-observation");
                uint64_t oldUs = 0, newUs = 0;
                std::string line;
                require(KmonCompareEventFormat(*stored, true, &oldUs, &newUs, &line) &&
                    line.find("a\\u0000b") != std::string::npos, "ordered-observation-json");
                expected += line;
                require((stored->Evidence.count(L"source") == 0) == compact, "immutable-observation");
            }
            std::wstring error;
            const auto saved = root / L"observations.jsonl";
            require(run.SaveTo(saved.wstring(), &error) && read(saved) == expected, "mixed-observation-save");
        }
        // Keep two publishers between insertion and log probing. A
        // snapshot must outlive eviction and clear, and each publisher
        // still needs its immutable event when the log lock is released.
        {
            const auto owner = std::make_unique<KernelMonitor>();
            auto& run = *owner;
            run.Options.RingCapacity = 1;
            run.NextSequence = UINT64_MAX;
            run.LiveOutput.store(false);
            const auto publish = [&](const wchar_t* label, uint64_t sequence)
            {
                KmonEvent item;
                item.Kind = L"coverage.capture";
                item.Task = label;
                item.Sequence = sequence;
                item.Evidence[L"owner"] = label;
                run.RecordEvent(std::move(item));
            };
            require(run.Recent(0, true).empty(), "empty-snapshot");
            publish(L"wrap", 0);
            auto snapshot = run.RingSnapshot(0);
            publish(L"explicit", 73);
            require(snapshot.size() == 1 && snapshot.front()->Sequence == UINT64_MAX &&
                run.NextSequence == 1 && run.Recent(1, true).at(0).Sequence == 73, "assigned-and-wrap");
            auto copy = run.Recent(2, false);
            copy.at(0).Evidence[L"owner"] = L"changed";
            require(run.Recent(0, false).at(0).Evidence.at(L"owner") == L"explicit", "independent-values");

            run.LiveOutput.store(true);
            const auto waitFor = [&](uint64_t kept)
            {
                const auto until = GetTickCount64() + 15000;
                while (run.EventsKept.load() < kept && GetTickCount64() < until) { std::this_thread::yield(); }
                require(run.EventsKept.load() == kept, "published-before-log");
                return std::weak_ptr<const KmonEvent>(run.RingSnapshot(1).at(0));
            };
            // Destruction releases the lock before either future joins on failure.
            std::future<void> first, second;
            std::unique_lock<std::mutex> hold(run.LogMutex);
            first = std::async(std::launch::async, publish, L"first", 0);
            auto evicted = waitFor(3);
            second = std::async(std::launch::async, publish, L"second", 0);
            auto cleared = waitFor(4);
            run.Clear();
            require(!evicted.expired() && !cleared.expired() && run.Recent(0, false).empty() &&
                snapshot.front()->Evidence.at(L"owner") == L"wrap" && run.EventsDropped.load() == 3 &&
                run.NextSequence == 3, "evicted-and-cleared-while-publishing");
            hold.unlock();
            first.get();
            second.get();
            auto prints = run.DrainPrintQueue(0);
            require(prints.size() == 2 && evicted.expired() && cleared.expired(), "publisher-pin-release");
            if (prints[0].Sequence == 2) { std::swap(prints[0], prints[1]); }
            require(prints[0].Sequence == 1 && prints[0].Evidence.at(L"owner") == L"first" &&
                prints[1].Sequence == 2 && prints[1].Evidence.at(L"owner") == L"second" &&
                prints[0].Evidence.at(L"observation_schema") == L"kmon.observation.v1" &&
                prints[1].Evidence.at(L"observed_at") == std::to_wstring(prints[1].Observation.Timestamp),
                "display-after-clear");
            run.ClearRing(true);
            require(run.NextSequence == 1 && run.RingSnapshot(1).empty(), "restart-sequence");
        }
        // Hold a predecessor before encoding. Both real publishers must be
        // visible to readers yet unable to write until that turn is released.
        {
            const auto owner = std::make_unique<KernelMonitor>();
            auto& run = *owner;
            const auto path = KmonCandidateLogTest::Open(run, (root / L"ordered").wstring(), false);
            require(!path.empty(), "ordered-open");
            uint64_t sampleBegin = 0;
            KmonRecordCost sampleCost;
            require(!KmonCandidateLogTest::WriteRotationSample(run, 0, 0, sampleBegin, sampleCost) &&
                !sampleBegin && !sampleCost.Sequence && !run.EventsKept.load(), "rotation-requires-active");
            run.NextSequence = UINT64_MAX;
            run.NextLogTurn = run.ServingLogTurn = UINT64_MAX - 1;
            const auto publish = [&](uint64_t sequence, size_t size)
            {
                KmonEvent item;
                item.Kind = L"coverage.capture";
                item.Sequence = sequence;
                item.Evidence[L"payload"] = std::wstring(size, L'a');
                run.RecordEvent(std::move(item));
            };
            const auto waitForWriters = [&](size_t count)
            {
                const auto deadline = GetTickCount64() + 15000;
                while (GetTickCount64() < deadline)
                {
                    {
                        std::lock_guard<std::mutex> lock(run.LogMutex);
                        if (run.WaitingLogTurns == count)
                        {
                            return true;
                        }
                    }
                    std::this_thread::yield();
                }
                return false;
            };
            const auto saved = root / L"ordered.jsonl";
            std::wstring error;
            std::future<void> first, second;
            {
                // Unwind the abandoned turn before any future joins.
                KernelMonitor::LogTurn abandoned(run);
                first = std::async(std::launch::async, publish, 0, 110000);
                require(waitForWriters(1), "ordered-first-wait");
                second = std::async(std::launch::async, publish, 73, 1);
                require(waitForWriters(2), "ordered-second-wait");
                const auto rows = run.Recent(0, false);
                require(rows.size() == 2 && rows.front().Sequence == UINT64_MAX &&
                    rows.back().Sequence == 73 && run.EventsLogged.load() == 0 &&
                    run.SaveTo(saved.wstring(), &error), "ordered-snapshot-before-write");
                run.ClearRing(true);
            }
            first.get();
            second.get();
            require(run.NextLogTurn == 1 && run.ServingLogTurn == 1 && !run.WaitingLogTurns &&
                run.EventsLogged.load() == 2 && run.Recent(0, false).empty(), "ordered-wrap-and-clear");

            const auto burst = [&](size_t size)
            {
                for (size_t i = 0; i < 16; ++i)
                {
                    publish(0, size);
                }
            };
            first = std::async(std::launch::async, burst, 110000);
            second = std::async(std::launch::async, burst, 1);
            first.get();
            second.get();
            const auto tail = root / L"burst.jsonl";
            require(run.SaveTo(tail.wstring(), &error) && run.EventsKept.load() == 34 &&
                run.EventsLogged.load() == 34 && !run.EventsDropped.load() &&
                run.NextLogTurn == run.ServingLogTurn && !run.WaitingLogTurns, "ordered-burst");
            run.CloseLogLocked();
            require(read(path) == read(saved) + read(tail), "ordered-file-equals-snapshots");
        }
        // Cross two front block boundaries with a non-aligned capacity.
        // Compare the public suffix and JSONL readers after the first block
        // has been released and the oldest retained slot has a nonzero offset.
        {
            const auto owner = std::make_unique<KernelMonitor>();
            auto& run = *owner;
            constexpr size_t block = KmonEventRing<KmonEvent>::BlockSize;
            constexpr size_t capacity = block + 1, count = 3 * block + 19;
            run.Options.RingCapacity = static_cast<uint32_t>(capacity);
            run.LiveOutput.store(false);
            const auto publish = [&](size_t i)
            {
                KmonEvent item;
                item.Kind = L"coverage.capture";
                item.Task = std::to_wstring(i);
                run.RecordEvent(std::move(item));
            };
            for (size_t i = 1; i <= capacity; ++i) { publish(i); }
            auto pins = run.RingSnapshot(0);
            require(pins.size() == capacity, "full-ring-snapshot");
            std::weak_ptr<const KmonEvent> evicted = pins.front();
            for (size_t i = capacity + 1; i <= count; ++i) { publish(i); }
            require(run.EventsKept.load() == count && run.EventsDropped.load() == count - capacity &&
                pins.front()->Sequence == 1 && pins.back()->Sequence == capacity, "retained-across-blocks");
            pins.clear();
            require(evicted.expired(), "released-front-block");
            const auto events = run.Recent(0, false);
            const auto newest = run.Recent(block, true);
            require(events.size() == capacity && newest.size() == block, "block-suffix-size");
            std::string expected;
            for (size_t i = 0; i < events.size(); ++i)
            {
                const auto sequence = count - capacity + i + 1;
                require(events[i].Sequence == sequence && events[i].Task == std::to_wstring(sequence) &&
                    (i == block || newest[i].Sequence == count - i), "block-suffix-order");
                uint64_t oldUs = 0, newUs = 0;
                std::string line;
                require(KmonCompareEventFormat(*run.Ring[i], true, &oldUs, &newUs, &line), "block-format");
                expected += line;
            }
            const auto saved = root / L"blocks.jsonl";
            std::wstring error;
            require(run.SaveTo(saved.wstring(), &error) && read(saved) == expected, "block-save");
            run.ClearRing(false);
            publish(count + 1);
            const auto fresh = run.Recent(0, false);
            require(fresh.size() == 1 && fresh.front().Sequence == count + 1, "reuse-after-block-clear");
        }
        // Force both sides of the old scalar cursor bug. A refill past
        // the old ID used to hide its prefix, and a shorter refill at Stop
        // could leave the entire new generation unexamined.
        for (const bool mixedOrigins : {false, true})
        {
            TimelineStore source(1024);
            const auto owner = std::make_unique<KernelMonitor>();
            auto& run = *owner;
            run.Options.LogDirectory = (root / (mixedOrigins ? L"live-origins" : L"live-reset")).wstring();
            run.Timeline = &source;
            uint64_t serial = 0, sequence = 0, drops = 5;
            const auto counters = [](TimelineLiveStatus& sample, uint64_t generation, uint64_t overwritten)
            {
                sample.Connection = 17;
                sample.Counters = {sizeof(KNDBG_TIMELINE_DRAIN_COUNTERS), KNDBG_TIMELINE_DRAIN_COUNTERS_VERSION,
                    generation, sample.Dropped - overwritten, overwritten,
                    sample.NextSequence - 1 - sample.Count - overwritten};
            };
            std::mutex io;
            TimelineLiveStatus status{};
            using Batch = TimelineStore::LiveDrain;
            auto carry = std::make_unique<Batch>(source);
            Batch pending(source);
            const auto add = [&](uint32_t pid, const wchar_t* action = L"process-create",
                                 const wchar_t* label = L"kernel-live")
            {
                TimelineEvent raw;
                raw.Source = label;
                // IngestEvents must discard this supplied acquisition claim.
                if (mixedOrigins) { raw.Origin = TimelineOrigin::KernelRing; }
                raw.Action = action;
                raw.ProcessId = pid;
                raw.Entity = L"owned-process.exe";
                raw.TimestampFileTime = ObservationFileTime() + ++serial;
                require(source.IngestEvents({raw}).Added == 1, "live-reset-add");
                if (pid == 4) { require(!source.IngestEvents({raw}).Added, "live-duplicate-label"); }
            };
            const auto ring = [&](uint32_t pid, uint32_t type = KNDBG_TIMELINE_EVENT_PROCESS_CREATE)
            {
                TimelineLiveEvent raw{};
                raw.Type = type;
                raw.ProcessId = pid;
                raw.ImagePath = L"owned-process.exe";
                raw.Sequence = ++sequence;
                raw.Timestamp100ns = ObservationFileTime() + ++serial;
                Batch batch(source);
                require(batch.Read(io, status, [&](auto* rows, auto* sample)
                {
                    rows->push_back(raw);
                    *sample = {0, 0, 0, drops, sequence + 1};
                    counters(*sample, 4, drops == 5 ? 0 : 1);
                    return true;
                }) && batch.Ingest().Added == 1, "live-reset-ring");
                if (pid == 4) { require(!source.IngestKernelLive({raw}).Added, "live-duplicate-direct"); }
            };
            add(100);
            if (mixedOrigins) { ring(101); } else { add(101); }
            add(102);
            if (mixedOrigins)
            {
                require(carry->Read(io, status, [&](auto* rows, auto* sample)
                {
                    rows->resize(2);
                    for (auto& row : *rows) { row.Sequence = ++sequence; }
                    *sample = {0, 0, 2, drops, sequence + 3};
                    counters(*sample, 4, drops == 5 ? 0 : 1);
                    return true;
                }), "live-read-before-arm");
                sequence += 2;
                drops += 3;
            }
            run.LiveCursor = source.BeginLive(run.LiveTiming);
            carry.reset();
            run.ResetPipeline();
            run.NextPipelineStatusMs = UINT64_MAX;
            run.WatchPids.insert(71);
            {
                std::lock_guard<std::mutex> guard(run.LogMutex);
                require(run.EnsureLogOpenLocked(), "live-reset-open");
            }
            const std::filesystem::path file(run.LogActivePath);
            if (mixedOrigins) { ring(103); add(104, L"process-exit"); }
            else { add(103); add(104); }
            source.Clear();
            if (mixedOrigins)
            {
                ring(201); add(202); ring(201, KNDBG_TIMELINE_EVENT_PROCESS_EXIT);
                add(203, L"process-create", L"snapshot");
                ring(4); add(4); add(202, L"process-exit");
            }
            else
            {
                add(201); add(202); add(201, L"process-exit"); add(203, L"process-create", L"snapshot");
            }
            run.CollectLivePage(&source);
            const size_t queued = mixedOrigins ? 6 : 3;
            require(run.CollectedLive.Size() == queued && run.LiveCursor.EventId == queued + 1, "live-reset-refill");
            if (mixedOrigins) { ring(204, KNDBG_TIMELINE_EVENT_PROCESS_EXIT); } else { add(204); }
            add(205);
            source.Clear();
            source.Clear();
            if (mixedOrigins) { add(206, L"PrOcEsS-CrEaTe", L"Kernel-Live"); ring(207); }
            else { add(206); add(207); }
            Batch empty(source), last(source);
            require(empty.Read(io, status, [&](auto*, auto* sample)
            {
                *sample = {0, 0, 0, drops, mixedOrigins ? sequence + 1 : 10};
                counters(*sample, 4, 1);
                return true;
            }) && empty.Ingest().SourceRecords == 0, "live-empty-sample");
            if (mixedOrigins)
            {
                require(!last.Read(io, status, [](auto*, auto*) { return false; }), "live-failed-sample");
                require(pending.Read(io, status, [&](auto* events, auto* sample)
                {
                    events->resize(1);
                    events->front().Sequence = ++sequence;
                    *sample = {0, 0, 2, drops, sequence + 3};
                    counters(*sample, 4, drops == 5 ? 0 : 1);
                    return true;
                }), "live-pending-at-fence");
            }
            else
            {
                // Both legacy counters caught up after the reset.
                require(last.Read(io, status, [&](auto*, auto* sample)
                {
                    *sample = {0, 0, 0, 8, 21};
                    counters(*sample, 5, 2);
                    return true;
                }) && last.Ingest().SourceRecords == 0, "live-driver-counter-reset");
            }
            // Rows already copied out of the old generation must survive.
            run.IngestLiveTimeline();
            require(run.LiveIngested.load() == queued, "live-reset-queued");
            require(run.Stop(nullptr) && run.LogHandle == INVALID_HANDLE_VALUE, "live-reset-close");
            const auto rows = run.Recent(0, false);
            const auto findOne = [&](const wchar_t* kind) -> const KmonEvent&
            {
                const auto match = [&](const KmonEvent& item) { return item.Kind == kind; };
                require(std::count_if(rows.begin(), rows.end(), match) == 1, "live-reset-unique");
                return *std::find_if(rows.begin(), rows.end(), match);
            };
            const auto& end = findOne(L"coverage.pipeline").Evidence;
            require(end.at(L"final_drain") == L"true" && end.at(L"live_source_assigned") == (mixedOrigins ? L"13" : L"10") &&
                end.at(L"live_source_read") == (mixedOrigins ? L"9" : L"6") && end.at(L"live_source_missing") == L"4" &&
                end.at(L"live_source_deferred") == L"0" && end.at(L"live_source_clears") == L"3" &&
                end.at(L"source_continuity_lost") == L"7" && end.at(L"shutdown_events_processed") == L"2" &&
                run.LiveIngested.load() == queued + 2, "live-reset-counts");
            const auto& hints = findOne(L"coverage.process_hints").Evidence.at(L"hints_json");
            require(hints.find(L"\"received\":4,\"drain_received\":2,") != std::wstring::npos &&
                hints.find(mixedOrigins ? L"\"pending\":{\"count\":4,\"with_exit_hint\":2," :
                    L"\"pending\":{\"count\":4,\"with_exit_hint\":1,") != std::wstring::npos, "live-reset-hints");
            const auto& groups = end.at(L"live_source_groups_json");
            const auto& admission = end.at(L"live_source_admission_json");
            require(admission.find(L"\"balanced\":true") != std::wstring::npos &&
                admission.find(mixedOrigins ? L"\"dropped_change\":3,\"sequence_gaps\":2" :
                    L"\"dropped_change\":null,\"sequence_gaps\":null") != std::wstring::npos, "live-admission-window");
            require(admission.find(mixedOrigins ? L"\"thread_shed\":2,\"overwritten\":1,\"unseen_rows\":1" :
                L"\"thread_shed\":null,\"overwritten\":null,\"unseen_rows\":null") != std::wstring::npos &&
                admission.find(mixedOrigins ? L"\"discontinuities\":0" : L"\"discontinuities\":1") != std::wstring::npos,
                "live-driver-counter-split");
            require(admission.find(L"\"timing\":{\"clock\":\"store_steady_us\"") != std::wstring::npos,
                "live-drain-timing");
            require(groups.find(L"\"balanced\":true") != std::wstring::npos, "live-reset-balanced");
            const auto saved = root / (mixedOrigins ? L"live-origins.jsonl" : L"live-reset.jsonl");
            std::wstring error;
            const auto bytes = read(file);
            require(run.SaveTo(saved.wstring(), &error) && read(saved) == bytes &&
                bytes.find("\"live_source_missing\":\"4\"") != std::string::npos, "live-reset-saved");
            require(bytes.find("\"live_source_groups_json\":" + mcpjson::WideToUtf8(mcpjson::Quote(groups))) != std::string::npos &&
                bytes.find("\"live_source_admission_json\":" + mcpjson::WideToUtf8(mcpjson::Quote(admission))) != std::string::npos &&
                bytes.find("\"hints_json\":" + mcpjson::WideToUtf8(mcpjson::Quote(hints))) != std::string::npos,
                "live-reset-serialized");
            if (!liveSourceCases.empty()) { liveSourceCases += L","; }
            liveSourceCases += L"{\"flow\":" + groups + L",\"hints\":" + hints + L",\"admission\":" + admission + L"}";
            require(run.Stop(nullptr) && read(file) == bytes, "live-reset-repeat");
            const auto repeated = run.Recent(0, false);
            require(repeated.size() == rows.size() + 1 && repeated.back().Kind == L"coverage.pipeline" &&
                !repeated.back().Evidence.count(L"live_source_assigned") &&
                !repeated.back().Evidence.count(L"live_source_admission_json") &&
                !repeated.back().Evidence.count(L"live_source_groups_json"), "live-reset-no-replay");
        }
        // Reopen both representations after shutdown. A second Stop cannot
        // append the old queue or reopen the closed log.
        {
            const auto owner = std::make_unique<KernelMonitor>();
            auto& run = *owner;
            run.Options.LogDirectory = (root / L"candidate-end").wstring();
            run.NextPipelineStatusMs = UINT64_MAX;
            {
                std::lock_guard<std::mutex> guard(run.LogMutex);
                require(run.EnsureLogOpenLocked(), "end-open-log");
            }
            const std::filesystem::path file(run.LogActivePath);
            run.WatchPids.insert(71);
            // The worker ingests two creates for the same PID around an exit.
            // A later create arrives in the explicit shutdown drain.
            const auto enqueueHint = [&](uint32_t pid, const wchar_t* action, const wchar_t* source)
            {
                TimelineEvent hint;
                hint.Source = source;
                hint.Action = action;
                hint.ProcessId = pid;
                hint.Entity = L"owned-process.exe";
                require(run.CollectedLive.Push(std::move(hint)), "hint-enqueue");
            };
            enqueueHint(120, L"process-create", L"snapshot");
            enqueueHint(4, L"process-create", L"kernel-live");
            enqueueHint(121, L"process-create", L"kernel-live");
            enqueueHint(121, L"process-exit", L"kernel-live");
            enqueueHint(121, L"process-create", L"kernel-live");
            run.IngestLiveTimeline();
            run.ScanHiddenProcesses(); // No device. The hint must stay pending.
            enqueueHint(121, L"process-exit", L"snapshot");
            enqueueHint(122, L"process-create", L"kernel-live");
            enqueueHint(122, L"process-exit", L"kernel-live");
            require(SeedHiddenProcessSessionFixture(run.HiddenScheduler), "end-queue");
            require(run.Stop(nullptr) && run.LogHandle == INVALID_HANDLE_VALUE, "end-close");
            const auto saved = root / L"candidate-end.jsonl";
            std::wstring error;
            const auto bytes = read(file);
            require(run.SaveTo(saved.wstring(), &error) && read(saved) == bytes, "end-save");
            const auto rows = run.Recent(0, false);
            size_t hintReports = 0;
            for (const auto& row : rows)
            {
                if (row.Kind != L"coverage.process_hints") { continue; }
                ++hintReports;
                const auto& hints = row.Evidence.at(L"hints_json");
                require(!row.ProcessId && row.Evidence.at(L"display_suppressed") == L"true" &&
                    hints.find(L"\"skipped_device\":1,") != std::wstring::npos &&
                    hints.find(L"\"replaced\":{\"count\":1,\"with_exit_hint\":1,") != std::wstring::npos,
                    "hint-unfiltered");
                if (hintReports == 1)
                {
                    require(row.Task == L"scan" && hints.find(L"\"received\":2,\"drain_received\":0,") != std::wstring::npos &&
                        hints.find(L"\"pending\":{\"count\":1,\"with_exit_hint\":0,") != std::wstring::npos, "hint-skip");
                }
                else
                {
                    require(row.Task == L"shutdown" && hints.find(L"\"received\":3,\"drain_received\":1,") != std::wstring::npos &&
                        hints.find(L"\"pending\":{\"count\":2,\"with_exit_hint\":1,") != std::wstring::npos, "hint-drain");
                }
            }
            require(hintReports == 2 && bytes.find("\\\"drain_received\\\":1,") != std::string::npos,
                "hint-saved");
            const auto isEnd = [](const KmonEvent& item) { return item.Kind == L"coverage.process_session_end"; };
            const auto it = std::find_if(rows.begin(), rows.end(), isEnd);
            require(it != rows.end() && std::count_if(rows.begin(), rows.end(), isEnd) == 1, "end-one");
            const auto& gaps = it->Evidence.at(L"candidate_gaps_json");
            const auto& revisits = it->Evidence.at(L"candidate_revisits_json");
            require(revisits.find(L"\"status\":\"partial\"") != std::wstring::npos &&
                revisits.find(L"\"tail\":{\"revisited\":1,\"repeat_successes\":1}") != std::wstring::npos, "end-revisits");
            require(gaps.find(L"\"status\":\"partial\"") != std::wstring::npos &&
                gaps.find(L"\"no_device\":1,") != std::wstring::npos &&
                gaps.find(L"\"initial\":{\"entered\":3,") != std::wstring::npos &&
                gaps.find(L"\"revisit\":{\"count\":1,") != std::wstring::npos, "end-gaps");
            uint64_t oldUs = 0, newUs = 0;
            std::string line;
            require(KmonCompareEventFormat(*it, true, &oldUs, &newUs, &line) &&
                line.find("\\\"schema\\\":\\\"kn.candidate_revisits.v1\\\"") != std::string::npos &&
                line.find("\\\"open_histories\\\":{\\\"count\\\":1,") != std::string::npos &&
                bytes.find(line) != std::string::npos, "end-line");
            require(run.Stop(nullptr) && run.LogHandle == INVALID_HANDLE_VALUE &&
                read(file) == bytes, "end-closed-log-unchanged");
            const auto repeated = run.Recent(0, false);
            require(repeated.size() == rows.size() + 1 && repeated.back().Kind == L"coverage.pipeline" &&
                repeated.back().Evidence.at(L"final_drain") == L"true", "end-repeat-pipeline");
            const auto retained = std::find_if(repeated.begin(), repeated.end(), isEnd);
            require(retained != repeated.end() && std::count_if(repeated.begin(), repeated.end(), isEnd) == 1 &&
                retained->Sequence == it->Sequence && retained->Evidence == it->Evidence, "end-same-receipt");
        }
        for (bool faults : {false, true})
        {
            const auto owner = std::make_unique<KernelMonitor>();
            auto& run = *owner;
            const auto directory = root / (faults ? L"candidate-partial" : L"candidate-measured");
            const auto path = KmonCandidateLogTest::Open(run, directory.wstring(), false);
            require(!path.empty(), "candidate-private-log");
            run.WatchPids.insert(71);
            const auto idleDiscovery = KmonCandidateLogTest::Discovery(run).Json(0);
            auto& scheduler = KmonCandidateLogTest::Scheduler(run);
            if (faults)
            {
                scheduler.NoteMiss(HiddenProcessHintScan::NoDevice);
            }
            auto batches = BuildHiddenProcessRecordingFixture(scheduler, faults);
            for (auto& batch : batches)
            {
                SetCandidateRecordingInputs(batch);
                KmonCandidateLogTest::Publish(run, batch);
                if (faults && &batch == &batches.front())
                {
                    require(KmonCandidateLogTest::RotateFollowingEvents(run), "candidate-enable-rotation");
                }
            }
            require(run.Stop(nullptr) && run.LogHandle == INVALID_HANDLE_VALUE, "candidate-stop");
            const auto rows = run.Recent(0, false);
            require(rows.size() == 4 && run.EventsLogged.load() == rows.size() &&
                run.LogRotations.load() == (faults ? 3u : 0u), "candidate-counts");
            require(rows[2].Kind == L"coverage.pipeline" &&
                rows[2].Evidence.at(L"discovery_scheduling_json") == idleDiscovery,
                "direct-candidate-recording-has-no-discovery-turns");
            const auto readFiles = [&]()
            {
                if (!faults)
                {
                    return read(path);
                }
                std::string joined;
                for (size_t i = 0; i < rows.size(); ++i)
                {
                    const auto file = run.BuildLogFilePath(static_cast<int>(i));
                    const auto part = read(file);
                    require(!part.empty() && part.back() == '\n' && part.find('\n') == part.size() - 1,
                        "candidate-one-row-per-rotation");
                    joined += part;
                }
                return joined;
            };
            const auto bytes = readFiles();
            const auto saved = directory / L"saved.jsonl";
            std::wstring error;
            require(!bytes.empty() && bytes.size() <= 256 * 1024 &&
                run.SaveTo(saved.wstring(), &error) && read(saved) == bytes, "candidate-save");
            require(run.LogBytesWritten.load() == bytes.size(), "candidate-file-bytes");
            for (size_t i = 0; i < batches.size(); ++i)
            {
                const auto& row = rows[i];
                const auto& batch = batches[i];
                require(row.Kind == L"coverage.process_reads" && row.Sequence == i + 1 &&
                    row.Evidence.at(L"display_suppressed") == L"true" &&
                    row.Evidence.at(L"candidate_batch_json") == BuildHiddenProcessBatchJson(batch.Scheduling) &&
                    row.Evidence.at(L"candidate_outcomes_json") == BuildHiddenProcessOutcomesJson(batch),
                    "candidate-published");
            }
            require(run.Stop(nullptr) && readFiles() == bytes, "candidate-second-stop");
            if (!candidateSessions.empty())
            {
                candidateSessions += L",";
            }
            candidateSessions += L"{\"faults\":" + std::wstring(faults ? L"true" : L"false") +
                L",\"events\":" + std::to_wstring(rows.size()) + L",\"sha256\":" + digest(bytes) +
                L",\"jsonl_hex\":\"" + hex(bytes) + L"\"}";
        }
        const auto trial = [&](const std::wstring& name, size_t count)
        {
            const bool stopped = name == L"stop_open" || name == L"stop_closed";
            const bool rotate = name == L"rotate", failedOpen = name == L"open_failed";
            const bool failedWrite = name == L"write_failed", filtered = name == L"filtered";
            const bool logged = name == L"logging" || name == L"stop_open" || rotate;
            const bool display = name == L"display" || name == L"quiet" || name == L"throttled";
            const bool evict = name == L"evict";
            const auto directory = root / name;
            require(std::filesystem::create_directory(directory), "fresh-record-directory");
            const auto owner = std::make_unique<KernelMonitor>();
            auto& run = *owner;
            run.Options.LogDirectory = directory.wstring();
            run.Options.ThrottlePerSecond = name == L"throttled" ? 0 : 1024;
            run.LiveOutput.store(display);
            run.NextPipelineStatusMs = UINT64_MAX;
            if (evict) { run.Options.RingCapacity = 4; }
            if (rotate) { run.LogRotateBytes = 1; run.LogRotateCount = 12; }
            if (failedOpen || failedWrite)
            {
                const auto blocker = directory / L"ordinary-file";
                std::ofstream(blocker, std::ios::binary) << "owned";
                require(read(blocker) == "owned", "owned-log-failure-input");
                if (failedOpen) { run.Options.LogDirectory = blocker.wstring(); }
                else
                {
                    run.LogHandle = CreateFileW(blocker.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                    require(run.LogHandle != INVALID_HANDLE_VALUE, "read-only-log-control");
                }
            }
            KmonDiagnosticTrace trace;
            std::weak_ptr<const KmonEvent> latest;
            const auto close = [&]
            {
                run.Active.store(false);
                run.RequestPipelineStop();
                std::lock_guard<std::mutex> guard(run.LogMutex);
                run.CloseLogLocked();
            };
            try
            {
                run.Active.store(logged || failedOpen || failedWrite || stopped);
                if (name == L"stop_open") { require(run.EnsureLogOpenLocked(), "open-before-stop"); }
                run.StopRequested.store(stopped);
                for (size_t i = 0; i < count; ++i)
                {
                    KmonEvent event;
                    event.Timestamp = 116444736000000000ull;
                    event.Observation.Timestamp = event.Timestamp;
                    event.Observation.Identity.BootId = L"owned-recording";
                    event.Observation.Source = L"fixture";
                    event.ProcessId = 7;
                    event.TargetProcessId = 8;
                    event.Kind = filtered ? L"" : name == L"quiet" ? L"coverage.pipeline" : L"coverage.capture";
                    event.Image = L"\uac00\\image\".exe";
                    event.TargetImage = L"second\tline";
                    event.Summary = L"owned \xd83d\xde42\r\n";
                    event.Task = L"row/" + std::to_wstring(i);
                    std::wstring controls;
                    for (wchar_t c = 0; c < 32; ++c) { controls.push_back(c); }
                    event.Evidence[L"all\"controls"] = std::move(controls);
                    // The recording contract replaces producer hints. Vary
                    // each key independently without changing the saved bytes.
                    if (i & 1) { event.Evidence[L"event_category"] = L"stale"; }
                    if (i & 2) { event.Evidence[L"maliciousness"] = L"stale"; }
                    if (i & 4) { event.Evidence[L"assessment_policy"] = L"stale"; }
                    event.Evidence[L"payload"] = std::wstring(2048, L'x') + L"{\"nested\":\"value\"}";
                    require(run.QueueDiagnostic(std::move(event)), "record-admission");
                }
                run.PipelineEvents.Inspect([&](const auto& queued) { latest = queued; });
                require(!latest.expired(), "pending-owner");
                const auto deadline = GetTickCount64() + 90000;
                while (run.PipelineEvents.Size())
                {
                    require(GetTickCount64() < deadline, "record-drain-deadline");
                    run.DrainPipelineEvents(false, 10, false, &trace);
                }
                close();
            }
            catch (...) { close(); throw; }

            const size_t kept = filtered ? 0 : count, first = evict ? count - 4 : 0;
            const size_t written = logged ? count : 0, rotations = rotate ? count : 0;
            const auto printed = run.DrainPrintQueue(0);
            require(run.NextLogTurn == kept && run.ServingLogTurn == kept && !run.WaitingLogTurns,
                "record-log-turns-retired");
            require(!run.PipelineEvents.Loss() && run.DiagnosticCursor.Pops == count &&
                run.EventsWatchMatched.load() == kept && run.EventsKept.load() == kept &&
                run.EventsDropped.load() == first && run.Ring.size() == kept - first &&
                run.EventsLogged.load() == written && run.LogRotations.load() == rotations &&
                run.LogHandle == INVALID_HANDLE_VALUE, "record-counts");
            require(filtered ? latest.expired() : !run.Ring.empty() && latest.lock() == run.Ring.back(),
                "filtered-owner-released-or-same-owner-published");
            require(printed.size() == (name == L"display" ? count : 0) &&
                run.ThrottleSuppressed.load() == (name == L"throttled" ? count : 0), "record-print");
            for (const auto& batch : trace.Batches)
            {
                for (const auto& item : batch.Trace)
                {
                    require(item.Cost.Ordered(item.Begin, item.End), "record-timeline");
                }
            }
            const auto forward = run.Recent(3, false);
            const auto backward = run.Recent(3, true);
            require(forward.size() == (std::min)(size_t{3}, kept - first) &&
                forward.size() == backward.size(), "bounded-snapshot");
            for (size_t i = 0; i < forward.size(); ++i)
            {
                require(forward[i].Sequence == kept - forward.size() + i + 1 &&
                    backward[i].Sequence == kept - i, "recent-suffix-order");
            }
            std::string expected, firstLine;
            std::wstring reference, current;
            for (size_t i = 0; i < run.Ring.size(); ++i)
            {
                const auto& event = *run.Ring[i];
                require(event.Sequence == first + i + 1 && event.Task == L"row/" + std::to_wstring(first + i) &&
                    (printed.empty() || (printed[i].Sequence == event.Sequence && printed[i].Task == event.Task)),
                    "record-order");
                std::string line;
                uint64_t oldUs = 0, newUs = 0;
                require(KmonCompareEventFormat(event, (i & 1) != 0, &oldUs, &newUs, &line), "record-format");
                if (!i) { firstLine = line; }
                else { reference += L","; current += L","; }
                reference += n(oldUs);
                current += n(newUs);
                expected += line;
            }

            const auto saved = directory / L"saved.jsonl";
            std::wstring error;
            require(run.SaveTo(saved.wstring(), &error) && read(saved) == expected, "record-save");
            size_t fileCount = 0;
            for (const auto& entry : std::filesystem::directory_iterator(directory))
            {
                if (entry.path().filename().wstring().rfind(L"kmon-events.", 0) == 0) { ++fileCount; }
            }
            require(fileCount == (logged ? rotations + 1 : 0), "record-log-files");
            std::string onDisk;
            std::wstring fileSizes;
            for (size_t i = 0; i < fileCount; ++i)
            {
                const auto bytes = read(run.BuildLogFilePath(static_cast<int>(i)));
                if (i) { fileSizes += L","; }
                fileSizes += n(bytes.size());
                onDisk += bytes;
            }
            require((!logged || onDisk == expected) && run.LogBytesWritten.load() == onDisk.size(),
                "record-log-bytes");
            if (failedOpen || failedWrite)
            {
                require(read(directory / L"ordinary-file") == "owned", "failed-log-unchanged");
            }

            const auto summary = run.PublicationTimings.DrainJson(run.EvidenceCollectionEpoch.load());
            if (!results.empty()) { results += L","; }
            results += L"{\"name\":" + mcpjson::Quote(name) + L",\"offered\":" + n(count) +
                L",\"matched\":" + n(run.EventsWatchMatched.load()) + L",\"evicted\":" + n(run.EventsDropped.load()) +
                L",\"ring_size\":" + n(run.Ring.size()) + L",\"logged\":" + n(run.EventsLogged.load()) +
                L",\"print_count\":" + n(printed.size()) + L",\"suppressed\":" + n(run.ThrottleSuppressed.load()) +
                L",\"rotations\":" + n(run.LogRotations.load()) + L",\"dropped\":" + n(run.PipelineEvents.Loss()) +
                L",\"log_bytes\":" + n(run.LogBytesWritten.load()) + L",\"file_sizes\":[" + fileSizes +
                L"],\"first_utf8_hex\":" + mcpjson::Quote(hex(firstLine)) +
                L",\"saved_sha256\":" + (expected.empty() ? L"null" : digest(expected)) +
                L",\"event_log_sha256\":" + (logged ? digest(onDisk) : L"null") +
                L",\"reference_format_us\":[" + reference + L"],\"current_format_us\":[" + current + L"]" +
                DiagnosticTraceJson(trace, summary) + L"}";
        };
        trial(L"idle", 256);
        trial(L"logging", 256);
        trial(L"stop_open", 32);
        trial(L"stop_closed", 32);
        trial(L"rotate", 8);
        trial(L"open_failed", 4);
        trial(L"write_failed", 4);
        trial(L"display", 16);
        trial(L"quiet", 16);
        trial(L"throttled", 16);
        trial(L"evict", 12);
        trial(L"filtered", 4);
        passed = true;
    }
    catch (const std::exception& error)
    {
        std::fprintf(stderr, "[record.events] FAIL %s\n", error.what());
    }
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    passed = passed && !ec && !std::filesystem::exists(root);
    *diagnostics = L"{\"schema\":\"kn.record_events_test.v1\",\"clock_domain\":\"collector_steady_us\","
        L"\"driver_loaded\":false,\"passed\":" + std::wstring(passed ? L"true" : L"false") +
        L",\"live_sources\":[" + liveSourceCases + L"]" +
        L",\"candidate_sessions\":[" + candidateSessions + L"]" +
        L",\"trials\":[" + results + L"]}";
    return passed;
}

// A separate, explicitly selected workload. It drives the ordinary capture
// worker and writer. The caller gets their actual receipts, including gaps.
bool KmonPublicationLoadSelfTest(std::wstring* diagnostics, const std::wstring& imageMode)
{
    if (!diagnostics) { return false; }
    diagnostics->clear();
    wchar_t temp[MAX_PATH]{}, unique[MAX_PATH]{};
    if (!GetTempPathW(MAX_PATH, temp) || !GetTempFileNameW(temp, L"knw", 0, unique) ||
        !DeleteFileW(unique) || !CreateDirectoryW(unique, nullptr)) { return false; }
    const std::filesystem::path root = std::filesystem::absolute(unique);
    const auto number = [](uint64_t value) { return mcpjson::Quote(std::to_wstring(value)); };
    const auto append = [](std::wstring& list, const std::wstring& row)
    { if (!list.empty()) { list += L","; } list += row; };
    const auto require = [](bool ok, const char* stage)
    { if (!ok) { throw std::runtime_error(stage); } };
    const bool held = imageMode == L"pressure-held-state";
    const bool sampledEarly = held || imageMode == L"pressure-early-state";
    using Hold = KmonOwnedPagePacing::Hold;
    std::optional<Hold> hold;
    if (imageMode == L"pressure-short-writing-hold-16") { hold = Hold::Limited; }
    else if (imageMode == L"pressure-short-writing-hold-32") { hold = Hold::Pages32; }
    else if (imageMode == L"pressure-short-writing-hold-48") { hold = Hold::Pages48; }
    else if (imageMode == L"pressure-short-writing-hold-112") { hold = Hold::Standard; }
    const bool compareHolds = hold.has_value();
    const bool restore = imageMode == L"pressure-short-writing-restore-112";
    const bool limit32 = restore || imageMode == L"pressure-short-writing-limit-32";
    const bool compareOrdinary = limit32 || imageMode == L"pressure-short-writing-limit-112";
    const bool writerFirst = compareHolds || compareOrdinary || imageMode == L"pressure-short-writing-writer-first-128" ||
        imageMode == L"pressure-short-writing-writer-first-16";
    const bool compareLaunch = writerFirst || imageMode == L"pressure-short-writing-image-first-128" ||
        imageMode == L"pressure-short-writing-image-first-16";
    const bool minimum = imageMode == L"pressure-short-writing-depth-16" ||
        imageMode == L"pressure-short-writing-image-first-16" || imageMode == L"pressure-short-writing-writer-first-16";
    const bool compareDepth = compareLaunch || minimum || imageMode == L"pressure-short-writing-depth-128";
    const bool dual = compareDepth || imageMode == L"pressure-short-writing-window-dual";
    const bool compareWindows = dual || imageMode == L"pressure-short-writing-window-32";
    const bool reduced = compareWindows || imageMode == L"pressure-short-writing-start-128";
    const bool compareFill = reduced || imageMode == L"pressure-short-writing-start-192";
    const bool adaptive = compareFill || imageMode == L"pressure-short-writing-flush-adaptive";
    const bool feedback = adaptive || imageMode == L"pressure-short-writing-flush-fixed";
    const bool paced = feedback || imageMode == L"pressure-short-writing-paced";
    const bool measurePacing = paced || imageMode == L"pressure-short-writing-unpaced";
    const bool writingShallow = measurePacing || imageMode == L"pressure-short-writing-192";
    const bool shallow = writingShallow || imageMode == L"pressure-pages-192";
    const bool multiple = imageMode == L"pressure-requests-4";
    const bool late = imageMode == L"pressure-short-late";
    const bool shortWindow = imageMode == L"pressure-short-writing-100ms";
    const bool runtime = imageMode == L"pressure-short-writing-runtime";
    const bool workers = imageMode == L"pressure-short-writing-workers";
    const bool resume = imageMode == L"pressure-short-writing-resume";
    const bool counters = imageMode == L"pressure-short-writing-counters";
    const bool above = imageMode == L"pressure-short-writing-above";
    const bool priority = above || imageMode == L"pressure-short-writing-normal";
    const bool unlock = priority || counters || resume || imageMode == L"pressure-short-writing-unlock";
    const bool wakes = unlock || imageMode == L"pressure-short-writing-wakes";
    const bool workerDelivery = workers || wakes || imageMode == L"pressure-short-writing-notify";
    const bool measurePhases = imageMode == L"pressure-short-writing-phases";
    const bool measureWork = measurePhases || imageMode == L"pressure-short-writing-work";
    const bool progress = measureWork || imageMode == L"pressure-short-writing-progress";
    const bool delays = progress || imageMode == L"pressure-short-writing-delays";
    const bool writing = delays || workerDelivery || runtime || shortWindow || writingShallow || imageMode == L"pressure-short-writing";
    const bool arrival = writing || late || imageMode == L"pressure-short-ready";
    const bool early = sampledEarly || shallow || multiple || arrival || imageMode == L"pressure-early";
    const bool midpoint = imageMode == L"pressure-midpoint";
    const bool states = resume || sampledEarly || imageMode == L"pressure-state";
    const bool sampleDispatch = states || counters;
    const bool cycles = sampleDispatch || imageMode == L"pressure-cycles";
    const bool observeFlush = imageMode == L"pressure-recheck-writer";
    const bool routedRecheck = observeFlush || imageMode == L"pressure-recheck-routed";
    const bool recheck = routedRecheck || imageMode == L"pressure-recheck-direct";
    const bool waitControl = imageMode == L"pressure-wait";
    const bool pressure = waitControl || recheck || early || cycles || midpoint || imageMode == L"pressure";
    std::wstring waitGate;
    const bool handoff = pressure || imageMode == L"handoff";
    const bool idleLoad = handoff || imageMode == L"timer" || imageMode == L"signal";
    const bool preparationLoad = idleLoad || imageMode == L"blocking" || imageMode == L"overlap";
    const bool analysisLoad = preparationLoad || imageMode == L"rotation" || imageMode == L"peers";
    std::wstring runs;
    bool passed = false;
    try
    {
        const auto identity = ObserveProcessIdentity(GetCurrentProcessId(), GetCurrentProcess());
        const auto runTrial = [&](const std::wstring& name)
        {
            const bool mixed = name == L"mixed", full = name == L"capacity", stopping = name == L"stop_in_page";
            const bool live = !full && !stopping;
            // Keep the pages-only control at the live worker's normal depth.
            using Throttle = KernelMonitor::CaptureThrottle;
            const auto throttle = mixed && minimum ? Throttle::MinimumForLoadTest :
                mixed && reduced ? Throttle::ThirdForLoadTest :
                mixed && shallow ? Throttle::HalfForLoadTest : Throttle::Normal;
            const size_t pageLimit = static_cast<size_t>(throttle);
            const uint32_t idleWindowMs = mixed && shortWindow ? 100u : 200u;
            const size_t count = live ? 1024 : full ? 512 : 1;
            struct Request
            {
                uint64_t Id = 0, Begin = 0, End = 0, Result = 0;
                size_t First = 0, Pages = 0, Written = 0;
            };
            std::array<Request, 4> requests{};
            const bool unequal = mixed && arrival;
            const bool split = mixed && (multiple || arrival);
            const size_t requestCount = unequal ? 2 : split ? requests.size() : 1;
            uint64_t readPages = 0, queuedPages = 0, throttleWaits = 0;
            for (size_t i = 0; i < requestCount; ++i)
            {
                requests[i].First = i ? requests[i - 1].First + requests[i - 1].Pages : 0;
                requests[i].Pages = unequal ? (i ? 64 : 960) : count / requestCount;
            }
            const size_t images = mixed ? 4 : stopping ? 2 : 0;
            const size_t bundles = mixed ? images : 0;
            const auto owner = std::make_unique<KernelMonitor>();
            auto& run = *owner;
            const auto directory = root / name;
            std::filesystem::create_directories(directory);
            run.Options.LogDirectory = directory.wstring();
            // Sample the actual page destination outside the worker interval.
            // Neither the path nor a device identifier belongs in the recording.
            const auto pageSpace = [&]() -> std::wstring
            {
                ULARGE_INTEGER available{}, freeBytes{};
                if (!GetDiskFreeSpaceExW((directory.wstring() + L"\\").c_str(), &available, nullptr, &freeBytes))
                {
                    return L"null";
                }
                return L"{\"caller_available_bytes\":" + number(available.QuadPart) +
                    L",\"volume_free_bytes\":" + number(freeBytes.QuadPart) + L"}";
            };
            const auto beforeSpace = mixed && pressure ? pageSpace() : std::wstring{};
            const auto cid = std::to_wstring(run.EvidenceCollectionEpoch.load());
            KmonDiagnosticTrace drainTrace;
            DiagnosticCallerTrace caller(drainTrace);
            std::wstring drainSummary;
            const auto release = [](uint8_t* p) { if (p) { VirtualFree(p, 0, MEM_RELEASE); } };
            std::unique_ptr<uint8_t, decltype(release)> memory(static_cast<uint8_t*>(VirtualAlloc(nullptr,
                count * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)), release);
            require(memory != nullptr, "allocate-owned-pages");
            const auto pattern = [](size_t i, bool native)
            {
                if (!native) { return std::vector<uint8_t>{static_cast<uint8_t>(i), static_cast<uint8_t>(i >> 8)}; }
                std::vector<uint8_t> bytes(4096, static_cast<uint8_t>(0x31 + i % 127));
                bytes[0] = static_cast<uint8_t>(i);
                bytes[1] = static_cast<uint8_t>(i >> 8);
                return bytes;
            };
            for (size_t i = 0; i < count; ++i)
            {
                const auto bytes = pattern(i, live);
                std::copy(bytes.begin(), bytes.end(), memory.get() + i * 4096);
            }
            const auto address = reinterpret_cast<uint64_t>(memory.get());
            ObservationContext context;
            context.Identity = identity;
            Source source(L"synthetic:publication-load");
            const auto reference = root / (name + L".exe");
            if (images) { require(Write(reference, Fixture(&source.Bytes)), "write-reference"); }
            EvidenceBundle bundle;
            const auto pointer = address;
            if (mixed)
            {
                // Reuse one retained, owned observation. Requeueing it must
                // never supply a new source-read timestamp.
                bundle.Acquisition = L"local_user_reader";
                bundle.CaptureStartedMs = GetTickCount64();
                KmonHuntReference target;
                target.Context.Identity = identity; target.Context.MonotonicMs = GetTickCount64();
                target.Context.Timestamp = ObservationFileTime(); target.Context.Source = L"owned_writer_fixture";
                target.Context.DependencyGroup = L"owned_fixture_memory";
                target.Context.Ownership = CodeOwnership::UnownedExecutable;
                target.Address = target.Root = address; target.Slot = reinterpret_cast<uint64_t>(&pointer);
                target.Role = L"manifest_vtable"; target.SlotStable = true;
                const auto data = pattern(0, true);
                std::vector<uint8_t> head(data.begin(), data.begin() + 32), slot(sizeof(pointer));
                std::memcpy(slot.data(), &pointer, sizeof(pointer));
                bundle.Spans = {{address, 32, L"target_head", L"valid", head}, {target.Slot, 8, L"pointer_slot", L"valid", slot}};
                bundle.CaptureEndedMs = GetTickCount64(); bundle.ReferenceConsistent = true;
                require(run.HuntIndex.Observe(target, GetTickCount64(), &bundle.Receipt) != 0, "bundle-origin");
            }
            const bool rotation = mixed && analysisLoad;
            const bool preparation = mixed && preparationLoad;
            const bool idle = mixed && idleLoad;
            // Declare the profile first so the sampler joins before it is
            // disabled, including when a fixture assertion throws.
            KmonOwnedDispatch dispatch(mixed && pressure, sampleDispatch);
            LastRecordDispatch dispatchProbe(dispatch);
            auto writerTrace = mixed && runtime ? std::make_unique<KmonWriterRuntime>() : nullptr;
            auto flushObserver = mixed && observeFlush ? std::make_unique<KmonOwnedFlushObserver>() : nullptr;
            std::unique_ptr<KmonOwnedPagePacing> pacing;
            if (mixed && compareHolds)
            {
                pacing = std::make_unique<KmonOwnedPagePacing>(*hold);
            }
            else if (mixed && compareOrdinary)
            {
                using Ordinary = KmonOwnedPagePacing::Ordinary;
                pacing = std::make_unique<KmonOwnedPagePacing>(limit32 ? Ordinary::Pages32 : Ordinary::Standard);
            }
            else if (mixed && compareDepth)
            {
                using Depth = KmonOwnedPagePacing::Depth;
                pacing = std::make_unique<KmonOwnedPagePacing>(minimum ? Depth::Minimum : Depth::Reduced);
            }
            else if (mixed && compareWindows)
            {
                using Rule = KmonOwnedPagePacing::FlushRule;
                pacing = std::make_unique<KmonOwnedPagePacing>(dual ? Rule::ApplyRecent : Rule::MeasureRecent);
            }
            else if (mixed && compareFill)
            {
                using Fill = KmonOwnedPagePacing::Fill;
                pacing = std::make_unique<KmonOwnedPagePacing>(reduced ? Fill::Reduced : Fill::Standard);
            }
            else if (mixed && feedback)
            {
                using Policy = KmonOwnedPagePacing::Feedback;
                pacing = std::make_unique<KmonOwnedPagePacing>(adaptive ? Policy::Apply : Policy::Observe);
            }
            else if (mixed && measurePacing) { pacing = std::make_unique<KmonOwnedPagePacing>(paced); }
            if (pacing) { require(pageLimit == pacing->InitialPages(), "pacing-fill-mismatch"); }
            std::optional<KmonOwnedPriority<>> priorityLevel;
            std::optional<ConsumerCycleProbe> cycleProbe;
            if (mixed && cycles) { cycleProbe.emplace().Start(sampleDispatch ? &dispatch : nullptr, states); }
            if (mixed && pressure)
            {
                if (early) { run.DiagnosticFillDepth = KmonDiagnosticCapacity / 4; }
                // One result and receipt per job, one manifest per image
                // and the traversal result from the capture worker.
                run.DiagnosticAdmissions.resize(2 * (count + images + bundles) + images + requestCount);
            }
            if (idle) { run.PageWaitNotices = pressure; run.MetadataProbe.emplace(); }
            const bool overlap = idle || (preparation && imageMode == L"overlap");
            if (mixed && workerDelivery)
            {
                require(run.ImageReferences->EnableWorkerDeliveryForTest(workers) &&
                    run.ImageContents->EnableWorkerDeliveryForTest(workers), "enable-worker-delivery");
            }
            if (idle && imageMode == L"timer")
            {
                // Disconnect notifications only. Both arms keep both file workers.
                run.ImageReferences = std::make_unique<ImageReferencePreparation>();
                run.ImageContents = std::make_unique<ImageReferencePreparation>(ImageReferencePreparation::Kind::Content);
            }
            const bool peers = rotation && (preparation || imageMode == L"peers");
            const bool study = mixed && !analysisLoad && !imageMode.empty();
            const bool notify = study && (imageMode == L"notify" || imageMode == L"both");
            const bool preDrain = study && (imageMode == L"drain" || imageMode == L"both");
            using Observation = AnalysisLoadWait::QueueSample;
            const auto snapshot = [&]
            {
                Observation mark{};
                run.PipelineEvents.ObserveDepth([&](size_t depth) noexcept
                {
                    mark = {drainTrace.Batches.size(), depth, run.DiagnosticCursor.Pops, ObservationPublicationNowUs()};
                });
                return mark;
            };
            const auto point = [&](const Observation& mark)
            {
                return L"{\"after_drains\":" + number(mark.Calls) + L",\"depth\":" + number(mark.Depth) +
                    L",\"pops\":" + number(mark.Pops) + L",\"at_us\":" + number(mark.Tick) + L"}";
            };
            // The sole consumer overwrites the two ordinary-turn samples
            // until publication completes. No additional drain or wakeup.
            Observation servicePoll{}, beforeIdle{}, lastEventReturn{}, completionPoll{};
            Observation captureJoined{}, writerJoined{}, afterDrain{};
            uint64_t captureStopBegin = 0, captureStopEnd = 0, writerStopBegin = 0, writerStopEnd = 0;
            std::vector<std::pair<Observation, Observation>> opportunities;
            std::vector<size_t> waitDepths;
            std::array<PreparationWave, 4> timings{};
            const auto waveIdentity = [](size_t wave)
            {
                ObservationIdentity subject;
                subject.BootId = L"synthetic:load:boot"; subject.ProcessId = 42; subject.CreateTime = wave + 1;
                return subject;
            };
            // Never hold an ImageWork pointer across a scheduler boundary.
            const auto waveWork = [&](size_t wave) -> KernelMonitor::ImageVerificationWork&
            {
                const auto subject = waveIdentity(wave);
                for (auto& item : run.ImageWork)
                {
                    auto& work = item.second;
                    if (work.Base == Base && work.Path == reference.native() &&
                        work.Identity.SameCanonicalKey(subject)) { return work; }
                }
                throw std::runtime_error("missing-wave");
            };
            const auto publishWave = [&](size_t wave, uint64_t allowance = KmonImageTurnBudgetMs)
            {
                const auto began = caller.Measure(L"image", [&]
                {
                    const auto subject = waveIdentity(wave);
                    ObservationReadRouting route;
                    route.Primary = &source; route.TargetId = L"synthetic:42:" + std::to_wstring(subject.CreateTime);
                    route.AddressSpaceId = route.TargetId + L":user";
                    if (!preparation)
                    {
                        require(KmonImageTestAccess::Scan(run, reference.wstring(), Base, subject, {}, 1, &route, true, allowance) == CodeOwnership::OwnedVerified &&
                            run.ImageReadsQueued.load() == wave + 1, "load-image-admission");
                        return;
                    }
                    // The bootstrap stays synchronous on the caller, including when the writer is already running.
                    if (!overlap || !wave)
                    {
                        auto work = KmonImageTestAccess::Find(run, reference.native(), Base, subject);
                        require(work && GetTickCount64() >= work->NextSweepDueMs, "load-prepare-metadata");
                        KmonImageTestAccess::PrepareContent(run, *work);
                    }
                    auto& trace = timings.at(wave);
                    trace.CompareStartUs = ObservationPublicationNowUs();
                    const auto result = run.ScanExecutableImage(reference.native(), Base, subject, {}, 1, &route, false, allowance);
                    trace.CompareEndUs = ObservationPublicationNowUs();
                    if (result != CodeOwnership::OwnedVerified || run.ImageReadsQueued.load() != wave + 1)
                    {
                        std::fprintf(stderr, "[preparation.load] wave=%zu verified=%d queued=%llu dropped=%llu\n",
                            wave, result == CodeOwnership::OwnedVerified, run.ImageReadsQueued.load(), run.ImageReadDrops.Snapshot().Total());
                        require(result == CodeOwnership::OwnedVerified, "prepared-image-verification");
                        throw std::runtime_error("prepared-image-recording");
                    }
                    trace.Metadata = run.ImageReferences->LastDeliveryForTest();
                    if (idle)
                    {
                        require(run.MetadataProbe && run.MetadataProbe->Id == trace.Metadata.Id &&
                            run.MetadataProbe->Episode == trace.Metadata.Episode && run.MetadataProbe->End,
                            "metadata-application-scope");
                        trace.Application = *run.MetadataProbe;
                    }
                    trace.Content = run.ImageContents->LastDeliveryForTest();
                    const auto& work = waveWork(wave);
                    if (recheck && wave)
                    {
                        require(trace.Lookup.Begin && work.LastReferenceCheckMs, "missing-recheck-before-read");
                    }
                    require(work.Loaded && work.RetentionEpisode && work.RetentionEpisode == work.PreparationSuccessEpisode &&
                        work.RetentionEpisode == work.ContentSuccessEpisode && trace.Metadata.Episode == work.RetentionEpisode &&
                        trace.Content.Episode == work.RetentionEpisode && work.LastPreparationId == trace.Metadata.Id &&
                        work.LastContentPreparationId == trace.Content.Id && trace.Content.Id == wave + 1 &&
                        trace.Metadata.Id == wave + 1, "wave-ticket-mismatch");
                });
                if (mixed)
                {
                    caller.Measure(L"bundle", [&] { require(run.QueueEvidenceBundle(bundle) != 0, "load-bundle-admission"); });
                }
                return began;
            };
            uint64_t stopBefore = 0, stopAfter = 0;
            const auto pageCount = [&] { return run.PublicationTimings.Snapshot(KmonPublicationFamily::Page).Attempts; };
            const auto waitFor = [&](auto observed, const char* stage)
            {
                const auto deadline = GetTickCount64() + 90000;
                for (;;)
                {
                    bool ready = false, consume = false;
                    caller.Measure(L"poll", [&]
                    {
                        ready = observed();
                        if (ready) { return; }
                        require(GetTickCount64() < deadline, stage);
                        consume = !stopping && run.PipelineEvents.Size() >= 32;
                    });
                    if (ready) { break; }
                    if (consume) { run.DrainPipelineEvents(false, 10, false, &drainTrace); }
                    else if (notify && run.CaptureWriter.joinable())
                    {
                        caller.Measure(L"queue_wait", [&]
                        {
                            waitDepths.push_back(run.PipelineEvents.WaitForDepth(32, std::chrono::milliseconds(1),
                                []() noexcept {}));
                        });
                    }
                    else { caller.Measure(L"sleep", [] { std::this_thread::sleep_for(std::chrono::milliseconds(1)); }); }
                }
            };
            const auto publicationFinished = [&]
            {
                return (!live || run.CaptureTraversed.load() == requestCount) && pageCount() == count &&
                    run.PublicationTimings.Snapshot(KmonPublicationFamily::Image).Attempts == images &&
                    run.PublicationTimings.Snapshot(KmonPublicationFamily::Evidence).Attempts == bundles &&
                    run.ImageJournalSweepsCommitted.load() == images && !run.PublicationTimings.SweepPending();
            };
            std::vector<AnalysisLoadTurn> turns;
            std::vector<AnalysisLoadWait> waits;
            const auto submitRange = [&](size_t i)
            {
                auto& request = requests[i];
                const auto start = address + request.First * 4096;
                if (split)
                {
                    request.Id = run.NextCaptureId.load();
                    if (restore && i == 1)
                    {
                        require(pacing && pacing->ArmShortRequest(request.Id, request.Pages), "arm-short-request");
                    }
                    request.Begin = ObservationPublicationNowUs();
                }
                require(run.QueueCapture(L"owned_publication_load", start, request.Pages * 4096,
                    identity, 0, nullptr), !unequal ? "load-page-admission" :
                    i ? "short-request-refused" : "long-request-refused");
                if (split) { request.End = ObservationPublicationNowUs(); }
            };
            struct ProgressSample
            {
                uint64_t Begin, Reads, Queued, Completed, Waits, End;
            };
            ProgressSample beforeShort{}, afterShort{};
            const auto sampleProgress = [&]
            {
                // The worker and writer keep running. Bound the sample
                // instead of asserting an atomic view across separate counters.
                ProgressSample sample{};
                sample.Begin = ObservationPublicationNowUs();
                const auto bytes = run.CaptureReadBytes.load();
                sample.Reads = bytes / 4096;
                sample.Queued = run.CapturedPages.Size();
                sample.Completed = pageCount();
                sample.Waits = run.CaptureBackpressureWaits.load();
                sample.End = ObservationPublicationNowUs();
                require(bytes % 4096 == 0 && sample.Completed >= 128 && sample.Queued <= pageLimit &&
                    sample.Waits != 0 && sample.Reads < requests[0].Pages, "writing-request-boundary");
                return sample;
            };
            const auto rotate = [&]
            {
                using Stage = KmonAnalysisStage;
                const auto deadline = GetTickCount64() + 90000;
                size_t wave = 1;
                bool admitted = false, eligible = false;
                const auto step = [&](uint64_t until, uint64_t imageDue)
                {
                    uint64_t pages = 0;
                    bool ready = false, submit = false, service = false;
                    const auto entry = caller.Measure(L"poll", [&]
                    {
                        pages = pageCount();
                        const bool pending = run.CollectedLive.Size() || run.CollectedTi.Size();
                        // Only the ordinary poll ends the workload. The
                        // writer may have finished before a backlog turn.
                        ready = until == UINT64_MAX && wave == images && !pending && publicationFinished();
                        if (idle && until == UINT64_MAX)
                        {
                            if (ready) { completionPoll = snapshot(); }
                            else { servicePoll = snapshot(); }
                        }
                        if (ready) { return; }
                        require(GetTickCount64() < deadline, "analysis-load-progress");
                        submit = until == UINT64_MAX && !admitted && wave < images && pages >= wave * 128;
                        if (overlap && admitted && !eligible)
                        {
                            run.ApplyImageReferenceResults();
                            auto& work = waveWork(wave);
                            require(work.Loaded || work.PreparationId, "load-metadata-progress");
                            if (work.Loaded)
                            {
                                // The two flanking waves can finish in the diagnostic
                                // handoff before this caller first sees the metadata.
                                if (recheck && !timings.at(wave).Lookup.Begin)
                                {
                                    auto& lookup = timings.at(wave).Lookup;
                                    const auto subject = waveIdentity(wave);
                                    const auto reads = source.Calls.size();
                                    const auto episode = work.RetentionEpisode;
                                    const auto prior = work.ContentPreparationId;
                                    require(!work.LastReferenceCheckMs && !work.PreparationId && wave &&
                                        (wave != 2 || !prior), "first-recheck");
                                    KernelMonitor::ImageVerificationWork* found = nullptr;
                                    KernelMonitor::ReferenceAdmissionTiming timing;
                                    using Use = KernelMonitor::ImageReferenceUse;
                                    const auto use = routedRecheck ? Use::RoutedComparison : Use::Direct;
                                    lookup.Prequeued = prior != 0;
                                    lookup.Begin = ObservationPublicationNowUs();
                                    const auto availableWork = run.FindImageWork(reference.native(), Base, subject,
                                        nullptr, &found, false, &timing, use);
                                    lookup.End = ObservationPublicationNowUs();
                                    require(found == &work && work.Loaded && work.RetentionEpisode == episode &&
                                        reads == source.Calls.size() && !timing.SubmitUs &&
                                        (!prior || work.ContentPreparationId == prior) &&
                                        (routedRecheck ? work.ContentPreparationId != 0 : work.ContentPreparationId == prior),
                                        "recheck-same-request");
                                    if (availableWork)
                                    {
                                        require(availableWork == found && work.LastReferenceCheckMs && timing.OpenBeginUs &&
                                            timing.Opened && timing.Closed &&
                                            timing.Comparison == executable_image::DiskIdentityResult::Same,
                                            "recheck-same-file");
                                        lookup.Open = timing.OpenBeginUs; lookup.Opened = timing.OpenEndUs;
                                        lookup.Compared = timing.ComparedUs; lookup.Closed = timing.ClosedUs;
                                    }
                                    else
                                    {
                                        require(routedRecheck && !work.LastReferenceCheckMs && !timing.OpenBeginUs,
                                            "defer-pending-recheck");
                                    }
                                }
                                if (!work.ContentPreparationId) { run.QueueImageReferenceContent(work); }
                                require(work.ContentPreparationId && run.ImageContents->Contains(work.ContentPreparationId),
                                    "load-content-progress");
                                if (run.ImageContents->IsReady(work.ContentPreparationId))
                                {
                                    eligible = timings.at(wave).Offer(run.ImageRetention);
                                }
                            }
                        }
                        else if (admitted && !eligible)
                        {
                            eligible = timings.at(wave).Offer(run.ImageRetention);
                        }
                        service = idle || submit || eligible || pending || run.PipelineEvents.Size() >= 32;
                    }, idle ? run.AnalysisIdle.get() : nullptr, until != UINT64_MAX);
                    if (ready) { return true; }
                    if (!service)
                    {
                        caller.Measure(L"sleep", [] { std::this_thread::sleep_for(std::chrono::milliseconds(1)); });
                        return false;
                    }
                    // The completion check above has no analysis turn. For
                    // other polls retain the original caller timestamps.
                    KmonAnalysisWork::Poll poll(entry, until != UINT64_MAX);
                    if (submit)
                    {
                        // The first normal wave observes 128 completed pages.
                        // Reuse its poll, without delaying either I/O thread.
                        if (writing && wave == 1)
                        {
                            caller.Measure(L"short_request", [&]
                            {
                                beforeShort = sampleProgress();
                                submitRange(1);
                                afterShort = sampleProgress();
                            });
                        }
                        caller.Measure(L"admit", [&]
                        {
                            admitted = true;
                            eligible = !preparation;
                            if (!peers) { return; }
                            auto* phase = measurePhases ? &timings.at(wave) : nullptr;
                            if (phase)
                            {
                                phase->AdmissionPoll = turns.size() + 1;
                                phase->PeerBeginUs = ObservationPublicationNowUs();
                            }
                            // Three batches fit even when earlier turns made no progress.
                            for (size_t i = 0; i < 640; ++i)
                            {
                                TimelineEvent event;
                                event.Source = L"owned_non_live_control";
                                require(run.CollectedLive.Push(std::move(event)) && run.CollectedTi.Push({}),
                                    "analysis-load-admission");
                            }
                            if (phase) { phase->PeerEndUs = ObservationPublicationNowUs(); }
                            if (overlap)
                            {
                                KernelMonitor::ImageVerificationWork* work = nullptr;
                                if (idle)
                                {
                                    ObservationReadRouting route;
                                    route.Primary = &source;
                                    route.TargetId = L"synthetic:42:" + std::to_wstring(wave + 1);
                                    route.AddressSpaceId = route.TargetId + L":user";
                                    const auto reads = source.Calls.size();
                                    if (phase) { phase->SubmitBeginUs = ObservationPublicationNowUs(); }
                                    const auto outcome = run.ScanExecutableImage(reference.native(), Base,
                                        waveIdentity(wave), {}, 1, &route);
                                    if (phase) { phase->SubmitEndUs = ObservationPublicationNowUs(); }
                                    require(outcome == CodeOwnership::OwnedUnverified && source.Calls.size() == reads,
                                        "no-read-at-metadata-admission");
                                    work = &waveWork(wave);
                                    require(work->ContentForMetadata == wave + 1, "routed-metadata-request");
                                    // The middle recheck wave starts content in the caller
                                    // for both orders. Do not pause or delay the worker.
                                    if (!handoff || (recheck && wave == 2)) { work->ContentForMetadata = 0; }
                                }
                                else { run.FindImageWork(reference.native(), Base, waveIdentity(wave), nullptr, &work); }
                                require(work && work->PreparationId == wave + 1, "load-metadata-submit");
                            }
                            else if (preparation)
                            {
                                eligible = timings.at(wave).Offer(run.ImageRetention);
                            }
                        });
                    }
                    auto& turn = turns.emplace_back();
                    turn.Pages = pages;
                    turn.BeginUs = ObservationPublicationNowUs();
                    run.ServiceAnalysisBoundary([&]
                    {
                        const auto ms = GetTickCount64();
                        turn.Clocks.push_back(ms);
                        return ms;
                    }, [&]
                    {
                        const auto now = GetTickCount64();
                        auto available = run.AnalysisPending(now);
                        auto& image = available[static_cast<size_t>(Stage::Images)];
                        require(!image.Ready(), "no-native-image-binding");
                        // Only this private input is substituted. It never opens a live source.
                        const bool imageReady = eligible && now >= imageDue;
                        image = {imageReady ? 1ull : 0ull, imageReady ? KmonAnalysisDependency::None :
                            KmonAnalysisDependency::Empty, KmonImageTurnBudgetMs};
                        const bool due = now >= run.NextPipelineStatusMs;
                        turn.Decisions.push_back({ObservationPublicationNowUs(),
                            available[static_cast<size_t>(Stage::Live)].Count,
                            available[static_cast<size_t>(Stage::Ti)].Count,
                            available[static_cast<size_t>(Stage::Events)].Count - (due ? 1u : 0u), image.Count, due});
                        if (idle) { turn.Decisions.back().ImageCheckMs = now; }
                        return available;
                    }, [&](Stage stage, uint64_t allowance)
                    {
                        auto& decision = turn.Decisions.back();
                        decision.Stage = stage;
                        decision.Allowance = allowance;
                        if (stage == Stage::Images)
                        {
                            require(admitted && eligible, "owned-image-pending");
                            const auto at = publishWave(wave, allowance);
                            if (measureWork) { poll.Handler(stage, at); }
                            ++wave;
                            admitted = eligible = false;
                        }
                        else if (stage == Stage::Events)
                        {
                            const auto before = run.ContentHandoff.NoBudget;
                            dispatchProbe.Observe(drainTrace, until != UINT64_MAX, [&]
                            {
                                run.DispatchAnalysisStage(stage, allowance, L"owned_rotation", &drainTrace,
                                    measureWork ? &poll : nullptr);
                            });
                            if (idle) { lastEventReturn = snapshot(); }
                            if (pacing) { require(pacing->Publish(lastEventReturn.Pops), "publish-page-allowance"); }
                            if (run.ContentHandoff.NoBudget != before)
                            {
                                require(handoff && admitted && wave < images && !timings.at(wave).HandoffNoBudget &&
                                    run.ContentHandoff.NoBudget == before + 1, "one-deferred-metadata-ticket");
                                timings.at(wave).HandoffNoBudget = true;
                            }
                        }
                        else
                        {
                            require(stage == Stage::Live || stage == Stage::Ti, "unexpected-analysis-stage");
                            const auto at = caller.Measure(stage == Stage::Live ? L"live" : L"ti", [&]
                            {
                                run.DispatchAnalysisStage(stage, allowance, L"owned_rotation");
                                decision.PeerLeft = stage == Stage::Live ? run.CollectedLive.Size() : run.CollectedTi.Size();
                            });
                            if (measureWork) { poll.Handler(stage, at); }
                        }
                    }, until);
                    turn.EndUs = ObservationPublicationNowUs();
                    if (measureWork) { run.AnalysisWork->Finish(poll, KmonAnalysisWork::Outcome::Returned); }
                    return false;
                };
                while (!step(UINT64_MAX, 0))
                {
                    if (!idle) { continue; }
                    beforeIdle = snapshot();
                    const bool retry = run.TakeDiagnosticRetry(beforeIdle.Depth) && pressure;
                    auto& interval = waits.emplace_back();
                    interval.Trace.MeasureGate = wakes || measurePhases;
                    interval.Trace.MeasurePredicate = measurePhases;
                    interval.Trace.MeasureRelease = unlock;
                    interval.Entry = beforeIdle;
                    interval.EntryBacklog = retry;
                    interval.AfterTurn = turns.size();
                    interval.StartUs = ObservationPublicationNowUs();
                    interval.StartMs = GetTickCount64();
                    // Keep the 50 ms eligibility offset even in a shorter window.
                    // Never admit a new wave from a preparation wakeup.
                    run.AnalysisIdle->Window(idleWindowMs, interval.StartMs + 50, true, [&](const KmonAnalysisIdle::Notice& hint)
                    {
                        const auto tick = GetTickCount64();
                        const auto check = run.CheckAnalysisIdle(hint);
                        interval.Claims.push_back({hint, tick, check.CheckedUs, check.Depth, check.Pops,
                            check.Crossings, check.DeferredMetadata, check.File, check.Page});
                        return check.File || check.Page;
                    }, [&](uint64_t end)
                    {
                        require(!interval.DeadlineMs, "multiple-idle-turns");
                        interval.DeadlineMs = end;
                        require(!step(end, interval.StartMs + 50), "idle-turn-after-finish");
                        return true;
                    }, &interval.Trace, retry, pressure && beforeIdle.Depth < run.DiagnosticFillDepth ?
                        std::optional<uint64_t>(beforeIdle.Pops) : std::nullopt,
                        held ? KmonAnalysisIdle::FillTiming::BacklogAndFillMidpoint :
                        midpoint ? KmonAnalysisIdle::FillTiming::Midpoint : KmonAnalysisIdle::FillTiming::Immediate);
                    interval.ReturnMs = GetTickCount64();
                    interval.ReturnUs = ObservationPublicationNowUs();
                    require(!interval.Trace.Overflow, "all-wait-requests-retained");
                }
                require(!run.CollectedLive.Size() && !run.CollectedTi.Size() && !run.CollectedLive.Loss() &&
                    !run.CollectedTi.Loss() && !run.LiveIngested.load() &&
                    run.TiIngested.load() == (peers ? 1920u : 0u), "analysis-load-conservation");
            };
            try
            {
                if (live)
                {
                    const auto submitShort = [&]
                    {
                        caller.Measure(L"short_request", [&]
                        {
                            // Either the worker has not started or the full
                            // page queue holds it until the writer starts.
                            const auto expected = late ? pageLimit : 0;
                            const auto bytesRead = run.CaptureReadBytes.load();
                            readPages = bytesRead / 4096;
                            queuedPages = run.CapturedPages.Size();
                            throttleWaits = run.CaptureBackpressureWaits.load();
                            require(bytesRead == expected * 4096 && queuedPages == expected &&
                                (throttleWaits != 0) == late, "short-request-boundary");
                            submitRange(1);
                            require(run.CaptureReadBytes.load() == bytesRead &&
                                run.CapturedPages.Size() == queuedPages, "stable-short-request-boundary");
                        });
                    };
                    caller.Measure(L"request", [&]
                    {
                        for (size_t i = 0; i < (unequal ? 1 : requestCount); ++i) { submitRange(i); }
                    });
                    if (unequal && !late && !writing) { submitShort(); }
                    caller.Measure(L"worker_start", [&]
                    {
                        run.CaptureWorker = std::thread(&KernelMonitor::CaptureLoopWithThrottle, &run, throttle, pacing.get());
                    });
                    waitFor([&] { return run.CapturedPages.Size() == pageLimit && run.CaptureBackpressureWaits.load() != 0; },
                        "observe-throttled-producer");
                    if (unequal && late) { submitShort(); }
                }
                else
                {
                    caller.Measure(L"retained", [&]
                    {
                        for (size_t i = 0; i < count; ++i)
                        {
                            require(run.QueueCapturedBytes(L"owned_retained_load", address + i * 4096, context,
                                pattern(i, false)) != 0, "retained-admission");
                        }
                    });
                    if (full)
                    {
                        require(run.CapturedPages.Size() == count &&
                            run.QueueCapturedBytes(L"owned_refused", address, context, {0xff}) == 0 &&
                            run.CapturedPages.Size() == count && run.CapturedPages.Loss() == 1, "full-refuses-one");
                    }
                }
                if (images && !(mixed && writerFirst)) { publishWave(0); }
                if (stopping)
                {
                    publishWave(1);
                    // PersistCapturedPage dispatches and creates the fresh
                    // directory before acquiring CapturesMutex for its byte
                    // reservation. Stop while that exact page is in service.
                    std::unique_lock<std::mutex> reservation(run.CapturesMutex);
                    const auto folder = directory / L"captures";
                    require(!std::filesystem::exists(folder), "fresh-page-directory");
                    caller.Measure(L"writer_start", [&] { run.CaptureWriter = std::thread(&KernelMonitor::CaptureWriterLoop, &run); });
                    waitFor([&] { return std::filesystem::is_directory(folder); }, "observe-page-dispatch");
                    require(run.PublicationTimings.SweepPending() && !pageCount() && run.CapturedPages.Size() == 0 &&
                        run.CapturedImageReadSets.Size() == 1 && run.ImageJournalSweepsCommitted.load() == 0,
                        "unpublished-sweep-and-later-image");
                    stopBefore = ObservationPublicationNowUs();
                    run.RequestWriterStop();
                    stopAfter = ObservationPublicationNowUs();
                    require(!run.PublicationDrainComplete(), "held-work-invalidates-drain");
                }
                else
                {
                    caller.Measure(L"writer_start", [&]
                    {
                        if (pacing && feedback)
                        {
                            run.CaptureWriter = std::thread([&]
                            {
                                pacing->RunWriter([&] { run.CaptureWriterLoop(); });
                            });
                        }
                        else if (flushObserver)
                        {
                            run.CaptureWriter = std::thread([&]
                            {
                                flushObserver->Run([&] { run.CaptureWriterLoop(); });
                            });
                        }
                        else if (writerTrace)
                        {
                            run.CaptureWriter = std::thread([&]
                            {
                                writerTrace->Run([&] { run.CaptureWriterLoop(); });
                            });
                        }
                        else { run.CaptureWriter = std::thread(&KernelMonitor::CaptureWriterLoop, &run); }
                    });
                    // Change only the launch order. Dispatch and close times
                    // establish whether the writer made progress during the scan.
                    if (mixed && writerFirst) { publishWave(0); }
                    if (mixed && waitControl)
                    {
                        // Delay only the owned consumer. Polling the ordinary
                        // wait marker neither drains the queue nor wakes it.
                        const auto begin = ObservationPublicationNowUs();
                        const auto until = GetTickCount64() + 30000;
                        auto first = run.PublicationTimings.PageWait();
                        while (!first && GetTickCount64() < until)
                        {
                            Sleep(1);
                            first = run.PublicationTimings.PageWait();
                        }
                        const auto seen = ObservationPublicationNowUs();
                        require(first.has_value(), "writer-wait-timeout");
                        // Require the same wait to span a measurable interval.
                        Sleep(10);
                        require(run.PublicationTimings.PageWait() == first, "writer-wait-lost");
                        const auto gateRelease = ObservationPublicationNowUs();
                        waitGate = L",\"wait_gate\":{\"begin_us\":" + number(begin) +
                            L",\"first_wait_us\":" + number(*first) + L",\"seen_us\":" + number(seen) +
                            L",\"release_us\":" + number(gateRelease) + L"}";
                    }
                    if (mixed && priority)
                    {
                        // The writer is already running. Restore the consumer
                        // before stopping either worker or draining the tail.
                        require(priorityLevel.emplace().Start(above), "consumer-priority-apply");
                        rotate();
                        require(priorityLevel->Finish(), "consumer-priority-restore");
                    }
                    else if (rotation) { rotate(); }
                    else
                    {
                        for (size_t wave = 1; wave < images; ++wave)
                        {
                            waitFor([&] { return pageCount() >= wave * 128; }, "observed-wave-barrier");
                            if (study)
                            {
                                // One cooperative turn at most. Never retry or skip this image.
                                const auto before = snapshot();
                                if (preDrain && before.Depth) { run.DrainPipelineEvents(false, 10, false, &drainTrace); }
                                opportunities.emplace_back(before, snapshot());
                            }
                            publishWave(wave);
                        }
                        waitFor(publicationFinished, "observed-publication-finish");
                    }
                    if (pacing) { pacing->Close(); }
                    if (wakes && idle) { captureStopBegin = ObservationPublicationNowUs(); }
                    run.CaptureStopping.store(true);
                    if (wakes && idle) { captureStopEnd = ObservationPublicationNowUs(); }
                    if (run.CaptureWorker.joinable()) { caller.Measure(L"worker_join", [&] { run.CaptureWorker.join(); }); }
                    if (idle) { captureJoined = snapshot(); }
                    if (wakes && idle) { writerStopBegin = ObservationPublicationNowUs(); }
                    run.RequestWriterStop();
                    if (wakes && idle) { writerStopEnd = ObservationPublicationNowUs(); }
                }
                caller.Measure(L"writer_join", [&] { run.CaptureWriter.join(); });
                if (idle) { writerJoined = snapshot(); }
            }
            catch (...)
            {
                if (pacing) { pacing->Close(); }
                priorityLevel.reset();
                // Release pressure on both bounded queues even if the
                // writer never started. Stop producers before closing it.
                run.RequestPipelineStop();
                run.CaptureStopDeadlineMs.store(1);
                run.CaptureStopping.store(true);
                if (run.CaptureWorker.joinable()) { run.CaptureWorker.join(); }
                run.RequestWriterStop();
                if (run.CaptureWriter.joinable()) { run.CaptureWriter.join(); }
                throw;
            }
            memory.reset();
            if (images) { require(DeleteFileW(reference.c_str()) != FALSE, "release-input"); }
            source.Bytes.clear();
            run.DrainPipelineEvents(true, UINT64_MAX, true, &drainTrace);
            if (idle) { afterDrain = snapshot(); }
            if (cycleProbe) { require(cycleProbe->Close(), "join-consumer-cycle-observer"); }
            require(dispatch.Close(), "disable-consumer-dispatch-profiling");
            require(run.CaptureWriterDone.load() && (!live || run.CaptureWorkerDone.load()) &&
                run.PublicationDrainComplete() && run.CapturedFiles.size() == count &&
                run.PipelineEvents.Size() == 0 && run.ImageSweepManifestPending.load() == 0 &&
                run.ImageRetention.ReferenceHeld() == 0 && run.CapturedKeys.empty() &&
                run.CapturedBytes == count * (live ? 4096 : 2), "post-join-accounting");
            const auto afterSpace = mixed && pressure ? pageSpace() : std::wstring{};
            std::wstring studyJson;
            if (study)
            {
                std::wstring waves, depths;
                for (const auto& pair : opportunities)
                {
                    append(waves, L"{\"before\":" + point(pair.first) + L",\"after\":" + point(pair.second) + L"}");
                }
                for (const auto depth : waitDepths) { append(depths, number(depth)); }
                studyJson = L",\"image_opportunities\":[" + waves + L"],\"wait_depths\":[" + depths + L"]";
            }
            if (rotation)
            {
                std::wstring rows;
                for (const auto& turn : turns) { append(rows, turn.Json()); }
                studyJson = L",\"analysis_turns\":[" + rows + L"],\"peer_ingested\":" +
                    number(run.TiIngested.load()) + L",\"peer_dropped\":" +
                    number(run.CollectedTi.Loss() + run.CollectedLive.Loss());
                if (idle)
                {
                    std::wstring windows;
                    for (const auto& interval : waits) { append(windows, interval.Json(point(interval.Entry))); }
                    if (priority)
                    {
                        const auto& level = priorityLevel.value();
                        studyJson += L",\"consumer_priority\":{\"process_class\":\"normal\",\"level_before\":" +
                            number(level.Before) + L",\"level_applied\":" + number(level.Applied) +
                            L",\"level_at_return\":" + number(level.AtReturn) +
                            L",\"level_restored\":" + number(level.Restored) +
                            L",\"priority_apply_begin_us\":" + number(level.ApplyBegin) +
                            L",\"priority_apply_end_us\":" + number(level.ApplyEnd) +
                            L",\"priority_restore_begin_us\":" + number(level.RestoreBegin) +
                            L",\"priority_restore_end_us\":" + number(level.RestoreEnd) + L"}";
                    }
                    if (wakes)
                    {
                        require(completionPoll.Tick <= captureStopBegin && captureStopBegin <= captureStopEnd &&
                            captureStopEnd <= captureJoined.Tick && captureJoined.Tick <= writerStopBegin &&
                            writerStopBegin <= writerStopEnd && writerStopEnd <= writerJoined.Tick, "stop-store-order");
                        studyJson += L",\"stop_stores\":{\"capture_stop_begin_us\":" + number(captureStopBegin) +
                            L",\"capture_stop_end_us\":" + number(captureStopEnd) +
                            L",\"writer_stop_begin_us\":" + number(writerStopBegin) +
                            L",\"writer_stop_end_us\":" + number(writerStopEnd) + L"}";
                    }
                    if (early) { studyJson += L",\"diagnostic_fill_depth\":" + number(run.DiagnosticFillDepth); }
                    if (shallow) { studyJson += L",\"capture_queue_limit\":" + number(pageLimit); }
                    if (pacing)
                    {
                        require(pacing->Admitted == count && count == pacing->Pages &&
                            afterDrain.Pops == pacing->Events, "complete-page-pacing");
                        std::wstring releases, admissions;
                        for (size_t i = 0; i < pacing->ReleaseCount; ++i)
                        {
                            const auto& grant = pacing->Releases[i];
                            append(releases, L"{\"pops\":" + number(grant.Pops) + L",\"at_us\":" + number(grant.At) + L"}");
                        }
                        for (size_t i = 0; i < pacing->PermitCount(); ++i)
                        {
                            const auto& item = pacing->Admissions[i];
                            auto permit = L"{\"start_us\":" + number(item.Start) + L",\"pops_before\":" + number(item.Before) +
                                L",\"finish_us\":" + number(item.Finish) + L",\"pops_after\":" + number(item.After);
                            if (feedback)
                            {
                                permit += L",\"closed_before\":" + number(item.FilesBefore) +
                                    L",\"closed_after\":" + number(item.FilesAfter);
                            }
                            if (restore) { permit += L",\"granted_ceiling\":" + number(item.GrantedCeiling); }
                            append(admissions, permit + L"}");
                        }
                        studyJson += L",\"page_pacing\":{\"page_lead\":" + number(paced ? pacing->Lead : 0) +
                            L",\"drain_releases\":[" + releases + L"],\"read_permits\":[" + admissions + L"]";
                        if (compareLaunch)
                        {
                            studyJson += L",\"launch_order\":" + mcpjson::Quote(writerFirst ? L"writer_first" : L"image_first");
                        }
                        if (compareOrdinary)
                        {
                            require(!pacing->CompletedHolds && !pacing->Holds.front().Page, "unexpected-writer-hold");
                            studyJson += L",\"read_ahead_ceiling\":" + number(pacing->ReadCeiling()) +
                                L",\"injected_writer_waits\":" + number(pacing->CompletedHolds);
                            if (restore)
                            {
                                require(pacing->RestoredAt > pageLimit && pacing->RestoredAt < count, "short-close-missing");
                                studyJson += L",\"restore_after_close\":" + number(pacing->RestoredAt) +
                                    L",\"restored_read_ceiling\":" + number(pacing->MaxAhead);
                            }
                        }
                        if (compareHolds)
                        {
                            require(pacing->CompletedHolds == pacing->Holds.size(), "incomplete-writer-holds");
                            std::wstring holds;
                            for (const auto& pause : pacing->Holds)
                            {
                                append(holds, L"{\"held_after_page\":" + number(pause.Page) +
                                    L",\"hold_begin_us\":" + number(pause.Begin) +
                                    L",\"hold_return_us\":" + number(pause.Return) + L"}");
                            }
                            studyJson += L",\"held_read_ceiling\":" + number(pacing->ReadCeiling()) +
                                L",\"writer_holds\":[" + holds + L"]";
                        }
                        if (feedback)
                        {
                            require(!pacing->Invalid && pacing->Files == count, "incomplete-flush-feedback");
                            std::wstring updates;
                            for (const auto& sample : pacing->Updates)
                            {
                                auto update = L"{\"flush_post_us\":" + number(sample.Posted) +
                                    L",\"ahead_limit\":" + number(sample.Limit);
                                if (compareWindows) { update += L",\"recent_ahead_limit\":" + number(sample.RecentLimit); }
                                append(updates, update + L"}");
                            }
                            const auto policy = compareWindows ? (dual ? L"dual" : L"mean32") :
                                (adaptive ? L"adaptive" : L"fixed");
                            studyJson += L",\"flush_policy\":" + mcpjson::Quote(policy) +
                                L",\"flush_updates\":[" + updates + L"]";
                        }
                        studyJson += L"}";
                    }
                    if (workers)
                    {
                        const auto metadata = run.ImageReferences->FinishWorkerActivityForTest();
                        const auto content = run.ImageContents->FinishWorkerActivityForTest();
                        require(!metadata.empty() && !content.empty(), "complete-worker-activity");
                        studyJson += L",\"worker_activity_profile\":{\"schema\":\"kn.preparation_worker_activity.v1\","
                            L"\"clock_domain\":\"collector_steady_us\",\"metadata\":" + metadata +
                            L",\"content\":" + content + L"}";
                    }
                    if (workerDelivery)
                    {
                        const auto metadata = run.ImageReferences->WorkerDeliveryForTest();
                        const auto content = run.ImageContents->WorkerDeliveryForTest();
                        require(!metadata.empty() && !content.empty(), "complete-worker-delivery");
                        studyJson += L",\"worker_delivery_profile\":{\"schema\":\"kn.preparation_worker_delivery.v1\","
                            L"\"clock_domain\":\"collector_steady_us\",\"metadata\":" + metadata +
                            L",\"content\":" + content + L"}";
                    }
                    if (flushObserver)
                    {
                        require(flushObserver->Complete(), "joined-flush-observer");
                        studyJson += L",\"writer_flush_observer\":" + flushObserver->Json();
                    }
                    if (writerTrace)
                    {
                        require(writerTrace->Complete(), "complete-writer-runtime");
                        studyJson += L",\"writer_runtime_profile\":" + writerTrace->Json();
                    }
                    if (shortWindow) { studyJson += L",\"idle_window_ms\":" + number(idleWindowMs); }
                    if (midpoint) { studyJson += L",\"fill_not_before_ms\":\"100\""; }
                    if (held) { studyJson += L",\"diagnostic_not_before_ms\":\"100\""; }
                    if (pressure)
                    {
                        studyJson += L",\"page_volume_space\":{\"schema\":\"kn.page_volume_space.v1\",\"before\":" +
                            beforeSpace + L",\"after\":" + afterSpace + L"}";
                    }
                    studyJson += L",\"wait_handoff_schema\":\"kn.wait_handoff.v1\",\"idle_windows\":[" + windows + L"]";
                }
            }
            uint64_t recovered = 0;
            if (images)
            {
                const auto journal = RecoverEvidenceJournal((directory / L"collections" / cid).wstring(), false);
                require(journal.Closed && journal.SweepPaths.size() == images &&
                    journal.CommittedSegments == images * 2 + 1, "recovered-load-journal");
                recovered = journal.CommittedSegments;
            }
            std::wstring jobs, sweeps, files, status, analysisReport, preparationReport, idleReport, lagReport, handoffReport;
            size_t pagesSeen = 0, filesSeen = 0, bundlesSeen = 0, imagesSeen = 0, replays = 0;
            uint64_t captureResult = 0, lastReceipt = 0;
            const auto requestFor = [&](const std::wstring& id) -> Request&
            {
                // Bootstrap image and evidence jobs share the ID allocator.
                // The second request need not have capture ID two.
                const auto end = requests.begin() + requestCount;
                const auto found = std::find_if(requests.begin(), end, [&](const Request& request)
                {
                    return request.Id && id == std::to_wstring(request.Id);
                });
                require(found != end, "capture-request-id");
                return *found;
            };
            for (const auto& stored : run.Ring)
            {
                const auto& event = *stored;
                // Attempts and traversal can be counted before the two
                // producers post their final records. Identify them by FIFO
                // position even when a poll and a removal share a clock tick.
                if (idle && event.Kind == L"coverage.capture_result")
                {
                    if (split)
                    {
                        auto& request = requestFor(event.Evidence.at(L"capture_id"));
                        require(!request.Result && event.Evidence.at(L"read_completion") == L"true",
                            "request-traversal");
                        request.Result = event.Sequence;
                    }
                    else { require(!captureResult, "one-capture-result"); }
                    captureResult = event.Sequence;
                }
                if (idle && event.Kind == L"coverage.publication") { lastReceipt = event.Sequence; }
                const auto& fields = event.Evidence;
                if (event.Kind == L"coverage.pipeline")
                {
                    drainSummary = fields.at(L"diagnostic_drain_json");
                    if (rotation)
                    {
                        analysisReport = fields.at(L"analysis_scheduling_json");
                        if (idle)
                        {
                            idleReport = fields.at(L"analysis_idle_json");
                            lagReport = fields.at(L"analysis_wait_lag_json");
                            handoffReport = fields.at(L"image_content_handoff_json");
                        }
                    }
                    if (preparation)
                    {
                        preparationReport = L",\"metadata_preparation\":" + fields.at(L"image_reference_preparation_json") +
                            L",\"content_preparation\":" + fields.at(L"image_content_preparation_json");
                    }
                    status.clear();
                    for (const auto key : {L"capture_requests_queued", L"capture_requests_traversed", L"capture_pending",
                        L"capture_read_bytes", L"capture_read_failed_bytes", L"capture_known_unreadable_bytes",
                        L"capture_failures", L"capture_queue_dropped", L"capture_backpressure_waits",
                        L"capture_backpressure_relieved", L"capture_backpressure_timeouts",
                        L"capture_backpressure_us", L"persistence_queue_peak", L"persistence_queue_dropped",
                        L"diagnostic_queue_peak", L"diagnostic_queue_dropped", L"source_continuity_lost",
                        L"image_read_sets_dropped", L"evidence_bundles_dropped"})
                    { append(status, mcpjson::Quote(key) + L":" + mcpjson::Quote(fields.at(key))); }
                    if (measureWork)
                    {
                        append(status, L"\"analysis_work_json\":" + fields.at(L"analysis_work_json"));
                    }
                    if (progress || compareDepth)
                    {
                        append(status, L"\"analysis_resume_json\":" + fields.at(L"analysis_resume_json"));
                    }
                    if (delays || compareWindows)
                    {
                        for (const auto key : {L"page_delay_peak_json", L"analysis_wait_peak_json"})
                        { append(status, mcpjson::Quote(key) + L":" + fields.at(key)); }
                    }
                    for (const auto key : {L"page_publication_json", L"sweep_publication_json",
                        L"publication_scheduling_json", L"collection_timing_json"})
                    { append(status, mcpjson::Quote(key) + L":" + fields.at(key)); }
                }
                if (fields.count(L"page_io_json")) { append(jobs, fields.at(L"page_io_json")); ++pagesSeen; }
                if (fields.count(L"artifact_io_json"))
                {
                    const auto& row = fields.at(L"artifact_io_json");
                    append(jobs, row);
                    if (Text(row, L"family") == L"image_reads")
                    {
                        require(Text(Raw(row, L"journal_steps"), L"schema") == L"kn.journal_steps.v2", "image-journal-steps");
                        ++imagesSeen;
                    }
                    else { require(Raw(row, L"journal_steps").empty(), "bundle-without-journal-steps"); }
                }
                if (fields.count(L"sweep_io_json"))
                {
                    const auto& row = fields.at(L"sweep_io_json");
                    append(sweeps, row);
                    require(Text(Raw(row, L"journal_steps"), L"schema") == L"kn.journal_steps.v2", "sweep-journal-steps");
                    const auto path = directory / L"image-sweeps" / (L"sweep-" + fields.at(L"image_sweep_id") + L".knsweep");
                    const auto replay = ReplayImageRecipe(path.wstring(), false, nullptr);
                    require(Text(row, L"sweep_id") == fields.at(L"image_sweep_id") && replay.Status == L"replayed" &&
                        Raw(replay.Proof, L"whole_sweep_complete") == L"true" &&
                        Text(replay.Proof, L"compared_bytes") == L"4096", "replay-load-manifest");
                    ++replays;
                }
                if (event.Kind == L"coverage.evidence_bundle")
                {
                    EvidenceBundle parsed;
                    const auto path = directory / L"cases" / (L"case-" + cid + L"-" + fields.at(L"evidence_id") + L".kncase");
                    require(LoadEvidenceBundle(path.wstring(), &parsed, nullptr) && parsed.CollectionId == cid &&
                        parsed.Spans.size() == 2 && parsed.Spans[0].Bytes == bundle.Spans[0].Bytes &&
                        parsed.Spans[1].Bytes == bundle.Spans[1].Bytes, "reopen-load-bundle");
                    ++bundlesSeen;
                }
                if (event.Kind != L"coverage.capture" || !fields.count(L"capture_path")) { continue; }
                const auto& offset = fields.at(L"chunk_offset");
                const auto id = fields.at(L"capture_id") + L":" + offset;
                size_t within = live ? filesSeen : 0, sourceIndex = filesSeen;
                if (split)
                {
                    auto& request = requestFor(fields.at(L"capture_id"));
                    within = request.Written++;
                    require(within < request.Pages, "request-page-count");
                    sourceIndex = request.First + within;
                }
                const auto expected = pattern(sourceIndex, live);
                const auto hash = ContentHash::Bytes(expected);
                const auto& path = fields.at(L"capture_path");
                require(filesSeen < count && path == run.CapturedFiles[filesSeen] && fields.at(L"capture_collection_id") == cid &&
                    offset == std::to_wstring(within * 4096) && fields.at(L"persistence") == L"complete" &&
                    hash.size() == 64 && hash == fields.at(L"capture_sha256"), "capture-result-binding");
                std::ifstream input(path, std::ios::binary);
                const std::vector<uint8_t> actual((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
                require(input.is_open() && !input.bad() && actual == expected, "reopen-each-page");
                append(files, L"{\"id\":" + mcpjson::Quote(id) + L",\"sha256\":" + mcpjson::Quote(hash) + L"}");
                ++filesSeen;
            }
            if (rotation)
            {
                require(!analysisReport.empty(), "final-analysis-report");
                studyJson += L",\"analysis_report\":" + analysisReport;
                if (idle)
                {
                    require(!idleReport.empty(), "final-idle-report");
                    require(AnalysisWaitLagMatches(waits, idleReport, lagReport), "wait-lag-trace-and-pipeline");
                    require(!handoffReport.empty(), "final-handoff-report");
                    require(captureResult && lastReceipt && lastEventReturn.Calls && !afterDrain.Depth &&
                        writerJoined.Depth == drainTrace.Batches.back().Count &&
                        writerJoined.Pops + writerJoined.Depth == afterDrain.Pops, "shutdown-queue-accounting");
                    if (split)
                    {
                        std::wstring rows;
                        for (size_t i = 0; i < requestCount; ++i)
                        {
                            const auto& request = requests[i];
                            require(request.Result && request.Written == request.Pages, "request-accounting");
                            append(rows, L"{\"id\":" + number(request.Id) + L",\"pages\":" + number(request.Pages) +
                                L",\"begin_us\":" + number(request.Begin) + L",\"end_us\":" + number(request.End) +
                                L",\"result_sequence\":" + number(request.Result) + L"}");
                        }
                        studyJson += L",\"capture_request_profile\":{\"schema\":\"kn.capture_requests.";
                        if (writing)
                        {
                            const auto progressJson = [&](const ProgressSample& sample)
                            {
                                return L"{\"begin_us\":" + number(sample.Begin) + L",\"end_us\":" + number(sample.End) +
                                    L",\"read_pages\":" + number(sample.Reads) + L",\"queued_pages\":" + number(sample.Queued) +
                                    L",\"completed_pages\":" + number(sample.Completed) + L",\"throttle_waits\":" +
                                    number(sample.Waits) + L"}";
                            };
                            studyJson += L"v3\",\"short_submission\":{\"before\":" + progressJson(beforeShort) +
                                L",\"after\":" + progressJson(afterShort) + L"}";
                        }
                        else if (unequal)
                        {
                            studyJson += L"v2\",\"short_submission\":{\"read_pages\":" + number(readPages) +
                                L",\"queued_pages\":" + number(queuedPages) + L",\"throttle_waits\":" + number(throttleWaits) +
                                L"}";
                        }
                        else { studyJson += L"v1\""; }
                        studyJson += L",\"requests\":[" + rows + L"]}";
                    }
                    if (pressure)
                    {
                        studyJson += L",\"last_record_dispatch\":" + dispatchProbe.Json();
                        if (cycleProbe) { studyJson += L",\"consumer_cycle_profile\":" + cycleProbe->Json(); }
                        if (states) { studyJson += L",\"consumer_state_profile\":" + cycleProbe->StateJson(); }
                        if (counters) { studyJson += L",\"consumer_counter_waits\":" + cycleProbe->WaitsJson(); }
                        if (sampleDispatch) { studyJson += L",\"consumer_dispatch_profile\":" + cycleProbe->DispatchJson(); }
                        require(afterDrain.Pops == run.DiagnosticAdmissions.size(), "one-admission-per-removal");
                        std::wstring inserted, depths;
                        uint64_t previous = 0;
                        for (const auto& admission : run.DiagnosticAdmissions)
                        {
                            require(admission.InsertedUs && previous <= admission.InsertedUs &&
                                admission.DepthBefore < KmonDiagnosticCapacity, "ordered-diagnostic-admissions");
                            previous = admission.InsertedUs;
                            append(inserted, number(admission.InsertedUs));
                            append(depths, number(admission.DepthBefore));
                        }
                        studyJson += L",\"diagnostic_admissions\":{\"schema\":\"kn.diagnostic_admissions.v1\""
                            L",\"inserted_us\":[" + inserted + L"],\"depth_before\":[" + depths + L"]}";
                    }
                    studyJson += L",\"idle_report\":" + idleReport + L",\"content_handoff\":" + handoffReport +
                        L",\"shutdown_queue\":{\"capture_result_sequence\":" + number(captureResult) +
                        L",\"last_receipt_sequence\":" + number(lastReceipt) +
                        L",\"last_service_poll\":" + point(servicePoll) + L",\"before_idle\":" + point(beforeIdle) +
                        L",\"last_event_return\":" + point(lastEventReturn) +
                        L",\"completion_poll\":" + point(completionPoll) +
                        L",\"capture_joined\":" + point(captureJoined) + L",\"writer_joined\":" + point(writerJoined) +
                        L",\"after_drain\":" + point(afterDrain) + L"}";
                }
                if (preparation)
                {
                    require(!preparationReport.empty(), "final-preparation-report");
                    std::wstring traces;
                    for (size_t i = 0; i < images; ++i) { append(traces, timings.at(i).Json(i, idle)); }
                    studyJson += preparationReport + L",\"preparation_waves\":[" + traces + L"]";
                }
            }
            require(pagesSeen == count && filesSeen == count && bundlesSeen == bundles && imagesSeen == images &&
                replays == images && !status.empty() && run.PipelineEvents.Loss() == 0 && run.CollectionLost.load() == 0 &&
                run.CapturedPages.Loss() == (full ? 1 : 0) && run.CaptureFailed.load() == (full ? 1 : 0),
                "load-denominators");
            // The live producer must have completed a wait before the writer
            // was started. A retained-only trial never runs that producer.
            require(!live || run.CapturedPages.Peak() == pageLimit, "observed-page-queue-depth");
            require(run.CaptureBackpressureWaits.load() == run.CaptureBackpressureRelieved.load() +
                run.CaptureBackpressureTimeouts.load() && (run.CaptureBackpressureTimeouts.load() != 0) == live &&
                (live || !run.CaptureBackpressureWaits.load()), "capture-wait-denominators");
            require(!drainTrace.Batches.empty() && drainTrace.Batches.back().Final && !drainSummary.empty() &&
                drainSummary == run.PublicationTimings.DrainJson(run.EvidenceCollectionEpoch.load()),
                "final-diagnostic-drain-summary");
            const auto drainJson = DiagnosticTraceJson(drainTrace, drainSummary) + caller.Json(run.Ring);
            run.ResetPipeline();
            require(run.DiagnosticAdmissions.empty() && !run.DiagnosticCursor.Pops && !run.DiagnosticCursor.Crossings &&
                run.PublicationTimings.DrainJson(1) == KmonPublicationTimings().DrainJson(1), "reset-diagnostic-state");
            require(!run.CaptureBackpressureWaits.load() && !run.CaptureBackpressureUs.load() &&
                !run.CaptureBackpressureRelieved.load() && !run.CaptureBackpressureTimeouts.load() &&
                !run.CapturedPages.Peak() && !run.CapturedPages.Loss(), "reset-pressure");
            append(runs, L"{\"name\":" + mcpjson::Quote(name) + L",\"jobs\":[" + jobs + L"],\"sweeps\":[" + sweeps +
                L"],\"reopened\":[" + files + L"],\"status\":{" + status + L"},\"segments\":" + number(recovered) +
                drainJson + studyJson + L",\"replayed\":" + number(replays) + L",\"stop_before_us\":" + (stopping ? number(stopBefore) : L"null") +
                L",\"stop_after_us\":" + (stopping ? number(stopAfter) : L"null") + L"}");
        };
        runTrial(L"pages");
        runTrial(L"mixed");
        runTrial(L"capacity");
        runTrial(L"stop_in_page");
        passed = true;
    }
    catch (const std::exception& error)
    {
        std::fprintf(stderr, "[publication.load] FAIL %s\n", error.what());
    }
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    passed = passed && !ec && !std::filesystem::exists(root);
    const std::wstring schema = imageMode.empty() ? L"\"schema\":\"kn.publication_load_test.v1\"" :
        measurePhases ? L"\"schema\":\"kn.pipeline_delay_test.v4\",\"mode\":" + mcpjson::Quote(imageMode) :
        measureWork ? L"\"schema\":\"kn.pipeline_delay_test.v3\",\"mode\":" + mcpjson::Quote(imageMode) :
        progress ? L"\"schema\":\"kn.pipeline_delay_test.v2\",\"mode\":" + mcpjson::Quote(imageMode) :
        delays ? L"\"schema\":\"kn.pipeline_delay_test.v1\",\"mode\":" + mcpjson::Quote(imageMode) :
        restore ? L"\"schema\":\"kn.page_pacing_test.v9\",\"mode\":" + mcpjson::Quote(imageMode) :
        compareOrdinary ? L"\"schema\":\"kn.page_pacing_test.v8\",\"mode\":" + mcpjson::Quote(imageMode) :
        compareHolds ? L"\"schema\":\"kn.page_pacing_test.v7\",\"mode\":" + mcpjson::Quote(imageMode) :
        compareLaunch ? L"\"schema\":\"kn.page_pacing_test.v6\",\"mode\":" + mcpjson::Quote(imageMode) :
        compareDepth ? L"\"schema\":\"kn.page_pacing_test.v5\",\"mode\":" + mcpjson::Quote(imageMode) :
        compareWindows ? L"\"schema\":\"kn.page_pacing_test.v4\",\"mode\":" + mcpjson::Quote(imageMode) :
        compareFill ? L"\"schema\":\"kn.page_pacing_test.v3\",\"mode\":" + mcpjson::Quote(imageMode) :
        feedback ? L"\"schema\":\"kn.page_pacing_test.v2\",\"mode\":" + mcpjson::Quote(imageMode) :
        measurePacing ? L"\"schema\":\"kn.page_pacing_test.v1\",\"mode\":" + mcpjson::Quote(imageMode) :
        priority ? L"\"schema\":\"kn.pressure_wakes_test.v4\",\"mode\":" + mcpjson::Quote(imageMode) :
        counters ? L"\"schema\":\"kn.pressure_wakes_test.v3\",\"mode\":" + mcpjson::Quote(imageMode) :
        unlock ? L"\"schema\":\"kn.pressure_wakes_test.v2\",\"mode\":" + mcpjson::Quote(imageMode) :
        wakes ? L"\"schema\":\"kn.pressure_wakes_test.v1\",\"mode\":" + mcpjson::Quote(imageMode) :
        observeFlush ? L"\"schema\":\"kn.flush_observer_test.v1\",\"mode\":" + mcpjson::Quote(imageMode) :
        recheck ? L"\"schema\":\"kn.routed_pressure_test.v1\",\"mode\":" + mcpjson::Quote(imageMode) :
        waitControl ? L"\"schema\":\"kn.writer_wait_test.v1\",\"mode\":" + mcpjson::Quote(imageMode) + waitGate :
        idleLoad ? L"\"schema\":\"kn.idle_load_test.v11\",\"mode\":" + mcpjson::Quote(imageMode) :
        preparationLoad ? L"\"schema\":\"kn.preparation_load_test.v1\",\"mode\":" + mcpjson::Quote(imageMode) :
        analysisLoad ? L"\"schema\":\"kn.analysis_load_test.v1\",\"mode\":" + mcpjson::Quote(imageMode) :
        L"\"schema\":\"kn.image_drain_test.v1\",\"mode\":" + mcpjson::Quote(imageMode);
    *diagnostics = L"{" + schema + L",\"driver_loaded\":false,"
        L"\"clock_domain\":\"collector_steady_us\",\"passed\":" + std::wstring(passed ? L"true" : L"false") +
        L",\"runs\":[" + runs + L"]}";
    return passed;
}

// Exercise both insertions after a real close. The first event is the
// completed capture request, so a full queue can admit a capture while
// refusing its corresponding publication receipt.
bool KmonPageReportingSelfTest(std::wstring* diagnostics)
{
    if (!diagnostics) { return false; }
    diagnostics->clear();
    wchar_t temp[MAX_PATH]{}, unique[MAX_PATH]{};
    if (!GetTempPathW(MAX_PATH, temp) || !GetTempFileNameW(temp, L"knw", 0, unique) ||
        !DeleteFileW(unique) || !CreateDirectoryW(unique, nullptr)) { return false; }
    const std::filesystem::path root = std::filesystem::absolute(unique);
    const auto require = [](bool ok, const char* reason) { if (!ok) { throw std::runtime_error(reason); } };
    const auto n = [](uint64_t x) { return mcpjson::Quote(std::to_wstring(x)); };
    const auto append = [](std::wstring& list, const std::wstring& row)
    { if (!list.empty()) { list += L","; } list += row; };
    const auto pattern = [](size_t index)
    {
        std::vector<uint8_t> bytes(4096, static_cast<uint8_t>(index % 251));
        bytes[0] = static_cast<uint8_t>(index);
        bytes[1] = static_cast<uint8_t>(index >> 8);
        return bytes;
    };
    std::wstring trials;
    bool passed = false;
    try
    {
        const auto identity = ObserveProcessIdentity(GetCurrentProcessId(), GetCurrentProcess());
        const auto trial = [&](const std::wstring& name)
        {
            constexpr size_t count = 272;
            const bool gated = name != L"draining", stopping = name == L"stop_waiting";
            const auto owner = std::make_unique<KernelMonitor>();
            auto& run = *owner;
            const auto cid = std::to_wstring(run.EvidenceCollectionEpoch.load());
            KmonDiagnosticTrace drainTrace;
            DiagnosticCallerTrace caller(drainTrace);
            std::wstring drainSummary;
            const auto folder = root / name;
            std::filesystem::create_directories(folder);
            run.Options.LogDirectory = folder.wstring();
            const auto release = [](uint8_t* p) { if (p) { VirtualFree(p, 0, MEM_RELEASE); } };
            std::unique_ptr<uint8_t, decltype(release)> memory(static_cast<uint8_t*>(VirtualAlloc(nullptr,
                count * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)), release);
            require(memory != nullptr, "owned-reporting-memory");
            for (size_t i = 0; i < count; ++i)
            {
                const auto bytes = pattern(i);
                std::copy(bytes.begin(), bytes.end(), memory.get() + i * 4096);
            }
            const auto poll = [&](auto observed, bool drain, const char* reason)
            {
                const auto deadline = GetTickCount64() + 60000;
                for (;;)
                {
                    bool ready = false, consume = false;
                    caller.Measure(L"poll", [&]
                    {
                        ready = observed();
                        if (ready) { return; }
                        require(GetTickCount64() < deadline, reason);
                        consume = drain && run.PipelineEvents.Size() >= 8;
                    });
                    if (ready) { break; }
                    if (consume) { run.DrainPipelineEvents(false, 10, false, &drainTrace); }
                    else { caller.Measure(L"sleep", [] { std::this_thread::sleep_for(std::chrono::milliseconds(1)); }); }
                }
            };
            std::wstring waitSince = L"null", action = L"null";
            try
            {
                caller.Measure(L"request", [&]
                {
                    require(run.QueueCapture(L"owned_page_reporting", reinterpret_cast<uint64_t>(memory.get()),
                        count * 4096, identity, 0, nullptr), "owned-reporting-request");
                });
                caller.Measure(L"worker_start", [&] { run.CaptureWorker = std::thread(&KernelMonitor::CaptureLoop, &run); });
                poll([&] { return run.CaptureTraversed.load() == 1; }, false, "native-page-read-deadline");
                run.CaptureStopping.store(true);
                caller.Measure(L"worker_join", [&] { run.CaptureWorker.join(); });
                memory.reset();
                require(run.CaptureReadBytes.load() == count * 4096 && run.CapturedPages.Size() == count &&
                    run.PipelineEvents.Size() == 1, "only-request-event-before-writer");
                run.DrainPipelineEvents(false, 0, false, &drainTrace);
                require(run.PipelineEvents.Size() == 1 && drainTrace.Batches.size() == 1 && !drainTrace.Batches[0].Count &&
                    drainTrace.Batches[0].Reason == KmonDiagnosticBatch::Exit::Budget, "no-consumption-without-budget");
                caller.Measure(L"writer_start", [&] { run.CaptureWriter = std::thread(&KernelMonitor::CaptureWriterLoop, &run); });
                if (gated)
                {
                    // No consumer until the producer is demonstrably waiting.
                    poll([&] { return run.PublicationTimings.PageWait().has_value() &&
                        run.PipelineEvents.WaitingForSpace() == 1; }, false, "observe-registered-page-wait");
                    const auto since = run.PublicationTimings.PageWait();
                    require(since && run.PipelineEvents.Size() == 385 &&
                        run.PublicationTimings.PageReceiptsFinished() == 192 &&
                        Text(run.PublicationTimings.PageJson(run.EvidenceCollectionEpoch.load()),
                            L"active_wait_since_us") == std::to_wstring(*since), "pressure-before-consumer");
                    waitSince = n(*since);
                    action = n(ObservationPublicationNowUs());
                    if (stopping) { run.RequestPipelineStop(); }
                }
                poll([&] { return run.PublicationTimings.PageReceiptsFinished() == count; },
                    !stopping, "page-receipt-deadline");
                // Drain at most 512 items before the separate closure events.
                run.DrainPipelineEvents(false, UINT64_MAX, false, &drainTrace);
                run.RequestWriterStop();
                caller.Measure(L"writer_join", [&] { run.CaptureWriter.join(); });
                require(!run.PipelineEvents.WaitingForSpace() && !run.PublicationTimings.PageWait(),
                    "no-page-wait-after-join");
            }
            catch (...)
            {
                run.RequestPipelineStop();
                run.CaptureStopDeadlineMs.store(1);
                run.CaptureStopping.store(true);
                if (run.CaptureWorker.joinable()) { run.CaptureWorker.join(); }
                run.RequestWriterStop();
                if (run.CaptureWriter.joinable()) { run.CaptureWriter.join(); }
                throw;
            }
            run.DrainPipelineEvents(true, UINT64_MAX, true, &drainTrace);
            require(run.CaptureWorkerDone.load() && run.CaptureWriterDone.load() && run.PublicationDrainComplete() &&
                run.CapturedFiles.size() == count && run.CapturedBytes == count * 4096 && run.CapturedKeys.empty() &&
                !run.CaptureFailed.load() && !run.CapturedPages.Loss() && !run.PipelineEvents.Size() &&
                run.PipelineEvents.Loss() == (stopping ? 33 : 0) && run.CollectionLost.load() == (stopping ? 17 : 0),
                "post-join-file-and-diagnostic-counts");

            std::wstring captures, receipts, files, summary, collection, captureId, counters;
            size_t captureCount = 0, receiptCount = 0;
            for (const auto& stored : run.Ring)
            {
                const auto& event = *stored;
                const auto& fields = event.Evidence;
                if (event.Kind == L"coverage.pipeline")
                {
                    drainSummary = fields.at(L"diagnostic_drain_json");
                    summary = fields.at(L"page_publication_json");
                    collection = fields.at(L"collection_timing_json");
                    counters.clear();
                    for (const auto key : {L"capture_requests_traversed", L"capture_read_bytes", L"capture_failures",
                        L"persistence_queue_dropped", L"diagnostic_queue_peak", L"diagnostic_queue_dropped",
                        L"source_continuity_lost"})
                    { append(counters, mcpjson::Quote(key) + L":" + mcpjson::Quote(fields.at(key))); }
                }
                if (event.Kind == L"coverage.capture_result")
                {
                    require(captureId.empty() && fields.at(L"read_completion") == L"true", "capture-request-result");
                    captureId = fields.at(L"capture_id");
                }
                if (event.Kind == L"coverage.capture" && fields.count(L"capture_path"))
                {
                    const auto& offset = fields.at(L"chunk_offset");
                    require(captureCount < count && fields.at(L"capture_id") == captureId &&
                        fields.at(L"capture_collection_id") == cid && offset == std::to_wstring(captureCount * 4096) &&
                        fields.at(L"capture_path") == run.CapturedFiles[captureCount] && fields.at(L"persistence") == L"complete",
                        "capture-event-binding");
                    append(captures, L"{\"id\":" + mcpjson::Quote(captureId + L":" + offset) +
                        L",\"sha256\":" + mcpjson::Quote(fields.at(L"capture_sha256")) + L"}");
                    ++captureCount;
                }
                if (fields.count(L"page_io_json")) { append(receipts, fields.at(L"page_io_json")); ++receiptCount; }
            }
            require(!captureId.empty() && !summary.empty() && !collection.empty() &&
                captureCount == (stopping ? 256 : count) && receiptCount == (stopping ? 255 : count), "reporting-prefix");
            for (size_t i = 0; i < count; ++i)
            {
                const auto& path = run.CapturedFiles[i];
                const auto offset = std::to_wstring(i * 4096);
                const auto suffix = L"-" + captureId + L"-" + offset + L".bin";
                std::ifstream input(path, std::ios::binary);
                const std::vector<uint8_t> actual((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
                require(path.size() > suffix.size() && path.compare(path.size() - suffix.size(), suffix.size(), suffix) == 0 &&
                    input.is_open() && !input.bad() && actual == pattern(i), "reopen-without-diagnostic-dependency");
                append(files, L"{\"id\":" + mcpjson::Quote(captureId + L":" + offset) +
                    L",\"sha256\":" + mcpjson::Quote(ContentHash::Bytes(actual)) + L"}");
            }
            require(!drainTrace.Batches.empty() && drainTrace.Batches.back().Final && !drainSummary.empty() &&
                drainSummary == run.PublicationTimings.DrainJson(run.EvidenceCollectionEpoch.load()),
                "final-diagnostic-drain-summary");
            const auto drainJson = DiagnosticTraceJson(drainTrace, drainSummary) + caller.Json(run.Ring);
            run.ResetPipeline();
            require(run.DiagnosticAdmissions.empty() && !run.DiagnosticCursor.Pops && !run.DiagnosticCursor.Crossings &&
                run.PublicationTimings.DrainJson(1) == KmonPublicationTimings().DrainJson(1), "reset-diagnostic-state");
            require(!run.PublicationTimings.PageWait() && !run.PublicationTimings.PageReceiptsFinished(),
                "clear-page-reporting");
            append(trials, L"{\"name\":" + mcpjson::Quote(name) + L",\"capture_id\":" + mcpjson::Quote(captureId) +
                drainJson + L",\"observed_wait_us\":" + waitSince + L",\"consumer_action_us\":" + action +
                L",\"io\":[" + receipts + L"],\"captures\":[" + captures + L"],\"reopened\":[" + files +
                L"],\"summary\":" + summary + L",\"collection\":" + collection + L",\"counters\":{" + counters + L"}}");
        };
        // Reuse, loss and replacement of the capture directory must leave
        // exclusive file creation and the byte reservation intact.
        {
            const auto owner = std::make_unique<KernelMonitor>();
            auto& run = *owner;
            const auto folder = root / L"directory-check" / L"nested";
            const auto captures = folder / L"captures";
            run.Options.LogDirectory = folder.wstring();
            const auto store = [&](uint64_t id, size_t sample)
            {
                KernelMonitor::CapturedPage page;
                page.Id = id;
                page.Role = L"owned_directory";
                page.Context.Identity = identity;
                page.Bytes = pattern(sample);
                page.RequestedBytes = page.Bytes.size();
                return run.PersistCapturedPage(page).Complete;
            };
            require(store(1, 1) && store(2, 2) && !store(1, 3) &&
                run.CapturedFiles.size() == 2 && run.CapturedBytes == 8192, "reuse-capture-directory");
            {
                std::ifstream input(run.CapturedFiles.front(), std::ios::binary);
                const std::vector<uint8_t> actual((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
                require(input.is_open() && !input.bad() && actual == pattern(1), "collision-preserves-page");
            }
            require(std::filesystem::remove(run.CapturedFiles[0]) && std::filesystem::remove(run.CapturedFiles[1]) &&
                std::filesystem::remove(captures) && Write(captures, {0x41}), "replace-capture-directory");
            require(!store(3, 3) && run.CapturedBytes == 8192 && std::filesystem::is_regular_file(captures) &&
                std::filesystem::remove(captures) && store(3, 3) && run.CapturedBytes == 12288 &&
                run.CapturedFiles.size() == 3 && std::filesystem::is_directory(captures), "recreate-capture-directory");
        }
        trial(L"draining");
        trial(L"resume_waiting");
        trial(L"stop_waiting");
        passed = true;
    }
    catch (const std::exception& error)
    {
        std::fprintf(stderr, "[page.reporting] FAIL %s\n", error.what());
    }
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    passed = passed && !ec && !std::filesystem::exists(root);
    *diagnostics = L"{\"schema\":\"kn.page_reporting_test.v1\",\"clock_domain\":\"collector_steady_us\","
        L"\"driver_loaded\":false,\"passed\":" + std::wstring(passed ? L"true" : L"false") +
        L",\"trials\":[" + trials + L"]}";
    return passed;
}
