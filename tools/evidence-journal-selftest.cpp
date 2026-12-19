#include "../user/EvidenceJournal.h"
#include "../user/ObservationPublicationClock.h"
#include "../user/ImageSweepManifest.h"
#include "../user/EvidenceStore.h"
#include "../user/EvidenceStoreChains.h"
#include "../user/EvidenceStoreImpact.h"
#include "../user/EvidenceStorePaths.h"
#include "../user/EvidenceRetention.h"
#include "../user/AnalystSnapshot.h"
#include "../user/ContentHash.h"
#include "../user/McpJson.h"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <map>
#include <set>

namespace fs = std::filesystem;
namespace
{
    unsigned Passed = 0, Failed = 0;
    void Check(bool ok, const char* name)
    {
        if (ok) { ++Passed; }
        else { ++Failed; std::cerr << "[journal.selftest] FAIL " << name << '\n'; }
    }
    void ImpactTests()
    {
        using namespace store_impact;
        Graph graph;
        graph.Rows.resize(8);
        const auto link = [&](size_t parent, size_t input)
        {
            graph.Rows[parent].Children.push_back(input);
            ++graph.Rows[input].Pending;
        };
        link(0, 1);
        link(1, 0);
        link(1, 2);
        link(3, 2);
        link(3, 4);
        link(4, 5);
        link(6, 5);
        link(5, 7);
        graph.Rows[6].State = Reason::Shared;
        graph.Resolve();
        Check(graph.Partial && graph.Rows[0].State == Reason::Cycle && graph.Rows[1].State == Reason::Cycle &&
            graph.Rows[2].State == Reason::Cycle, "cycle and downstream remain unranked");
        Check(graph.Rows[3].State == Reason::NoParent && graph.Rows[4].State == Reason::Internal &&
            graph.Rows[4].Depth == 1, "independent chain keeps its rank");
        Check(graph.Rows[5].State == Reason::Held && graph.Rows[7].State == Reason::Held,
            "shared branch dominates a free branch and protects deeper inputs");

        Declarations declarations;
        store_paths::Survey paths(2);
        declarations.Paths = &paths;
        const std::map<std::wstring, EvidenceJournalMember> inputs{ {L"input", {L"input", std::wstring(64, L'a'), L"raw.bytes", 5}} };
        declarations.Record(L"first", inputs, 2);
        declarations.Record(L"first", inputs, 2);
        declarations.Record(L"second", inputs, 2);
        declarations.Record(L"first", inputs, 2);
        Check(declarations.Edges == 2 && !declarations.Exhausted, "one edge per physical referrer and input");
        declarations.Record(L"third", inputs, 2);
        Check(declarations.Exhausted && declarations.Edges == 2, "stop at the declaration budget");
        Check(paths.Declarations == 2 && paths.Rows.at(L"input").Needs.size() == 2, "path survey deduplicates journal edges");
    }
    void SourcePriorityTests()
    {
        const std::wstring page = LR"({"ownership":"owned_verified","reference_qualified":true,"requested_bytes":"64","compared_bytes":"64","skipped_bytes":"0","failed_bytes":"0","attempted":true,"inventory_available":true,"traversal_complete":true,"ranges_truncated":false})";
        const auto changed = [&](const wchar_t* field, const wchar_t* value)
        {
            auto copy = page;
            copy.replace(copy.find(field), std::char_traits<wchar_t>::length(field), value);
            return ReadImageSourcePriority(L"recorded", copy);
        };
        using P = CollectionPriority;
        Check(changed(L"owned_verified", L"new_ownership") == P::Unknown, "unknown source ownership is protected");
        Check(changed(L"\"64\"", L"\"18446744073709551616\"") == P::Unknown, "source count overflow is protected");
        Check(changed(L"\"skipped_bytes\":\"0\"", L"\"skipped_bytes\":\"1\"") == P::Unknown, "contradictory source counts are protected");
        Check(changed(L"\"attempted\":true", L"\"attempted\":\"true\"") == P::Unknown, "invalid source flag is protected");
        Check(changed(L"\"ranges_truncated\":false", L"\"ranges_truncated\":true") == P::Gap, "truncated source loses full-range priority");
        Check(changed(L"\"compared_bytes\":\"64\"", L"\"compared_bytes\":\"32\"") == P::Gap, "partial range is a source gap");
        EvidenceStoreInventory store;
        for (auto id : {L"12", L"2"})
        {
            auto& row = store.Collections.emplace_back();
            row.Id = id;
            row.Recovery.Status = L"verified_prefix";
            row.Recovery.Closed = true;
            row.Retention.Source.ReportSha256 = std::wstring(64, L'a');
        }
        AccountCollectionRetention(store);
        for (const auto& row : store.Collections)
        {
            Check(row.Retention.Priority == P::Unknown && row.Retention.Source.RetainedCollectionId == L"2" &&
                row.Retention.Source.ActiveCopies == 2, "unknown source copies stay outside routine selection");
        }
    }
    bool Write(const fs::path& path, const std::vector<uint8_t>& bytes)
    {
        fs::create_directories(path.parent_path());
        std::ofstream file(path, std::ios::binary | std::ios::trunc);
        file.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        return file.good();
    }
    void CheckPathRequirements()
    {
        const std::wstring fileHash(64, L'a'), payloadHash(64, L'b');
        EvidenceStoreInventory first;
        EvidenceStoreArtifact file;
        file.Artifact = {L"data", fileHash, L"kn.image_reads.v1", 42};
        file.ImagePayloadSha256 = payloadHash;
        file.Verified = true;
        first.Artifacts.push_back(file);
        file.Artifact.Path = L"publisher";
        first.Artifacts.push_back(file);
        const auto evaluate = [&](bool separate)
        {
            auto second = first;
            if (separate)
            {
                first.Artifacts[0].ImagePayloadSha256.assign(64, L'c');
                second.Artifacts[0].Artifact.Sha256.assign(64, L'd');
            }
            store_paths::Survey survey(2);
            survey.Require(L"publisher", L"data", ImageArchiveInput{fileHash, 42, false});
            if (!survey.CloseStore(first)) { throw std::runtime_error("first store"); }
            survey.Require(L"publisher", L"data", ImageArchiveInput{payloadHash, 0, true});
            if (!survey.CloseStore(second) || !survey.Resolve({&first, &second}, GetTickCount64(), 10000))
                { throw std::runtime_error("path resolution"); }
            return survey;
        };
        const auto same = evaluate(false);
        Check(same.CoveredInputs() && same.Rows.at(L"data").Providers == 2, "distinct hash domains can share a provider");
        const auto split = evaluate(true);
        Check(!split.CoveredInputs() && !split.Conflicts && !split.Unsupported && split.Unmet == 1,
            "independent matches need not imply a common file or contradictory hashes");
        store_paths::Survey bounded(1);
        Check(!bounded.CloseStore(first) && bounded.Exhausted, "path union limit applies to loose names too");
    }

    void CheckInputChains()
    {
        // Exercise cycles without manufacturing cyclic file hashes.
        // Only a complete alternative can break this dependency loop.
        store_chains::Graph cycle;
        for (size_t i = 0; i < 4; ++i) { cycle.Files.emplace_back().Store = i; }
        const auto edge = [&](size_t owner, size_t source)
        {
            auto& input = cycle.Inputs.emplace_back();
            input.Owner = owner;
            input.Candidates[input.Count++] = source;
        };
        edge(0, 1); edge(1, 0); edge(2, 1);
        auto alternative = cycle;
        alternative.Inputs[0].Candidates[1] = 3;
        alternative.Inputs[0].Count = 2;
        auto uncertain = alternative;
        uncertain.Inputs.emplace_back().Owner = 1;
        const auto start = GetTickCount64();
        Check(cycle.Solve(start, 10000) && cycle.Blocked == 3 && !cycle.PeerChoices,
            "input-cycle-and-dependent-remain-unproved");
        Check(alternative.Solve(start, 10000) && !alternative.Blocked && alternative.ViaPeers == 3 &&
            alternative.Inputs[0].Choice == 1 && alternative.Files[2].Hops == 3 && alternative.Files[2].Depth == 3,
            "complete-alternative-breaks-cycle-without-reusing-self");
        Check(uncertain.Solve(start, 10000) && uncertain.Blocked == 2 && uncertain.ViaPeers == 1,
            "all-inputs-required-despite-one-complete-dependency");
    }

    void Stage(const std::wstring& selected, const wchar_t* current)
    {
        if (selected == current)
        {
            std::wcout << L"[journal.stage] " << current << std::endl;
            std::string input;
            if (!std::getline(std::cin, input) || input != "continue") { ExitProcess(91); }
        }
    }
    const std::vector<uint8_t> Blob{0x4d, 0x5a, 0, 0, 0x7f}; // Non-executable storage fixture.
    EvidenceJournalMember BlobMember()
    {
        const auto digest = ContentHash::Bytes(Blob);
        return {L"image-references/" + digest + L".knblob", digest, L"raw.bytes", Blob.size()};
    }
    std::wstring BatchPayload(const std::wstring& id, bool slice)
    {
        const auto ref = mcpjson::Quote(BlobMember().Sha256);
        return L"{\"fixture_id\":" + mcpjson::Quote(id) + (slice ? L",\"reference_sha256\":" + ref + L"}" :
            L",\"reference\":{\"sha256\":" + ref + L",\"persistence\":\"committed\",\"bytes\":" + std::to_wstring(Blob.size()) + L"}}");
    }
    EvidenceJournalTransaction Batch(const fs::path& root, const std::wstring& id, const std::wstring& stage = L"", const std::wstring& collection = L"7")
    {
        EvidenceJournalTransaction t;
        t.Kind = L"image_reads"; t.Id = id;
        const auto blob = BlobMember();
        if (!fs::exists(root / blob.Path)) { Check(Write(root / blob.Path, Blob), "publish-owned-reference"); }
        t.Members.push_back(blob);
        Stage(stage, L"raw");
        const auto prefix = L"image-reads/reads-" + collection + L"-" + id;
        for (const auto& suffix : {L".knreads", L".knslice"})
        {
            const bool slice = std::wstring(suffix) == L".knslice";
            const auto payload = BatchPayload(id, slice);
            const auto json = L"{\"schema\":" + mcpjson::Quote(slice ? L"kn.image_slice.v2" : L"kn.image_reads.v3") +
                (slice ? L",\"recipe_sha256\":" : L",\"payload_sha256\":") + mcpjson::Quote(EvidenceJournalJsonMember(L"", payload).Sha256) +
                L",\"payload\":" + payload + L"}";
            fs::create_directories(root / L"image-reads");
            Check(SaveObservationJson((root / (prefix + suffix)).wstring(), json, nullptr), "publish-owned-json");
            t.Members.push_back(EvidenceJournalJsonMember(prefix + suffix, json));
            Stage(stage, std::wstring(suffix) == L".knreads" ? L"readset" : L"recipe");
        }
        return t;
    }
    EvidenceJournalTransaction Sweep(const fs::path& root, const std::wstring& collection = L"7")
    {
        EvidenceJournalTransaction t;
        t.Kind = L"image_sweep"; t.Id = L"1";
        ImageSweepManifest manifest;
        auto& sweep = manifest.Sweep;
        sweep.CollectionId = collection; sweep.SweepId = collection + L"-1"; sweep.Image = L"owned";
        sweep.TargetId = L"fixture"; sweep.AddressSpaceId = L"owned-space"; sweep.Identity.BootId = L"owned-boot";
        sweep.ImageBase = 4096; sweep.ExpectedBytes = 1; sweep.TotalRanges = 1; sweep.StartedFileTime = 1;
        manifest.ObservedSlices = 1; manifest.EndReason = L"fixture"; manifest.LastEndedTick = 1;
        ImageSweepSlice row;
        row.Ordinal = row.ReadSetId = row.ObservedFileTime = row.EndedTick = 1; row.RangeCount = 1; row.Reason = L"fixture";
        row.ReferenceWritten = row.RawWritten = row.RecipeWritten = true; row.ReferenceSha256 = BlobMember().Sha256;
        row.RawPayloadSha256 = EvidenceJournalJsonMember(L"", BatchPayload(L"1", false)).Sha256;
        row.RecipeSha256 = EvidenceJournalJsonMember(L"", BatchPayload(L"1", true)).Sha256;
        manifest.Slices.push_back(std::move(row));
        const auto json = ImageSweepManifestJson(manifest);
        fs::create_directories(root / L"image-sweeps");
        const auto path = L"image-sweeps/sweep-" + collection + L"-1.knsweep";
        Check(SaveObservationJson((root / path).wstring(), json, nullptr), "publish-owned-sweep-root");
        t.Members.push_back(EvidenceJournalJsonMember(path, json));
        t.Requires = {BlobMember().Path, L"image-reads/reads-" + collection + L"-1.knreads", L"image-reads/reads-" + collection + L"-1.knslice"};
        return t;
    }
    EvidenceJournalTransaction Closure(const fs::path& root, const std::wstring& collection = L"7")
    {
        EvidenceJournalTransaction t;
        t.Kind = L"closure"; t.Id = L"0";
        const std::wstring json = L"{\"schema\":\"kn.image_read_session.v1\",\"queued\":1,\"written\":1}";
        fs::create_directories(root / L"image-reads");
        const auto path = L"image-reads/session-" + collection + L".knreadledger";
        Check(SaveObservationJson((root / path).wstring(), json, nullptr), "publish-owned-closure-ledger");
        t.Members.push_back(EvidenceJournalJsonMember(path, json));
        return t;
    }
    EvidenceJournalTransaction Irp(const fs::path& root, const std::wstring& collection, const std::wstring& stage = L"",
        size_t padding = 0)
    {
        EvidenceJournalTransaction t;
        t.Kind = L"irp_capture";
        auto blob = BlobMember();
        blob.Path = L"irp-reference-" + blob.Sha256 + L".knblob";
        if (!fs::exists(root / blob.Path)) { Check(Write(root / blob.Path, Blob), "publish-owned-irp-reference"); }
        t.Members.push_back(blob);
        Stage(stage, L"irp_reference");
        const auto identity = L"{\"image_sha256\":" + mcpjson::Quote(blob.Sha256) + L"}";
        const auto package = L"{\"schema\":\"kn.type_schema.v1\",\"package_sha256\":" +
            mcpjson::Quote(EvidenceJournalJsonMember(L"", identity).Sha256) + L",\"payload\":" + identity + L"}";
        const auto json = L"{\"schema\":\"kn.irp_capture.v2\",\"fixture\":\"membership_only_not_replay\",\"reference_captured_bytes\":" +
            mcpjson::Quote(std::to_wstring(blob.Bytes)) + L",\"schemas\":[" + package + L"," + package + L"," + package + L"],\"padding\":\"" +
            std::wstring(padding, L'x') + L"\"}";
        auto member = EvidenceJournalJsonMember(L"", json);
        t.Id = member.Sha256;
        member.Path = L"irp-" + collection + L"-" + t.Id + L".knirp";
        if (!fs::exists(root / member.Path)) { Check(SaveObservationJson((root / member.Path).wstring(), json, nullptr), "publish-owned-irp-capture"); }
        t.Members.push_back(member);
        Stage(stage, L"irp_capture");
        return t;
    }
    int CommitPublishedScopes(const fs::path& root, const std::wstring& stage, const std::wstring& version)
    {
        EvidenceJournal journal;
        std::wstring error;
        const auto policy = version == L"3" ? EvidenceJournalPolicy::ImageClaimsAndIrpV3 :
            version == L"2" ? EvidenceJournalPolicy::ImageAndIrpV2 : EvidenceJournalPolicy::ImageV1;
        if (!journal.Open(root.wstring(), L"7", &error, policy)) { return 1; }
        Stage(stage, L"scope_files");
        std::vector<EvidenceJournalMember> references;
        for (const auto& entry : fs::directory_iterator(root / L"image-references"))
        {
            if (entry.path().extension() != L".knblob") { continue; }
            references.push_back({L"image-references/" + entry.path().filename().wstring(), ContentHash::File(entry.path().wstring()),
                L"raw.bytes", fs::file_size(entry.path())});
        }
        std::map<std::wstring, EvidenceJournalTransaction> batches;
        std::set<std::wstring> dependencies;
        for (const auto& entry : fs::directory_iterator(root / L"image-reads"))
        {
            const auto name = entry.path().stem().wstring(), ext = entry.path().extension().wstring();
            if (name.rfind(L"reads-7-", 0) != 0 || (ext != L".knslice" && ext != L".knreads")) { continue; }
            std::wstring json;
            if (!ReadAnalystSnapshot(entry.path().wstring(), &json, nullptr, 2 * 1024 * 1024, nullptr, true)) { return 1; }
            const auto id = name.substr(8);
            auto& batch = batches[id]; batch.Kind = L"image_reads"; batch.Id = id;
            batch.Members.push_back(EvidenceJournalJsonMember(L"image-reads/" + entry.path().filename().wstring(), json));
        }
        for (auto& item : batches)
        {
            auto& batch = item.second;
            batch.Members.insert(batch.Members.end(), references.begin(), references.end());
            if (!journal.Commit(batch).Committed) { return 1; }
            for (const auto& member : batch.Members) { dependencies.insert(member.Path); }
        }
        Stage(stage, L"scope_reads");
        std::wstring manifest;
        const std::wstring path = L"image-sweeps/sweep-7-1.knsweep";
        if (!ReadAnalystSnapshot((root / path).wstring(), &manifest, nullptr, 2 * 1024 * 1024, nullptr, true)) { return 1; }
        EvidenceJournalTransaction sweep;
        sweep.Kind = L"image_sweep"; sweep.Id = L"1";
        sweep.Members.push_back(EvidenceJournalJsonMember(path, manifest));
        sweep.Requires.assign(dependencies.begin(), dependencies.end());
        if (!journal.Commit(sweep).Committed) { return 1; }
        Stage(stage, L"scope_sweep");
        if (!journal.Commit(Closure(root)).Committed) { return 1; }
        Stage(stage, L"scope_closed");
        return 0;
    }
    EvidenceJournalTransaction IrpLedger(const fs::path& root, const std::wstring& collection)
    {
        EvidenceJournalTransaction t;
        t.Kind = L"irp_ledger"; t.Id = L"0";
        const std::wstring json = L"{\"schema\":\"kn.irp_capture_session.v1\",\"fixture\":\"includes_failures\"}";
        const auto path = L"irp-session-" + collection + L".knirpledger";
        Check(SaveObservationJson((root / path).wstring(), json, nullptr), "publish-owned-irp-ledger");
        t.Members.push_back(EvidenceJournalJsonMember(path, json));
        return t;
    }
    int ProduceIrp(const fs::path& root, const std::wstring& collection, const std::wstring& stage)
    {
        EvidenceJournal journal;
        std::wstring error;
        if (!journal.Open(root.wstring(), collection, &error, EvidenceJournalPolicy::ImageAndIrpV2)) { return 1; }
        Stage(stage, L"irp_session");
        const auto capture = Irp(root, collection, stage);
        Check(journal.Commit(capture).Committed, "commit-irp-capture-and-reference");
        Stage(stage, L"irp_commit");
        const auto ledger = IrpLedger(root, collection);
        Stage(stage, L"irp_ledger_file");
        Check(journal.Commit(ledger).Committed, "commit-irp-ledger");
        Stage(stage, L"irp_ledger_commit");
        auto closure = Closure(root, collection);
        closure.Requires.push_back(ledger.Members[0].Path);
        Stage(stage, L"irp_closure_file");
        Check(journal.Commit(closure).Committed && journal.State().Closed, "close-after-irp-ledger");
        Stage(stage, L"irp_closed");
        return Failed ? 1 : 0;
    }
    int CommitPublishedIrp(const fs::path& root, const std::wstring& stage, const std::wstring& version)
    {
        const auto policy = version == L"4" ? EvidenceJournalPolicy::ImageAndIrpClaimsV4 :
            version == L"3" ? EvidenceJournalPolicy::ImageClaimsAndIrpV3 :
            version == L"2" ? EvidenceJournalPolicy::ImageAndIrpV2 : EvidenceJournalPolicy::ImageV1;
        EvidenceJournal journal;
        std::wstring error;
        if (!journal.Open(root.wstring(), L"7", &error, policy)) { return 1; }
        EvidenceJournalTransaction transaction;
        transaction.Kind = L"irp_capture";
        for (const auto& entry : fs::directory_iterator(root))
        {
            const auto name = entry.path().filename().wstring();
            if (entry.path().extension() == L".knirp")
            {
                std::wstring json;
                if (!ReadAnalystSnapshot(entry.path().wstring(), &json, nullptr, 16 * 1024 * 1024, nullptr, true)) { return 1; }
                auto member = EvidenceJournalJsonMember(name, json);
                transaction.Id = member.Sha256;
                transaction.Members.push_back(std::move(member));
            }
            else if (name.rfind(L"irp-reference-", 0) == 0 && entry.path().extension() == L".knblob")
            {
                transaction.Members.push_back({name, ContentHash::File(entry.path().wstring()), L"raw.bytes", fs::file_size(entry.path())});
            }
        }
        Stage(stage, L"irp_claim_files");
        if (!journal.Commit(transaction).Committed) { return 1; }
        Stage(stage, L"irp_claim_commit");
        const auto ledger = IrpLedger(root, L"7");
        if (!journal.Commit(ledger).Committed) { return 1; }
        Stage(stage, L"irp_claim_ledger");
        auto closure = Closure(root);
        closure.Requires.push_back(ledger.Members[0].Path);
        if (!journal.Commit(closure).Committed) { return 1; }
        Stage(stage, L"irp_claim_closed");
        return 0;
    }
    void TypedTests(const fs::path& root)
    {
        fs::create_directories(root);
        std::wstring error;
        {
            EvidenceJournal legacy;
            Check(legacy.Open((root / L"legacy").wstring(), L"7", &error), "legacy-session-policy");
            Check(!legacy.Commit(Irp(root / L"legacy", L"7")).Committed, "legacy-policy-rejects-irp-kind");
        }
        const auto typed = root / L"typed";
        {
            EvidenceJournal journal;
            Check(journal.Open(typed.wstring(), L"7", &error, EvidenceJournalPolicy::ImageAndIrpV2), "typed-session-policy");
            const auto capture = Irp(typed, L"7", L"", 2 * 1024 * 1024);
            auto invalid = capture;
            invalid.Members.pop_back();
            Check(!journal.Commit(invalid).Committed, "irp-root-required");
            invalid = capture; invalid.Id = std::wstring(64, L'0');
            Check(!journal.Commit(invalid).Committed, "irp-id-is-exact-capture-hash");
            invalid = capture; invalid.Members.back().Bytes = 16 * 1024 * 1024 + 1;
            Check(!journal.Commit(invalid).Committed, "irp-specific-byte-limit");
            invalid = capture; invalid.Members.back().Path = L"irp-8-" + invalid.Id + L".knirp";
            Check(!journal.Commit(invalid).Committed, "irp-foreign-collection-rejected");
            invalid = capture; invalid.Members.front() = BlobMember();
            Check(!journal.Commit(invalid).Committed, "image-reference-in-irp-kind-rejected");
            Check(journal.Commit(capture).Committed, "irp-over-two-MiB-within-typed-limit");
            Check(journal.Commit(capture).AlreadyCommitted, "irp-idempotent-exact-transaction");
            unsigned checkedFiles = 0;
            Check(!journal.RestrictOutputs([&](HANDLE) { return ++checkedFiles == 1; }) && checkedFiles == 2,
                "joining-private-journal-checks-existing-pinned-files");
            Check(journal.RestrictOutputs([](HANDLE) { return true; }), "successful-output-admission-installed");
            auto closure = Closure(typed);
            Check(!journal.Commit(closure).Committed, "typed-closure-requires-irp-ledger");
            auto ledger = IrpLedger(typed, L"7");
            Check(journal.Commit(ledger).Committed, "irp-final-ledger-committed");
            Check(!journal.Commit(Irp(typed, L"7")).Committed, "new-irp-after-ledger-rejected");
            Check(!journal.Commit(closure).Committed, "closure-must-name-ledger-dependency");
            closure.Requires.push_back(ledger.Members[0].Path);
            Check(journal.Commit(closure).Committed, "typed-closure-with-ledger-dependency");
        }
        Check(RecoverEvidenceJournal((typed / L"collections/7").wstring(), true).Closed, "recover-typed-journal-and-index");
        {
            EvidenceJournal legacy;
            Check(!legacy.Open(typed.wstring(), L"7", &error), "cannot-reopen-typed-session-as-legacy");
        }
        {
            const auto admitted = root / L"admission";
            EvidenceJournal journal;
            unsigned calls = 0;
            const auto emptyFile = [&](HANDLE file)
            {
                LARGE_INTEGER size{};
                ++calls;
                return GetFileSizeEx(file, &size) && size.QuadPart == 0;
            };
            Check(!journal.Open(admitted.wstring(), L"7", &error, EvidenceJournalPolicy::ImageAndIrpV2, emptyFile) &&
                calls == 2 && error == L"session_missing_or_invalid", "admission-before-write-and-on-verified-read");
        }
        for (bool throws : {false, true})
        {
            const auto denied = root / (throws ? L"throw" : L"deny");
            fs::create_directories(denied);
            ObservationFilePublication file;
            file.RenamedUs = 1;
            const auto path = (denied / L"test.json").wstring();
            JournalFileTiming timing{1, 1, 1, 1};
            Check(!SaveObservationJson(path, L"{}", nullptr, [&](HANDLE)
                { if (throws) { throw std::runtime_error("owned admission exception"); } return false; }, &file, &timing) &&
                !timing.Begin && !timing.FlushBegin && !timing.FlushEnd && !timing.Saved &&
                !file.RenamedUs && fs::is_empty(denied), "failed-output-admission-leaves-no-pending-file");
            const auto start = ObservationPublicationNowUs();
            Check(SaveObservationJson(path, L"{}", nullptr, {}, &file, &timing) && file.RenamedUs &&
                *file.RenamedUs >= start && *file.RenamedUs <= ObservationPublicationNowUs(), "rename-inside-publication");
            Check(file.RenamedUs && timing.Ordered() && timing.Begin >= start && timing.FlushEnd <= *file.RenamedUs &&
                *file.RenamedUs <= timing.Saved && timing.Saved <= ObservationPublicationNowUs(), "flush-ends-before-rename");
            Check(!SaveObservationJson(path, L"{\"replaced\":true}", nullptr, {}, &file, &timing) &&
                !timing.Begin && !timing.FlushBegin && !timing.FlushEnd && !timing.Saved &&
                !file.RenamedUs && file.BytesSha256.empty(), "failed-rename-cannot-reuse-prior-clock-or-hash");
        }
    }
    int Produce(const fs::path& root, const std::wstring& stage, const std::wstring& collection = L"7", bool repeat = false)
    {
        EvidenceJournal journal;
        std::wstring error;
        if (!journal.Open(root.wstring(), collection, &error)) { return 1; }
        Stage(stage, L"session");
        auto batch = Batch(root, L"1", stage, collection);
        if (stage == L"journal_before_index")
        {
            Check(Write(root / L"collections/7/indexes", {0x78}), "owned-index-blocker");
        }
        const auto commit = journal.Commit(batch);
        Check(commit.Committed && commit.AcceptedUs && (stage == L"journal_before_index" ? !commit.Indexed : commit.Indexed),
            "commit-original-files-before-index");
        Check(commit.Steps.has_value() == commit.Indexed, "index-failure-does-not-complete-timing");
        Stage(stage, L"journal_before_index");
        Stage(stage, L"index");
        if (repeat) { Check(journal.Commit(Batch(root, L"2", L"", collection)).Committed, "repeat-reference-within-collection"); }
        auto sweep = Sweep(root, collection);
        Stage(stage, L"sweep_file");
        Check(journal.Commit(sweep).Committed, "commit-dependent-sweep");
        Stage(stage, L"sweep_commit");
        auto closure = Closure(root, collection);
        Stage(stage, L"ledger_file");
        Check(journal.Commit(closure).Committed && journal.State().Closed, "commit-closure");
        Stage(stage, L"closure");
        return Failed ? 1 : 0;
    }
    void Tests(const fs::path& root)
    {
        fs::create_directories(root);
        const auto directoryAccess = [](const fs::path& directory)
        {
            // Probe the share mask without renaming or deleting anything.
            const auto handle = CreateFileW(directory.c_str(), DELETE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if (handle == INVALID_HANDLE_VALUE) { return GetLastError(); }
            CloseHandle(handle);
            return DWORD{ERROR_SUCCESS};
        };
        std::wstring error;
        EvidenceJournalTransaction original;
        {
            EvidenceJournal invalid;
            Check(!invalid.Open(root.wstring() + std::wstring(L"\0ignored", 8), L"7", &error) && error == L"invalid_artifact_root",
                "embedded-null-denied-before-path-resolution");
        }
        {
            EvidenceJournal journal;
            Check(journal.Open(root.wstring(), L"7", &error), "create-session");
            Check(InspectEvidenceStore(root.wstring()).Issue == L"store_busy", "store-inspection-excludes-live-journal");
            Check(RecoverEvidenceJournal((root / L"collections/7").wstring()).Issue == L"collection_busy_or_lock_unavailable",
                "recovery-does-not-mislabel-active-writer-as-final");
            EvidenceJournal competitor;
            Check(!competitor.Open(root.wstring(), L"7", &error), "second-writer-denied");
            original = Batch(root, L"1");
            auto omitted = original;
            omitted.Members.erase(omitted.Members.begin());
            Check(journal.Commit(omitted).Issue == L"image_reference_not_committed", "declared-read-reference-must-be-in-batch");
            auto invalid = original;
            invalid.Members[0].Path = L"image-references/../outside.knblob";
            Check(!journal.Commit(invalid).Committed, "reject-parent-path");
            invalid = original; invalid.Members[1].Sha256[0] = invalid.Members[1].Sha256[0] == L'0' ? L'1' : L'0';
            const auto mismatch = journal.Commit(invalid);
            Check(!mismatch.Committed && !mismatch.AcceptedUs && !mismatch.Steps, "reject-original-hash-mismatch");
            invalid = original; invalid.Members[1].Schema = L"kn.image_reads.v1";
            Check(!journal.Commit(invalid).Committed, "reject-artifact-schema-mismatch");
            invalid = original; invalid.Members[1].Bytes += 1;
            Check(!journal.Commit(invalid).Committed, "reject-physical-size-mismatch");
            invalid = original; invalid.Requires.push_back(L"image-reads/reads-7-9.knreads");
            Check(!journal.Commit(invalid).Committed, "reject-uncommitted-dependency");
            invalid = original; invalid.Members.push_back(invalid.Members[0]);
            Check(!journal.Commit(invalid).Committed, "reject-duplicate-member");
            Check(journal.State().CommittedSegments == 0, "failures-publish-no-records");
            const auto beforeCommit = ObservationPublicationNowUs();
            const auto first = journal.Commit(original);
            Check(first.Committed && first.Indexed && first.Sequence == 1 && first.AcceptedUs &&
                *first.AcceptedUs >= beforeCommit && *first.AcceptedUs <= ObservationPublicationNowUs(), "first-commit");
            const auto afterCommit = ObservationPublicationNowUs();
            Check(first.Steps && first.AcceptedUs && first.Steps->Ordered(beforeCommit, *first.AcceptedUs, afterCommit),
                "segment-and-chunk-timings-bracket-acceptance");
            const auto member = JournalCommitSteps::Member(first.Steps, beforeCommit, first.AcceptedUs, afterCommit);
            Check(!member.empty() && mcpjson::ValidateDocument(L"{\"version\":1" + member + L"}"),
                "fresh-index-has-serializable-timing");
            using Role = JournalMemberTiming::Kind;
            const auto checks = first.Steps.value_or(JournalCommitSteps{}).Verification.value_or(JournalVerificationTiming{});
            Check(checks.Count == 3 && checks.Checks[0].Role == Role::Reads && checks.Checks[1].Role == Role::Slice &&
                checks.Checks[2].Role == Role::Reference && checks.Checks[0].File && checks.Checks[0].File->DocumentEnd &&
                checks.Checks[1].File && checks.Checks[1].File->DocumentEnd && checks.Checks[2].File &&
                !checks.Checks[2].File->DocumentEnd && member.find(L"kn.journal_steps.v2") != std::wstring::npos &&
                member.find(L"\"document_end_us\":null") != std::wstring::npos && member.find(L"\"read\":null") == std::wstring::npos &&
                member.find(BlobMember().Sha256) == std::wstring::npos && member.find(L"image-reads/") == std::wstring::npos,
                "member-checks-follow-sorted-files-without-identifiers");
            auto malformed = first.Steps.value_or(JournalCommitSteps{});
            const auto suppressed = [&]() { return JournalCommitSteps::Member(malformed, beforeCommit, first.AcceptedUs, afterCommit).empty(); };
            malformed.Verification = checks;
            malformed.Verification->Checks[1].Begin = checks.Checks[1].End + 1;
            Check(suppressed(), "reversed-member-timing-suppressed");
            malformed.Verification = checks;
            malformed.Verification->Checks[0].File.reset();
            Check(suppressed(), "missing-json-read-suppressed");
            malformed.Verification = checks;
            auto& raw = malformed.Verification->Checks[2].File;
            if (raw) { raw->DocumentEnd = checks.Checks[2].End; }
            Check(suppressed(), "raw-reference-cannot-have-document-timing");
            malformed.Verification = checks;
            malformed.Verification->Count = JournalVerificationTiming::Capacity + 1;
            Check(suppressed(), "excess-member-timing-suppressed");
            malformed.Verification.reset();
            Check(JournalCommitSteps::Member(malformed, beforeCommit, first.AcceptedUs, afterCommit).find(L"kn.journal_steps.v1") !=
                std::wstring::npos, "outer-timing-remains-readable");
            auto reversed = first.Steps.value_or(JournalCommitSteps{});
            reversed.Chunk.FlushBegin = reversed.Chunk.FlushEnd + 1;
            Check(JournalCommitSteps::Member(reversed, beforeCommit, first.AcceptedUs, afterCommit).empty() &&
                JournalCommitSteps::Member(first.Steps, beforeCommit, {}, afterCommit).empty(),
                "invalid-or-incomplete-steps-have-no-timing");
            Check(!DeleteFileW((root / BlobMember().Path).c_str()) && GetLastError() == ERROR_SHARING_VIOLATION,
                "committed-reference-lease-survives-caller");
            Check(!DeleteFileW((root / L"collections/7/journal-segments/00000000000000000001.knjseg").c_str()) &&
                GetLastError() == ERROR_SHARING_VIOLATION, "committed-segment-lease");
            const auto repeated = journal.Commit(original);
            Check(repeated.Committed && repeated.AlreadyCommitted && !repeated.AcceptedUs && !repeated.Steps &&
                journal.State().CommittedSegments == 1, "exact-retry-does-not-duplicate");
            invalid = original; invalid.Members.pop_back();
            const auto conflict = journal.Commit(invalid);
            Check(!conflict.Committed && !conflict.AcceptedUs && !conflict.Steps, "conflicting-id-rejected");
            const auto next = journal.Commit(Batch(root, L"2"));
            Check(next.Committed && next.Steps && next.Steps->Verification && next.Steps->Verification->Count == 3 &&
                next.Steps->Verification->Checks[2].Role == Role::Reference && !next.Steps->Verification->Checks[2].File &&
                JournalCommitSteps::Member(next.Steps, beforeCommit, next.AcceptedUs, ObservationPublicationNowUs()).find(
                    L"\"read\":null") != std::wstring::npos, "repeated-reference-member");
            Check(directoryAccess(root / L"image-reads") == ERROR_SHARING_VIOLATION &&
                directoryAccess(root / L"collections/7/indexes") == ERROR_SHARING_VIOLATION &&
                directoryAccess(root / L"collections/7/indexes/chunks") == ERROR_SHARING_VIOLATION,
                "repeat-commit-keeps-member-and-index-directories-pinned");
        }
        Check(directoryAccess(root / L"image-reads") == ERROR_SUCCESS &&
            directoryAccess(root / L"collections/7/indexes") == ERROR_SUCCESS &&
            directoryAccess(root / L"collections/7/indexes/chunks") == ERROR_SUCCESS,
            "member-and-index-directories-released-on-close");
        const auto prefix = RecoverEvidenceJournal((root / L"collections/7").wstring());
        Check(prefix.Status == L"verified_prefix" && !prefix.Closed && prefix.CanResume && prefix.CommittedSegments == 2 &&
            prefix.UniquePaths == 5 && prefix.MemberReferences == 6 && prefix.LogicalBytes - prefix.UniqueContentBytes == Blob.size(),
            "recovery-restores-exact-collection-dedup-denominators");
        {
            EvidenceJournal resumed;
            Check(resumed.Open(root.wstring(), L"7", &error), "restart-resumes-verified-prefix");
            const auto retry = resumed.Commit(original);
            Check(retry.AlreadyCommitted && !retry.AcceptedUs && !retry.Steps, "restart-exact-retry");
            const auto sweep = Sweep(root);
            auto omitted = sweep;
            omitted.Requires.pop_back();
            Check(resumed.Commit(omitted).Issue == L"image_sweep_input_not_committed", "sweep-requires-every-written-input");
            auto extra = sweep;
            extra.Requires.push_back(L"image-reads/reads-7-2.knreads");
            Check(resumed.Commit(extra).Issue == L"image_sweep_dependency_set_mismatch", "sweep-rejects-unrelated-committed-input");
            const auto appended = resumed.Commit(sweep);
            Check(appended.Committed && appended.Steps && appended.Steps->Verification &&
                appended.Steps->Verification->Count == 1 && appended.Steps->Verification->Checks[0].Role ==
                JournalMemberTiming::Kind::Sweep && appended.Steps->Verification->Checks[0].File,
                "restart-appends-dependent-sweep");
            auto closure = Closure(root);
            const auto closed = resumed.Commit(closure);
            Check(closed.Committed && closed.Indexed && closed.AcceptedUs && !closed.Steps &&
                resumed.State().Closed && !resumed.State().CanResume, "closure-is-a-committed-record");
            Check(resumed.Commit(closure).AlreadyCommitted, "closure-idempotent-retry");
            auto next = original; next.Id = L"3";
            Check(!resumed.Commit(next).Committed, "append-after-closure-denied");
        }
        auto final = RecoverEvidenceJournal((root / L"collections/7").wstring(), true);
        Check(RecoverEvidenceJournal((root / L"collections/7").wstring() + std::wstring(L"\0ignored", 8)).Issue ==
            L"invalid_collection_directory", "recovery-rejects-null-suffixed-valid-directory");
        Check(final.Status == L"verified_prefix" && final.Closed && final.CommittedSegments == 4 && final.UniquePaths == 7 &&
            final.MemberReferences == 8 && final.SweepPaths.size() == 1 && final.IndexStatus == L"ready" && final.IndexReused == 5 &&
            final.IndexCreated == 0, "closed-recovery-and-index-reuse");
        Check(Write(root / L"image-reads/reads-7-99.knreads", {0x7b, 0x7d}), "publish-orphan");
        final = RecoverEvidenceJournal((root / L"collections/7").wstring());
        Check(final.UniquePaths == 7 && final.CommittedSegments == 4, "orphan-file-never-becomes-collection-member");
        std::wcout << EvidenceJournalRecoveryJson(final) << '\n';
        {
            EvidenceStoreLease barrier, failed;
            Check(barrier.Acquire(root.wstring(), true, &error), "exclusive-store-barrier-after-journal-release");
            Check(directoryAccess(root) == ERROR_SHARING_VIOLATION, "store-root-pinned-without-journal");
            Check(!failed.Acquire(root.wstring(), false, &error) && error == L"store_busy", "publisher-excluded-before-files");
            Check(!barrier.Acquire(root.wstring(), true, &error) && error == L"store_lease_already_owned" &&
                InspectEvidenceStore(root.wstring()).Issue == L"store_busy", "failed-reacquire-keeps-original-lease");
        }
        Check(directoryAccess(root) == ERROR_SUCCESS, "store-root-released-with-barrier");
        EvidenceStoreLease invalid;
        Check(!invalid.Acquire(root.wstring() + std::wstring(L"\0tail", 5), false, &error) && error == L"invalid_store_root",
            "store-rejects-null-root");
        Check(InspectEvidenceStore(root.wstring()).Status == L"partial", "invalid-orphan-keeps-store-partial");
        {
            EvidenceStoreInventory bounded;
            EvidenceStoreArtifact artifact;
            artifact.Artifact = BlobMember(); artifact.Verified = true;
            artifact.Retention = L"committed_reference_protected";
            artifact.Collections = {L"12345678901234567890"};
            bounded.Artifacts.assign(65536, artifact);
            bounded.Status = L"verified";
            bounded.CatalogSha256 = bounded.ArtifactsSha256 = artifact.Artifact.Sha256;
            const auto json = EvidenceStoreInventoryJson(bounded, true);
            std::wstring omitted, cursor;
            Check(json.size() < 16 * 1024 * 1024 + 4096 && mcpjson::ValidateDocument(json) &&
                mcpjson::GetString(json, L"artifact_rows_omitted", &omitted) && std::stoull(omitted) > 0,
                "bounded-detail-output-reports-omitted-artifacts");
            bool ready = false;
            Check(mcpjson::GetString(json, L"next_artifact_cursor", &cursor) && !cursor.empty(), "size-limited-detail-offers-continuation");
            const auto tail = EvidenceStoreInventoryJson(bounded, {true, 0, cursor}, &ready);
            std::wstring count, state;
            Check(ready && mcpjson::GetString(tail, L"artifact_rows_emitted", &count) && count == omitted &&
                mcpjson::GetString(tail, L"artifact_page_status", &state) && state == L"complete", "default-detail-tail-covers-every-omitted-row");
        }
        {
            EvidenceStoreInventory oversized;
            oversized.Status = L"verified";
            EvidenceStoreArtifact artifact;
            artifact.Retention.assign(16 * 1024 * 1024, L'x');
            oversized.Artifacts.push_back(std::move(artifact));
            bool ready = true;
            const auto json = EvidenceStoreInventoryJson(oversized, {true, 1, {}}, &ready);
            std::wstring state, cursor;
            Check(!ready && mcpjson::GetString(json, L"artifact_page_status", &state) && state == L"row_exceeds_budget" &&
                mcpjson::GetString(json, L"next_artifact_cursor", &cursor) && cursor.empty(), "oversize-row-cannot-issue-a-nonadvancing-cursor");
        }
    }
}

int wmain(int argc, wchar_t** argv)
{
    try
    {
        if (argc >= 5 && (std::wstring(argv[1]) == L"--retire-collection" || std::wstring(argv[1]) == L"--gc"))
        {
            const bool retire = std::wstring(argv[1]) == L"--retire-collection";
            const bool hasStage = argc > 5 && argv[5][0] != L'/';
            const std::wstring stage = hasStage ? argv[5] : L"";
            const auto observe = [&](const wchar_t* current) { Stage(stage, current); };
            const std::wstring mode = argv[4];
            const std::vector<std::wstring> flags(argv + (hasStage ? 6 : 5), argv + argc);
            EvidenceRetentionOptions options;
            if (!ParseEvidenceRetentionOptions(flags, retire, options) || options.Apply) { return 2; }
            if (retire)
            {
                const auto result = RetireEvidenceCollection(argv[2], argv[3], mode == L"apply", observe, options.Receipts, options.PeerRoots);
                std::cout << mcpjson::WideToUtf8(EvidenceRetirementResultJson(result)) << std::endl;
                if (!std::cout) { return 3; }
                return result.Status == L"planned" || result.Status == L"retired" ? 0 : 1;
            }
            const auto result = CollectEvidenceStore(argv[2], argv[3], mode == L"-" ? L"" : mode, observe, options.Receipts, options.PeerRoots);
            std::cout << mcpjson::WideToUtf8(EvidenceGcResultJson(result)) << std::endl;
            if (!std::cout) { return 3; }
            return result.Status == L"planned" || result.Status == L"completed" ? 0 : 1;
        }
        if (argc >= 3 && (std::wstring(argv[1]) == L"--store" || std::wstring(argv[1]) == L"--hold-scan"))
        {
            std::vector<std::wstring> flags(argv + 3, argv + argc);
            if (std::none_of(flags.begin(), flags.end(), [](const auto& flag) {
                return _wcsicmp(flag.c_str(), L"/scan-catalog") == 0 || _wcsicmp(flag.c_str(), L"/scan-files") == 0 ||
                    _wcsicmp(flag.c_str(), L"/impact") == 0 || _wcsicmp(flag.c_str(), L"/artifacts") == 0 ||
                    _wcsicmp(flag.c_str(), L"/compare") == 0;
            })) { flags.emplace_back(L"/artifacts"); }
            EvidenceStorePageOptions page;
            if (!ParseEvidenceStorePageOptions(flags, &page)) { return 2; }
            bool ready = false;
            bool hold = std::wstring(argv[1]) == L"--hold-scan";
            if (hold && !page.ScanCatalog && !page.ScanFiles && page.FileReceipt.empty() && page.CompareRoots.empty()) { return 2; }
            const auto output = QueryEvidenceStore(argv[2], page, &ready, [&](const wchar_t* stage)
            {
                if (!hold) { return; }
                hold = false;
                std::cout << "[journal.stage] " << mcpjson::WideToUtf8(stage) << std::endl;
                std::string input;
                if (!std::getline(std::cin, input) || input != "continue") { ExitProcess(91); }
            });
            std::cout << mcpjson::WideToUtf8(output) << std::endl;
            if (!std::cout) { return 3; }
            return ready ? 0 : 1;
        }
        if (argc == 4 && std::wstring(argv[1]) == L"--store-hold")
        {
            EvidenceStoreLease lease;
            std::wstring error;
            if (!lease.Acquire(argv[2], std::wstring(argv[3]) == L"exclusive", &error, true)) { return 1; }
            Stage(L"store_held", L"store_held");
            return 0;
        }
        if (argc == 3 && std::wstring(argv[1]) == L"--produce-catalog")
        {
            const fs::path root(argv[2]);
            if (!fs::create_directory(root)) { return 2; }
            for (unsigned n = 1; n <= 1025; ++n)
            {
                const auto id = std::to_wstring(n);
                if (n <= 2) { if (Produce(root, L"", id, true)) { return 1; } }
                else
                {
                    EvidenceJournal journal;
                    std::wstring issue;
                    if (!journal.Open(root.wstring(), id, &issue) || !journal.Commit(Closure(root, id)).Committed) { return 1; }
                }
            }
            return Failed ? 1 : 0;
        }
        if (argc == 4 && std::wstring(argv[1]) == L"--produce-collection") { return Produce(argv[2], L"", argv[3], true); }
        if (argc == 5 && std::wstring(argv[1]) == L"--produce-irp") { return ProduceIrp(argv[2], argv[3], argv[4]); }
        if (argc == 5 && std::wstring(argv[1]) == L"--commit-published") { return CommitPublishedScopes(argv[2], argv[3], argv[4]); }
        if (argc == 5 && std::wstring(argv[1]) == L"--commit-published-irp") { return CommitPublishedIrp(argv[2], argv[3], argv[4]); }
        if (argc >= 3 && std::wstring(argv[1]) == L"--recover")
        {
            const auto r = RecoverEvidenceJournal(argv[2], argc == 4 && std::wstring(argv[3]) == L"--index");
            std::wcout << EvidenceJournalRecoveryJson(r) << '\n';
            return (r.Status == L"verified_prefix" && r.IndexStatus != L"failed") ||
                (r.Status == L"retired" && r.IndexStatus == L"not_requested") ? 0 : 1;
        }
        if (argc == 4 && std::wstring(argv[1]) == L"--produce") { return Produce(argv[2], argv[3]); }
        if (argc == 3 && std::wstring(argv[1]) == L"--resume")
        {
            EvidenceJournal journal;
            std::wstring error;
            if (!journal.Open(argv[2], L"7", &error)) { return 1; }
            // A fresh transaction uses files not included in any previous record.
            auto next = Batch(argv[2], L"99");
            const auto result = journal.Commit(next);
            std::wcout << L"{\"committed\":" << (result.Committed ? L"true" : L"false") << L",\"sequence\":\"" << result.Sequence << L"\"}\n";
            return result.Committed ? 0 : 1;
        }
        if (argc != 2) { return 2; }
        Tests(argv[1]);
        SourcePriorityTests();
        ImpactTests();
        TypedTests(fs::path(argv[1]) / L"typed-controls");
        CheckInputChains();
        CheckPathRequirements();
        std::cout << "[journal.selftest] passed=" << Passed << " failed=" << Failed << '\n';
        return Failed ? 1 : 0;
    }
    catch (const std::exception& e) { std::cerr << "[journal.selftest] exception=" << e.what() << '\n'; return 1; }
}
