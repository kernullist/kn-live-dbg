#include "../user/ExecutionSurfaceScanner.h"
#include "../user/AnalystSnapshot.h"
#include "../user/KmonHuntingJson.h"
#include "../user/ObservationWindows.h"

#include <filesystem>
#include <iostream>
#include <random>
#include <set>

static volatile LONG TlsNotifications = 0;

static void NTAPI BenignTls(PVOID, DWORD, PVOID)
{
    InterlockedIncrement(&TlsNotifications);
}

#pragma section(".CRT$XLB", read)
extern "C"
{
    __declspec(allocate(".CRT$XLB")) PIMAGE_TLS_CALLBACK AnalystFixtureTls = BenignTls;
}
#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:AnalystFixtureTls")

namespace
{
    size_t Passed = 0;
    size_t Failed = 0;

    void Check(bool ok, const char* name)
    {
        if (ok)
        {
            ++Passed;
        }
        else
        {
            ++Failed;
            std::cerr << "[analyst.selftest] FAIL " << name << "\n";
        }
    }

    template<typename T>
    void Put(std::vector<uint8_t>* bytes, size_t offset, T value)
    {
        if (offset <= bytes->size() && sizeof(value) <= bytes->size() - offset)
        {
            std::memcpy(bytes->data() + offset, &value, sizeof(value));
        }
    }

    std::vector<uint8_t> Image(bool x86 = false)
    {
        std::vector<uint8_t> bytes(0x4000, 0);
        Put<uint16_t>(&bytes, 0, IMAGE_DOS_SIGNATURE);
        Put<uint32_t>(&bytes, 0x3C, 0x80);
        Put<uint32_t>(&bytes, 0x80, IMAGE_NT_SIGNATURE);
        Put<uint16_t>(&bytes, 0x84, x86 ? IMAGE_FILE_MACHINE_I386 : IMAGE_FILE_MACHINE_AMD64);
        Put<uint16_t>(&bytes, 0x94, x86 ? sizeof(IMAGE_OPTIONAL_HEADER32) : sizeof(IMAGE_OPTIONAL_HEADER64));
        Put<uint16_t>(&bytes, 0x98, x86 ? IMAGE_NT_OPTIONAL_HDR32_MAGIC : IMAGE_NT_OPTIONAL_HDR64_MAGIC);
        Put<uint32_t>(&bytes, 0x98 + 56, 0x4000);
        const size_t directories = 0x98 + (x86 ? 96 : 112);
        Put<uint32_t>(&bytes, directories - 4, 16);
        Put<uint32_t>(&bytes, directories + 9 * 8, 0x2000);
        Put<uint32_t>(&bytes, directories + 9 * 8 + 4, x86 ? 24 : 40);
        if (x86)
        {
            Put<uint32_t>(&bytes, 0x2000 + 12, 0x10002100);
            Put<uint32_t>(&bytes, 0x2100, 0x10001100);
            Put<uint32_t>(&bytes, 0x2104, 0x10001200);
        }
        else
        {
            Put<uint64_t>(&bytes, 0x2000 + 24, 0x10002100);
            Put<uint64_t>(&bytes, 0x2100, 0x10001100);
            Put<uint64_t>(&bytes, 0x2108, 0x10001200);
        }
        return bytes;
    }

    ObservationReader Reader(const std::vector<uint8_t>& bytes)
    {
        return [&bytes](uint64_t address, size_t size, std::vector<uint8_t>* out)
        {
            if (address < 0x10000000 || address - 0x10000000 >= bytes.size() ||
                size > bytes.size() - (address - 0x10000000) || size > 4096)
            {
                return false;
            }
            const auto start = static_cast<size_t>(address - 0x10000000);
            out->assign(bytes.begin() + start, bytes.begin() + start + size);
            return true;
        };
    }

    void CoreTests()
    {
        for (bool x86 : {false, true})
        {
            auto bytes = Image(x86);
            auto reader = Reader(bytes);
            auto table = execution_surface::Tls(0x10000000, 0x4000, reader);
            Check(table.Complete && table.Stable && table.Present && table.Entries.size() == 2 &&
                table.PointerSize == (x86 ? 4u : 8u) && table.Entries[1].Target == 0x10001200, "TLS architecture and VA interpretation");
            Check(std::wstring(execution_surface::CompareTls(table, table)) == L"match", "TLS stable baseline");
            Check(ObservationAnchorsMatch(table.Anchors, reader), "TLS PE/directory anchor validation");
            Put<uint32_t>(&bytes, 0x2100, 0);
            Check(!ObservationAnchorsMatch(table.Anchors, reader), "TLS earlier terminator invalidates later stable slots");
            Put<uint32_t>(&bytes, 0x2100, 0x10001100);
            Put<uint32_t>(&bytes, x86 ? 0x2108 : 0x2110, 0x10001300);
            Check(!ObservationAnchorsMatch(table.Anchors, reader), "TLS removed terminator invalidates captured extent");
            Put<uint32_t>(&bytes, x86 ? 0x2108 : 0x2110, 0);
            Put<uint32_t>(&bytes, x86 ? 0x2104 : 0x2108, 0x10001300);
            auto changed = execution_surface::Tls(0x10000000, 0x4000, reader);
            Check(std::wstring(execution_surface::CompareTls(table, changed)) == L"mismatch", "TLS callback target change");
            Put<uint64_t>(&bytes, 0x98 + (x86 ? 96 : 112) + 9 * 8, 0);
            auto removed = execution_surface::Tls(0x10000000, 0x4000, reader);
            Check(removed.Complete && removed.Stable && !removed.Present &&
                std::wstring(execution_surface::CompareTls(table, removed)) == L"mismatch", "TLS directory removal");
            Check(!ObservationAnchorsMatch(table.Anchors, reader), "TLS stale PE directory anchor rejected");
        }
        auto bytes = Image();
        auto reader = Reader(bytes);
        Put<uint64_t>(&bytes, 0x2018, 0);
        auto table = execution_surface::Tls(0x10000000, 0x4000, reader);
        Check(table.Complete && table.Entries.empty() && table.Status == L"empty", "TLS null callbacks");
        bytes = Image();
        Put<uint64_t>(&bytes, 0x2018, UINT64_MAX - 7);
        table = execution_surface::Tls(0x10000000, 0x4000, reader);
        Check(!table.Complete && table.Entries.empty(), "TLS invalid high callback array rejected");
        bytes = Image();
        for (size_t i = 0; i < 70; ++i)
        {
            Put<uint64_t>(&bytes, 0x2100 + i * 8, 0x10001100 + i);
        }
        table = execution_surface::Tls(0x10000000, 0x4000, reader);
        Check(!table.Complete && table.Entries.size() == 64, "TLS nonterminated table is partial");
        Put<uint64_t>(&bytes, 0x2100 + 64 * 8, 0);
        table = execution_surface::Tls(0x10000000, 0x4000, reader);
        Check(table.Complete && table.Entries.size() == 64, "TLS terminator at exact budget");
        Check(!execution_surface::Tls(0x10000000, 0x4000, reader, 0).Complete &&
            !execution_surface::Tls(0x10000000, 0x4000, reader, 257).Complete, "TLS invalid budgets");
        bytes = Image();
        size_t slotReads = 0;
        const ObservationReader race = [&](uint64_t address, size_t size, std::vector<uint8_t>* out)
        {
            const bool read = reader(address, size, out);
            if (read && address == 0x10002100 && ++slotReads > 1)
            {
                (*out)[0] ^= 1;
            }
            return read;
        };
        table = execution_surface::Tls(0x10000000, 0x4000, race);
        Check(!table.Stable && std::wstring(execution_surface::CompareTls(table, table)) == L"unverified", "TLS changing slot rejected");
        Put<uint64_t>(&bytes, 0x1000, 0x10002100);
        auto kct = execution_surface::KernelCallbacks(0x10001000, reader);
        Check(kct.Stable && !kct.Complete && kct.Entries.size() == 64 && kct.Entries[2].Target == 0,
            "KCT prefix is not null terminated or complete");
        Put<uint64_t>(&bytes, 0x1000, 0x10002200);
        Check(!ObservationAnchorsMatch(kct.Anchors, reader), "KCT replaced root invalidates old stable slots");
        Put<uint64_t>(&bytes, 0x1000, 0);
        kct = execution_surface::KernelCallbacks(0x10001000, reader);
        Check(kct.Stable && kct.Complete && !kct.Present, "KCT null root");
        Check(!execution_surface::KernelCallbacks(UINT64_MAX - 3, reader).Stable, "KCT overflow root");
        bytes = Image();
        Put<uint32_t>(&bytes, 0x98 + 108, UINT32_MAX);
        Check(!execution_surface::Tls(0x10000000, 0x4000, reader).Complete, "oversized directory count rejected");
        std::mt19937 random(0x20260920);
        for (size_t i = 0; i < 6000; ++i)
        {
            bytes = Image((i & 1) != 0);
            for (size_t j = 0; j < 4; ++j)
            {
                const size_t at = random() % bytes.size();
                bytes[at] = static_cast<uint8_t>(random());
            }
            const auto sample = execution_surface::Tls(0x10000000, 0x4000, reader);
            Check(sample.Entries.size() <= 64 && sample.Anchors.size() <= 5, "mutated PE remains bounded");
        }
    }

    KmonHuntReference Reference(uint32_t pid)
    {
        KmonHuntReference reference;
        reference.Context.Identity.BootId = L"boot-a";
        reference.Context.Identity.ProcessId = pid;
        reference.Context.Identity.CreateTime = pid == 0 ? 0 : 133000000000000001ull;
        reference.Context.Ownership = CodeOwnership::UnownedExecutable;
        reference.Context.Source = L"fixture";
        reference.Context.DependencyGroup = L"fixture";
        reference.Context.MonotonicMs = 100;
        reference.Context.MappingGeneration = 2;
        reference.Context.PfnKnown = true;
        reference.Context.Pfn = 9007199254740993ull;
        reference.Role = pid == 0 ? L"firmware_table_handler" : L"tls_callback";
        reference.Address = pid == 0 ? 0xFFFFF80112345000ull : 0x12345000ull;
        reference.Root = reference.Address;
        reference.Slot = pid == 0 ? 0xFFFFF80122345000ull : 0x22345000ull;
        reference.PageSha256 = std::wstring(64, L'a');
        reference.SlotStable = true;
        reference.PageComparable = true;
        return reference;
    }

    void SnapshotTests(const std::wstring& directory)
    {
        KmonHuntIndex crowded;
        for (uint32_t i = 0; i < 300; ++i)
        {
            crowded.Observe(Reference(1000 + i));
        }
        const auto target = crowded.Query(100, {true, 1000, L"tls_callback"});
        Check(target.Cases.size() == 1 && target.Matched == 1 && target.Complete() &&
            target.Cases[0].Primary.Context.Identity.ProcessId == 1000,
            "target beyond global cap remains queryable");
        const auto initialPage = crowded.Query(100);
        Check(initialPage.Matched == 300 && initialPage.Cases.size() == 256 && initialPage.Omitted() == 44 &&
            !initialPage.Complete() && !initialPage.NextCursor.empty(), "query reports retained matches beyond output budget");
        const auto last = crowded.Query(101, {}, {256, initialPage.NextCursor});
        Check(last.Status == L"ok" && last.AsOfMs == 100 && last.Offset == 256 && last.Matched == 300 &&
            last.Cases.size() == 44 && last.Omitted() == 0 && !last.Complete() && last.NextCursor.empty(),
            "continuation uses fixed observation time and reports prior pages");
        Check(crowded.Query(30101, {}, {256, initialPage.NextCursor}).Status == L"stale_cursor" &&
            crowded.Query(99, {}, {256, initialPage.NextCursor}).Status == L"stale_cursor",
            "expired and future query cursors are rejected");
        Check(crowded.Query(100, {true, 1000, L""}, {256, initialPage.NextCursor}).Status == L"invalid_cursor" &&
            crowded.Query(100, {}, {1, initialPage.NextCursor}).Status == L"invalid_cursor",
            "cursor is bound to exact endpoint filters and page size");
        for (const auto& cursor : {L"bad", L"q1:", L"q1:18446744073709551616:1:100:256:256:0:0:",
            L"q1:1:1:100:0:256:0:0:", L"q1:-1:1:100:1:256:0:0:"})
        {
            Check(crowded.Query(100, {}, {256, cursor}).Status == L"invalid_cursor", "malformed cursor rejected");
        }
        Check(crowded.Query(100, {}, {0, {}}).Status == L"invalid_query" &&
            crowded.Query(100, {}, {257, {}}).Status == L"invalid_query", "invalid query limits rejected");
        crowded.Observe(Reference(0));
        Check(crowded.Query(100, {}, {256, initialPage.NextCursor}).Status == L"stale_cursor",
            "index mutation invalidates cursor instead of silently skipping rows");
        const auto pair = crowded.Query(100, {true, 1000, L"tls_callback"}, {1, {}});
        Check(pair.Matched == 2 && pair.Cases.size() == 1 && pair.Cases[0].HasRelated &&
            pair.Cases[0].Primary.Context.Identity.ProcessId == 0 &&
            pair.Cases[0].Related.Context.Identity.ProcessId == 1000, "paired target preserves both endpoints");
        Check(crowded.Query(100, {true, 1000, L"firmware_table_handler"}).Matched == 0,
            "PID and role cannot match different endpoints");
        std::set<std::wstring> actualCases, expectedCases;
        for (uint64_t i = 1; i <= 300; ++i)
        {
            expectedCases.insert(L"301:" + std::to_wstring(i));
            expectedCases.insert(std::to_wstring(i) + L":0");
        }
        expectedCases.insert(L"301:0");
        std::wstring cursor;
        size_t returned = 0;
        for (size_t pageNumber = 0; pageNumber < 32; ++pageNumber)
        {
            const auto page = crowded.Query(100 + pageNumber, {}, {37, cursor});
            Check(page.Status == L"ok" && page.Matched == expectedCases.size(), "page exact count matches fixture oracle");
            for (const auto& row : page.Cases)
            {
                actualCases.insert(std::to_wstring(row.Primary.Id) + L":" +
                    std::to_wstring(row.HasRelated ? row.Related.Id : 0));
            }
            returned += page.Cases.size();
            cursor = page.NextCursor;
            if (cursor.empty()) { break; }
        }
        Check(cursor.empty() && returned == expectedCases.size() && actualCases == expectedCases,
            "pagination has no duplicate or missing pair and single-reference cases");
        const auto beforeReset = crowded.Query(100, {}, {1, {}});
        crowded = KmonHuntIndex{};
        Check(crowded.Query(100, {}, {1, beforeReset.NextCursor}).Status == L"stale_cursor",
            "index reset cannot revive an old cursor");
        KmonHuntCase item{L"cross_domain_content", ObservationRelation::Content, Reference(0), Reference(55), true};
        auto a = KmonHuntCasesJson({item}, 100, 0, 0);
        item.Primary.Id = 500;
        item.Primary.Context.ArrivalSequence = 17;
        item.Primary.Context.ArrivalMonotonicMs = 105;
        item.Primary.Context.MonotonicMs = 1000;
        item.Primary.Context.Timestamp = 133000000000000001ull;
        auto b = KmonHuntCasesJson({item}, 1000, 0, 0);
        AnalystSnapshotDiff result;
        std::wstring error;
        const auto queryJson = KmonHuntQueryJson(initialPage, {}, 0, 0);
        Check(CompareAnalystSnapshots(queryJson, queryJson, &result, &error) && result.Unchanged == 256,
            "paged query snapshot retains compatible hunt schema");
        auto orderingPressure = queryJson;
        const auto deferredAt = orderingPressure.find(L"\"deferred\":0");
        if (deferredAt != std::wstring::npos) { orderingPressure.replace(deferredAt, 12, L"\"deferred\":1"); }
        Check(deferredAt != std::wstring::npos && CompareAnalystSnapshots(queryJson, orderingPressure, &result, &error) &&
            result.CoverageChanged && result.Unchanged == 256, "ordering pressure remains coverage evidence in saved snapshots");
        const auto orderingAt = queryJson.rfind(L",\"ordering\":");
        const auto legacyQuery = queryJson.substr(0, orderingAt) + L"}";
        Check(orderingAt != std::wstring::npos && CompareAnalystSnapshots(legacyQuery, queryJson, &result, &error) &&
            result.CoverageChanged, "legacy query without ordering metadata remains readable with a distinct coverage scope");
        for (const auto& change : std::vector<std::pair<std::wstring, std::wstring>>{
            {L"\"state_capacity\":16384", L"\"state_capacity\":0"},
            {L"\"retained_states\":300", L"\"retained_states\":16385"},
            {L"\"cross_clock_conversion_established\":false", L"\"cross_clock_conversion_established\":true"},
            {L"\"same_tick_order_established\":false", L"\"same_tick_order_established\":true"},
            {L"\"source_loss_coverage_established\":false", L"\"source_loss_coverage_established\":true"},
            {L"\"deferred\":0", L"\"deferred\":18446744073709551616"},
            {L"\"untracked_transition_through_ms\":\"0\"", L"\"untracked_transition_through_ms\":\"101\""},
            {L"single_collector_monotonic_ms", L"unqualified_provider_ticks"}})
        {
            auto invalid = queryJson;
            const auto at = invalid.find(change.first);
            if (at != std::wstring::npos) { invalid.replace(at, change.first.size(), change.second); }
            Check(at != std::wstring::npos && !CompareAnalystSnapshots(invalid, queryJson, &result, &error),
                "ordering metadata cannot invent clock, loss, capacity or pressure claims");
        }
        Check(CompareAnalystSnapshots(queryJson, KmonHuntQueryJson(last, {}, 0, 0), &result, &error) &&
            result.CoverageChanged, "different query pages have different coverage");
        for (const auto& change : std::vector<std::pair<std::wstring, std::wstring>>{
            {L"\"matched_case_count\":300", L"\"matched_case_count\":0"},
            {L"\"returned_case_count\":256", L"\"returned_case_count\":255"},
            {L"\"omitted_by_budget\":44", L"\"omitted_by_budget\":43"},
            {L"\"complete_within_query_scope\":false", L"\"complete_within_query_scope\":true"},
            {L"\"query_status\":\"ok\"", L"\"query_status\":\"stale_cursor\""}})
        {
            auto invalid = queryJson;
            invalid.replace(invalid.find(change.first), change.first.size(), change.second);
            Check(!CompareAnalystSnapshots(invalid, queryJson, &result, &error),
                "query snapshot rejects inconsistent or failed continuation claims");
        }
        const auto scopedQuery = KmonHuntQueryJson(target, {true, 1000, L"tls_callback"}, 0, 0);
        for (const auto& change : std::vector<std::pair<std::wstring, std::wstring>>{
            {L"\"filter_pid\":1000", L"\"filter_pid\":9999"},
            {L"\"retained_references\":300", L"\"retained_references\":0"}})
        {
            auto invalid = scopedQuery;
            invalid.replace(invalid.find(change.first), change.first.size(), change.second);
            Check(!CompareAnalystSnapshots(invalid, scopedQuery, &result, &error),
                "query metadata must agree with actual endpoints and retained capacity");
        }
        Check(CompareAnalystSnapshots(a, b, &result, &error) && result.Unchanged == 1 && result.Changed == 0,
            "refresh times and IDs do not change a lead");
        auto mappedCase = item;
        auto& mapped = mappedCase.Primary;
        mapped.Context.MappingGeneration = 1;
        mapped.Context.Mapping = {std::wstring(32, L'a'), {mapped.Address & ~4095ull, 4096}};
        const auto assigned = KmonHuntCasesJson({mappedCase}, 1000, 0, 0);
        mapped.Context.Mapping.Catalog = std::wstring(32, L'b');
        Check(CompareAnalystSnapshots(assigned, KmonHuntCasesJson({mappedCase}, 1000, 0, 0), &result, &error) &&
            result.Changed == 1, "catalog reset changes a lead even when its generation number repeats");
        for (const auto& change : std::vector<std::pair<std::wstring, std::wstring>>{
            {L"\"mapping_range_size\":\"4096\"", L"\"mapping_range_size\":\"1\""},
            {L"\"mapping_catalog_scope\":", L"\"other\":"}, {L"\"mapping_generation\":1", L"\"mapping_generation\":0"}})
        {
            auto invalid = assigned;
            const auto where = invalid.find(change.first);
            if (where != std::wstring::npos) { invalid.replace(where, change.first.size(), change.second); }
            Check(where != std::wstring::npos && !CompareAnalystSnapshots(invalid, assigned, &result, &error),
                "snapshot rejects incomplete catalog assignment");
        }
        auto equivalent = a;
        const auto pfnAt = equivalent.find(L"9007199254740993");
        equivalent.replace(pfnAt, 16, L"09007199254740993");
        Check(CompareAnalystSnapshots(a, equivalent, &result, &error) && result.Unchanged == 1,
            "numeric string spelling is normalized");
        item.Related.Context.Pfn += 1;
        b = KmonHuntCasesJson({item}, 1000, 0, 0);
        Check(CompareAnalystSnapshots(a, b, &result, &error) && result.Changed == 1, "64-bit PFN differences preserved");
        item.Related.Context.Identity.CreateTime += 1;
        b = KmonHuntCasesJson({item}, 1000, 0, 0);
        Check(CompareAnalystSnapshots(a, b, &result, &error) && result.Changed == 0 &&
            result.Added == 1 && result.NoLongerObserved == 1, "PID reuse does not join identities");
        b = KmonHuntCasesJson({}, 1000, 0, 0);
        Check(CompareAnalystSnapshots(a, b, &result, &error) && result.NoLongerObserved == 1 &&
            AnalystSnapshotDiffJson(result).find(L"\"absence_is_resolution\":false") != std::wstring::npos,
            "missing evidence is not remediation");
        Check(FilterAnalystCases({item}, {true, 55, L"tls_callback"}).size() == 1 &&
            FilterAnalystCases({item}, {true, 55, L"firmware_table_handler"}).empty(), "combined filters match one endpoint");
        auto duplicate = KmonHuntCasesJson({item, item}, 1000, 0, 0);
        Check(!CompareAnalystSnapshots(duplicate, a, &result, &error), "duplicate identities rejected");
        for (const auto& bad : {L"{}", L"{\"schema\":1,\"schema\":2}", L"[]", L"null"})
        {
            Check(!CompareAnalystSnapshots(bad, a, &result, &error), "invalid schema rejected");
        }
        auto malformed = a;
        const auto offset = malformed.find(L"133000000000000001");
        malformed.replace(offset, 18, L"18446744073709551616");
        Check(!CompareAnalystSnapshots(malformed, a, &result, &error), "uint64 overflow rejected");
        malformed = a;
        const auto flag = malformed.find(L"\"communication_proven\":false");
        malformed.replace(flag, std::wstring(L"\"communication_proven\":false").size(), L"\"communication_proven\":true");
        Check(!CompareAnalystSnapshots(malformed, a, &result, &error), "inflated input claim rejected");
        const auto withFields = [&](const std::wstring& fields)
        {
            return a.substr(0, a.size() - 1) + L"," + fields + L"}";
        };
        Check(CompareAnalystSnapshots(withFields(L"\"filter_pid\":55"), withFields(L"\"candidate_limit\":55"),
            &result, &error) && result.CoverageChanged, "coverage keys distinguish PID filter from candidate cap");
        Check(CompareAnalystSnapshots(withFields(L"\"filter_pid\":55,\"filter_role\":\"tls_callback\",\"candidate_limit\":256"),
            withFields(L"\"filter_pid\":\"055\",\"filter_role\":\"tls_\\u0063allback\",\"candidate_limit\":\"0256\""),
            &result, &error) && !result.CoverageChanged, "coverage scalar encodings normalize by field");
        for (const auto& fields : {L"\"filter_pid\":4294967296", L"\"filter_pid\":-1", L"\"filter_pid\":true",
            L"\"filter_role\":false", L"\"filter_role\":\"tls\\u0000_callback\"", L"\"candidate_limit\":0",
            L"\"candidate_limit\":257", L"\"candidate_limit\":[]"})
        {
            Check(!CompareAnalystSnapshots(withFields(fields), a, &result, &error), "invalid coverage options rejected");
        }
        for (const auto& escaped : {L"\\ud800", L"\\udfff", L"\\ud800x", L"\\ud800\\ud800\\udc00"})
        {
            auto invalidIdentity = a;
            invalidIdentity.replace(invalidIdentity.find(L"boot-a"), 6, escaped);
            Check(!CompareAnalystSnapshots(invalidIdentity, a, &result, &error), "lossy UTF-16 identity is rejected");
        }
        std::wstring unicodeRole;
        unicodeRole.push_back(static_cast<wchar_t>(0xd83d));
        unicodeRole.push_back(static_cast<wchar_t>(0xde80));
        Check(CompareAnalystSnapshots(withFields(L"\"filter_role\":\"\\ud83d\\ude80\""),
            withFields(L"\"filter_role\":\"" + unicodeRole + L"\""), &result, &error) && !result.CoverageChanged,
            "valid supplementary Unicode escapes preserve identity");
        Check(!CompareAnalystSnapshots(withFields(L"\"bad\\u0000key\":\"x\""), a, &result, &error),
            "embedded NUL in member names is rejected");
        Check(!CompareAnalystSnapshots(withFields(L"\"unknown\":\"\\ud800\""), a, &result, &error),
            "unknown fields cannot hide malformed Unicode");
        const wchar_t unicodeEdges[] = {0x20, 0x22, 0x5c, 0x7f, 0x7ff, 0x800, 0xd7ff,
            0xd800, 0xdbff, 0xdc00, 0xdfff, 0xe000, 0xfffd};
        for (const wchar_t first : unicodeEdges)
        {
            for (const wchar_t second : unicodeEdges)
            {
                const wchar_t units[] = {first, second};
                const bool valid = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, units, 2,
                    nullptr, 0, nullptr, nullptr) > 0;
                wchar_t escaped[13] = {};
                swprintf_s(escaped, L"\\u%04x\\u%04x", static_cast<unsigned>(first), static_cast<unsigned>(second));
                const auto input = withFields(L"\"filter_role\":\"" + std::wstring(escaped) + L"\"");
                Check(CompareAnalystSnapshots(input, input, &result, &error) == valid,
                    "Unicode boundary pairs agree with strict Windows UTF-8 conversion");
            }
        }
        std::mt19937 random(123);
        for (size_t i = 0; i < 300; ++i)
        {
            malformed = a.substr(0, random() % a.size());
            Check(!CompareAnalystSnapshots(malformed, a, &result, &error), "truncated JSON rejected");
        }
        const auto path = directory + L"\\case-" + std::to_wstring(GetCurrentProcessId()) + L".json";
        Check(!SaveAnalystSnapshot(L"NUL.json", a, &error) && !SaveAnalystSnapshot(L"COM1.json", a, &error),
            "snapshot output rejects DOS device names");
        Check(SaveAnalystSnapshot(path, a, &error), "atomic snapshot save");
        Check(!SaveAnalystSnapshot(path, b, &error), "existing snapshot is not overwritten");
        std::wstring read;
        Check(ReadAnalystSnapshot(path, &read, &error) && read == a, "snapshot round trip");
        Check(!ReadAnalystSnapshot(L"CON", &read, &error) &&
            !ReadAnalystSnapshot(path + std::wstring(1, L'\0') + L"ignored", &read, &error), "snapshot input rejects devices and embedded NUL");
        Check(SaveAnalystSnapshot(directory + L"\\case-next-" + std::to_wstring(GetCurrentProcessId()) + L".json", b, &error), "empty snapshot save");
    }

    void CALLBACK BenignWork(PTP_CALLBACK_INSTANCE, PVOID context, PTP_WORK)
    {
        SetEvent(static_cast<HANDLE>(context));
    }

    void RegionBoundaryFixture()
    {
        void* candidate = VirtualAlloc(nullptr, 0x4000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        Check(candidate != nullptr, "boundary fixture allocated");
        if (candidate == nullptr)
        {
            return;
        }
        const auto base = reinterpret_cast<uintptr_t>(candidate);
        ExecutionSurfaceOptions options;
        options.TimeBudgetMs = 10000;
        options.HandleBudget = 1;
        options.ImageCandidates.push_back({base, 0x4000});
        const auto found = [&](const ExecutionSurfaceResult& result)
        {
            return std::any_of(result.Rows.begin(), result.Rows.end(), [&](const auto& row)
            {
                return row.Kind == L"tls_callback" && row.ModuleBase == base && row.Stable &&
                    row.Target == reinterpret_cast<uintptr_t>(&BenignTls);
            });
        };
        auto data = Image();
        Put<uint32_t>(&data, 0x98 + 112 + 9 * 8, 0xff0);
        Put<uint64_t>(&data, 0xff0 + 24, base + 0x2100);
        Put<uint64_t>(&data, 0x2100, reinterpret_cast<uintptr_t>(&BenignTls));
        Put<uint64_t>(&data, 0x2108, 0);
        std::memcpy(candidate, data.data(), data.size());
        DWORD previous = 0;
        const bool protectedHeader = VirtualProtect(candidate, 4096, PAGE_READONLY, &previous) != FALSE;
        Check(protectedHeader, "boundary fixture header protection");
        Check(found(ScanExecutionSurfaces(GetCurrentProcessId(), options)), "TLS directory spans readable protection regions");
        const bool restored = VirtualProtect(candidate, 4096, PAGE_READWRITE, &previous) != FALSE;
        Check(restored, "boundary fixture header restored");
        if (restored)
        {
            data = Image();
            Put<uint64_t>(&data, 0x2018, base + 0xffc);
            Put<uint64_t>(&data, 0xffc, reinterpret_cast<uintptr_t>(&BenignTls));
            Put<uint64_t>(&data, 0x1004, 0);
            std::memcpy(candidate, data.data(), data.size());
            Check(VirtualProtect(candidate, 4096, PAGE_READONLY, &previous) != FALSE, "boundary fixture split callback protection");
            Check(found(ScanExecutionSurfaces(GetCurrentProcessId(), options)), "TLS callback pointer spans readable regions");
            auto second = reinterpret_cast<void*>(base + 4096);
            Check(VirtualProtect(second, 4096, PAGE_READWRITE | PAGE_GUARD, &previous) != FALSE, "boundary fixture guard protection");
            const auto guarded = ScanExecutionSurfaces(GetCurrentProcessId(), options);
            MEMORY_BASIC_INFORMATION mbi = {};
            Check(!found(guarded) && VirtualQuery(second, &mbi, sizeof(mbi)) == sizeof(mbi) && (mbi.Protect & PAGE_GUARD) != 0,
                "cross-region guard is preserved and no callback is accepted");
            Check(VirtualProtect(second, 4096, PAGE_NOACCESS, &previous) != FALSE, "boundary fixture no-access protection");
            Check(!found(ScanExecutionSurfaces(GetCurrentProcessId(), options)), "cross-region no-access callback is rejected");
        }
        VirtualFree(candidate, 0, MEM_RELEASE);
    }

    void LiveFixture(const std::wstring& directory)
    {
        uint64_t peb = 0;
        Check(QueryExecutionSurfacePeb(GetCurrentProcess(), GetCurrentProcessId(), &peb) && peb != 0,
            "retained process PEB identity query");
        Check(!QueryExecutionSurfacePeb(GetCurrentProcess(), GetCurrentProcessId() ^ 4, &peb) && peb == 0,
            "PEB query rejects mismatched process ID");
        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        PTP_WORK work = CreateThreadpoolWork(BenignWork, event, nullptr);
        Check(event != nullptr && work != nullptr, "owned thread pool fixture created");
        if (event == nullptr || work == nullptr)
        {
            if (work != nullptr)
            {
                CloseThreadpoolWork(work);
            }
            if (event != nullptr)
            {
                CloseHandle(event);
            }
            return;
        }
        SubmitThreadpoolWork(work);
        Check(WaitForSingleObject(event, 5000) == WAIT_OBJECT_0, "owned thread pool callback completed");
        WaitForThreadpoolWorkCallbacks(work, FALSE);
        ExecutionSurfaceOptions options;
        options.TimeBudgetMs = 10000;
        void* candidate = VirtualAlloc(nullptr, 0x4000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        Check(candidate != nullptr, "owned read-only inspection candidate allocated");
        if (candidate != nullptr)
        {
            auto data = Image();
            const auto base = reinterpret_cast<uintptr_t>(candidate);
            Put<uint64_t>(&data, 0x2018, base + 0x2100);
            Put<uint64_t>(&data, 0x2100, reinterpret_cast<uintptr_t>(&BenignTls));
            Put<uint64_t>(&data, 0x2108, 0);
            std::memcpy(candidate, data.data(), data.size());
            options.ImageCandidates.push_back({base, 0x4000});
        }
        LARGE_INTEGER start{}, finish{}, frequency{};
        const bool clockAvailable = QueryPerformanceFrequency(&frequency) && QueryPerformanceCounter(&start);
        auto result = ScanExecutionSurfaces(GetCurrentProcessId(), options);
        Check(clockAvailable && QueryPerformanceCounter(&finish) &&
            result.ObservedAt == result.StartClock.FileTime && result.ObservedMs == result.StartClock.TickMs &&
            result.StartClock.Frequency == static_cast<uint64_t>(frequency.QuadPart) &&
            static_cast<uint64_t>(start.QuadPart) <= result.StartClock.Begin && result.StartClock.Begin <= result.StartClock.End &&
            result.StartClock.End <= static_cast<uint64_t>(finish.QuadPart), "scan start reads within independent QPC samples");
        size_t workers = 0;
        size_t tls = 0;
        size_t mismatches = 0;
        bool ownBaseline = false;
        bool candidateObserved = false;
        const auto imageBase = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
        for (const auto& row : result.Rows)
        {
            workers += row.Kind == L"worker_factory_start" && row.Stable && row.Executable && !row.Owner.empty();
            tls += row.Kind == L"tls_callback" && row.Stable;
            mismatches += row.Baseline == L"mismatch";
            ownBaseline = ownBaseline || (row.Kind == L"tls_callback_table" && row.ModuleBase == imageBase && row.Baseline == L"match");
            candidateObserved = candidateObserved || (row.Kind == L"tls_callback" && row.ModuleBase == reinterpret_cast<uintptr_t>(candidate) &&
                row.Target == reinterpret_cast<uintptr_t>(&BenignTls) && row.Stable && row.Baseline == L"unverified");
        }
        Check(result.IdentityStable && result.ModuleInventoryComplete, "owned process identity and inventory");
        Check(workers != 0, "owned WorkerFactory start routine observed");
        Check(tls != 0 && ownBaseline, "owned TLS callbacks and relocated disk baseline");
        Check(candidateObserved, "image candidate outside loader list contributes TLS references");
        Check(mismatches == 0, "clean owned fixture has no TLS baseline mismatches");
        std::wstring error;
        const auto json = ExecutionSurfacesJson(result);
        const auto path = directory + L"\\surface-" + std::to_wstring(GetCurrentProcessId()) + L".json";
        Check(SaveAnalystSnapshot(path, json, &error), "surface snapshot persistence");
        AnalystSnapshotDiff diff;
        Check(CompareAnalystSnapshots(json, json, &diff, &error) && diff.Unchanged == result.Rows.size(), "surface self comparison");
        auto resumed = result;
        resumed.NextModule += 1;
        Check(CompareAnalystSnapshots(json, ExecutionSurfacesJson(resumed), &diff, &error) && diff.CoverageChanged &&
            diff.Unchanged == result.Rows.size(), "module resume boundary changes coverage");
        resumed = result;
        resumed.NextHandle += 4;
        Check(CompareAnalystSnapshots(json, ExecutionSurfacesJson(resumed), &diff, &error) && diff.CoverageChanged &&
            diff.Unchanged == result.Rows.size(), "handle resume boundary changes coverage");
        if (!result.Rows.empty())
        {
            result.Rows[0].Target ^= 0x1000;
            Check(CompareAnalystSnapshots(json, ExecutionSurfacesJson(result), &diff, &error) && diff.Changed == 1,
                "surface target change retains slot identity");
            result.Identity.CreateTime += 1;
            Check(CompareAnalystSnapshots(json, ExecutionSurfacesJson(result), &diff, &error) && diff.Changed == 0 &&
                diff.Added == result.Rows.size(), "surface process reuse is separate identity");
            result.Identity.BootId = L"other-boot";
            Check(CompareAnalystSnapshots(json, ExecutionSurfacesJson(result), &diff, &error) && diff.BootRelation == L"different" &&
                diff.Changed == 0, "surface reboot does not join addresses");
        }
        const auto unavailable = ExecutionSurfacesJson(ScanExecutionSurfaces(4));
        Check(CompareAnalystSnapshots(unavailable, unavailable, &diff, &error) && diff.Unchanged == 0,
            "unavailable empty snapshots retain unknown coverage");
        std::wcout << L"[analyst.fixture] workers=" << workers << L" tls=" << tls << L" mismatches=" << mismatches
            << L" own_baseline=" << ownBaseline << L" rows=" << result.Rows.size() << L"\n";
        for (const auto& coverage : result.Coverage)
        {
            std::wcout << L"[analyst.coverage] " << coverage.first << L"=" << coverage.second << L"\n";
        }
        CloseThreadpoolWork(work);
        CloseHandle(event);
        if (candidate != nullptr)
        {
            VirtualFree(candidate, 0, MEM_RELEASE);
        }
    }
}

int wmain(int argc, wchar_t** argv)
{
    if (argc != 2)
    {
        return 2;
    }
    const std::wstring directory = argv[1];
    CoreTests();
    SnapshotTests(directory);
    RegionBoundaryFixture();
    LiveFixture(directory);
    std::cout << "[analyst.selftest] passed=" << Passed << " failed=" << Failed << "\n";
    return Failed == 0 ? 0 : 1;
}
