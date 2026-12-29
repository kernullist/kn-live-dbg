#include "../user/CrashDumpDiagnosis.h"
#include "../user/DumpObservationSource.h"
#include "../user/ObservationSourceJson.h"
#include "../user/DumpReadObservationJson.h"
#include "../user/MemoryDumper.h"
#include <mindumpdef.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <thread>

namespace
{
    unsigned Passed = 0, Failed = 0;
    void Check(bool ok, const char* name)
    {
        if (ok)
        {
            ++Passed;
        }
        else
        {
            ++Failed;
            std::cerr << "[dump.source] FAIL " << name << "\n";
        }
    }

    struct Fixture
    {
        DUMP_HEADER64 Header{};
        std::vector<uint8_t> Bytes = std::vector<uint8_t>(0x2000 + 6 * 4096, 0);
        uint64_t Virtual = 0;
        uint64_t Physical = 0;
        size_t NextPte = 0;

        Fixture(uint32_t levels, uint32_t leaf, uint64_t address = 0)
        {
            Virtual = address != 0 ? address : levels == 5 ? 0x0010000000100000ull : 0x100000;
            const uint64_t base = leaf == 3 ? 0x40000000 : leaf == 2 ? 0x200000 : 0x9000;
            const uint64_t mapping = 1ull << (12 + (leaf - 1) * 9);
            Physical = base + (Virtual & (mapping - 1));
            Header.Signature = DUMP_SIGNATURE64;
            Header.ValidDump = DUMP_VALID_DUMP64;
            Header.MachineImageType = IMAGE_FILE_MACHINE_AMD64;
            Header.DumpType = DUMP_TYPE_FULL;
            Header.DirectoryTableBase = 0x1000;
            Header.KdSecondaryVersion = 2;
            const uint64_t cr4 = (1ull << 5) | (levels == 5 ? 1ull << 12 : 0);
            std::memcpy(Header.ContextRecord + 0x4d0 + 0x10, &Header.DirectoryTableBase, 8);
            std::memcpy(Header.ContextRecord + 0x4d0 + 0x18, &cr4, 8);
            Header.PhysicalMemoryBlock.NumberOfRuns = 2;
            Header.PhysicalMemoryBlock.NumberOfPages = 6;
            Header.PhysicalMemoryBlock.Run[0].BasePage = 1;
            Header.PhysicalMemoryBlock.Run[0].PageCount = 5;
            Header.PhysicalMemoryBlock.Run[1].BasePage = Physical / 4096;
            Header.PhysicalMemoryBlock.Run[1].PageCount = 1;
            uint64_t table = 0x1000;
            for (uint32_t level = levels; level >= leaf; --level)
            {
                const uint64_t index = (Virtual >> (12 + (level - 1) * 9)) & 511;
                const uint64_t entry = level == leaf ? (base | 3 | (leaf == 1 ? 0 : 0x80)) : (table + 4096) | 3;
                const auto position = static_cast<size_t>(0x2000 + table - 0x1000 + index * 8);
                std::memcpy(Bytes.data() + position, &entry, 8);
                if (level == leaf && leaf == 1)
                {
                    NextPte = position + 8;
                    const uint64_t next = (base + 4096) | 3;
                    std::memcpy(Bytes.data() + NextPte, &next, 8);
                }
                table += 4096;
            }
            std::fill(Bytes.end() - 4096, Bytes.end(), uint8_t{0x42});
        }

        bool Save(const std::filesystem::path& path)
        {
            std::memcpy(Bytes.data(), &Header, sizeof(Header));
            std::ofstream file(path, std::ios::binary | std::ios::trunc);
            file.write(reinterpret_cast<const char*>(Bytes.data()), static_cast<std::streamsize>(Bytes.size()));
            file.close();
            return !file.fail();
        }
    };

    void CheckSession(const std::filesystem::path& path, const Fixture& fixture, uint32_t levels, uint32_t leaf)
    {
        const uint32_t entries = 2 * (levels - leaf + 1);
        const uint32_t calls = entries + 1;
        ObservationOperationBudget budget;
        budget.MaximumBytes = 3 * (8 * entries + 8);
        DumpReadSession session(OpenDumpObservationSource(path.wstring(), nullptr), budget);
        ObservationReadRequest request{session.Capabilities().SourceId, fixture.Virtual, 8, 8};
        auto stale = request;
        stale.SourceId += L"_changed";
        std::atomic<bool> cancelled{true};
        request.Cancellation = &cancelled;
        const auto rejected = session.Read(request);
        Check(rejected.Result.State == ObservationReadState::Cancelled && !rejected.Request.Cancellation &&
            session.Read(stale).Result.State == ObservationReadState::IdentityChanged &&
            session.Snapshot().TotalAttempts == 0, "virtual admission failures spend no physical calls");
        cancelled = false;
        const auto first = session.Read(request);
        Check(first.Result.State == ObservationReadState::Complete && !first.Request.Cancellation &&
            first.PayloadReceipts.size() == 1 && first.PayloadReceipts[0] == calls &&
            first.FileChecks.size() == calls && first.FileChecks.back().FileOffset == 0x7000,
            "first range links the payload to the mapped run");
        request.Address += 0xff8;
        request.Length = 16;
        request.ByteBudget = 16;
        const auto second = session.Read(request);
        Check(second.Result.State == ObservationReadState::Partial && second.PayloadReceipts.size() == 2 &&
            second.PayloadReceipts[0] == 2 * calls && second.PayloadReceipts[1] == 3 * calls &&
            second.FileChecks.size() == 2 * calls && second.FileChecks.front().PhysicalReceipt == calls + 1 &&
            second.FileChecks.back().PhysicalReceipt == 3 * calls && !second.FileChecks.back().FileOffset &&
            !second.FileChecks.back().SeekStatus && !second.FileChecks.back().ReadStatus &&
            second.FileChecks.back().BeforeMatched && second.FileChecks.back().AfterMatched == true,
            "cross-page hole has identity checks and no file transfer");
        request.Address = fixture.Virtual;
        request.Length = 8;
        const auto denied = session.Read(request);
        const auto set = session.Snapshot();
        Check(denied.Result.State == ObservationReadState::BudgetDeferred && denied.FileChecks.empty() &&
            denied.PayloadReceipts.size() == 1 && !denied.PayloadReceipts[0] &&
            set.TotalAttempts == 3 * calls + 1 && set.ChargedSourceCalls == 3 * calls &&
            set.ChargedBytes == budget.MaximumBytes && set.Reads.back().AdmissionReason == L"operation_read_budget" &&
            first.Result.OperationId == set.OperationId && second.Result.OperationId == set.OperationId &&
            denied.Result.OperationId == set.OperationId && first.Result.Spans.front().Bytes.size() == 8,
            "next range cannot reset the byte budget or replace earlier evidence");
        for (unsigned mode = 0; mode < 4; ++mode)
        {
            ObservationOperationBudget limit;
            if (mode == 0)
            {
                limit.MaximumSourceCalls = entries;
            }
            else if (mode == 1)
            {
                limit.MaximumReceipts = entries;
            }
            else if (mode == 2)
            {
                limit.MaximumStoredSpans = entries + 7;
            }
            else
            {
                limit.MaximumElapsedMs = 0;
            }
            DumpReadSession limited(OpenDumpObservationSource(path.wstring(), nullptr), limit);
            request.SourceId = limited.Capabilities().SourceId;
            const auto range = limited.Read(request);
            const auto snapshot = limited.Snapshot();
            const std::optional<uint64_t> link = mode == 3 ? std::nullopt :
                std::optional<uint64_t>(mode == 1 ? 0 : calls);
            Check(range.Result.State == ObservationReadState::BudgetDeferred && range.Result.Spans.size() == 1 &&
                range.Result.Spans.front().Bytes.empty() && range.PayloadReceipts.size() == 1 &&
                range.PayloadReceipts.front() == link && range.FileChecks.size() == (mode == 3 ? 0 : entries) &&
                snapshot.TotalAttempts == (mode == 3 ? 1 : calls) && snapshot.UnrecordedAttempts == (mode == 1 ? 1u : 0u) &&
                snapshot.ChargedSourceCalls == range.FileChecks.size() &&
                range.Result.OperationDeadlineExceeded == (mode == 3) && snapshot.ReservedSpanSlots == 0 &&
                snapshot.OperationId != set.OperationId, "call, receipt, span and deadline stops retain separate payload links");
        }
    }
}

int wmain(int argc, wchar_t** argv)
{
    if (argc != 2)
    {
        return 2;
    }
    Check(CompareSavedCrashContext(10, 20, 10, 20) == true, "both saved register coordinates agree");
    Check(!CompareSavedCrashContext(10, 20, 10, std::nullopt).has_value() &&
        !CompareSavedCrashContext(10, 20, std::nullopt, 20).has_value() &&
        !CompareSavedCrashContext(10, 20, std::nullopt, std::nullopt).has_value(),
        "a partial agreement cannot establish a context match");
    Check(CompareSavedCrashContext(10, 20, 11, std::nullopt) == false &&
        CompareSavedCrashContext(10, 20, std::nullopt, 21) == false,
        "one contradictory register survives a missing peer");
    Check(CompareSavedCrashContext(10, 20, 0, 20) == false &&
        CompareSavedCrashContext(10, 20, 10, 0) == false,
        "a successful zero return disagrees with a nonzero saved coordinate");
    DumpInitializationObservation initDigest;
    Check(!initDigest.CompleteHeaderSha256(), "an unattempted header has no digest");
    auto& headerRead = initDigest.Reads.emplace_back();
    headerRead.RequestedBytes = initDigest.HeaderBytes;
    headerRead.Sha256.assign(64, L'a');
    headerRead.DigestBytes = 7;
    Check(!initDigest.CompleteHeaderSha256(), "a failed short transfer keeps its prefix digest in the original receipt only");
    headerRead.State = ObservationReadState::Complete;
    Check(!initDigest.CompleteHeaderSha256(), "a short hash input cannot pin a complete header");
    headerRead.DigestBytes = initDigest.HeaderBytes;
    Check(initDigest.CompleteHeaderSha256() && *initDigest.CompleteHeaderSha256() == headerRead.Sha256,
        "the complete header receipt supplies the pin");
    const std::filesystem::path root(argv[1]);
    std::wstring error;
    unsigned callbackCalls = 0;
    const DumpPhysicalReader emptyPage = [&](uint64_t, uint32_t length, std::vector<uint8_t>* bytes)
    {
        ++callbackCalls;
        bytes->assign(length, 0);
        return ObservationReadState::Complete;
    };
    DumpObservationSource declared(L"synthetic:declared", 0x1000, 4, emptyPage);
    ObservationReadRequest declaredRequest{declared.Capabilities().SourceId, 0x100000, 8, 8};
    const auto declaredRead = declared.ReadWithReceipts(declaredRequest);
    Check(declaredRead.Translations[0].Root.Binding == L"caller_declared_dump_root",
        "callback-only source does not claim an owned dump file handle");
    std::optional<ObservationReadResult> original;
    std::vector<uint8_t> parserBytes{0xff};
    Check(!ReadObservationExactWithReceipt(declared, declaredRequest.Address, declaredRequest.Length, &parserBytes, &original) &&
        original && original->State == ObservationReadState::NotPresent && parserBytes.empty(),
        "exact parser rejection retains the observed missing mapping");
    const auto callsBeforeRejection = callbackCalls;
    Check(!ReadObservationExactWithReceipt(declared, declaredRequest.Address, 0, &parserBytes, &original) &&
        !original && parserBytes.empty() && callbackCalls == callsBeforeRejection,
        "invalid exact request clears stale evidence before any source call");
    DumpObservationSource invalid(L"synthetic:invalid", 0x1000, 0, emptyPage);
    uint32_t identityStatus = 0;
    Check(!invalid.RevalidateFileIdentity(identityStatus).has_value(), "a callback source has no file identity check");
    Check(!OpenDumpObservationSource((root / L"absent.dmp").wstring(), &error, nullptr, headerRead.Sha256) &&
        error == L"a pinned header requires an initialization receipt", "a pin cannot bypass its recorder");
    callbackCalls = 0;
    Check(invalid.ReadWithReceipts(declaredRequest).Result.State == ObservationReadState::IdentityChanged && callbackCalls == 0,
        "unqualified recorded source fails before allocating an operation or reading");
    for (const bool absentSource : {true, false})
    {
        bool rejected = false;
        try
        {
            DumpReadSession session(absentSource ? nullptr : std::make_unique<DumpObservationSource>(invalid));
            static_cast<void>(session.Snapshot());
        }
        catch (const std::invalid_argument&)
        {
            rejected = true;
        }
        Check(rejected && !callbackCalls, "session requires an initialized source before physical admission");
    }
    for (uint32_t levels : {4u, 5u})
    {
        for (uint32_t leaf : {1u, 2u, 3u})
        {
            Fixture fixture(levels, leaf);
            const auto path = root / (L"la" + std::to_wstring(levels == 5 ? 57 : 48) + L"-leaf" + std::to_wstring(leaf) + L".dmp");
            Check(fixture.Save(path), "owned full-dump fixture saved");
            auto source = OpenDumpObservationSource(path.wstring(), &error);
            Check(source != nullptr, "qualified LA48/LA57 and 4K/2M/1G source opened");
            if (!source)
            {
                continue;
            }
            Check(source->Capabilities().AddressSpace.VirtualAddressBits == (levels == 5 ? 57 : 48) &&
                !source->Capabilities().MayChangeResidency, "source preserves paging width without residency effects");
            std::vector<uint8_t> bytes;
            Check(ReadObservationExact(*source, fixture.Virtual + 0x234, 8, &bytes) &&
                bytes == std::vector<uint8_t>(8, 0x42), "independent fixture marker survives each page-table shape");
            ObservationReadRequest request;
            request.SourceId = source->Capabilities().SourceId;
            request.Address = fixture.Virtual + 0xff8;
            request.Length = 16;
            request.ByteBudget = 16;
            const auto partial = source->Read(request);
            Check(partial.State == ObservationReadState::Partial && partial.Spans.size() == 2 &&
                partial.Spans[0].Bytes == std::vector<uint8_t>(8, 0x42) &&
                partial.Spans[1].State == ObservationReadState::NotCaptured && partial.Spans[1].Bytes.empty(),
                "cross-page holes retain valid bytes without synthesizing a missing page");
            Check(!ReadObservationExact(*source, request.Address, request.Length, &bytes) && bytes.empty(),
                "all-or-nothing parsers discard incomplete input");
            Check(mcpjson::ValidateDocument(ObservationReadJson(source->Capabilities(), request, partial)),
                "common read schema is valid JSON");
            request.ByteBudget = 15;
            Check(source->Read(request).State == ObservationReadState::BudgetDeferred, "data byte budget enforced");
            request.ByteBudget = 16;
            auto captured = source->ReadWithReceipts(request);
            const auto entries = levels - leaf + 1;
            Check(captured.Result.State == ObservationReadState::Partial && captured.Translations.size() == 2 &&
                captured.PhysicalReads.ChargedBytes == 32 * entries + 16 &&
                captured.PhysicalReads.ChargedSourceCalls == 4 * entries + 2,
                "recorded dump counts both walks, both rechecks and both payload attempts");
            Check(!captured.Translations[0].PagingPermissionsKnown && captured.Translations[0].HasMapping &&
                captured.Translations[0].Root.Binding == L"dump_header_and_open_handle" &&
                captured.PhysicalReads.Reads[0].Result.NativeStatusDomain == L"win32" &&
                captured.PhysicalReads.Reads[0].Result.TransferredBytes == 8,
                "dump keeps original file read status and leaves unknown architecture unqualified");
            ObservationOperationBudget physicalBudget;
            physicalBudget.MaximumBytes = 8;
            const auto deferred = source->ReadWithReceipts(request, physicalBudget);
            Check(deferred.Result.State == ObservationReadState::BudgetDeferred && deferred.PhysicalReads.ChargedBytes == 8 &&
                !deferred.PhysicalReads.Reads.back().SourceInvoked,
                "virtual request cannot bypass the shared physical walk budget");
            Check(mcpjson::ValidateDocument(DumpReadObservationJson(captured)), "dump read receipt envelope parses");
            request.SourceId += L":stale";
            Check(source->Read(request).State == ObservationReadState::IdentityChanged, "source-token substitution denied");
            request.SourceId = source->Capabilities().SourceId;
            std::atomic<bool> cancel{true};
            request.Cancellation = &cancel;
            Check(source->Read(request).State == ObservationReadState::Cancelled, "cancellation prevents acquisition");
            request.Cancellation = nullptr;
            std::atomic<bool> concurrent{true};
            const auto readMany = [&]()
            {
                for (unsigned i = 0; i < 25; ++i)
                {
                    std::vector<uint8_t> observed;
                    if (!ReadObservationExact(*source, fixture.Virtual + i, 16, &observed) ||
                        observed != std::vector<uint8_t>(16, 0x42))
                    {
                        concurrent = false;
                    }
                }
            };
            std::thread first(readMany), second(readMany);
            first.join();
            second.join();
            Check(concurrent, "concurrent readers serialize file-offset operations");
            HANDLE writer = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            Check(writer == INVALID_HANDLE_VALUE && DeleteFileW(path.c_str()) == FALSE,
                "owned open source rejects ordinary file mutation and replacement");
            if (writer != INVALID_HANDLE_VALUE)
            {
                CloseHandle(writer);
            }
            const auto oldId = source->Capabilities().SourceId;
            source.reset();
            Check(captured.Result.Spans[0].Bytes == std::vector<uint8_t>(8, 0x42) &&
                captured.PhysicalReads.Reads[0].Result.Spans[0].Bytes.size() == 8,
                "original physical and virtual bytes outlive the dump handle");
            source = OpenDumpObservationSource(path.wstring(), &error);
            Check(source && source->Capabilities().SourceId != oldId, "reopened source receives a new connection identity");
            CheckSession(path, fixture, levels, leaf);
        }
    }
    Fixture fixture(4, 1);
    std::memset(fixture.Bytes.data() + fixture.NextPte, 0, 8);
    const auto unmapped = root / L"not-present.dmp";
    Check(fixture.Save(unmapped), "nonpresent control saved");
    auto source = OpenDumpObservationSource(unmapped.wstring(), &error);
    Check(source != nullptr, "nonpresent control opens");
    if (source)
    {
        ObservationReadRequest request{source->Capabilities().SourceId, fixture.Virtual + 4096, 8, 8};
        Check(source->Read(request).State == ObservationReadState::NotPresent, "nonpresent mapping differs from uncaptured physical bytes");
        request.Address = 0x0000800000000000ull;
        Check(source->Read(request).State == ObservationReadState::Unsupported, "LA48 canonical hole rejected before translation");
    }
    source.reset();

    for (uint32_t levels : {4u, 5u})
    {
        Fixture probed(levels, 1, levels == 5 ? 0xff01000000100000ull : 0xffff800000100000ull);
        probed.Header.KdSecondaryVersion = 0;
        probed.Header.PsLoadedModuleList = probed.Virtual;
        std::memcpy(probed.Bytes.data() + probed.Bytes.size() - 4096, &probed.Virtual, 8);
        std::memcpy(probed.Bytes.data() + probed.Bytes.size() - 4096 + 8, &probed.Virtual, 8);
        auto path = root / (L"probed-" + std::to_wstring(levels) + L".dmp");
        Check(probed.Save(path), "probe-only fixture saved");
        auto qualified = OpenDumpObservationSource(path.wstring(), &error);
        Check(qualified && qualified->Capabilities().AddressSpace.VirtualAddressBits == (levels == 5 ? 57 : 48),
            "unique reciprocal list probe qualifies missing CR4 evidence");
        probed.Header.KdSecondaryVersion = 2;
        const uint64_t wrongCr4 = (1ull << 5) | (levels == 4 ? 1ull << 12 : 0);
        std::memcpy(probed.Header.ContextRecord + 0x4d0 + 0x18, &wrongCr4, 8);
        path = root / (L"contradictory-" + std::to_wstring(levels) + L".dmp");
        Check(probed.Save(path) && !OpenDumpObservationSource(path.wstring(), &error),
            "contradictory CR4 and unique page-table evidence cannot silently select a mode");
    }
    for (const auto levels : {4u, 5u})
    {
        const uint64_t page = levels == 5 ? 0xff01000000100000ull : 0xffff800000100000ull;
        Fixture split(levels, 1, page + 4088);
        split.Header.KdSecondaryVersion = 0;
        split.Header.PsLoadedModuleList = split.Virtual;
        const auto end = split.Bytes.size();
        std::memcpy(split.Bytes.data() + end - 8, &split.Virtual, 8);
        auto path = root / (L"split-hole-" + std::to_wstring(levels) + L".dmp");
        DumpInitializationObservation init;
        Check(split.Save(path) && !OpenDumpObservationSource(path.wstring(), &error, &init) &&
            init.RecordingComplete && !init.SelectedLevels, "missing second page rejects the list head and retains attempts");

        split.Bytes.resize(end + 4096);
        ++split.Header.PhysicalMemoryBlock.NumberOfPages;
        ++split.Header.PhysicalMemoryBlock.Run[1].PageCount;
        std::memcpy(split.Bytes.data() + end, &split.Virtual, 8);
        path = root / (L"split-head-" + std::to_wstring(levels) + L".dmp");
        Check(split.Save(path), "captured both pages of the split head");
        auto qualified = OpenDumpObservationSource(path.wstring(), &error, &init);
        Check(qualified && init.SelectedLevels == levels && init.RecordingComplete &&
            init.Attempts == init.Reads.size() && init.ChargedBytes <= init.MaxRequestedBytes,
            "split-head validation fits the same initialization budget");
        if (qualified)
        {
            const auto originalJson = DumpInitializationJson(init);
            ObservationReadRequest request{qualified->Capabilities().SourceId, split.Virtual, 8, 8};
            Check(qualified->ReadWithReceipts(request).Result.State == ObservationReadState::Complete &&
                originalJson == DumpInitializationJson(init), "requested reads cannot append to the initialization ledger");
            qualified.reset();
            Check(originalJson == DumpInitializationJson(init), "initialization proof survives source close");
            auto reopened = OpenDumpObservationSource(path.wstring(), &error, &init);
            Check(reopened && init.SourceId != request.SourceId && init.SelectedLevels == levels,
                "reusing the report starts a fresh handle binding");
        }
        Check(!OpenDumpObservationSource((root / L"missing.dmp").wstring(), &error, &init) && init.Reads.empty() &&
            init.Attempts == 0 && init.SourceId.empty() && !init.SelectedLevels && init.OpenStatus == static_cast<uint32_t>(ERROR_FILE_NOT_FOUND),
            "failed reopen cannot retain previous decisions or digests");
    }
    Fixture ambiguous(5, 1, 0xffffffffffffe000ull);
    ambiguous.Header.KdSecondaryVersion = 0;
    ambiguous.Header.PsLoadedModuleList = ambiguous.Virtual;
    const uint64_t alternate = 0x9003;
    std::memcpy(ambiguous.Bytes.data() + 0x2000 + 0x3000 + 510 * 8, &alternate, 8);
    std::memcpy(ambiguous.Bytes.data() + ambiguous.Bytes.size() - 4096, &ambiguous.Virtual, 8);
    std::memcpy(ambiguous.Bytes.data() + ambiguous.Bytes.size() - 4096 + 8, &ambiguous.Virtual, 8);
    Fixture bothSplit(5, 1, 0xffffffffffffcff8ull);
    bothSplit.Header.KdSecondaryVersion = 0;
    bothSplit.Header.PsLoadedModuleList = bothSplit.Virtual;
    // The two candidate layouts in this fixture refer to the same pair of data pages.
    const size_t alternateSlot = 0x2000 + 3 * 4096 + ((bothSplit.Virtual >> 12) & 511) * 8;
    const uint64_t secondData = alternate + 4096;
    std::memcpy(bothSplit.Bytes.data() + alternateSlot, &alternate, 8);
    std::memcpy(bothSplit.Bytes.data() + alternateSlot + 8, &secondData, 8);
    const size_t endOfRun = bothSplit.Bytes.size();
    bothSplit.Bytes.resize(endOfRun + 4096);
    ++bothSplit.Header.PhysicalMemoryBlock.NumberOfPages;
    ++bothSplit.Header.PhysicalMemoryBlock.Run[1].PageCount;
    std::memcpy(bothSplit.Bytes.data() + endOfRun - 8, &bothSplit.Virtual, 8);
    std::memcpy(bothSplit.Bytes.data() + endOfRun, &bothSplit.Virtual, 8);
    DumpInitializationObservation maximum;
    const auto bothSplitPath = root / L"split-ambiguous.dmp";
    Check(bothSplit.Save(bothSplitPath) && !OpenDumpObservationSource(bothSplitPath.wstring(), &error, &maximum) &&
        maximum.RecordingComplete && maximum.Attempts == maximum.MaxReads && maximum.ChargedBytes == maximum.MaxRequestedBytes &&
        maximum.ProbeReads.size() == 6 && std::wstring(maximum.Decision) == L"depth_ambiguous",
        "both complete cross-page candidate probes reach the exact file budget and retain the ambiguity");

    const auto ambiguousPath = root / L"ambiguous.dmp";
    Check(ambiguous.Save(ambiguousPath) && !OpenDumpObservationSource(ambiguousPath.wstring(), &error),
        "two successful paging probes without CR4 remain ambiguous");
    Check(!OpenDumpObservationSource(unmapped.wstring() + std::wstring(1, L'\0') + L"suffix", &error) &&
        !OpenDumpObservationSource(L"\\\\.\\pipe\\owned-control", &error) &&
        !OpenDumpObservationSource(L"\\\\?\\globalroot\\Device\\Null", &error),
        "NUL and device namespace paths rejected before opening a different target");

    for (unsigned mutation = 0; mutation != 13; ++mutation)
    {
        Fixture bad(4, 1);
        switch (mutation)
        {
        case 0: bad.Header.MachineImageType = IMAGE_FILE_MACHINE_I386; break;
        case 1: bad.Header.DumpType = DUMP_TYPE_TRIAGE; break;
        case 2: bad.Header.PhysicalMemoryBlock.Run[1].BasePage = 1; break;
        case 3: ++bad.Header.PhysicalMemoryBlock.NumberOfPages; break;
        case 4: bad.Bytes.pop_back(); break;
        case 5: bad.Header.KdSecondaryVersion = 0; break;
        case 6: bad.Header.DirectoryTableBase = 0x8000000000001000ull; break;
        case 7: bad.Header.PhysicalMemoryBlock.Run[1].BasePage = UINT64_MAX; break;
        case 8: bad.Header.PhysicalMemoryBlock.Run[1].PageCount = 0; break;
        case 9: bad.Header.PhysicalMemoryBlock.NumberOfRuns = kCrashDumpMaxPhysicalRuns + 1; break;
        case 10: bad.Header.DirectoryTableBase = 0; break;
        case 11: bad.Header.ContextRecord[0x4d0 + 0x11] = 0x20; break;
        case 12: bad.Header.Signature = 0; break;
        }
        const auto path = root / (L"invalid-" + std::to_wstring(mutation) + L".dmp");
        Check(bad.Save(path) && !OpenDumpObservationSource(path.wstring(), &error),
            "invalid format, run inventory or unsupported paging provenance rejected");
    }
    unsigned physicalCalls = 0;
    const DumpPhysicalReader broken = [&](uint64_t, uint32_t, std::vector<uint8_t>* out)
    {
        ++physicalCalls;
        out->assign(1, 0xff);
        return ObservationReadState::Complete;
    };
    Check(TranslateDumpAddress(broken, 0x1000, 4, 0x100000).State == ObservationReadState::Failed && physicalCalls == 1,
        "malformed physical-reader completion cannot become a PTE");
    const DumpPhysicalReader absent = [](uint64_t, uint32_t, std::vector<uint8_t>* out)
    {
        out->clear();
        return ObservationReadState::NotCaptured;
    };
    Check(TranslateDumpAddress(absent, 0x1000, 4, 0x100000).State == ObservationReadState::NotCaptured,
        "missing page-table bytes remain capture holes");
    const DumpPhysicalReader failed = [](uint64_t, uint32_t, std::vector<uint8_t>* out)
    {
        out->clear();
        return ObservationReadState::Failed;
    };
    Check(TranslateDumpAddress(failed, 0x1000, 4, 0x100000).State == ObservationReadState::Failed,
        "I/O failure is distinct from absent captures");
    Fixture changed(4, 1);
    unsigned dataReads = 0;
    DumpObservationSource replaced(L"synthetic_changed_source", 0x1000, 4,
        [&](uint64_t address, uint32_t length, std::vector<uint8_t>* out)
        {
            out->clear();
            if (dataReads != 0)
            {
                return ObservationReadState::IdentityChanged;
            }
            if (address >= 0x1000 && address < 0x6000)
            {
                const size_t at = static_cast<size_t>(0x2000 + address - 0x1000);
                out->assign(changed.Bytes.begin() + at, changed.Bytes.begin() + at + length);
            }
            else
            {
                ++dataReads;
                out->assign(length, 0x42);
            }
            return ObservationReadState::Complete;
        });
    ObservationReadRequest changedRequest{replaced.Capabilities().SourceId, changed.Virtual + 0xff8, 16, 16};
    const auto invalidated = replaced.Read(changedRequest);
    Check(invalidated.State == ObservationReadState::IdentityChanged && invalidated.Spans.size() == 1 &&
        invalidated.Spans[0].Bytes.empty(), "source replacement discards bytes already collected in the same read");
    for (const unsigned at : {1u, 8u, 9u})
    {
        for (const auto fault : {ObservationReadState::Cancelled, ObservationReadState::BudgetDeferred,
            ObservationReadState::IdentityChanged})
        {
            unsigned calls = 0;
            unsigned faultAt = at;
            const auto read = [&](uint64_t address, uint32_t length)
            {
                ObservationReadResult result;
                ObservationReadSpan span{address, length, ObservationReadState::Complete, {}};
                if (address < 0x6000)
                {
                    const size_t offset = static_cast<size_t>(0x2000 + address - 0x1000);
                    span.Bytes.assign(changed.Bytes.begin() + offset, changed.Bytes.begin() + offset + length);
                }
                else
                {
                    span.Bytes.assign(length, 0x42);
                }
                if (++calls == faultAt)
                {
                    result.CancellationObserved = fault == ObservationReadState::Cancelled;
                    result.OperationDeadlineExceeded = fault == ObservationReadState::BudgetDeferred;
                    if (fault == ObservationReadState::IdentityChanged)
                    {
                        result.Spans.push_back({address, 1, fault, {}});
                        ++span.Address;
                        --span.RequestedBytes;
                        span.Bytes.erase(span.Bytes.begin());
                    }
                }
                result.Spans.push_back(std::move(span));
                return result;
            };
            DumpObservationSource injected(declaredRequest.SourceId, 0x1000, 4, failed, read);
            const auto trace = injected.ReadWithReceipts(declaredRequest);
            const auto& result = trace.Result;
            Check(calls == at && trace.PhysicalReads.Reads.size() == at &&
                result.State == fault && result.Spans.size() == 1 && result.Spans.front().Bytes.empty() &&
                result.CancellationObserved == (fault == ObservationReadState::Cancelled) &&
                result.OperationDeadlineExceeded == (fault == ObservationReadState::BudgetDeferred),
                "walk, recheck and payload interruptions reach the virtual result");
            calls = 0;
            DumpReadSession session(std::make_unique<DumpObservationSource>(declaredRequest.SourceId, 0x1000, 4, failed, read));
            auto cross = declaredRequest;
            cross.Address += 0xff8;
            cross.Length = 16;
            cross.ByteBudget = 16;
            auto range = session.Read(cross);
            Check(range.Result.State == fault && range.Translations.size() == 1 && range.FileChecks.empty() &&
                range.Result.Spans.size() == 1 && range.Result.Spans.front().RequestedBytes == cross.Length &&
                session.Snapshot().TotalAttempts == at && calls == at, "terminal faults suppress the unvisited second page");
            if (fault == ObservationReadState::IdentityChanged)
            {
                const auto later = session.Read(declaredRequest);
                Check(later.Result.State == fault && later.Result.Spans.empty() && later.Translations.empty() &&
                    later.Result.ValidationReason == L"dump_identity_previously_lost" && calls == at,
                    "later ranges do not restart a session after a physical identity change");
            }
            calls = 0;
            faultAt += 9;
            DumpReadSession late(std::make_unique<DumpObservationSource>(declaredRequest.SourceId, 0x1000, 4, failed, read));
            const auto suffix = late.Read(cross);
            const auto physical = late.Snapshot();
            const bool lost = fault == ObservationReadState::IdentityChanged;
            Check(calls == faultAt && physical.TotalAttempts == faultAt && suffix.Translations.size() == 2 &&
                physical.Reads[8].Result.Spans.front().Bytes == std::vector<uint8_t>(8, 0x42) &&
                suffix.Result.State == (lost ? fault : ObservationReadState::Partial) &&
                suffix.Result.Spans.size() == (lost ? 1u : 2u) &&
                suffix.Result.Spans.back().State == fault && suffix.Result.Spans.back().Bytes.empty() &&
                suffix.Result.Spans.front().Bytes.size() == (lost ? 0u : 8u) &&
                suffix.Result.CancellationObserved == (fault == ObservationReadState::Cancelled) &&
                suffix.Result.OperationDeadlineExceeded == (fault == ObservationReadState::BudgetDeferred),
                "second-page identity loss removes the virtual prefix but preserves physical evidence");
        }
    }
    std::cout << "[dump.source] passed=" << Passed << " failed=" << Failed << " corpus=synthetic\n";
    return Failed == 0 ? 0 : 1;
}
