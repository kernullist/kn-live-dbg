#include "../user/ImageVerificationRecipe.h"
#include "../user/ImageProof.h"
#include "../user/ImageClaimPublication.h"
#include "../user/ImageCaptureCollection.h"
#include "../user/ImageAuthorizedChanges.h"
#include "../user/ImageApprovalCollection.h"
#include "../user/ImageScopeApprovalCollection.h"
#include "../user/EvidencePrivacy.h"
#include "../user/ReferenceArtifact.h"
#include "../user/AnalystSnapshot.h"
#include "../user/ContentHash.h"
#include "../user/MemoryDumper.h"
#include "../user/McpJson.h"
#include <mindumpdef.h>
#include <filesystem>
#include <fstream>
#include <iostream>

bool TestProcessImageMappings(const std::filesystem::path& root, const std::filesystem::path& image,
    const std::vector<uint8_t>& initial);

namespace
{
    unsigned Passed = 0, Failed = 0;
    void Check(bool value, const char* name)
    {
        if (value)
        {
            ++Passed;
        }
        else
        {
            ++Failed;
            std::cerr << "[image.recipe] FAIL " << name << "\n";
        }
    }
    void Write(const std::filesystem::path& path, const std::vector<uint8_t>& bytes)
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        if (!out)
        {
            throw std::runtime_error("fixture write failed");
        }
    }
    void WriteRecipe(const std::filesystem::path& directory, const ImageVerificationRecipe& recipe)
    {
        const auto json = mcpjson::WideToUtf8(ImageRecipeJson(recipe));
        Check(!json.empty(), "mutated control remains a valid envelope");
        Write(directory / L"recipe.knverify", std::vector<uint8_t>(json.begin(), json.end()));
    }

    class Source final : public IObservationSource
    {
    public:
        static constexpr uint64_t Base = 0x180000000ull;
        std::vector<uint8_t> Memory = std::vector<uint8_t>(0x4000, 0);
        bool Unstable = false;
        bool Missing = false;
        bool ChangeHeaderBase = false;
        bool DeadlineExceeded = false;
        bool DeadlineOnPageOnly = false;
        bool SawDeadline = false;
        size_t ReadsAfterDeadline = 0;
        bool ChangeDomain = false;
        bool NativeMetadata = false;
        size_t PageReads = 0;
        size_t HeaderReads = 0;
        Source()
        {
            Caps.SourceId = L"owned-image-recipe-fixture";
            Caps.Consistency = L"synthetic_non_atomic";
            Caps.AddressSpace = AddressSpaceDescriptor::FromPagingLevels(4);
        }
        const ObservationSourceCapabilities& Capabilities() const override
        {
            return Caps;
        }
        void PhysicalDomain()
        {
            Caps.AddressDomain = ObservationAddressDomain::Physical;
            Caps.AddressSpace.PhysicalAddressBits = 52;
        }
        void ResidencyConsentRequired() { Caps.MayChangeResidency = true; }
    protected:
        ObservationReadResult ReadSpans(const ObservationReadRequest& request) override
        {
            ObservationReadResult result;
            if (SawDeadline) { ++ReadsAfterDeadline; }
            result.OperationDeadlineExceeded = DeadlineExceeded && (!DeadlineOnPageOnly || request.Address == Base + 0x1000);
            SawDeadline = SawDeadline || result.OperationDeadlineExceeded;
            result.IdentityRevalidated = true;
            if (NativeMetadata)
            {
                result.NativeStatusDomain = L"ntstatus";
                result.TransferredBytesKnown = true;
                result.TransferredBytes = request.Length;
                result.TransportAttempted = result.TransportSucceeded = true;
                result.BackendCopyAttemptKnown = result.BackendCopyAttempted = true;
                result.NativeReadKind = 2;
                result.DriverAbi = 17;
                result.SourceEpoch = 7;
                result.BackendContract = L"synthetic_raw_status_control";
            }
            ObservationReadSpan span;
            span.Address = request.Address;
            span.RequestedBytes = request.Length;
            span.State = ObservationReadState::NotCaptured;
            if (request.Address >= Base && request.Address - Base < Memory.size() &&
                request.Length <= Memory.size() - (request.Address - Base))
            {
                if (request.Address == Base && ++HeaderReads == 2 && ChangeHeaderBase)
                {
                    const uint64_t changedBase = Base;
                    std::memcpy(Memory.data() + 0x80 + offsetof(IMAGE_NT_HEADERS64, OptionalHeader.ImageBase), &changedBase, 8);
                }
                if (request.Address == Base + 0x1000)
                {
                    ++PageReads;
                    if (Unstable && PageReads == 2)
                    {
                        Memory[0x1150] ^= 1;
                    }
                    if (Missing)
                    {
                        span.State = ObservationReadState::Complete;
                        span.RequestedBytes = request.Length / 2;
                        span.Bytes.assign(Memory.begin() + 0x1000, Memory.begin() + 0x1000 + span.RequestedBytes);
                        result.Spans.push_back(span);
                        span.Address += span.RequestedBytes;
                        span.RequestedBytes = request.Length - span.RequestedBytes;
                        span.State = ObservationReadState::NotCaptured;
                        span.Bytes.clear();
                        result.Spans.push_back(span);
                        return result;
                    }
                }
                span.State = ObservationReadState::Complete;
                const auto start = static_cast<size_t>(request.Address - Base);
                span.Bytes.assign(Memory.begin() + start, Memory.begin() + start + request.Length);
            }
            result.Spans.push_back(std::move(span));
            if (ChangeDomain) { PhysicalDomain(); }
            return result;
        }
    private:
        ObservationSourceCapabilities Caps;
    };

    constexpr uint64_t PreferredFixtureBase = 0x140000000ull;

    void SetFixtureRelocation(std::vector<uint8_t>& bytes, size_t start, uint64_t base, bool narrow)
    {
        if (start > bytes.size() || bytes.size() - start < 0x2004)
        {
            throw std::runtime_error("short image fixture");
        }
        if (narrow)
        {
            const auto relocated = static_cast<uint32_t>(0xf0123456ull + base - PreferredFixtureBase);
            std::memcpy(bytes.data() + start + 0x1ffe, &relocated, sizeof(relocated));
        }
        else
        {
            const uint64_t relocated = base + 0x1111;
            std::memcpy(bytes.data() + start + 0x1ffc, &relocated, sizeof(relocated));
        }
    }

    std::vector<uint8_t> Fixture(Source* source, bool narrow = false)
    {
        std::vector<uint8_t> disk(0x3400, 0);
        IMAGE_DOS_HEADER dos{};
        dos.e_magic = IMAGE_DOS_SIGNATURE;
        dos.e_lfanew = 0x80;
        std::memcpy(disk.data(), &dos, sizeof(dos));
        IMAGE_NT_HEADERS64 nt{};
        nt.Signature = IMAGE_NT_SIGNATURE;
        nt.FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
        nt.FileHeader.NumberOfSections = 2;
        nt.FileHeader.SizeOfOptionalHeader = sizeof(nt.OptionalHeader);
        nt.FileHeader.TimeDateStamp = 0x12345678;
        nt.OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
        nt.OptionalHeader.ImageBase = PreferredFixtureBase;
        nt.OptionalHeader.SizeOfImage = 0x4000;
        nt.OptionalHeader.SizeOfHeaders = 0x400;
        nt.OptionalHeader.AddressOfEntryPoint = 0x1000;
        nt.OptionalHeader.SectionAlignment = 0x1000;
        nt.OptionalHeader.FileAlignment = 0x200;
        nt.OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC] = {0x3000, 12};
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT] = {0x1100, 8};
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG] = {0x3020, sizeof(IMAGE_DEBUG_DIRECTORY)};
        std::memcpy(disk.data() + 0x80, &nt, sizeof(nt));
        IMAGE_SECTION_HEADER sections[2]{};
        sections[0].VirtualAddress = 0x1000;
        sections[0].Misc.VirtualSize = sections[0].SizeOfRawData = 0x2000;
        sections[0].PointerToRawData = 0x400;
        sections[0].Characteristics = IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
        sections[1].VirtualAddress = 0x3000;
        sections[1].Misc.VirtualSize = sections[1].SizeOfRawData = 0x1000;
        sections[1].PointerToRawData = 0x2400;
        sections[1].Characteristics = IMAGE_SCN_MEM_READ;
        std::memcpy(disk.data() + 0x80 + sizeof(nt), sections, sizeof(sections));
        std::fill(disk.begin() + 0x400, disk.begin() + 0x2400, uint8_t{0x90});
        // The HIGHLOW value wraps on this fixture. Adjacent sentinels
        // distinguish a four-byte fixup from an eight-byte update.
        const uint64_t field = narrow ? 0xa59cf01234564321ull : nt.OptionalHeader.ImageBase + 0x1111;
        std::memcpy(disk.data() + 0x13fc, &field, sizeof(field));
        const IMAGE_BASE_RELOCATION block{0x1000, 12};
        const uint16_t entry = narrow ? 0x3ffe : 0xaffc;
        std::memcpy(disk.data() + 0x2400, &block, sizeof(block));
        std::memcpy(disk.data() + 0x2408, &entry, 2);
        IMAGE_DEBUG_DIRECTORY debug{};
        debug.Type = IMAGE_DEBUG_TYPE_CODEVIEW;
        debug.AddressOfRawData = 0x3040;
        debug.PointerToRawData = 0x2440;
        debug.SizeOfData = 40;
        std::memcpy(disk.data() + 0x2420, &debug, sizeof(debug));
        std::memcpy(disk.data() + 0x2440, "RSDS", 4);
        GUID guid{0x01020304, 0x0506, 0x0708, {9, 10, 11, 12, 13, 14, 15, 16}};
        const uint32_t age = 1;
        std::memcpy(disk.data() + 0x2444, &guid, sizeof(guid));
        std::memcpy(disk.data() + 0x2454, &age, 4);
        std::memcpy(disk.data() + 0x2458, "owned.pdb", 10);
        std::copy(disk.begin(), disk.begin() + 0x400, source->Memory.begin());
        for (const auto& section : sections)
        {
            std::memcpy(source->Memory.data() + section.VirtualAddress, disk.data() + section.PointerToRawData, section.SizeOfRawData);
        }
        SetFixtureRelocation(source->Memory, 0, Source::Base, narrow);
        return disk;
    }

    void Dump(const std::filesystem::path& path, const Source& source, unsigned levels, uint64_t base, bool narrow = false)
    {
        if ((levels != 4 && levels != 5) || (base & 0x1fffff) || source.Memory.size() != 4 * 4096)
        {
            throw std::runtime_error("unexpected dump fixture geometry");
        }
        DUMP_HEADER64 header{};
        header.Signature = DUMP_SIGNATURE64;
        header.ValidDump = DUMP_VALID_DUMP64;
        header.MachineImageType = IMAGE_FILE_MACHINE_AMD64;
        header.DumpType = DUMP_TYPE_FULL;
        header.DirectoryTableBase = 0x1000;
        header.KdSecondaryVersion = 2;
        header.PhysicalMemoryBlock.NumberOfRuns = 2;
        header.PhysicalMemoryBlock.NumberOfPages = levels + 4;
        header.PhysicalMemoryBlock.Run[0].BasePage = 1;
        header.PhysicalMemoryBlock.Run[0].PageCount = levels;
        header.PhysicalMemoryBlock.Run[1].BasePage = 16;
        header.PhysicalMemoryBlock.Run[1].PageCount = 4;
        const uint64_t cr4 = (1ull << 5) | (levels == 5 ? (1ull << 12) : 0);
        std::memcpy(header.ContextRecord + 0x4d0 + 0x10, &header.DirectoryTableBase, 8);
        std::memcpy(header.ContextRecord + 0x4d0 + 0x18, &cr4, 8);
        const size_t data = 0x2000 + levels * 4096;
        std::vector<uint8_t> bytes(data + source.Memory.size(), 0);
        header.RequiredDumpSpace.QuadPart = static_cast<LONGLONG>(bytes.size());
        std::memcpy(bytes.data(), &header, sizeof(header));
        uint64_t table = 0x1000;
        for (unsigned level = levels; level > 1; --level)
        {
            const uint64_t index = (base >> (12 + (level - 1) * 9)) & 511;
            const uint64_t value = (table + 4096) | 3;
            std::memcpy(bytes.data() + 0x2000 + table - 0x1000 + index * 8, &value, 8);
            table += 4096;
        }
        for (size_t i = 0; i < 4; ++i)
        {
            const uint64_t value = (0x10000 + i * 4096) | 3;
            const uint64_t index = ((base >> 12) + i) & 511;
            std::memcpy(bytes.data() + 0x2000 + table - 0x1000 + index * 8, &value, 8);
        }
        std::memcpy(bytes.data() + data, source.Memory.data(), source.Memory.size());
        SetFixtureRelocation(bytes, data, base, narrow);
        Write(path, bytes);
    }
}

int wmain(int argc, wchar_t** argv)
{
    if (argc == 2 && std::wstring(argv[1]) == L"--mapping-exit") { return 0; }
    if ((argc == 9 || argc == 10) && std::wstring(argv[1]) == L"--archive-scope-approval")
    {
        const auto report = JournalImageScopeApproval(argv[2], argv[3], argv[4], argv[5], argv[6], argv[7], std::stoull(argv[8]),
            [&](const wchar_t* stage)
            {
                if (argc == 10 && std::wstring(argv[9]) == stage)
                {
                    std::cout << "{\"stage\":" << mcpjson::WideToUtf8(mcpjson::Quote(stage)) << "}" << std::endl;
                    std::string line; std::getline(std::cin, line);
                    if (line != "continue") { ExitProcess(91); }
                }
            });
        std::cout << mcpjson::WideToUtf8(ImageScopeApprovalCollectionJson(report)) << "\n";
        return report.Status == L"archived" ? 0 : 1;
    }
    if ((argc == 4 || (argc == 5 && std::wstring(argv[4]) == L"/current")) && std::wstring(argv[1]) == L"--replay-scope-approval")
    {
        const auto report = ReplayImageScopeApproval(argv[2], argv[3], argc == 5);
        std::cout << mcpjson::WideToUtf8(report.Json) << "\n";
        return report.Succeeded ? 0 : 1;
    }
    if ((argc == 9 || argc == 10) && std::wstring(argv[1]) == L"--archive-approval")
    {
        const auto report = JournalImageApproval(argv[2], argv[3], argv[4], argv[5], argv[6], argv[7], std::stoull(argv[8]), [&](const wchar_t* stage)
        {
            if (argc == 10 && std::wstring(argv[9]) == stage)
            {
                std::cout << "{\"stage\":" << mcpjson::WideToUtf8(mcpjson::Quote(stage)) << "}" << std::endl;
                std::string line; std::getline(std::cin, line);
                if (line != "continue") { ExitProcess(91); }
            }
        });
        std::cout << mcpjson::WideToUtf8(ImageApprovalCollectionJson(report)) << "\n";
        return report.Status == L"archived" ? 0 : 1;
    }
    if ((argc == 4 || (argc == 5 && std::wstring(argv[4]) == L"/current")) && std::wstring(argv[1]) == L"--replay-approval")
    {
        const auto report = ReplayImageApproval(argv[2], argv[3], argc == 5);
        std::cout << mcpjson::WideToUtf8(report.Json) << "\n";
        return report.Succeeded ? 0 : 1;
    }
    if ((argc == 7 || argc == 8) && std::wstring(argv[1]) == L"--assess")
    {
        const auto report = AssessAuthorizedImageChanges(argv[2], argv[3], argv[4], argv[5], std::stoull(argv[6]), [&](const wchar_t* stage)
        {
            if (argc == 8 && std::wstring(argv[7]) == stage)
            { std::cout << "{\"stage\":" << mcpjson::WideToUtf8(mcpjson::Quote(stage)) << "}" << std::endl; std::string line; std::getline(std::cin, line); }
        });
        std::cout << mcpjson::WideToUtf8(report.Json) << "\n";
        return report.Assessed ? 0 : 1;
    }
    if (argc == 3 && std::wstring(argv[1]) == L"--init-store")
    {
        const auto result = InitializeEvidencePrivateStore(argv[2], false);
        std::cout << mcpjson::WideToUtf8(EvidencePrivacyJson(result)) << "\n";
        return result.Status == L"ready" ? 0 : 1;
    }
    if ((argc == 5 || argc == 6) && std::wstring(argv[1]) == L"--archive")
    {
        const auto result = JournalImageCapture(argv[2], argv[3], argv[4], [&](const wchar_t* stage)
        {
            if (argc == 6 && std::wstring(argv[5]) == stage)
            {
                std::wcout << L"[capture.stage] " << stage << std::endl;
                std::string input;
                std::getline(std::cin, input);
                ExitProcess(91); // No continuation after an unexpected parent disconnect.
            }
        });
        std::cout << mcpjson::WideToUtf8(ImageCaptureCollectionJson(result)) << "\n";
        return result.Status == L"archived" ? 0 : 1;
    }
    if ((argc == 3 || (argc == 4 && std::wstring(argv[3]) == L"/current")) && std::wstring(argv[1]) == L"--report")
    {
        const auto replay = ReplayImageRecipe(argv[2], argc == 4, nullptr);
        std::cout << mcpjson::WideToUtf8(ImageRecipeReplayJson(replay, true)) << "\n";
        return replay.Status == L"replayed" || replay.Status == L"reanalyzed" ? 0 : 1;
    }
    if (argc == 3 && std::wstring(argv[1]) == L"--replay")
    {
        std::wstring error;
        return ReplayImageRecipe(argv[2], false, &error).Status == L"replayed" ? 0 : 1;
    }
    if (argc == 3 && (std::wstring(argv[1]) == L"--publish" || std::wstring(argv[1]) == L"--publish-observed"))
    {
        const std::filesystem::path root(argv[2]);
        Source source;
        auto bytes = Fixture(&source);
        bytes.resize(8 * 1024 * 1024, 0);
        const auto image = root / L"input.exe";
        Write(image, bytes);
        ImageVerificationRecipe recipe;
        std::wstring error;
        if (std::wstring(argv[1]) == L"--publish-observed")
        {
            ImageRecipeCaptureOptions options;
            options.TargetId = L"owned-publication-fixture";
            options.AddressSpaceId = L"owned-fixture-user-space";
            options.AllowResidencyChanges = true;
            source.ResidencyConsentRequired();
            return CaptureObservedImageRecipe(image.wstring(), source, Source::Base, 0x1000, 4096,
                (root / L"case").wstring(), options, &recipe, &error) ? 0 : 1;
        }
        return CaptureImageRecipe(image.wstring(), source, Source::Base, 0x1000, 4096,
            (root / L"case").wstring(), &recipe, &error) ? 0 : 1;
    }
    if (argc != 2)
    {
        return 2;
    }
    const std::filesystem::path root(argv[1]);
    Source clean;
    const auto disk = Fixture(&clean);
    const auto image = root / L"owned-image.exe";
    Write(image, disk);
    Dump(root / L"owned.dmp", clean, 4, Source::Base);
    Dump(root / L"owned-5-user.dmp", clean, 5, 0x0010000180000000ull);
    Dump(root / L"owned-5-kernel.dmp", clean, 5, 0xff10000180000000ull);
    Source narrow;
    Write(root / L"highlow.exe", Fixture(&narrow, true));
    Dump(root / L"highlow.dmp", narrow, 4, Source::Base, true);
    Dump(root / L"highlow-5-user.dmp", narrow, 5, 0x0010000180000000ull, true);
    Dump(root / L"highlow-5-kernel.dmp", narrow, 5, 0xff10000180000000ull, true);
    std::wstring error;
    Source physical = clean;
    physical.PhysicalDomain();
    ImageVerificationRecipe denied;
    const auto physicalCase = root / L"physical-source";
    Check(!CaptureImageRecipe(image.wstring(), physical, Source::Base, 0x1000, 4096, physicalCase.wstring(), &denied, &error) &&
        physical.HeaderReads == 0 && !std::filesystem::exists(physicalCase),
        "virtual image recipe rejects a physical source before acquisition or publication");
    for (unsigned mode : {0u, 1u, 2u})
    {
        const bool domainChange = mode == 1;
        Source invalidated = clean;
        invalidated.DeadlineExceeded = !domainChange;
        invalidated.DeadlineOnPageOnly = mode == 2;
        invalidated.ChangeDomain = domainChange;
        const auto invalidCase = root / (mode == 2 ? L"payload-deadline" : domainChange ? L"changed-domain" : L"deadline-exceeded");
        Check(!CaptureImageRecipe(image.wstring(), invalidated, Source::Base, 0x1000, 4096, invalidCase.wstring(), &denied, &error) &&
            invalidated.PageReads == (mode == 2 ? 1u : 0u) && invalidated.ReadsAfterDeadline == 0 &&
            !std::filesystem::exists(invalidCase / L"recipe.knverify"),
            "image capture cannot parse or publish after a contract change or deadline overrun");
    }
    const auto capture = [&](const wchar_t* name, Source& source, uint32_t rva, ImageVerificationRecipe* p)
    {
        const auto directory = root / name;
        const bool captured = CaptureImageRecipe(image.wstring(), source, Source::Base, rva, 4096, directory.wstring(), p, &error);
        Check(captured, "capture publishes the exact reference and recipe");
        if (!captured)
        {
            std::wcerr << error << L"\n";
            return false;
        }
        const auto replay = ReplayImageRecipe(directory.wstring(), false, &error);
        Check(replay.Status == L"replayed" && replay.CurrentResult == p->RecordedResult, "ordered original-policy replay matches capture");
        std::wstring publicationJson;
        ImageClaimPublication publication;
        Check(ReadAnalystSnapshot((directory / L"recipe.knverify").wstring(), &publicationJson, &error, ImageClaimPublicationMaxBytes) &&
            ParseImageClaimPublication(publicationJson, &publication, &error) && publication.RecipeJson == ImageRecipeJson(*p) &&
            publication.ReportJson == replay.ClaimAssessmentJson && replay.OriginalClaimStatus == L"reproduced" &&
            replay.ClaimPublicationSha256 == publication.Sha256,
            "atomic root binds original recipe and prepublication claim without a target reread");
        Check(!ParseImageClaimPublication(publicationJson + L" ", &publication, nullptr) &&
            !ParseImageClaimPublication(publicationJson.substr(0, publicationJson.size() - 1), &publication, nullptr),
            "noncanonical or interrupted claim root is not a committed publication");
        return true;
    };
    ImageVerificationRecipe original;
    if (!capture(L"clean", clean, 0x2000, &original))
    {
        return 1;
    }
    Check(original.RecordedResult.find(L"owned_verified") != std::wstring::npos,
        "cross-page relocation is normalized using the retained raw image");
    ImageRecipeCaptureOptions observedOptions;
    observedOptions.TargetId = L"owned-fixture-process";
    observedOptions.AddressSpaceId = L"owned-fixture-user-space";
    observedOptions.AllowResidencyChanges = true;
    Source observed;
    Fixture(&observed);
    observed.ResidencyConsentRequired();
    observed.NativeMetadata = true;
    ImageVerificationRecipe observedRecipe;
    const auto observedCase = root / L"observed";
    Check(CaptureObservedImageRecipe(image.wstring(), observed, Source::Base, 0x2000, 4096,
        observedCase.wstring(), observedOptions, &observedRecipe, &error), "v2 original operation capture");
    if (observedRecipe.Reads.empty()) { return 1; }
    Check(observedRecipe.FormatVersion == 2 && observedRecipe.ReadSet.Reads.size() == observedRecipe.Reads.size() &&
        observedRecipe.ReadSet.TotalAttempts == observedRecipe.Reads.size() && observedRecipe.Reads.front().Result.SideEffectsPossible &&
        observedRecipe.ReadSet.Reads.front().Request.AllowResidencyChanges, "v2 records actual consent and every original attempt");
    ImageVerificationRecipe observedParsed;
    const auto observedJson = ImageRecipeJson(observedRecipe);
    Check(ParseImageRecipe(observedJson, &observedParsed, &error) && ImageRecipeJson(observedParsed) == observedJson &&
        observedParsed.Reads.front().Result.DriverAbi == 17 && observedParsed.Reads.front().Result.SourceEpoch == 7 &&
        observedParsed.Reads.front().Result.TransportSucceeded && observedParsed.Reads.front().Result.TransferredBytesKnown,
        "v2 round trip preserves raw transport and backend metadata");
    Check(ReplayImageRecipe(observedCase.wstring(), false, &error).Status == L"replayed" &&
        ReplayImageRecipe(observedCase.wstring(), true, &error).Status == L"reanalyzed", "v2 original replay and current reanalysis");
    {
        Source held;
        Fixture(&held);
        auto options = observedOptions;
        std::shared_ptr<const ObservationReadOperation> operation;
        std::wstring digest = L"stale";
        options.RetainedOperation = &operation;
        options.PublishedRecipeSha256 = &digest;
        const auto withheld = root / L"withheld";
        bool confirmed = false;
        options.ConfirmReadSet = [&](const ObservationReadSet& reads)
        {
            confirmed = operation && !reads.Reads.empty() && reads.OperationId == operation->Snapshot().OperationId;
            return false;
        };
        ImageVerificationRecipe output;
        Check(!CaptureObservedImageRecipe(image.wstring(), held, Source::Base, 0x2000, 4096,
            withheld.wstring(), options, &output, &error) && confirmed && digest.empty() &&
            !std::filesystem::exists(withheld / L"recipe.knverify") && operation && operation->Snapshot().TotalAttempts > 0,
            "failed supplemental confirmation withholds the root and retains the attempted reads");
        Check(!CaptureObservedImageRecipe(image.wstring(), held, 0, 0x2000, 4096,
            withheld.wstring(), options, &output, &error) && !operation && digest.empty(),
            "early rejection clears the previous operation and digest");
    }
    const auto invalidObserved = [&](const auto& mutate, const char* reason)
    {
        auto invalidRecipe = observedRecipe;
        mutate(invalidRecipe);
        Check(ImageRecipeJson(invalidRecipe).empty(), reason);
    };
    invalidObserved([](auto& p) { ++p.ReadSet.ChargedBytes; }, "v2 rejects inconsistent charged-byte accounting");
    invalidObserved([](auto& p) { ++p.ReadSet.StoredSpans; }, "v2 rejects inconsistent span accounting");
    invalidObserved([](auto& p) { ++p.ReadSet.TotalAttempts; }, "v2 rejects missing original receipt");
    invalidObserved([](auto& p) { p.ReadSet.Reads.front().Completed = false; }, "v2 rejects pending original reads");
    invalidObserved([](auto& p) { p.ReadSet.Reads.front().Abandoned = true; }, "v2 rejects abandoned original reads");
    invalidObserved([](auto& p) { p.ReadSet.Reads.front().Request.AllowResidencyChanges = false; }, "v2 cannot erase required residency consent");
    invalidObserved([](auto& p) { p.ReadSet.Reads.back().Source.MaximumReadBytes = 32; }, "v2 rejects a changed source contract");
    invalidObserved([](auto& p) { p.ReadSet.Reads.front().Request.FallbackFromReceipt = 1; }, "v2 single-source policy rejects undeclared fallback");
    invalidObserved([](auto& p) { p.Reads.front().Result.NativeStatus = 1; }, "v2 parser projection cannot change original raw status");
    invalidObserved([](auto& p) { p.ReadSet.Reads.front().Result.OperationId += L":other"; }, "v2 rejects a cross-operation read");
    invalidObserved([](auto& p) { p.ReadSet.SnapshotTick = p.ReadSet.StartedTick + p.ReadSet.Budget.MaximumElapsedMs; },
        "v2 does not publish a completed acquisition after its deadline");
    invalidObserved([](auto& p) { p.FormatVersion = 1; }, "v2 metadata cannot be silently downgraded to v1");
    auto deniedOptions = observedOptions;
    deniedOptions.AllowResidencyChanges = false;
    Source noConsent;
    Fixture(&noConsent);
    noConsent.ResidencyConsentRequired();
    ImageVerificationRecipe noConsentRecipe;
    const auto noConsentCase = root / L"observed-no-consent";
    Check(CaptureObservedImageRecipe(image.wstring(), noConsent, Source::Base, 0x2000, 4096,
        noConsentCase.wstring(), deniedOptions, &noConsentRecipe, &error) && noConsent.HeaderReads == 0 &&
        noConsentRecipe.ReadSet.ChargedSourceCalls == 0 && noConsentRecipe.Reads.front().Result.State == ObservationReadState::PolicyDenied &&
        ReplayImageRecipe(noConsentCase.wstring(), false, &error).Status == L"replayed", "v2 persists a policy denial without invoking the source");
    auto zeroBudget = observedOptions;
    zeroBudget.Budget.MaximumBytes = 0;
    ImageVerificationRecipe budgetRecipe;
    const auto callsBefore = observed.HeaderReads;
    Check(CaptureObservedImageRecipe(image.wstring(), observed, Source::Base, 0x2000, 4096,
        (root / L"observed-budget").wstring(), zeroBudget, &budgetRecipe, &error) && observed.HeaderReads == callsBefore &&
        budgetRecipe.Reads.front().Result.State == ObservationReadState::BudgetDeferred,
        "v2 shared budget rejects a parser call before acquisition and preserves denial");
    auto oneReceipt = observedOptions;
    oneReceipt.Budget.MaximumReceipts = 1;
    Check(!CaptureObservedImageRecipe(image.wstring(), observed, Source::Base, 0x2000, 4096,
        (root / L"observed-receipt-limit").wstring(), oneReceipt, &budgetRecipe, &error) &&
        !std::filesystem::exists(root / L"observed-receipt-limit" / L"recipe.knverify"),
        "unrecorded attempts prevent final recipe publication");
    auto overrunRecipe = original;
    overrunRecipe.Reads[0].Result.OperationDeadlineExceeded = true;
    Check(ImageRecipeJson(overrunRecipe).empty(), "v1 recipe refuses to silently discard deadline state");
    Source changed = clean;
    changed.Memory[0x1150] ^= 1;
    ImageVerificationRecipe modified;
    if (!capture(L"modified", changed, 0x1000, &modified))
    {
        return 1;
    }
    Check(modified.RecordedResult.find(L"owned_modified") != std::wstring::npos &&
        modified.RecordedResult.find(L"\"skipped_bytes\":\"8\"") != std::wstring::npos && changed.PageReads == 2,
        "confirmed changed bytes and loader exclusions survive replay");
    executable_image::DiskPeMetadata metadata;
    Check(executable_image::ReadDiskPeMetadata(image.wstring(), &metadata, &error), "proof control reference parses");
    const auto compare = [&](Source& source, uint32_t rva)
    {
        const ObservationReader reader = [&](uint64_t address, size_t length, std::vector<uint8_t>* bytes)
        {
            return ReadObservationExact(source, address, length, bytes);
        };
        return CompareExecutableRange(image.wstring(), metadata, Source::Base, rva, 4096, reader);
    };
    const auto cleanComparison = compare(clean, 0x2000);
    const auto changedComparison = compare(changed, 0x1000);
    const auto cleanProof = AssessImageProof(original, cleanComparison, true, false);
    Check(cleanProof.InputConsistent && cleanProof.Matches.Status == L"supported" &&
        cleanProof.Differs.Status == L"contradicted" && cleanProof.ComparedBytes == 4096 &&
        cleanProof.UniqueTargetBytesRetained == 4096, "complete normalized bytes support only the scoped match claim");
    const auto changedProof = AssessImageProof(modified, changedComparison, true, false);
    Check(changedProof.Differs.Status == L"supported" && changedProof.Matches.Status == L"contradicted" &&
        changedProof.SkippedBytes == 8 && changedProof.ChangedRanges.size() == 1 &&
        changedProof.ChangedRanges.front().Address == Source::Base + 0x1150 &&
        changedProof.SupportingReadIndices.size() == 2,
        "confirmed difference claims contain absolute changed ranges while preserving exclusions");
    Check(mcpjson::ValidateDocument(ImageProofJson(modified, changedProof)), "proof ledger emits valid JSON");
    const auto claimStatus = [&](const ImageVerificationRecipe& p, const ExecutablePageResult& result,
        bool qualified, bool current, const wchar_t* match, const wchar_t* difference)
    {
        std::wstring digest, claims, status;
        mcpjson::GetString(ImageRecipeJson(p), L"recipe_sha256", &digest);
        const auto json = ImageClaimAssessmentJson(p, result, qualified, current, digest);
        if (!mcpjson::ValidateDocument(json) || json.size() > ImageClaimMaximumCharacters ||
            !mcpjson::FindRawValue(json, L"claims", &claims)) { return false; }
        size_t end = 0;
        if (!mcpjson::ScanValue(claims, 1, &end) || !mcpjson::GetString(claims.substr(1, end - 1), L"status", &status) ||
            status != match) { return false; }
        const auto start = end + 1;
        return mcpjson::ScanValue(claims, start, &end) && mcpjson::GetString(claims.substr(start, end - start), L"status", &status) &&
            status == difference && end + 1 == claims.size();
    };
    Check(claimStatus(original, cleanComparison, true, false, L"supported", L"contradicted") &&
        claimStatus(modified, changedComparison, true, false, L"contradicted", L"supported"),
        "common policies preserve scoped match and stable difference with counterexamples");
    Check(claimStatus(original, cleanComparison, false, false, L"unfulfilled", L"unfulfilled"),
        "unqualified mapped identity blocks both positive and negative common claims");
    Check(ImageClaimAssessmentJson(original, cleanComparison, true, false, std::wstring(64, L'0')).empty(),
        "claim adapter rejects a different original capture digest");
    Source manyChanges = clean;
    for (size_t i = 0x2000; i < 0x3000; i += 2) { manyChanges.Memory[i] ^= 1; }
    ImageVerificationRecipe manyRecipe;
    Check(capture(L"max-differences", manyChanges, 0x2000, &manyRecipe) &&
        claimStatus(manyRecipe, compare(manyChanges, 0x2000), true, false, L"contradicted", L"supported"),
        "all 2048 disjoint difference ranges fit the bounded common report");
    Source observedChanged;
    Fixture(&observedChanged);
    observedChanged.Memory[0x1150] ^= 1;
    ImageVerificationRecipe observedModified;
    Check(CaptureObservedImageRecipe(image.wstring(), observedChanged, Source::Base, 0x1000, 4096,
        (root / L"observed-modified").wstring(), observedOptions, &observedModified, &error),
        "v2 stable difference retains original receipt references for common claims");
    auto invalidComparison = cleanComparison;
    invalidComparison.Coverage.Compared.push_back(invalidComparison.Coverage.Compared.front());
    invalidComparison.Coverage.ComparedBytes *= 2;
    Check(!AssessImageProof(original, invalidComparison, true, false).InputConsistent,
        "duplicate compared visits cannot inflate unique proof coverage");
    Check(claimStatus(original, invalidComparison, true, false, L"unfulfilled", L"unfulfilled"),
        "invalid address denominator cannot produce a common claim or refutation");
    invalidComparison = cleanComparison;
    invalidComparison.Coverage.Compared.front().Address += 4096;
    Check(!AssessImageProof(original, invalidComparison, true, false).InputConsistent,
        "equal byte counts at different addresses do not prove this range");
    invalidComparison = cleanComparison;
    invalidComparison.Coverage.Failed.push_back({Source::Base + 0x2000, 1});
    invalidComparison.Coverage.FailedBytes = 1;
    Check(!AssessImageProof(original, invalidComparison, true, false).InputConsistent,
        "one byte cannot be both compared and failed in a proof ledger");
    invalidComparison = changedComparison;
    invalidComparison.Changes.front().Address += Source::Base;
    Check(!AssessImageProof(modified, invalidComparison, true, false).InputConsistent,
        "verifier RVA changes cannot be silently treated as absolute input ranges");
    invalidComparison = changedComparison;
    invalidComparison.Changes.push_back({0x1100, 1});
    Check(!AssessImageProof(modified, invalidComparison, true, false).InputConsistent,
        "excluded bytes cannot support a modified claim");
    invalidComparison = cleanComparison;
    invalidComparison.Observed.clear();
    Check(!AssessImageProof(original, invalidComparison, true, false).InputConsistent,
        "ownership labels without actual compared bytes do not support a claim");
    invalidComparison = cleanComparison;
    invalidComparison.Coverage.LostEvents = 1;
    Check(AssessImageProof(original, invalidComparison, true, false).Matches.Status == L"not_established",
        "lost evidence prevents a complete match claim");
    Check(AssessImageProof(original, cleanComparison, false, false).Matches.Status == L"not_established",
        "matching bytes without mapped identity qualification remain inconclusive");
    invalidComparison = cleanComparison;
    invalidComparison.RelocationBase += 0x10000;
    Check(!AssessImageProof(original, invalidComparison, true, false).InputConsistent,
        "a changed normalization base cannot satisfy the direct recipe proof");
    invalidComparison = cleanComparison;
    invalidComparison.SecondaryImageView = true;
    Check(!AssessImageProof(original, invalidComparison, true, false).InputConsistent,
        "a secondary view needs its own supported proof policy");
    auto unknownPolicy = original;
    unknownPolicy.Policy = L"unknown-original-policy";
    Check(AssessImageProof(unknownPolicy, cleanComparison, true, false).Matches.Status == L"not_established" &&
        AssessImageProof(unknownPolicy, cleanComparison, true, true).Matches.Status == L"supported",
        "unknown original policy requires explicit current reanalysis before proving a claim");
    Check(claimStatus(unknownPolicy, cleanComparison, true, false, L"unfulfilled", L"unfulfilled") &&
        claimStatus(unknownPolicy, cleanComparison, true, true, L"supported", L"contradicted"),
        "common claims do not substitute a current comparison without explicit selection");
    auto missingConfirmation = modified;
    const auto confirmation = std::find_if(missingConfirmation.Reads.begin(), missingConfirmation.Reads.end(), [](const auto& read)
    {
        return read.Address == Source::Base + 0x1000 && read.Length == 4096;
    });
    Check(confirmation != missingConfirmation.Reads.end(), "confirmation control has an original range read");
    if (confirmation != missingConfirmation.Reads.end())
    {
        missingConfirmation.Reads.erase(confirmation);
    }
    Check(AssessImageProof(missingConfirmation, changedComparison, true, true).Differs.Status == L"not_established",
        "current reanalysis cannot invent a missing original confirmation read");
    Check(claimStatus(missingConfirmation, changedComparison, true, true, L"unfulfilled", L"unfulfilled"),
        "one retained difference read cannot confirm a stable changed-byte claim");
    const auto noConfirmationDir = root / L"no-confirmation";
    std::filesystem::create_directory(noConfirmationDir);
    std::filesystem::copy_file(root / L"modified" / (modified.ReferenceSha256 + L".knblob"),
        noConfirmationDir / (modified.ReferenceSha256 + L".knblob"));
    Check(SaveObservationJson((noConfirmationDir / L"recipe.knverify").wstring(), ImageRecipeJson(missingConfirmation), &error),
        "preserve missing confirmation as an explicit current-reanalysis fixture");
    auto wrongBytes = original;
    for (auto& read : wrongBytes.Reads)
    {
        if (read.Address == Source::Base + 0x2000)
        {
            read.Result.Spans.front().Bytes.front() ^= 1;
        }
    }
    Check(AssessImageProof(wrongBytes, cleanComparison, true, false).Matches.Status == L"not_established",
        "comparison bytes must be backed by a matching retained read");
    auto cancelledBytes = original;
    for (auto& read : cancelledBytes.Reads)
    {
        read.Result.CancellationObserved = true;
    }
    Check(AssessImageProof(cancelledBytes, cleanComparison, true, false).Matches.Status == L"not_established",
        "cancelled retained reads do not satisfy claim requirements");
    ImageVerificationRecipe loaded;
    const auto encoded = ImageRecipeJson(modified);
    Check(ParseImageRecipe(encoded, &loaded, &error) && ImageRecipeJson(loaded) == encoded, "canonical recipe round trip");
    Check(!ParseImageRecipe(encoded + L" ", &loaded, &error) && !ParseImageRecipe(encoded.substr(0, encoded.size() - 1), &loaded, &error),
        "noncanonical or truncated recipe rejected");
    Source unstable = clean;
    unstable.Memory[0x1150] ^= 1;
    unstable.Unstable = true;
    ImageVerificationRecipe unstableRecipe;
    Check(capture(L"unstable", unstable, 0x1000, &unstableRecipe) &&
        unstableRecipe.RecordedResult.find(L"live_bytes_unstable_or_unreadable") != std::wstring::npos,
        "different repeated reads remain distinct rather than collapsing to one snapshot");
    Source sparse = clean;
    sparse.Missing = true;
    ImageVerificationRecipe sparseRecipe;
    Check(capture(L"sparse", sparse, 0x1000, &sparseRecipe) &&
        std::any_of(sparseRecipe.Reads.begin(), sparseRecipe.Reads.end(), [](const auto& r)
        {
            return r.Result.State == ObservationReadState::Partial && r.Result.Spans.size() == 2 && !r.Result.Spans.front().Bytes.empty();
        }), "partial spans retain bytes and unavailable-state evidence");
    Source wrongPdb = clean;
    wrongPdb.Memory[0x3044] ^= 1;
    ImageVerificationRecipe wrongRecipe;
    Check(capture(L"wrong-pdb", wrongPdb, 0x1000, &wrongRecipe) &&
        wrongRecipe.RecordedResult.find(L"live_image_identity_mismatch") != std::wstring::npos,
        "wrong mapped PDB identity never becomes a qualified code comparison");
    Source alias = clean;
    const uint64_t ambiguous = 0x190000000ull;
    std::memcpy(alias.Memory.data() + 0x80 + offsetof(IMAGE_NT_HEADERS64, OptionalHeader.ImageBase), &ambiguous, 8);
    ImageVerificationRecipe aliasRecipe;
    Check(capture(L"alias", alias, 0x1000, &aliasRecipe) &&
        aliasRecipe.RecordedResult.find(L"live_image_relocation_base_ambiguous") != std::wstring::npos,
        "unproved secondary relocation basis remains unsupported");
    Source changedHeader;
    Fixture(&changedHeader);
    changedHeader.Memory[0x1150] ^= 1;
    changedHeader.ChangeHeaderBase = true;
    ImageVerificationRecipe changedHeaderRecipe;
    Check(capture(L"header-changed", changedHeader, 0x1000, &changedHeaderRecipe) &&
        changedHeaderRecipe.RecordedResult.find(L"image_identity_changed_during_compare") != std::wstring::npos &&
        changedHeaderRecipe.RecordedResult.find(L"owned_unverified") != std::wstring::npos,
        "individually allowed but changed header bases invalidate the comparison");
    const auto unstableAnalysis = ReplayImageRecipe((root / L"unstable").wstring(), true, &error);
    Check(unstableAnalysis.Status == L"reanalyzed" &&
        unstableAnalysis.CurrentResult.find(L"owned_unverified") != std::wstring::npos,
        "current reanalysis cannot merge conflicting repeated byte observations into a clean result");
    auto invalid = modified;
    invalid.Reads.front().Result.SourceId = L"different-source";
    Check(ImageRecipeJson(invalid).empty(), "complete reads cannot cross source identities");
    invalid = sparseRecipe;
    for (auto& read : invalid.Reads)
    {
        if (read.Result.State == ObservationReadState::Partial)
        {
            read.Result.SourceId = L"different-source";
        }
    }
    Check(ImageRecipeJson(invalid).empty(), "partial reads with retained bytes cannot cross source identities");
    invalid = sparseRecipe;
    for (auto& read : invalid.Reads)
    {
        if (read.Result.State == ObservationReadState::Partial)
        {
            read.Result.Consistency = L"different-consistency";
        }
    }
    Check(ImageRecipeJson(invalid).empty(), "partial reads with retained bytes cannot cross consistency models");
    invalid = modified;
    invalid.Reads.back().Result.StartedTick = 0;
    Check(ImageRecipeJson(invalid).empty(), "backward acquisition intervals are rejected");
    invalid = modified;
    invalid.Reads.front().Result.Spans.front().Bytes.clear();
    Check(ImageRecipeJson(invalid).empty(), "complete reads require their exact original bytes");
    invalid = modified;
    invalid.ImageBase = 0x0000800000000000ull;
    Check(ImageRecipeJson(invalid).empty(), "noncanonical image base cannot become a replayable typed claim");
    invalid = modified;
    invalid.Reads.front().Address = 0x0000800000000000ull;
    invalid.Reads.front().Result.Spans.front().Address = invalid.Reads.front().Address;
    Check(ImageRecipeJson(invalid).empty(), "complete raw spans must belong to the declared address width");
    const auto directory = root / L"modified";
    std::wstring originalPublication;
    Check(ReadAnalystSnapshot((directory / L"recipe.knverify").wstring(), &originalPublication, &error, ImageClaimPublicationMaxBytes),
        "retain the exact committed root before legacy mutation controls");
    Check(!CaptureImageRecipe(image.wstring(), clean, Source::Base, 0x1000, 4096, directory.wstring(), &loaded, &error),
        "capture refuses an existing directory");
    auto rewritten = modified;
    rewritten.Policy = L"kn.executable_page.direct.unknown";
    WriteRecipe(directory, rewritten);
    Check(ReplayImageRecipe(directory.wstring(), false, &error).Status == L"original_policy_unavailable",
        "missing old policy does not silently select the current policy");
    auto reanalysis = ReplayImageRecipe(directory.wstring(), true, &error);
    Check(reanalysis.Status == L"reanalyzed" && reanalysis.CurrentResult == modified.RecordedResult,
        "explicit current reanalysis preserves the original result separately");
    rewritten = modified;
    rewritten.Reads.erase(rewritten.Reads.begin());
    WriteRecipe(directory, rewritten);
    Check(ReplayImageRecipe(directory.wstring(), false, &error).Status == L"recorded_read_set_mismatch",
        "missing ordered reads prevent an original-policy success");
    rewritten = modified;
    rewritten.Normalization = L"{}";
    WriteRecipe(directory, rewritten);
    Check(ReplayImageRecipe(directory.wstring(), false, &error).Status == L"normalization_mismatch",
        "altered normalization inputs are not trusted despite a recomputed envelope hash");
    rewritten = modified;
    rewritten.RecordedResult = L"{}";
    WriteRecipe(directory, rewritten);
    Check(ReplayImageRecipe(directory.wstring(), false, &error).Status == L"recorded_result_mismatch",
        "stored verdict is independently recomputed rather than echoed");
    const auto originalPublicationBytes = mcpjson::WideToUtf8(originalPublication);
    Write(directory / L"recipe.knverify", std::vector<uint8_t>(originalPublicationBytes.begin(), originalPublicationBytes.end()));
    Check(ReplayImageRecipe(directory.wstring(), false, &error).OriginalClaimStatus == L"reproduced",
        "mutation cleanup restores the original publication rather than a downgraded recipe");
    Write(image, std::vector<uint8_t>{0, 1, 2});
    Check(ReplayImageRecipe(directory.wstring(), false, &error).Status == L"replayed",
        "changing the original image path cannot change retained reference replay");
    Write(image, disk);
    const auto blob = directory / (modified.ReferenceSha256 + L".knblob");
    auto corrupt = disk;
    corrupt[0x500] ^= 1;
    Write(blob, corrupt);
    Check(ReplayImageRecipe(directory.wstring(), false, &error).Status == L"reference_corrupt",
        "corrupt reference bytes cannot reuse the recorded verdict");
    Write(blob, disk);
    const auto moved = directory / L"moved.knblob";
    std::filesystem::rename(blob, moved);
    Check(ReplayImageRecipe(directory.wstring(), false, &error).Status == L"reference_missing_or_unreadable",
        "missing exact reference is unavailable, not matching");
    std::filesystem::rename(moved, blob);
    ReferenceArtifact lease;
    Check(lease.Open(image.wstring(), &error) && lease.Bytes() == disk && lease.Unchanged(), "reference lease binds exact stable bytes");
    HANDLE writer = CreateFileW(image.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, 0, nullptr);
    Check(writer == INVALID_HANDLE_VALUE, "active reference lease denies replacement writes");
    if (writer != INVALID_HANDLE_VALUE)
    {
        CloseHandle(writer);
    }
    Check(!PublishReferenceArtifact(blob.wstring(), disk, &error), "blob publication preserves an existing content path");
    Check(ReplayImageRecipe((root / L"absent").wstring(), false, &error).Status == L"recipe_unavailable_or_corrupt",
        "incomplete publication has no committed recipe");
    Source mappingFixture;
    Fixture(&mappingFixture);
    Check(TestProcessImageMappings(root, image, mappingFixture.Memory), "native process mapping observations and replay");
    std::cout << "[image.recipe] passed=" << Passed << " failed=" << Failed << " corpus=synthetic\n";
    return Failed == 0 ? 0 : 1;
}
