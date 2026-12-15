#pragma once
#include "../user/ExecutableImageVerifier.h"
#include <cstring>
#include <future>
#include <thread>

// This collector only compares a deterministic, non-loaded test image. It
// receives a read handle, never a path, address or target process argument.
namespace user_module_workload
{
    class ImageLoad
    {
        static constexpr uint32_t MiB = 1024 * 1024;
        static constexpr uint32_t Slice = 2 * MiB;
        static constexpr uint32_t Rva = 4096, Raw = 512;
        static constexpr uint64_t Base = 0x180000000ull;
        ReferenceArtifact File;
        executable_image::DiskPeMetadata Metadata;
        std::vector<uint8_t> Image;
        std::atomic<bool> Stop{false};
        std::thread Worker;
        std::vector<std::pair<int64_t, int64_t>> Slices;
        uint32_t Bytes = 0, Passes = 0;
        int64_t StopObserved = 0;
        bool Started = false, Stopped = false, Failed = false;

        static int64_t Counter()
        {
            LARGE_INTEGER value{};
            if (!QueryPerformanceCounter(&value)) { throw std::runtime_error("image clock unavailable"); }
            return value.QuadPart;
        }

        void Run(std::promise<bool> ready) noexcept
        {
            bool announced = false;
            try
            {
                const ObservationReader reader = [&](uint64_t at, size_t count, std::vector<uint8_t>* out)
                {
                    if (at < Base || at - Base >= Image.size() || count > Image.size() - (at - Base)) { return false; }
                    const auto p = Image.data() + size_t(at - Base);
                    out->assign(p, p + count);
                    return true;
                };
                const auto start = GetTickCount64();
                do
                {
                    ExecutableSweep sweep;
                    if (!sweep.Initialize(Metadata) || sweep.Coverage.RequestedBytes != Bytes)
                    { throw std::runtime_error("bad fixture ranges"); }
                    for (uint32_t offset = 0; offset < Bytes; offset += Slice)
                    {
                        if (Slices.size() >= 32768 || GetTickCount64() - start > 60000)
                        { throw std::runtime_error("image work limit"); }
                        const auto begin = Counter();
                        const auto pages = AdvanceExecutableSweep(File.Path(), Metadata, Base, reader, Slice / 4096,
                            GetTickCount64(), &sweep);
                        const auto end = Counter();
                        if (pages.empty() || sweep.Coverage.ComparedBytes != offset + Slice ||
                            sweep.NextRange != (offset + Slice) / 4096 ||
                            !std::all_of(pages.begin(), pages.end(), [](const auto& page)
                                { return page.Ownership == CodeOwnership::OwnedVerified; }))
                        { throw std::runtime_error("incomplete fixture comparison"); }
                        Slices.emplace_back(begin, end);
                        if (!announced) { ready.set_value(true); announced = true; }
                    }
                    if (!sweep.Coverage.Complete() || sweep.CompletedCycles != 1)
                    { throw std::runtime_error("incomplete image pass"); }
                    ++Passes;
                } while (!Stop.load());
                StopObserved = Counter();
            }
            catch (...)
            {
                Failed = true;
                if (!announced) { ready.set_value(false); }
            }
        }

        void Join()
        {
            Stop.store(true);
            if (Worker.joinable()) { Worker.join(); }
        }

    public:
        ~ImageLoad() { Join(); }
        bool Complete() const { return Stopped; }

        std::wstring Prepare(HANDLE file)
        {
            if (!File.OpenResidentLocalHandle(file, nullptr, 32 * MiB + Raw))
            { throw std::runtime_error("unavailable image fixture"); }
            const auto& data = File.Bytes();
            if (data.size() != 4 * MiB + Raw && data.size() != 32 * MiB + Raw)
            { throw std::runtime_error("unsupported fixture length"); }
            Bytes = static_cast<uint32_t>(data.size() - Raw);
            // Independently reconstruct the expected input before invoking the parser.
            std::array<uint8_t, Raw> header{};
            IMAGE_DOS_HEADER dos{};
            dos.e_magic = IMAGE_DOS_SIGNATURE;
            dos.e_lfanew = 128;
            IMAGE_NT_HEADERS64 nt{};
            nt.Signature = IMAGE_NT_SIGNATURE;
            nt.FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
            nt.FileHeader.NumberOfSections = 1;
            nt.FileHeader.SizeOfOptionalHeader = sizeof(nt.OptionalHeader);
            nt.OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
            nt.OptionalHeader.ImageBase = Base;
            nt.OptionalHeader.AddressOfEntryPoint = Rva;
            nt.OptionalHeader.SizeOfHeaders = Raw;
            nt.OptionalHeader.SizeOfImage = Rva + Bytes;
            nt.OptionalHeader.SectionAlignment = Rva;
            nt.OptionalHeader.FileAlignment = Raw;
            nt.OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
            IMAGE_SECTION_HEADER section{};
            section.VirtualAddress = Rva;
            section.Misc.VirtualSize = section.SizeOfRawData = Bytes;
            section.PointerToRawData = Raw;
            section.Characteristics = IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
            std::memcpy(header.data(), &dos, sizeof(dos));
            std::memcpy(header.data() + 128, &nt, sizeof(nt));
            std::memcpy(header.data() + 128 + sizeof(nt), &section, sizeof(section));
            if (!std::equal(header.begin(), header.end(), data.begin()))
            { throw std::runtime_error("unexpected fixture header"); }
            Image.resize(Rva + Bytes);
            std::copy(header.begin(), header.end(), Image.begin());
            for (uint32_t i = 0; i < Bytes; ++i)
            {
                Image[Rva+i] = static_cast<uint8_t>(i);
                if (Image[Rva+i] != data[Raw+i]) { throw std::runtime_error("unexpected fixture data"); }
            }
            if (!executable_image::ReadDiskPeMetadataHandle(file, &Metadata, nullptr))
            { throw std::runtime_error("invalid fixture metadata"); }
            return L",\"sweep_fixture_sha256\":\"" + File.Sha256() +
                L"\",\"sweep_file_id\":\"" + File.FileIdentity() + L"\"";
        }

        std::wstring Begin(bool active)
        {
            if (Started) { throw std::runtime_error("duplicate image start"); }
            Started = true;
            if (active)
            {
                std::promise<bool> promise;
                auto ready = promise.get_future();
                Worker = std::thread(&ImageLoad::Run, this, std::move(promise));
                if (!ready.get()) { throw std::runtime_error("first comparison failed"); }
            }
            return std::wstring(L"{\"kind\":\"image_begin\",\"active\":") + (active ? L"true}" : L"false}");
        }

        std::wstring End()
        {
            if (!Started || Stopped) { throw std::runtime_error("unexpected image stop"); }
            const auto requested = Counter();
            Join();
            const auto joined = Counter();
            if (Failed || !File.Unchanged()) { throw std::runtime_error("image run failed"); }
            Stopped = true;
            std::wstring result = L"{\"kind\":\"image_end\",\"requested_qpc\":" + std::to_wstring(requested) +
                L",\"observed_stop_qpc\":" + std::to_wstring(StopObserved) + L",\"joined_qpc\":" + std::to_wstring(joined) +
                L",\"sweep_passes\":" + std::to_wstring(Passes) +
                L",\"sweep_slices\":[";
            bool first = true;
            for (const auto& interval : Slices)
            {
                if (!first) { result += L","; }
                first = false;
                result += L"[" + std::to_wstring(interval.first) + L"," + std::to_wstring(interval.second) + L"]";
            }
            return result + L"]}";
        }
    };
}
