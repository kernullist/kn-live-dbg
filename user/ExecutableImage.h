#pragma once

#include <Windows.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <set>
#include <string>
#include <vector>

// Shared PE/reference parsing extracted from the hunt deep-image engine.
namespace executable_image
{
    std::wstring NormalizeReferencePath(const std::wstring& path);

    struct DiskPeSection
    {
        std::wstring Name;
        uint32_t VirtualAddress = 0;
        uint32_t VirtualSize = 0;
        uint32_t PointerToRawData = 0;
        uint32_t SizeOfRawData = 0;
        uint32_t Characteristics = 0;
        bool Executable = false;
        bool Writable = false;
    };

    struct DiskPeMutableRange
    {
        uint32_t Rva = 0;
        uint32_t Size = 0;
    };

    struct DiskPeBaseRelocation
    {
        uint32_t Rva = 0;
        uint32_t Width = 0;
    };

    // A finite set of in-image REL32 destinations, not an assertion about
    // which CPU feature branch the loader selected. External thunk targets
    // and unsupported record forms remain excluded.
    struct DiskPeRel32Override
    {
        uint32_t Rva = 0;
        uint32_t OriginalRva = 0;
        std::vector<uint32_t> Targets;
    };

    // Diagnostic only. Comparison eligibility uses the existing metadata
    // checks. Do not export unrecognized numeric symbols or file offsets.
    enum class DynamicRelocationStatus : uint8_t
    {
        NotChecked,
        NoTableReported,
        Parsed,
        LoadConfigUnavailable,
        LocationInvalid,
        HeaderUnavailable,
        TableLimit,
        TableUnavailable,
        UnsupportedVersion,
        InvalidTable,
        UnsupportedGuardImport,
        UnsupportedSymbol,
        OverrideRejected,
        OverlappingFixups,
        RangeInvalid,
    };

    inline const wchar_t* DynamicRelocationName(DynamicRelocationStatus status)
    {
        switch (status)
        {
        case DynamicRelocationStatus::NotChecked:
            return L"not_checked";
        case DynamicRelocationStatus::NoTableReported:
            return L"no_table_reported";
        case DynamicRelocationStatus::Parsed:
            return L"parsed";
        case DynamicRelocationStatus::LoadConfigUnavailable:
            return L"load_config_unavailable";
        case DynamicRelocationStatus::LocationInvalid:
            return L"location_invalid";
        case DynamicRelocationStatus::HeaderUnavailable:
            return L"header_unavailable";
        case DynamicRelocationStatus::TableLimit:
            return L"table_limit";
        case DynamicRelocationStatus::TableUnavailable:
            return L"table_unavailable";
        case DynamicRelocationStatus::UnsupportedVersion:
            return L"unsupported_version";
        case DynamicRelocationStatus::InvalidTable:
            return L"invalid_table";
        case DynamicRelocationStatus::UnsupportedGuardImport:
            return L"unsupported_guard_import";
        case DynamicRelocationStatus::UnsupportedSymbol:
            return L"unsupported_symbol";
        case DynamicRelocationStatus::OverrideRejected:
            return L"override_rejected";
        case DynamicRelocationStatus::OverlappingFixups:
            return L"overlapping_fixups";
        case DynamicRelocationStatus::RangeInvalid:
            return L"range_invalid";
        default:
            return L"unknown";
        }
    }

    struct DiskPeMetadata
    {
        BY_HANDLE_FILE_INFORMATION FileIdentity = {};
        FILE_BASIC_INFO FileBasicIdentity = {};
        bool HasFileIdentity = false;
        bool HasFileBasicIdentity = false;
        uint64_t ImageBase = 0;
        uint32_t EntryPointRva = 0;
        uint32_t TimeDateStamp = 0;
        uint32_t CheckSum = 0;
        uint16_t Machine = 0;
        uint16_t OptionalMagic = 0;
        std::array<IMAGE_DATA_DIRECTORY, IMAGE_NUMBEROF_DIRECTORY_ENTRIES> DataDirectories{};
        uint32_t DebugDirectoryRva = 0;
        uint32_t DebugDirectorySize = 0;
        uint32_t PdbRva = 0;
        // Source record extent for bounded artifact-name discovery. This is not
        // part of the image comparison/normalization proof contract.
        uint32_t PdbRecordBytes = 0;
        uint32_t PdbAge = 0;
        GUID PdbGuid = {};
        bool HasPdbIdentity = false;
        uint32_t FirstExecutableSectionRva = 0;
        uint32_t SizeOfHeaders = 0;
        uint32_t SizeOfImage = 0;
        bool HasEntryPoint = false;
        bool HasExecutableSection = false;
        bool ManagedImage = false;
        bool ManagedIlOnly = false;
        std::vector<DiskPeSection> Sections;
        std::set<uint32_t> RelocationPages;
        std::vector<DiskPeBaseRelocation> BaseRelocations;
        std::vector<DiskPeMutableRange> CrossPageRelocationRanges;
        std::vector<DiskPeMutableRange> LoaderMutableRanges;
        std::vector<DiskPeMutableRange> DynamicRelocationRanges;
        std::vector<DiskPeRel32Override> Rel32Overrides;
        uint32_t BaserelocRva = 0;
        uint32_t BaserelocSize = 0;
        bool BaseRelocationTablePresent = false;
        bool BaseRelocationTableComplete = true;
        bool DynamicRelocationTablePresent = false;
        bool DynamicRelocationTableComplete = true;
        DynamicRelocationStatus DynamicRelocation = DynamicRelocationStatus::NotChecked;
    };

    bool ReadFileBytesAt(HANDLE file, uint64_t offset, uint32_t length, std::vector<uint8_t>* bytes);
    bool RvaToRawOffset(const DiskPeMetadata& metadata, uint32_t rva, uint64_t* rawOffset);
    const DiskPeSection* FindDiskSectionForRva(const DiskPeMetadata& metadata, uint32_t rva);
    // The complete interval must be backed by bytes in one declared header or section.
    inline bool FileBackedRvaRange(const DiskPeMetadata& pe, uint32_t rva, uint32_t length, uint64_t& offset)
    {
        if (!rva || !length || rva >= pe.SizeOfImage || length > pe.SizeOfImage - rva) { return false; }
        if (rva < pe.SizeOfHeaders)
        {
            offset = rva;
            return length <= pe.SizeOfHeaders - rva;
        }
        const auto* section = FindDiskSectionForRva(pe, rva);
        if (!section) { return false; }
        const auto delta = rva - section->VirtualAddress;
        const auto span = (std::min)(section->SizeOfRawData, section->VirtualSize);
        if (delta >= span || length > span - delta) { return false; }
        offset = static_cast<uint64_t>(section->PointerToRawData) + delta;
        return true;
    }
    bool ReadDiskBytesForRva(
        HANDLE file,
        const DiskPeMetadata& metadata,
        uint32_t rva,
        uint32_t length,
        std::vector<uint8_t>* bytes);
    bool BytesAreAllZero(
        const std::vector<uint8_t>& bytes);
    void PopulateRelocationPages(
        HANDLE file,
        DiskPeMetadata* metadata,
        uint32_t relocRva,
        uint32_t relocSize);
    void AddLoaderMutableRange(
        std::vector<DiskPeMutableRange>* ranges,
        uint32_t rva,
        uint32_t size);
    void AddLoaderMutableDirectoryRanges(
        std::vector<DiskPeMutableRange>* ranges,
        const IMAGE_DATA_DIRECTORY* directories,
        uint32_t count);
    bool AddDynamicRelocationRange(
        std::vector<DiskPeMutableRange>* ranges,
        uint32_t rva,
        uint32_t size);
    bool ParseFunctionOverrideBaseRelocations(
        const uint8_t* bytes,
        size_t size,
        uint32_t sizeOfImage,
        std::vector<DiskPeMutableRange>* ranges,
        std::vector<uint32_t>* rel32Rvas = nullptr);
    bool ParseFunctionOverrideDynamicRelocations(
        const uint8_t* bytes,
        size_t size,
        uint32_t sizeOfImage,
        std::vector<DiskPeMutableRange>* ranges,
        std::vector<DiskPeRel32Override>* overrides = nullptr);
    bool ParseDynamicRelocationTable(
        const std::vector<uint8_t>& bytes,
        bool pe64,
        uint32_t sizeOfImage,
        std::vector<DiskPeMutableRange>* ranges,
        std::vector<DiskPeRel32Override>* overrides = nullptr,
        DynamicRelocationStatus* status = nullptr);
    void PopulateDynamicRelocationRanges(
        HANDLE file,
        DiskPeMetadata* metadata,
        uint32_t loadConfigRva,
        uint32_t loadConfigSize,
        bool pe64);
    bool ReadDiskPeMetadata(const std::wstring& rawPath, DiskPeMetadata* metadata, std::wstring* error);
    // Dedicated preparation worker: check cancellation between file reads and
    // reject partial metadata after cancellation. Native calls remain cooperative.
    bool ReadDiskPeMetadataCancelable(const std::wstring& rawPath, DiskPeMetadata* metadata,
        std::wstring* error, const std::atomic<bool>& stop);
    // Reopens the supplied file object with an independent cursor; never resolves a path.
    bool ReadDiskPeMetadataHandle(HANDLE source, DiskPeMetadata* metadata, std::wstring* error);
    // Identity-only metadata: stops after bounded headers/sections/RSDS. Does
    // not populate managed-image, base-relocation or dynamic-relocation facts.
    bool ReadDiskPeIdentityHandle(HANDLE source, DiskPeMetadata* metadata, std::wstring* error);
    // Approved inherited handle: do not reopen under the parser's reduced token.
    // The shared file object's implicit cursor is not preserved; reads use offsets.
    bool ReadApprovedDiskPeIdentityHandle(HANDLE source, DiskPeMetadata* metadata, std::wstring* error);
    enum class DiskIdentityResult { Unavailable, Different, Same };
    DiskIdentityResult CompareDiskFileIdentity(HANDLE file, const DiskPeMetadata& metadata);
    bool DiskFileIdentityMatches(
        HANDLE file,
        const DiskPeMetadata& metadata);
    bool DiskReferenceIdentityMatches(const std::wstring& path, const DiskPeMetadata& metadata);
    bool ApplyBaseRelocationsToDiskPage(
        const DiskPeMetadata& metadata,
        uint32_t pageRva,
        uint64_t imageDelta,
        std::vector<uint8_t>* pageBytes,
        std::vector<uint8_t>* nextPageBytes);
    bool CopyRawBytesIntoMappedPage(
        HANDLE file,
        uint64_t rawOffset,
        uint64_t pageOffset,
        uint64_t length,
        std::vector<uint8_t>* page);
    bool ReadDiskPageForRva(
        const std::wstring& rawPath,
        const DiskPeMetadata& metadata,
        uint32_t rva,
        std::vector<uint8_t>* page,
        std::wstring* error,
        // Optional read-only batch handle. The caller must qualify its file
        // identity before and after the batch and keep writes/deletes denied.
        HANDLE verifiedFile = INVALID_HANDLE_VALUE);
}
