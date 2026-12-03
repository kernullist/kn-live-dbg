#include "EtlDriverMetadata.h"
#include "EtlKernelPaths.h"
#include "EtlReferenceBuild.h"
#include "PeFixedVersion.h"
#include "PeEmbeddedSignature.h"
#include "SavedEtlInput.h"

namespace etl_platform
{
    using namespace etl_profile;
    using mcpjson::Quote;
    using kernel_records::EqualName;

    namespace
    {
        std::wstring_view Leaf(std::wstring_view path)
        {
            const auto slash = path.find_last_of(L"\\/");
            return slash == path.npos ? path : path.substr(slash + 1);
        }

        const wchar_t* Bool(bool value) { return value ? L"true" : L"false"; }
        const wchar_t* Bool(std::optional<bool> value) { return value ? Bool(*value) : L"null"; }
        std::wstring Version(std::optional<uint64_t> value) { return value ? Quote(pe_version::Text(*value)) : L"null"; }

        struct ComparedFields
        {
            std::optional<bool> machine, size, stamp, checksum, rsds, version;
            bool Disagree() const
            {
                return machine == false || size == false || stamp == false || checksum == false || rsds == false || version == false;
            }
            bool Agree() const { return machine == true && size == true && stamp == true && checksum == true && rsds == true && version == true; }
            std::wstring Json() const
            {
                return std::wstring(L"{\"machine\":") + Bool(machine) + L",\"image_size\":" + Bool(size) + L",\"coff_stamp\":" + Bool(stamp) +
                    L",\"pe_checksum\":" + Bool(checksum) + L",\"rsds_guid_and_age\":" + Bool(rsds) + L",\"fixed_file_version\":" + Bool(version) + L"}";
            }
        };

        struct CatalogReference
        {
            const wchar_t* status = L"catalog_unavailable";
            std::wstring expected, digest;
            uint64_t bytes = 0;
            bool pinned = false;
            pe_signature::Evidence membership{L"null"};

            std::wstring Json() const
            {
                return L"{\"status\":" + Quote(status) + L",\"expected_sha256\":" + Quote(expected) +
                    L",\"supplied_sha256\":" + (digest.empty() ? L"null" : Quote(digest)) +
                    L",\"bytes\":" + (digest.empty() ? L"null" : std::to_wstring(bytes)) +
                    L",\"pin_revalidated\":" + Bool(pinned) + L",\"membership\":" + membership.json + L"}";
            }
        };

        CatalogReference ReadCatalogReference(const PinnedFile& pin, const SchemaArtifact* image)
        {
            CatalogReference result;
            result.expected = pin.digest;
            SavedEtlInput catalog;
            if (!catalog.OpenForHandleReads(pin.path, 64ull << 20)) { return result; }
            result.digest = catalog.File.Sha256;
            result.bytes = catalog.File.Bytes();
            if (result.digest != pin.digest) { result.status = L"digest_mismatch"; return result; }
            result.status = L"read";
            if (image) { result.membership = pe_signature::ReadCatalog(*image, catalog.File); }
            result.pinned = catalog.Revalidated();
            if (!result.pinned) { result.status = L"catalog_changed"; result.membership = {L"null"}; }
            return result;
        }

        struct Reference
        {
            const wchar_t* status = L"reference_unavailable";
            std::wstring expected, digest, fields = L"null";
            uint64_t bytes = 0;
            bool pinned = false;
            ComparedFields comparison;
            std::optional<pe_signature::Evidence> signature;
            std::optional<CatalogReference> catalog;
            std::wstring Json() const
            {
                return L"{\"status\":" + Quote(status) + L",\"expected_sha256\":" + Quote(expected) + L",\"supplied_sha256\":" +
                    (digest.empty() ? L"null" : Quote(digest)) + L",\"bytes\":" + (digest.empty() ? L"null" : std::to_wstring(bytes)) +
                    L",\"pin_revalidated\":" + Bool(pinned) + L",\"pe_fields\":" + fields + L",\"compared_fields\":" + comparison.Json() +
                    (signature ? L",\"embedded_signature\":" + signature->json : L"") +
                    (catalog ? L",\"catalog_reference\":" + catalog->Json() : L"") + L"}";
            }
        };

        Reference ReadReference(const PinnedFile& pin, const PlatformOrigin& origin, const ImageEvent* image,
            const BuildEndpoint& endpoint, std::optional<uint64_t> version, const DriverRequest& request)
        {
            Reference r;
            r.expected = pin.digest;
            if (request.verifySignature) { r.signature = pe_signature::Evidence{L"null"}; }
            SavedEtlInput input;
            if (input.OpenForHandleReads(pin.path, 512ull << 20))
            {
                r.digest = input.File.Sha256;
                r.bytes = input.File.Bytes();
                if (r.digest != r.expected) { r.status = L"digest_mismatch"; }
            }
            const bool matchesPin = !r.digest.empty() && r.digest == r.expected;
            executable_image::DiskPeMetadata pe;
            const bool validPe = matchesPin && executable_image::ReadApprovedDiskPeIdentityHandle(input.File.Handle(), &pe, nullptr);
            if (matchesPin && !validPe) { r.status = L"invalid_pe"; }
            if (validPe)
            {
                r.status = L"read";
                if (request.verifySignature) { r.signature = pe_signature::Read(input.File, pe); }
                const auto fixed = pe_version::Read(input.File, pe);
                const auto cv = ReadReferenceBuild(input.File, pe);
                const auto lang = [](std::optional<WORD> v) { return v ? std::to_wstring(*v) : L"null"; };
                r.fields = L"{\"machine\":" + std::to_wstring(pe.Machine) + L",\"image_bytes\":" + std::to_wstring(pe.SizeOfImage) +
                    L",\"coff_stamp\":" + std::to_wstring(pe.TimeDateStamp) + L",\"pe_checksum\":" + std::to_wstring(pe.CheckSum) +
                    L",\"codeview_status\":" + Quote(cv.status) + L",\"rsds_guid\":" + (cv.valid ? PeGuidJson(cv.guid) : L"null") +
                    L",\"rsds_age\":" + (cv.valid ? std::to_wstring(cv.age) : L"null") + L",\"version_resource_status\":" + Quote(fixed.status) +
                    L",\"languages_read\":" + std::to_wstring(fixed.languages) + L",\"first_language\":" + lang(fixed.firstLanguage) +
                    L",\"first_fixed_version\":" + Version(fixed.first) + L",\"conflicting_language\":" + lang(fixed.conflictLanguage) +
                    L",\"conflicting_fixed_version\":" + Version(fixed.conflict) + L",\"fixed_file_version\":" + Version(fixed.version) + L"}";
                if (image)
                {
                    if (auto machine = PeMachine(origin.cpuArchitecture); machine && origin.cpuWidthConsistent)
                    { r.comparison.machine = pe.Machine == machine && PeMachineWidth(pe.Machine) == image->width &&
                        pe.OptionalMagic == (image->width == 8 ? IMAGE_NT_OPTIONAL_HDR64_MAGIC : IMAGE_NT_OPTIONAL_HDR32_MAGIC); }
                    r.comparison.size = pe.SizeOfImage == image->size;
                    if (BuildStampPresent(image->stamp)) { r.comparison.stamp = pe.TimeDateStamp == image->stamp; }
                    if (image->checksum) { r.comparison.checksum = pe.CheckSum == image->checksum; }
                    if (endpoint.qualified && endpoint.rsds.first->age && cv.valid && cv.age)
                    { r.comparison.rsds = cv.age == endpoint.rsds.first->age && IsEqualGUID(cv.guid, endpoint.rsds.first->guid); }
                    if (version && fixed.version) { r.comparison.version = version == fixed.version; }
                }
            }
            if (request.catalog) { r.catalog = ReadCatalogReference(*request.catalog, validPe ? &input.File : nullptr); }
            r.pinned = matchesPin && input.Revalidated();
            if (matchesPin && !r.pinned)
            {
                r.status = L"reference_changed"; r.fields = L"null"; r.comparison = {};
                if (request.verifySignature) { r.signature = pe_signature::Evidence{L"null"}; }
                if (r.catalog) { r.catalog->membership = {L"null"}; }
            }
            return r;
        }
    }

    bool ValidDriverName(std::wstring_view s)
    {
        if (s.size() <= 4 || s.size() > 255 || !EqualName(s.substr(s.size() - 4), L".sys") ||
            s.find_first_of(L"\\/:*?\"<>|") != s.npos) { return false; }
        return std::none_of(s.begin(), s.end(), [](wchar_t c) { return c < 32; }) &&
            WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr) > 0;
    }

    std::wstring DriverVersionRow::Json() const
    {
        return L"{\"row\":" + witness.Json() + L",\"raw_timestamp\":" + Quote(std::to_wstring(tick)) +
            L",\"header_pid\":" + (pid != ULONG_MAX ? std::to_wstring(pid) : L"null") +
            L",\"layout_decoded\":" + Bool(layout) + L",\"original_name_matches\":" + (layout ? Bool(nameMatches) : L"null") +
            L",\"image_bytes\":" + (layout ? std::to_wstring(size) : L"null") +
            L",\"coff_stamp\":" + (layout ? std::to_wstring(stamp) : L"null") + L",\"bin_file_version\":" +
            Version(layout ? binaryVersion : std::nullopt) + L"}";
    }

    void DriverScan::Observe(const EVENT_RECORD& e, ULONG ordinal)
    {
        if (ordinal == selection.record) { selectionIssue = L"selected_record_not_driver"; }
        if (IsEqualGUID(e.EventHeader.ProviderId, ImageProvider))
        {
            const auto before = images.events.size();
            images.Observe(e, ordinal);
            if (ordinal != selection.record) { return; }
            ImageEvent image;
            const BYTE* name = nullptr;
            if (DecodeImage(e, ordinal, image, name) != Match::Decoded) { selectionIssue = L"unsupported_loader_record"; return; }
            std::wstring path(image.nameUnits, L'\0');
            if (!path.empty()) { std::memcpy(path.data(), name, path.size() * sizeof(wchar_t)); }
            if (image.pid || !EqualName(Leaf(path), selection.name)) { return; }
            selected = image;
            loader = ImageRecordWitness::Capture(e, ordinal);
            selectionIssue = images.events.size() == before ? L"loader_retention_limit" : nullptr;
        }
        else if (selection.record && IsEqualGUID(e.EventHeader.ProviderId, ImageIdProvider))
        {
            if (e.EventHeader.EventDescriptor.Opcode == 64)
            {
                if (e.EventHeader.ProcessId && e.EventHeader.ProcessId != ULONG_MAX) { return; }
                if (versions.size() == MaxBuildEvents) { ++omittedVersions; return; }
                versions.push_back(DecodeDriverVersion(e, ordinal, selection.name));
                return;
            }
            const auto before = builds.events.size();
            builds.Observe(e, ordinal);
            if (builds.events.size() != before && !builds.events.back().pid)
            { buildRows.emplace(ordinal, ImageRecordWitness::Capture(e, ordinal)); }
        }
    }

    PlatformComparison DriverScan::Compare(const PlatformOrigin& origin)
    {
        PlatformComparison out;
        ULONG otherPid = 0, count = 0;
        std::wstring ordinals = L"[";
        for (const auto& image : images.events)
        {
            if (!EqualName(Leaf(images.Name(image)), selection.name)) { continue; }
            if (image.pid) { ++otherPid; continue; }
            if (count++) { ordinals += L","; }
            ordinals += std::to_wstring(image.record);
        }
        ordinals += L"]";
        const bool coverage = origin.covered && origin.logger && images.Complete() && !images.unsupported;
        const wchar_t* status = !coverage ? L"etl_coverage_unqualified" : count ? L"listed_driver_records" : L"driver_not_observed";
        out.qualified = coverage && count;
        std::wstring marker = L"null", debug = L"null", supplied = L"null";
        VersionLink link;
        BuildEndpoint endpoint;
        if (selection.record)
        {
            status = selectionIssue;
            out.qualified = false;
            if (selected)
            {
                const auto& i = *selected;
                const bool bound = !selectionIssue && coverage && i.logger == *origin.logger && i.width == origin.pointerBytes;
                link = LinkDriverVersion(i, images, versions, bound && !omittedVersions);
                builds.Sort(images);
                endpoint = builds.At(i, bound);
                const auto row = [&](const BuildEvent* e) { return e ? buildRows.at(e->record).Json() : std::wstring(L"null"); };
                debug = L"{\"status\":" + Quote(endpoint.relation) + L",\"image_id\":" + row(endpoint.info.first) +
                    L",\"rsds\":" + row(endpoint.rsds.first) + L",\"no_debug_id\":" + row(endpoint.none.first) +
                    L",\"rsds_guid\":" + (endpoint.qualified ? PeGuidJson(endpoint.rsds.first->guid) : L"null") +
                    L",\"rsds_age\":" + (endpoint.qualified ? std::to_wstring(endpoint.rsds.first->age) : L"null") + L"}";
                marker = L"{\"status\":" + Quote(link.status) + L",\"loader_key_count\":" + std::to_wstring(link.loaders) +
                    L",\"candidate_count\":" + std::to_wstring(link.candidates) + L",\"first\":" + (link.first ? link.first->Json() : L"null") +
                    L",\"second\":" + (link.second ? link.second->Json() : L"null") + L",\"recorded_binary_version\":" + Version(link.version) + L"}";
                status = selectionIssue ? selectionIssue : link.status;
                out.qualified = link.version.has_value();
            }
            if (selection.image)
            {
                const auto ref = ReadReference(*selection.image, origin, selected ? &*selected : nullptr, endpoint, link.version, selection);
                supplied = ref.Json();
                if (ref.pinned && std::wstring_view(ref.status) == L"read") { out.validatedImageSha256 = ref.digest; }
                out.pinsVerified = ref.pinned && (!ref.catalog || ref.catalog->pinned);
                if (!ref.pinned) { status = ref.status; }
                else if (selected && ref.comparison.Disagree()) { status = L"reference_fields_disagree"; }
                else if (out.qualified) { status = ref.comparison.Agree() ? L"matched_build_and_version" : L"reference_unqualified"; }
                out.qualified = out.qualified && out.pinsVerified && ref.comparison.Agree() &&
                    (!ref.signature || ref.signature->verified) && (!ref.catalog || ref.catalog->membership.verified);
            }
        }
        out.json = std::wstring(selection.catalog ? L"{\"schema\":\"kn.etl_driver_metadata.v3\"" :
            selection.verifySignature ? L"{\"schema\":\"kn.etl_driver_metadata.v2\"" : L"{\"schema\":\"kn.etl_driver_metadata.v1\"") +
            L",\"status\":" + Quote(status) + L",\"requested_driver_name\":" + Quote(selection.name) +
            L",\"requested_loader_record\":" + (selection.record ? std::to_wstring(selection.record) : L"null") +
            L",\"candidate_loader_records\":" + ordinals + L",\"same_name_other_pid_records\":" + std::to_wstring(otherPid) +
            L",\"unsupported_loader_rows\":" + std::to_wstring(images.unsupported) + L",\"omitted_loader_rows\":" +
            std::to_wstring(images.decoded - images.events.size()) + L",\"omitted_version_rows\":" + std::to_wstring(omittedVersions) +
            L",\"selected_loader\":" + (selected ? DriverLoaderJson(*selected, loader) : L"null") + L",\"merge_version\":" + marker +
            L",\"merge_debug_identity\":" + debug + L",\"driver_reference\":" + supplied +
            L",\"capture_time_driver_sha256\":null,\"signer_at_load\":null}";
        return out;
    }
}
