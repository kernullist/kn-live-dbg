#include "EtlKernelIdentity.h"
#include "EtlKernelRecords.h"
#include "EtlReferenceBuild.h"
#include "PdbBuildIdentity.h"
#include "SavedEtlInput.h"
#include <objbase.h>
#include <stdexcept>

namespace etl_platform
{
    using kernel_records::KernelName;
    using kernel_records::Point;
    using kernel_records::Recorded;
    using kernel_records::Select;

    namespace
    {
        using namespace etl_profile;
        using mcpjson::Quote;

        USHORT Machine(const std::optional<USHORT>& arch)
        {
            if (!arch) { return 0; }
            switch (*arch)
            {
            case PROCESSOR_ARCHITECTURE_AMD64: return IMAGE_FILE_MACHINE_AMD64;
            case PROCESSOR_ARCHITECTURE_INTEL: return IMAGE_FILE_MACHINE_I386;
            case PROCESSOR_ARCHITECTURE_ARM: return IMAGE_FILE_MACHINE_ARMNT;
            case PROCESSOR_ARCHITECTURE_ARM64: return IMAGE_FILE_MACHINE_ARM64;
            case PROCESSOR_ARCHITECTURE_IA64: return IMAGE_FILE_MACHINE_IA64;
            default: return 0;
            }
        }

        ULONG MachineWidth(USHORT machine)
        {
            switch (machine)
            {
            case IMAGE_FILE_MACHINE_I386: case IMAGE_FILE_MACHINE_ARMNT: return 4;
            case IMAGE_FILE_MACHINE_AMD64: case IMAGE_FILE_MACHINE_ARM64: case IMAGE_FILE_MACHINE_IA64: return 8;
            default: return 0;
            }
        }

        std::wstring Guid(const GUID& value)
        {
            wchar_t text[40]{};
            if (!StringFromGUID2(value, text, 40)) { throw std::runtime_error("GUID conversion failed"); }
            return Quote(text);
        }

        struct Reference
        {
            std::wstring expected, digest, fields, comparison = L"not_compared";
            const wchar_t* status = L"file_unavailable";
            uint64_t bytes = 0;
            USHORT machine = 0;
            bool pinned = false, matched = false;
            std::wstring Json() const
            {
                if (expected.empty()) { return L"null"; }
                return L"{\"status\":" + Quote(status) + L",\"comparison\":" + Quote(comparison) +
                    L",\"expected_sha256\":" + Quote(expected) + L",\"supplied_sha256\":" + (digest.empty() ? L"null" : Quote(digest)) +
                    L",\"bytes\":" + (digest.empty() ? L"null" : std::to_wstring(bytes)) + L",\"pin_revalidated\":" +
                    (pinned ? L"true" : L"false") + L",\"identity\":" + (fields.empty() ? L"null" : fields) + L"}";
            }
        };

        template<typename Decode>
        Reference ReadReference(SavedEtlInput& source, const std::optional<PinnedFile>& selection, uint64_t maximum, Decode decode)
        {
            Reference result;
            if (!selection) { return result; }
            result.expected = selection->digest;
            if (!source.OpenForHandleReads(selection->path, maximum)) { return result; }
            result.digest = source.File.Sha256;
            result.bytes = source.File.Bytes();
            if (result.digest != result.expected) { result.status = L"digest_mismatch"; return result; }
            decode(source.File, result);
            return result;
        }

        void CheckPin(SavedEtlInput& file, Reference& r)
        {
            if (r.digest.empty() || r.digest != r.expected) { return; }
            r.pinned = file.Revalidated();
            if (!r.pinned)
            { r.status = L"source_changed"; r.fields.clear(); r.matched = false; r.comparison = L"not_compared"; }
        }

        void ReadImage(const SchemaArtifact& file, Reference& r, const Recorded* source, const PlatformOrigin& origin)
        {
            executable_image::DiskPeMetadata pe;
            if (!executable_image::ReadApprovedDiskPeIdentityHandle(file.Handle(), &pe, nullptr))
            { r.status = L"invalid_pe"; return; }
            const auto cv = ReadReferenceBuild(file, pe);
            if (!cv.valid || !cv.age) { r.status = cv.valid ? L"empty_debug_age" : cv.status; return; }
            r.status = L"read";
            r.machine = pe.Machine;
            r.fields = L"{\"machine\":" + std::to_wstring(pe.Machine) + L",\"image_bytes\":" + std::to_wstring(pe.SizeOfImage) +
                L",\"coff_stamp\":" + std::to_wstring(pe.TimeDateStamp) + L",\"checksum\":" + std::to_wstring(pe.CheckSum) +
                L",\"rsds_guid\":" + Guid(cv.guid) + L",\"rsds_age\":" + std::to_wstring(cv.age) + L"}";
            if (!source) { return; }
            const auto& first = source->first;
            const auto id = first.endpoint.rsds.first;
            const auto machine = Machine(origin.cpuArchitecture);
            r.matched = (!machine || machine == pe.Machine) && MachineWidth(pe.Machine) == origin.pointerBytes &&
                pe.OptionalMagic == (origin.pointerBytes == 8 ? IMAGE_NT_OPTIONAL_HDR64_MAGIC : IMAGE_NT_OPTIONAL_HDR32_MAGIC) &&
                pe.SizeOfImage == first.image->size && (!source->stamp || pe.TimeDateStamp == source->stamp) &&
                (!source->checksum || pe.CheckSum == source->checksum) && IsEqualGUID(cv.guid, id->guid) && cv.age == id->age;
            r.comparison = r.matched ? L"matched_recorded_fields" : L"recorded_fields_mismatch";
        }

        void ReadPdb(const SchemaArtifact& file, Reference& r, const Recorded* source, const PlatformOrigin& origin)
        {
            pdb_build::Identity id;
            r.status = pdb_build::Read(file, id);
            if (!id.dbiAge) { return; }
            r.machine = id.machine;
            r.fields = L"{\"machine\":" + std::to_wstring(id.machine) + L",\"info_guid\":" + Guid(id.guid) +
                L",\"info_age\":" + std::to_wstring(id.infoAge) + L",\"dbi_age\":" + std::to_wstring(id.dbiAge) + L"}";
            if (!source) { return; }
            const auto rsds = source->first.endpoint.rsds.first;
            const auto machine = Machine(origin.cpuArchitecture);
            // Public PDBs can be rewritten. The DBI retains the link age.
            r.matched = IsEqualGUID(id.guid, rsds->guid) && id.infoAge >= rsds->age && id.dbiAge == rsds->age &&
                (!machine || machine == id.machine) && MachineWidth(id.machine) == origin.pointerBytes;
            r.comparison = r.matched ? L"matched_recorded_fields" : L"recorded_fields_mismatch";
        }
    }

    std::wstring KernelScan::Witness::Json() const
    {
        return L"{\"record\":" + std::to_wstring(record) + L",\"logger_id\":" + std::to_wstring(logger) +
            L",\"opcode\":" + std::to_wstring(opcode) + L",\"version\":" + std::to_wstring(version) +
            L",\"payload_bytes\":" + std::to_wstring(bytes) + L",\"payload_sha256\":" + mcpjson::Quote(digest) + L"}";
    }

    void KernelScan::Remember(const EVENT_RECORD& e, ULONG ordinal)
    {
        ContentHash hash;
        if (!hash.Add(static_cast<const BYTE*>(e.UserData), e.UserDataLength)) { throw std::runtime_error("kernel record hash"); }
        Witness row{ordinal, e.UserDataLength, e.BufferContext.LoggerId, e.EventHeader.EventDescriptor.Opcode,
            e.EventHeader.EventDescriptor.Version, hash.Finish()};
        if (row.digest.empty()) { throw std::runtime_error("kernel record hash"); }
        rows.emplace(ordinal, std::move(row));
    }

    void KernelScan::Observe(const EVENT_RECORD& e, ULONG ordinal)
    {
        if (IsEqualGUID(e.EventHeader.ProviderId, etl_profile::ImageProvider))
        {
            const auto size = images.events.size();
            images.Observe(e, ordinal);
            if (images.events.size() > size && !images.events.back().pid && KernelName(images.Name(images.events.back())))
            { Remember(e, ordinal); }
        }
        else if (IsEqualGUID(e.EventHeader.ProviderId, etl_profile::ImageIdProvider))
        {
            const auto size = builds.events.size();
            builds.Observe(e, ordinal);
            if (builds.events.size() > size && !builds.events.back().pid) { Remember(e, ordinal); }
        }
        else if (paths.Observe(e, ordinal)) { Remember(e, ordinal); }
    }

    KernelResult KernelScan::Compare(const KernelRequest& request, const PlatformOrigin& origin)
    {
        using mcpjson::Quote;
        builds.Sort(images);
        const auto recorded = Select(images, builds, paths, origin);
        const bool covered = origin.covered && origin.logger && images.Complete() && !images.unsupported &&
            builds.Complete() && !builds.unsupported && !builds.pidConflicts;
        const bool qualified = covered && recorded.count && !recorded.problem;
        const auto source = qualified ? &recorded : nullptr;
        etl_profile::SavedEtlInput imageFile, pdbFile;
        auto image = ReadReference(imageFile, request.image, 512ull << 20, [&](const SchemaArtifact& file, Reference& r) {
            ReadImage(file, r, source, origin);
        });
        auto pdb = ReadReference(pdbFile, request.pdb, 1ull << 30, [&](const SchemaArtifact& file, Reference& r) {
            ReadPdb(file, r, source, origin);
        });
        CheckPin(imageFile, image);
        CheckPin(pdbFile, pdb);
        if (image.matched && pdb.matched && image.machine != pdb.machine)
        { image.matched = pdb.matched = false; image.comparison = pdb.comparison = L"reference_machine_conflict"; }
        KernelResult result;
        result.pinsVerified = (!request.image || image.pinned) && (!request.pdb || pdb.pinned);
        result.qualified = qualified && result.pinsVerified && (!request.image || image.matched) && (!request.pdb || pdb.matched);
        const auto status = !covered ? L"etl_coverage_unqualified" : !recorded.count ? L"kernel_loader_not_observed" :
            recorded.problem ? recorded.problem : !result.qualified ? L"reference_unqualified" :
            request.image || request.pdb ? L"matched_supplied_references" : L"observed_merge_build";
        const auto pointJson = [&](const Point& p) -> std::wstring {
            if (!p.image) { return L"null"; }
            const auto& ep = p.endpoint;
            const auto row = [&](const etl_profile::BuildEvent* e) { return e ? rows.at(e->record).Json() : std::wstring(L"null"); };
            return L"{\"image_name\":" + Quote(p.name) + L",\"loader\":" + rows.at(p.image->record).Json() +
                L",\"directory_basis\":" + (p.directory.basis ? Quote(p.directory.basis) : L"null") +
                L",\"system_directory_record\":" + (p.directory.system ? rows.at(p.directory.system).Json() : L"null") +
                L",\"volume_mapping_record\":" + (p.directory.volume ? rows.at(p.directory.volume).Json() : L"null") +
                L",\"loader_count_at_key\":" + std::to_wstring(ep.loaders) + L",\"image_id_count\":" + std::to_wstring(ep.info.count) +
                L",\"rsds_count\":" + std::to_wstring(ep.rsds.count) + L",\"no_debug_id_count\":" + std::to_wstring(ep.none.count) +
                L",\"merge_relation\":" + Quote(ep.relation) + L",\"image_id\":" + row(ep.info.first) +
                L",\"native_rsds\":" + row(ep.rsds.first) + L",\"no_debug_id\":" + row(ep.none.first) + L"}";
        };
        const auto id = qualified ? recorded.first.endpoint.rsds.first : nullptr;
        const auto identity = id ? L"{\"guid\":" + Guid(id->guid) + L",\"age\":" + std::to_wstring(id->age) +
            L",\"image_bytes\":" + std::to_wstring(recorded.first.image->size) + L",\"coff_stamp\":" +
            (recorded.stamp ? std::to_wstring(recorded.stamp) : L"null") + L",\"checksum\":" +
            (recorded.checksum ? std::to_wstring(recorded.checksum) : L"null") + L"}" : L"null";
        result.json = L"{\"schema\":\"kn.etl_kernel_build.v1\",\"status\":" + Quote(status) +
            L",\"identity_origin\":\"etl_image_loader_and_merge_markers\",\"kernel_loader_records\":" + std::to_wstring(recorded.count) +
            L",\"same_name_other_pid_records\":" + std::to_wstring(recorded.otherPid) +
            L",\"unsupported_loader_rows\":" + std::to_wstring(images.unsupported) + L",\"unsupported_merge_rows\":" +
            std::to_wstring(builds.unsupported) + L",\"merge_pid_conflicts\":" + std::to_wstring(builds.pidConflicts) +
            L",\"omitted_loader_rows\":" + std::to_wstring(images.decoded - images.events.size()) +
            L",\"omitted_merge_rows\":" + std::to_wstring(builds.decoded - builds.events.size()) +
            L",\"first\":" + pointJson(recorded.first) + L",\"last\":" + (recorded.count > 1 ? pointJson(recorded.last) : L"null") +
            L",\"first_issue\":" + pointJson(recorded.issue) + L",\"recorded_identity\":" + identity +
            L",\"image_reference\":" + image.Json() + L",\"pdb_reference\":" + pdb.Json() +
            L",\"capture_time_image_sha256\":null,\"capture_time_pdb_sha256\":null}";
        return result;
    }
}
