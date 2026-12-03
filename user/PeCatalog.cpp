#include "PeSignatureDetail.h"
#include "ExecutableImage.h"
#include "McpJson.h"
#include "SchemaArtifact.h"
#include <mssip.h>
#include <mscat.h>
#include <objbase.h>
#include <wintrust.h>
#include <set>

namespace pe_signature
{
    namespace
    {
        using detail::Hex;
        using detail::String;
        using detail::Truth;
        using mcpjson::Quote;
        constexpr DWORD Encoding = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
        constexpr DWORD MaxMembers = 65536, MaxAttributes = 128, MaxWitnesses = 8;
        constexpr GUID PeGuid{0xc689aab8,0x8e78,0x11d0,{0x8c,0x47,0,0xc0,0x4f,0xc2,0x95,0xee}};

        struct Algorithm { DWORD length; const char* oid; const wchar_t* name; };
        constexpr Algorithm Algorithms[] = {
            {20, szOID_OIWSEC_sha1, L"SHA1"}, {32, szOID_NIST_sha256, L"SHA256"},
            {48, szOID_NIST_sha384, L"SHA384"}, {64, szOID_NIST_sha512, L"SHA512"}
        };

        std::wstring CatalogHash(HANDLE file, const Algorithm& algorithm)
        {
            HCATADMIN admin{};
            if (!CryptCATAdminAcquireContext2(&admin, nullptr, algorithm.name, nullptr, 0)) { return {}; }
            BYTE hash[64];
            DWORD size = algorithm.length;
            const BOOL ok = CryptCATAdminCalcHashFromFileHandle2(admin, file, &size, hash, 0);
            CryptCATAdminReleaseContext(admin, 0);
            return ok && size == algorithm.length ? Hex(hash, size) : std::wstring{};
        }

        struct Tag
        {
            const Algorithm* algorithm = nullptr;
            std::wstring hex, fromCatalogApi, fromPeSip;
            std::optional<bool> matches;
        };

        Tag Identifier(const CRYPT_DATA_BLOB& id, bool legacy)
        {
            Tag tag;
            if (!id.cbData || !id.pbData) { return tag; }
            for (const auto& alg : Algorithms)
            {
                if (!legacy && id.cbData == alg.length)
                { tag.algorithm = &alg; tag.hex = Hex(id.pbData, id.cbData); break; }
                if (!legacy || id.cbData != (alg.length * 2 + 1) * sizeof(WCHAR) ||
                    id.pbData[id.cbData - 1] || id.pbData[id.cbData - 2]) { continue; }
                std::wstring hex;
                for (DWORD at = 0; at < id.cbData - 2; at += 2)
                {
                    BYTE ch = id.pbData[at];
                    if (ch >= 'A' && ch <= 'F') { ch += 'a' - 'A'; }
                    if (id.pbData[at + 1] || !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) { return {}; }
                    hex.push_back(ch);
                }
                tag.algorithm = &alg;
                tag.hex = std::move(hex);
                break;
            }
            return tag;
        }

        struct Attributes
        {
            const CRYPT_ATTR_BLOB* info = nullptr;
            const CRYPT_ATTR_BLOB* indirect = nullptr;
            bool legacyInfo = false, valid = true;
        };

        Attributes MemberAttributes(const CTL_ENTRY& member)
        {
            Attributes result;
            if (member.cAttribute > MaxAttributes) { result.valid = false; return result; }
            for (DWORD i = 0; i < member.cAttribute; ++i)
            {
                const auto& attr = member.rgAttribute[i];
                const bool legacy = !std::strcmp(attr.pszObjId, CAT_MEMBERINFO_OBJID);
                const bool info = legacy || !std::strcmp(attr.pszObjId, CAT_MEMBERINFO2_OBJID);
                if (!info && std::strcmp(attr.pszObjId, SPC_INDIRECT_DATA_OBJID)) { continue; }
                auto& target = info ? result.info : result.indirect;
                if (target || attr.cValue != 1 || !attr.rgValue[0].cbData) { result.valid = false; continue; }
                target = attr.rgValue;
                if (info) { result.legacyInfo = legacy; }
            }
            return result;
        }

        struct Subject
        {
            std::wstring guid;
            DWORD version = 0;
            std::optional<bool> pe;
        };

        Subject MemberSubject(const Attributes& attrs)
        {
            Subject result;
            if (!attrs.info) { return result; }
            alignas(CAT_MEMBERINFO) BYTE space[1024]{};
            DWORD size = sizeof(space);
            if (!CryptDecodeObjectEx(Encoding, attrs.legacyInfo ? CAT_MEMBERINFO_STRUCT : CAT_MEMBERINFO2_STRUCT,
                attrs.info->pbData, attrs.info->cbData, 0, nullptr, space, &size)) { return result; }
            GUID guid{};
            if (attrs.legacyInfo)
            {
                const auto& data = *reinterpret_cast<const CAT_MEMBERINFO*>(space);
                if (size < sizeof(data) || !data.pwszSubjGuid || wcsnlen_s(data.pwszSubjGuid, 39) != 38 ||
                    data.pwszSubjGuid[0] != L'{' || data.pwszSubjGuid[37] != L'}' || FAILED(IIDFromString(data.pwszSubjGuid, &guid))) { return result; }
                result.version = data.dwCertVersion;
            }
            else
            {
                const auto& data = *reinterpret_cast<const CAT_MEMBERINFO2*>(space);
                if (size < sizeof(data)) { return result; }
                guid = data.SubjectGuid;
                result.version = data.dwCertVersion;
            }
            wchar_t value[40]{};
            if (StringFromGUID2(guid, value, _countof(value))) { result.guid = value; }
            if (result.version == WIN_CERT_REVISION_2_0) { result.pe = IsEqualGUID(guid, PeGuid) != FALSE; }
            return result;
        }

        enum class Match { Unrelated, Unresolved, Conflict, Identifier, Indirect };

        struct Member
        {
            DWORD index = 0;
            std::wstring identifierHash, infoHash, indirectHash;
            Tag tag;
            Subject subject;
            detail::FileDigest indirect;
            Match match = Match::Unresolved;
            bool Candidate() const { return tag.matches == true || indirect.matches == true; }

            Match Classify(const Attributes& attrs, const CRYPT_DATA_BLOB& id) const
            {
                if (!id.cbData || !id.pbData || !attrs.valid || !subject.pe.has_value() ||
                    (attrs.indirect && indirect.objectId.empty())) { return Match::Unresolved; }
                if (!*subject.pe || (attrs.indirect && !indirect.peObject))
                {
                    if (Candidate()) { return Match::Conflict; }
                    return attrs.indirect && indirect.peObject != *subject.pe ? Match::Unresolved : Match::Unrelated;
                }
                if (Candidate() && (tag.matches == false || indirect.matches == false || indirect.sipVerified == false))
                { return Match::Conflict; }
                if (tag.algorithm && !tag.matches.has_value()) { return Match::Unresolved; }
                if (!attrs.indirect)
                {
                    if (!tag.algorithm) { return Match::Unresolved; }
                    return tag.matches == true ? Match::Identifier : Match::Unrelated;
                }
                if (!indirect.matches.has_value()) { return Match::Unresolved; }
                if (!*indirect.matches) { return Match::Unrelated; }
                return indirect.sipVerified == true ? Match::Indirect : Match::Unresolved;
            }

            std::wstring Json() const
            {
                const auto status = match == Match::Conflict ? L"conflicting_member_evidence" :
                    match == Match::Identifier ? L"verified_member_identifier" :
                    match == Match::Indirect ? L"verified_member_indirect_data" : L"unresolved_catalog_member";
                return L"{\"ordinal\":" + std::to_wstring(index) + L",\"status\":" + Quote(status) +
                    L",\"subject_identifier_sha256\":" + String(identifierHash) + L",\"member_info_sha256\":" + String(infoHash) +
                    L",\"member_subject_guid\":" + String(subject.guid) + L",\"member_cert_version\":" +
                    (subject.guid.empty() ? L"null" : std::to_wstring(subject.version)) +
                    L",\"identifier_digest_oid\":" + String(tag.algorithm ? detail::Oid(tag.algorithm->oid) : L"") +
                    L",\"identifier_digest_hex\":" + String(tag.hex) + L",\"catalog_api_image_digest_hex\":" + String(tag.fromCatalogApi) +
                    L",\"pe_sip_image_digest_hex\":" + String(tag.fromPeSip) + L",\"identifier_matches_image\":" + Truth(tag.matches) +
                    L",\"member_indirect_sha256\":" + String(indirectHash) + L",\"indirect_object_oid\":" + String(indirect.objectId) +
                    L",\"image_digest_oid\":" + String(indirect.algorithm) + L",\"signed_image_digest_hex\":" + String(indirect.signedHex) +
                    L",\"computed_image_digest_hex\":" + String(indirect.computed) + L",\"image_digest_matches\":" + Truth(indirect.matches) +
                    L",\"sip_indirect_data_verified\":" + Truth(indirect.sipVerified) + L"}";
            }
        };

        struct MemberScan
        {
            const SchemaArtifact& image;
            detail::ImageDigests peDigests;
            std::map<DWORD, std::wstring> catalogDigests;
            std::set<std::wstring> matchedIds;
            DWORD examined = 0, verified = 0, conflicts = 0, duplicates = 0, unresolved = 0, candidates = 0;
            std::wstring witnesses, firstUnresolved;
            explicit MemberScan(const SchemaArtifact& file) : image(file), peDigests(file) {}

            void Observe(const CTL_ENTRY& entry, bool legacy)
            {
                Member m;
                m.index = examined++;
                m.tag = Identifier(entry.SubjectIdentifier, legacy);
                if (const auto* a = m.tag.algorithm)
                {
                    auto [it, fresh] = catalogDigests.try_emplace(a->length);
                    if (fresh) { it->second = CatalogHash(image.Handle(), *a); }
                    m.tag.fromCatalogApi = it->second;
                    m.tag.fromPeSip = peDigests.Computed(a->oid);
                    if (!it->second.empty() && it->second == m.tag.fromPeSip) { m.tag.matches = it->second == m.tag.hex; }
                }
                const auto attrs = MemberAttributes(entry);
                m.subject = MemberSubject(attrs);
                if (attrs.indirect)
                {
                    m.indirect = peDigests.Check(attrs.indirect->pbData, attrs.indirect->cbData, false);
                }
                m.match = m.Classify(attrs, entry.SubjectIdentifier);
                if (m.match == Match::Unrelated) { return; }
                if (!m.Candidate() && !firstUnresolved.empty()) { ++unresolved; return; }
                m.identifierHash = detail::Sha(entry.SubjectIdentifier.pbData, entry.SubjectIdentifier.cbData);
                if (attrs.info) { m.infoHash = detail::Sha(attrs.info->pbData, attrs.info->cbData); }
                if (attrs.indirect) { m.indirectHash = detail::Sha(attrs.indirect->pbData, attrs.indirect->cbData); }
                if (m.identifierHash.empty() || (attrs.info && m.infoHash.empty()) || (attrs.indirect && m.indirectHash.empty()))
                { m.match = Match::Unresolved; }
                if (m.match == Match::Unresolved) { ++unresolved; }
                else if (m.match == Match::Conflict) { ++conflicts; }
                else { ++verified; }
                if (m.Candidate())
                {
                    // Keep memory bounded even for a catalog consisting entirely of candidate rows.
                    if (candidates < MaxWitnesses && !matchedIds.insert(m.tag.algorithm ? m.tag.hex : m.identifierHash).second) { ++duplicates; }
                    if (++candidates <= MaxWitnesses)
                    {
                        if (!witnesses.empty()) { witnesses += L","; }
                        witnesses += m.Json();
                    }
                }
                if (m.match == Match::Unresolved && firstUnresolved.empty()) { firstUnresolved = m.Json(); }
            }
        };
    }

    Evidence ReadCatalog(const SchemaArtifact& image, const SchemaArtifact& catalog)
    {
        MemberScan members(image);
        std::optional<DWORD> count;
        std::optional<bool> membership;
        std::wstring format;
        Evidence cms{L"null"};
        const auto report = [&](const wchar_t* status) -> Evidence {
            return {L"{\"schema\":\"kn.pe_catalog_membership.v1\",\"scope\":\"supplied_driver_and_catalog\",\"status\":" + Quote(status) +
                L",\"catalog_membership\":" + Truth(membership) + L",\"catalog_member_algorithm\":" + String(format) +
                L",\"declared_members\":" + (count ? std::to_wstring(*count) : L"null") +
                L",\"members_examined\":" + std::to_wstring(members.examined) + L",\"verified_member_rows\":" + std::to_wstring(members.verified) +
                L",\"candidate_member_rows\":" + std::to_wstring(members.candidates) + L",\"conflicting_member_rows\":" + std::to_wstring(members.conflicts) +
                L",\"duplicate_member_identifiers\":" + (members.candidates <= MaxWitnesses ? std::to_wstring(members.duplicates) : L"null") +
                L",\"unresolved_member_rows\":" + std::to_wstring(members.unresolved) +
                L",\"member_witnesses\":[" + members.witnesses + L"],\"first_unresolved_member\":" +
                (members.firstUnresolved.empty() ? L"null" : members.firstUnresolved) + L",\"catalog_signature\":" + cms.json +
                L",\"certificate_chain_trust\":null,\"timestamp_trust\":null}", membership == true};
        };
        if (catalog.Bytes() > detail::MaxCatalogMessage) { return report(L"catalog_size_limit"); }
        std::vector<BYTE> bytes;
        const auto size = static_cast<DWORD>(catalog.Bytes());
        if (!size || !executable_image::ReadFileBytesAt(catalog.Handle(), 0, size, &bytes) ||
            detail::SequenceSize(bytes.data(), size) != size) { return report(L"invalid_catalog_encoding"); }
        std::unique_ptr<const CTL_CONTEXT, decltype(&CertFreeCTLContext)> ctl(CertCreateCTLContext(Encoding, bytes.data(), size), CertFreeCTLContext);
        if (!ctl || !ctl->pCtlInfo || ctl->cbCtlEncoded != size || !ctl->pbCtlEncoded || std::memcmp(ctl->pbCtlEncoded, bytes.data(), size))
        { return report(L"invalid_signed_ctl"); }
        cms = detail::CatalogSignatures(image, *ctl);
        const auto& info = *ctl->pCtlInfo;
        count = info.cCTLEntry;
        format = detail::Oid(info.SubjectAlgorithm.pszObjId);
        const bool legacy = format == detail::Oid(szOID_CATALOG_LIST_MEMBER);
        const auto& params = info.SubjectAlgorithm.Parameters;
        if (info.dwVersion != CTL_V1 || info.SubjectUsage.cUsageIdentifier != 1 ||
            std::strcmp(info.SubjectUsage.rgpszUsageIdentifier[0], szOID_CATALOG_LIST) ||
            (params.cbData && (params.cbData != 2 || !params.pbData || params.pbData[0] != 5 || params.pbData[1] != 0)) ||
            (!legacy && format != detail::Oid(szOID_CATALOG_LIST_MEMBER2))) { return report(L"unsupported_catalog_format"); }
        if (*count > MaxMembers) { return report(L"catalog_member_limit"); }
        for (DWORD i = 0; i < *count; ++i) { members.Observe(info.rgCTLEntry[i], legacy); }
        if (!cms.verified) { return report(L"catalog_signatures_unverified"); }
        if (members.conflicts || members.duplicates) { return report(L"catalog_member_conflict"); }
        if (members.candidates > MaxWitnesses) { return report(L"catalog_candidate_limit"); }
        if (members.unresolved) { return report(L"catalog_members_unresolved"); }
        membership = members.verified != 0;
        return report(*membership ? L"verified_catalog_member" : L"no_matching_catalog_member");
    }
}
