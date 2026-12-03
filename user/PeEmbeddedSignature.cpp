#include "PeEmbeddedSignature.h"
#include "PeSignatureDetail.h"
#include "ExecutableImage.h"
#include "McpJson.h"
#include "SchemaArtifact.h"
#include <wincrypt.h>
#include <mssip.h>
#include <wintrust.h>
#include <map>
#include <optional>

namespace pe_signature
{
    namespace detail
    {
        using mcpjson::Quote;
        using Bytes = std::vector<BYTE>;
        using Cert = std::unique_ptr<const CERT_CONTEXT, decltype(&CertFreeCertificateContext)>;
        constexpr DWORD Encoding = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
        constexpr DWORD MaxTable = 8u << 20, MaxDecoded = 16u << 20;
        constexpr DWORD MaxEntries = 64, MaxMessages = 32, MaxDepth = 4, MaxSigners = 64, MaxCerts = 128;

        void Append(std::wstring& list, const std::wstring& item)
        {
            if (!list.empty()) { list += L","; }
            list += item;
        }

        const wchar_t* Truth(std::optional<bool> value)
        { return !value ? L"null" : *value ? L"true" : L"false"; }

        std::wstring String(const std::wstring& value) { return value.empty() ? L"null" : Quote(value); }

        bool SameOid(const char* actual, const char* expected) { return actual && !std::strcmp(actual, expected); }

        std::wstring Oid(const char* value)
        {
            if (!value) { return {}; }
            const size_t size = strnlen_s(value, 128);
            if (!size || size == 128 || std::strspn(value, ".0123456789") != size) { return {}; }
            return std::wstring(value, value + size);
        }

        std::wstring Hex(const BYTE* data, size_t size)
        {
            constexpr wchar_t digits[] = L"0123456789abcdef";
            std::wstring text;
            text.reserve(2 * size);
            for (size_t i = 0; i < size; ++i) { text += digits[data[i] >> 4]; text += digits[data[i] & 15]; }
            return text;
        }

        std::wstring Sha(const BYTE* data, DWORD size)
        {
            ContentHash h;
            return h.Add(data, size) ? h.Finish() : std::wstring{};
        }

        DWORD DigestLength(const char* oid)
        {
            if (SameOid(oid, szOID_OIWSEC_sha1)) { return 20; }
            if (SameOid(oid, szOID_NIST_sha256)) { return 32; }
            if (SameOid(oid, szOID_NIST_sha384)) { return 48; }
            if (SameOid(oid, szOID_NIST_sha512)) { return 64; }
            return 0;
        }

        bool StandardDigestParameters(const CRYPT_ALGORITHM_IDENTIFIER& algorithm)
        {
            const auto& p = algorithm.Parameters;
            return !p.cbData || (p.cbData == 2 && p.pbData && p.pbData[0] == 5 && p.pbData[1] == 0);
        }

        // Only the definite-length encoded SEQUENCE belongs to the PKCS #7 message.
        DWORD SequenceSize(const BYTE* data, DWORD size)
        {
            if (!data || size < 2 || data[0] != 0x30) { return 0; }
            DWORD at = 2, length = data[1];
            if (length & 128)
            {
                const DWORD width = length & 127;
                if (!width || width > 4 || width > size - at || !data[at]) { return 0; }
                length = 0;
                for (DWORD i = 0; i < width; ++i) { length = (length << 8) | data[at++]; }
                if (length < 128) { return 0; }
            }
            return length <= size - at ? at + length : 0;
        }

        bool Count(HCRYPTMSG msg, DWORD param, DWORD& count)
        {
            DWORD size = sizeof(count);
            return CryptMsgGetParam(msg, param, 0, &count, &size) && size == sizeof(count);
        }

        bool Param(HCRYPTMSG msg, DWORD param, DWORD index, Bytes& data, DWORD limit = MaxDecoded)
        {
            DWORD size = 0;
            if (!CryptMsgGetParam(msg, param, index, nullptr, &size) || !size || size > limit) { return false; }
            data.resize(size);
            return CryptMsgGetParam(msg, param, index, data.data(), &size) && size == data.size();
        }

        bool Certificates(HCRYPTMSG msg, std::vector<Cert>& certs)
        {
            DWORD count = 0;
            if (!Count(msg, CMSG_CERT_COUNT_PARAM, count) || count > MaxCerts) { return false; }
            for (DWORD i = 0; i < count; ++i)
            {
                Bytes der;
                if (!Param(msg, CMSG_CERT_PARAM, i, der, MaxTable)) { return false; }
                Cert cert(CertCreateCertificateContext(Encoding, der.data(), static_cast<DWORD>(der.size())), CertFreeCertificateContext);
                if (!cert) { return false; }
                certs.push_back(std::move(cert));
            }
            return true;
        }

        bool EqualBlob(const CRYPT_DATA_BLOB& a, const CRYPT_DATA_BLOB& b)
        {
            return a.cbData && a.cbData == b.cbData && a.pbData && b.pbData && !std::memcmp(a.pbData, b.pbData, a.cbData);
        }

        std::optional<bool> MatchesId(PCCERT_CONTEXT cert, const CERT_ID& id)
        {
            if (id.dwIdChoice == CERT_ID_ISSUER_SERIAL_NUMBER)
            {
                const auto& who = id.IssuerSerialNumber;
                return CertCompareCertificateName(Encoding, &cert->pCertInfo->Issuer, const_cast<CERT_NAME_BLOB*>(&who.Issuer)) &&
                    CertCompareIntegerBlob(&cert->pCertInfo->SerialNumber, const_cast<CRYPT_INTEGER_BLOB*>(&who.SerialNumber));
            }
            if (id.dwIdChoice != CERT_ID_KEY_IDENTIFIER && id.dwIdChoice != CERT_ID_SHA1_HASH) { return {}; }
            BYTE property[256];
            DWORD size = sizeof(property);
            const bool key = id.dwIdChoice == CERT_ID_KEY_IDENTIFIER;
            if (!CertGetCertificateContextProperty(cert, key ? CERT_KEY_IDENTIFIER_PROP_ID : CERT_SHA1_HASH_PROP_ID, property, &size)) { return {}; }
            return EqualBlob({size, property}, key ? id.KeyId : id.HashId);
        }

        PCCERT_CONTEXT UniqueCertificate(const std::vector<Cert>& certs, const CERT_ID& id)
        {
            PCCERT_CONTEXT result = nullptr;
            for (const auto& cert : certs)
            {
                const auto matches = MatchesId(cert.get(), id);
                if (!matches) { return nullptr; }
                if (!*matches) { continue; }
                if (result && !EqualBlob({result->cbCertEncoded, result->pbCertEncoded}, {cert->cbCertEncoded, cert->pbCertEncoded})) { return nullptr; }
                result = cert.get();
            }
            return result;
        }

        std::wstring CommonName(PCCERT_CONTEXT cert)
        {
            wchar_t name[513]{};
            auto* oid = const_cast<char*>(szOID_COMMON_NAME);
            const auto count = CertGetNameStringW(cert, CERT_NAME_ATTR_TYPE, 0, oid, nullptr, 0);
            if (count < 2 || count > _countof(name) || CertGetNameStringW(cert, CERT_NAME_ATTR_TYPE, 0, oid, name, count) != count) { return {}; }
            std::wstring text(name, count - 1);
            if (mcpjson::SanitizeUtf16(text) != text || std::any_of(text.begin(), text.end(), [](wchar_t c) { return c < 32; })) { return {}; }
            return text;
        }

        bool AuthAttributes(const CRYPT_ATTRIBUTES& attrs, DWORD digestSize, bool catalog)
        {
            // DER content-type attribute for SPC_INDIRECT_DATA_OBJID or szOID_CTL.
            static constexpr BYTE imageType[] = {6,10,43,6,1,4,1,130,55,2,1,4};
            static constexpr BYTE ctlType[] = {6,9,43,6,1,4,1,130,55,10,1};
            const auto* type = catalog ? ctlType : imageType;
            const auto typeBytes = catalog ? sizeof(ctlType) : sizeof(imageType);
            bool contentType = false, digest = false;
            for (DWORD i = 0; i < attrs.cAttr; ++i)
            {
                const auto& attr = attrs.rgAttr[i];
                if (SameOid(attr.pszObjId, szOID_RSA_contentType))
                {
                    if (contentType || attr.cValue != 1 || attr.rgValue[0].cbData != typeBytes ||
                        std::memcmp(attr.rgValue[0].pbData, type, typeBytes)) { return false; }
                    contentType = true;
                }
                else if (SameOid(attr.pszObjId, szOID_RSA_messageDigest))
                {
                    if (digest || attr.cValue != 1) { return false; }
                    const auto& v = attr.rgValue[0];
                    if (v.cbData != digestSize + 2 || v.pbData[0] != 4 || v.pbData[1] != digestSize) { return false; }
                    digest = true;
                }
            }
            return contentType && digest;
        }

        std::optional<bool> VerifySigner(HCRYPTMSG msg, DWORD index, PCCERT_CONTEXT cert, std::optional<DWORD>& error)
        {
            CMSG_CTRL_VERIFY_SIGNATURE_EX_PARA verify{};
            verify.cbSize = sizeof(verify);
            verify.dwSignerIndex = index;
            verify.dwSignerType = CMSG_VERIFY_SIGNER_CERT;
            verify.pvSigner = const_cast<CERT_CONTEXT*>(cert);
            if (CryptMsgControl(msg, 0, CMSG_CTRL_VERIFY_SIGNATURE_EX, &verify)) { return true; }
            error = GetLastError();
            constexpr DWORD CngInvalidSignature = 0xc000a000u; // STATUS_INVALID_SIGNATURE from a CNG-backed signer
            if (*error == CngInvalidSignature || *error == DWORD(NTE_BAD_SIGNATURE) || *error == DWORD(CRYPT_E_HASH_VALUE) ||
                *error == DWORD(TRUST_E_BAD_DIGEST)) { return false; }
            return {};
        }

        struct PeSubject
        {
            // Fixed Windows PE subject. The caller has validated the PE and holds the approved file open.
            GUID type{0xc689aab8,0x8e78,0x11d0,{0x8c,0x47,0,0xc0,0x4f,0xc2,0x95,0xee}};
            SIP_SUBJECTINFO info{};
            PeSubject(HANDLE file, char* oid)
            {
                info.cbSize = sizeof(info);
                info.pgSubjectType = &type;
                info.hFile = file;
                info.dwEncodingType = Encoding;
                info.DigestAlgorithm.pszObjId = oid;
            }
        };

        std::wstring ComputeDigest(HANDLE file, const CRYPT_ALGORITHM_IDENTIFIER& algorithm)
        {
            PeSubject subject(file, algorithm.pszObjId);
            DWORD size = 0;
            if (!CryptSIPCreateIndirectData(&subject.info, &size, nullptr) || size < sizeof(SIP_INDIRECT_DATA) || size > 65536) { return {}; }
            Bytes buf(size);
            auto* data = reinterpret_cast<SIP_INDIRECT_DATA*>(buf.data());
            if (!CryptSIPCreateIndirectData(&subject.info, &size, data) || size > buf.size() || !SameOid(data->Data.pszObjId, SPC_PE_IMAGE_DATA_OBJID) ||
                !SameOid(data->DigestAlgorithm.pszObjId, algorithm.pszObjId) || !data->Digest.pbData ||
                data->Digest.cbData != DigestLength(algorithm.pszObjId)) { return {}; }
            return Hex(data->Digest.pbData, data->Digest.cbData);
        }

        std::wstring ImageDigests::Computed(const char* oid)
        {
            if (!DigestLength(oid)) { return {}; }
            auto [it, added] = digests.try_emplace(Oid(oid));
            if (added)
            {
                CRYPT_ALGORITHM_IDENTIFIER algorithm{const_cast<char*>(oid), {}};
                it->second = ComputeDigest(file.Handle(), algorithm);
            }
            return it->second;
        }

        FileDigest ImageDigests::Check(const BYTE* der, DWORD bytes, bool verifyMismatches)
        {
            FileDigest result;
            if (!bytes || SequenceSize(der, bytes) != bytes) { return result; }
            DWORD size = 0;
            if (!CryptDecodeObjectEx(Encoding, SPC_INDIRECT_DATA_OBJID, der, bytes, 0, nullptr, nullptr, &size) ||
                size < sizeof(SIP_INDIRECT_DATA) || size > MaxDecoded) { return result; }
            Bytes buffer(size);
            if (!CryptDecodeObjectEx(Encoding, SPC_INDIRECT_DATA_OBJID, der, bytes, 0, nullptr, buffer.data(), &size)) { return result; }
            auto& data = *reinterpret_cast<SIP_INDIRECT_DATA*>(buffer.data());
            result.objectId = Oid(data.Data.pszObjId);
            if (!SameOid(data.Data.pszObjId, SPC_PE_IMAGE_DATA_OBJID)) { return result; }
            result.peObject = true;
            const auto& algorithm = data.DigestAlgorithm;
            result.algorithm = Oid(algorithm.pszObjId);
            const DWORD length = DigestLength(algorithm.pszObjId);
            if (!length || !StandardDigestParameters(algorithm) || data.Digest.cbData != length || !data.Digest.pbData) { return result; }
            result.signedHex = Hex(data.Digest.pbData, length);
            result.computed = Computed(algorithm.pszObjId);
            if (!result.computed.empty()) { result.matches = result.signedHex == result.computed; }
            if (!verifyMismatches && result.matches != true) { return result; }
            const auto key = Sha(der, bytes);
            if (key.empty()) { return result; }
            const auto existing = signedContents.find(key);
            if (existing != signedContents.end()) { result.sipVerified = existing->second; }
            else if (signedContents.size() < MaxSigners)
            {
                PeSubject subject(file.Handle(), algorithm.pszObjId);
                if (CryptSIPVerifyIndirectData(&subject.info, &data)) { result.sipVerified = true; }
                else if (GetLastError() == DWORD(TRUST_E_BAD_DIGEST)) { result.sipVerified = false; }
                signedContents.emplace(key, result.sipVerified);
            }
            return result;
        }

        struct SignerList
        {
            std::wstring json;
            std::optional<DWORD> count;
            const wchar_t* issue = nullptr;
            bool verified = false;
        };

        struct Verification
        {
            ImageDigests images;
            const CRYPT_DATA_BLOB* catalogContent = nullptr;
            DWORD messages = 0, signers = 0;

            Evidence Message(const BYTE* der, DWORD size, DWORD depth);
            Evidence CatalogMessage(PCCTL_CONTEXT context, DWORD depth);
            SignerList Signers(HCRYPTMSG msg, DWORD depth);

            Evidence Signer(HCRYPTMSG msg, DWORD index, const std::vector<Cert>& certs, DWORD depth)
            {
                Bytes buffer;
                std::wstring label, certificate, hashOid, signatureOid, nested;
                std::optional<bool> signature, attrs;
                std::optional<DWORD> error;
                const wchar_t* status = L"signer_info_unavailable";
                bool childrenOk = true, nestedComplete = false;
                uint64_t nestedCount = 0;
                if (Param(msg, CMSG_CMS_SIGNER_INFO_PARAM, index, buffer) && buffer.size() >= sizeof(CMSG_CMS_SIGNER_INFO))
                {
                    const auto& info = *reinterpret_cast<const CMSG_CMS_SIGNER_INFO*>(buffer.data());
                    nestedComplete = true;
                    hashOid = Oid(info.HashAlgorithm.pszObjId);
                    signatureOid = Oid(info.HashEncryptionAlgorithm.pszObjId);
                    const auto cert = UniqueCertificate(certs, info.SignerId);
                    const DWORD digestSize = DigestLength(info.HashAlgorithm.pszObjId);
                    if (cert) { label = CommonName(cert); certificate = Sha(cert->pbCertEncoded, cert->cbCertEncoded); }
                    if (!cert || certificate.empty()) { status = L"signer_certificate_unqualified"; }
                    else if (!digestSize || !StandardDigestParameters(info.HashAlgorithm)) { status = L"unsupported_signer_digest"; }
                    else
                    {
                        attrs = AuthAttributes(info.AuthAttrs, digestSize, catalogContent != nullptr);
                        signature = VerifySigner(msg, index, cert, error);
                        status = !*attrs ? L"signed_attributes_unqualified" : !signature ? L"signature_check_unavailable" :
                            *signature ? L"verified_cms_signer" : L"invalid_cms_signature";
                    }
                    for (DWORD i = 0; i < info.UnauthAttrs.cAttr; ++i)
                    {
                        const auto& attr = info.UnauthAttrs.rgAttr[i];
                        if (!SameOid(attr.pszObjId, szOID_NESTED_SIGNATURE)) { continue; }
                        nestedCount += attr.cValue;
                        if (!attr.cValue) { nestedComplete = false; }
                        for (DWORD j = 0; j < attr.cValue; ++j)
                        {
                            if (depth >= MaxDepth || messages >= MaxMessages) { nestedComplete = false; break; }
                            const auto& v = attr.rgValue[j];
                            Evidence child;
                            if (catalogContent)
                            {
                                std::unique_ptr<const CTL_CONTEXT, decltype(&CertFreeCTLContext)> ctl(
                                    v.cbData && v.cbData <= MaxCatalogMessage && SequenceSize(v.pbData, v.cbData) == v.cbData ?
                                    CertCreateCTLContext(Encoding, v.pbData, v.cbData) : nullptr, CertFreeCTLContext);
                                child = CatalogMessage(ctl.get(), depth + 1);
                            }
                            else { child = Message(v.pbData, v.cbData, depth + 1); }
                            Append(nested, child.json);
                            childrenOk &= child.verified;
                        }
                    }
                }
                return {L"{\"signer_index\":" + std::to_wstring(index) + L",\"status\":" + Quote(status) +
                    L",\"signer_digest_oid\":" + String(hashOid) + L",\"signature_algorithm_oid\":" + String(signatureOid) +
                    L",\"signer_certificate_sha256\":" + String(certificate) + L",\"signer_subject_common_name\":" + String(label) +
                    L",\"signed_attribute_layout_valid\":" + Truth(attrs) + L",\"cms_signature_valid\":" + Truth(signature) +
                    L",\"cms_verification_error\":" + (error ? std::to_wstring(*error) : L"null") +
                    L",\"nested_messages_declared\":" + std::to_wstring(nestedCount) + L",\"nested_enumeration_complete\":" +
                    Truth(nestedComplete) + L",\"nested_signatures\":[" + nested + L"]}", signature == true && attrs == true && childrenOk && nestedComplete};
            }
        };

        SignerList Verification::Signers(HCRYPTMSG msg, DWORD depth)
        {
            SignerList list;
            DWORD count = 0;
            if (Count(msg, CMSG_SIGNER_COUNT_PARAM, count)) { list.count = count; }
            std::vector<Cert> certs;
            if (!count || !list.count) { list.issue = L"signers_unavailable"; }
            else if (count > MaxSigners - signers) { list.issue = L"signer_limit"; }
            else if (!Certificates(msg, certs)) { list.issue = L"certificate_list_unavailable"; }
            else
            {
                signers += count;
                list.verified = true;
                for (DWORD i = 0; i < count; ++i)
                {
                    const auto signer = Signer(msg, i, certs, depth);
                    Append(list.json, signer.json);
                    list.verified &= signer.verified;
                }
            }
            return list;
        }

        Evidence Verification::CatalogMessage(PCCTL_CONTEXT context, DWORD depth)
        {
            ++messages;
            SignerList list;
            std::wstring contentHash, messageHash;
            std::optional<bool> same;
            const wchar_t* status = L"invalid_catalog_message";
            bool verified = false;
            Bytes oid, content;
            if (context && context->hCryptMsg && Param(context->hCryptMsg, CMSG_INNER_CONTENT_TYPE_PARAM, 0, oid, 128) &&
                oid.size() == sizeof(szOID_CTL) && !std::memcmp(oid.data(), szOID_CTL, sizeof(szOID_CTL)) &&
                Param(context->hCryptMsg, CMSG_CONTENT_PARAM, 0, content, MaxCatalogMessage) &&
                EqualBlob({static_cast<DWORD>(content.size()), content.data()}, {context->cbCtlContent, context->pbCtlContent}))
            {
                messageHash = Sha(context->pbCtlEncoded, context->cbCtlEncoded);
                contentHash = ContentHash::Bytes(content);
                same = EqualBlob({context->cbCtlContent, context->pbCtlContent}, *catalogContent);
                list = Signers(context->hCryptMsg, depth);
                verified = *same && !messageHash.empty() && !contentHash.empty() && list.verified;
                status = !*same ? L"different_signed_ctl" : list.issue ? list.issue :
                    verified ? L"verified_catalog_signers" : L"unverified_catalog_signers";
            }
            return {L"{\"status\":" + Quote(status) + L",\"catalog_message_sha256\":" + String(messageHash) +
                L",\"signed_ctl_sha256\":" + String(contentHash) + L",\"same_signed_ctl\":" + Truth(same) +
                L",\"declared_signers\":" + (list.count ? std::to_wstring(*list.count) : L"null") +
                L",\"signers\":[" + list.json + L"]}", verified};
        }

        Evidence CatalogSignatures(const SchemaArtifact& image, const CTL_CONTEXT& catalog)
        {
            const CRYPT_DATA_BLOB content{catalog.cbCtlContent, catalog.pbCtlContent};
            Verification check{ImageDigests(image), &content};
            return check.CatalogMessage(&catalog, 0);
        }

        Evidence Verification::Message(const BYTE* der, DWORD size, DWORD depth)
        {
            ++messages;
            std::wstring digest, innerOid;
            SignerList list;
            bool ok = false;
            const wchar_t* status = L"invalid_signed_message";
            FileDigest image;
            if (der && size && size <= MaxTable && SequenceSize(der, size) == size)
            {
                digest = Sha(der, size);
                CRYPT_DATA_BLOB blob{size, const_cast<BYTE*>(der)};
                HCRYPTMSG raw = nullptr;
                const BOOL decoded = CryptQueryObject(CERT_QUERY_OBJECT_BLOB, &blob, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
                    CERT_QUERY_FORMAT_FLAG_BINARY, 0, nullptr, nullptr, nullptr, nullptr, &raw, nullptr);
                std::unique_ptr<void, decltype(&CryptMsgClose)> message(raw, CryptMsgClose);
                Bytes type;
                if (decoded && message && Param(raw, CMSG_INNER_CONTENT_TYPE_PARAM, 0, type, 128) &&
                    type.back() == 0 && strnlen_s(reinterpret_cast<const char*>(type.data()), type.size()) == type.size() - 1)
                {
                    innerOid = Oid(reinterpret_cast<const char*>(type.data()));
                    status = L"unsupported_signed_content";
                    if (SameOid(reinterpret_cast<const char*>(type.data()), SPC_INDIRECT_DATA_OBJID))
                    {
                        Bytes content;
                        if (Param(raw, CMSG_CONTENT_PARAM, 0, content, MaxTable))
                        { image = images.Check(content.data(), static_cast<DWORD>(content.size()), true); }
                        list = Signers(raw, depth);
                        if (list.issue) { status = list.issue; }
                        else
                        {
                            ok = !digest.empty() && image.matches == true && image.sipVerified == true && list.verified;
                            if (ok) { status = L"verified_image_signature"; }
                            else if (!image.matches || !image.sipVerified) { status = L"image_digest_unavailable"; }
                            else if (image.matches != image.sipVerified) { status = L"pe_digest_checks_disagree"; }
                            else { status = *image.matches ? L"signer_unqualified" : L"signed_image_digest_mismatch"; }
                        }
                    }
                }
            }
            return {L"{\"status\":" + Quote(status) + L",\"encoded_message_sha256\":" + String(digest) +
                L",\"signed_content_oid\":" + String(innerOid) + L",\"image_digest_oid\":" + String(image.algorithm) +
                L",\"signed_image_digest_hex\":" + String(image.signedHex) + L",\"computed_image_digest_hex\":" + String(image.computed) +
                L",\"image_digest_matches\":" + Truth(image.matches) + L",\"sip_indirect_data_verified\":" + Truth(image.sipVerified) + L",\"declared_signers\":" +
                (list.count ? std::to_wstring(*list.count) : L"null") + L",\"signers\":[" + list.json + L"]}", ok};
        }
    }

    Evidence Read(const SchemaArtifact& file, const executable_image::DiskPeMetadata& pe)
    {
        using namespace detail;
        const auto& dir = pe.DataDirectories[IMAGE_DIRECTORY_ENTRY_SECURITY];
        const uint64_t offset = dir.VirtualAddress;
        const DWORD size = dir.Size;
        Verification check{ImageDigests(file)};
        DWORD count = 0;
        std::wstring entries, tableHash;
        const auto report = [&](const wchar_t* status, bool verified = false) -> Evidence {
            return {L"{\"schema\":\"kn.pe_embedded_signature.v1\",\"scope\":\"supplied_driver_file\",\"status\":" + Quote(status) +
                L",\"certificate_table_offset\":" + std::to_wstring(offset) + L",\"certificate_table_bytes\":" + std::to_wstring(size) +
                L",\"certificate_table_sha256\":" + String(tableHash) + L",\"entries_examined\":" + std::to_wstring(count) +
                L",\"messages_examined\":" + std::to_wstring(check.messages) + L",\"signers_examined\":" + std::to_wstring(check.signers) +
                L",\"entries\":[" + entries + L"],\"certificate_chain_trust\":null,\"timestamp_trust\":null,\"catalog_membership\":null}", verified};
        };
        if (!offset && !size) { return report(L"no_embedded_certificate_table"); }
        if (!offset || !size || (offset & 7) || (size & 7) || offset < pe.SizeOfHeaders || offset > file.Bytes() ||
            size > file.Bytes() - offset) { return report(L"invalid_certificate_table"); }
        if (size > MaxTable) { return report(L"certificate_table_limit"); }
        if (std::any_of(pe.Sections.begin(), pe.Sections.end(), [&](const auto& s) {
            return s.SizeOfRawData && uint64_t(s.PointerToRawData) + s.SizeOfRawData > offset;
        })) { return report(L"unqualified_certificate_table_placement"); }
        Bytes bytes;
        if (!executable_image::ReadFileBytesAt(file.Handle(), offset, size, &bytes)) { return report(L"certificate_table_unreadable"); }
        tableHash = ContentHash::Bytes(bytes);
        bool all = !tableHash.empty();
        for (DWORD at = 0; at < size;)
        {
            if (count >= MaxEntries) { return report(L"certificate_entry_limit"); }
            if (size - at < 8) { return report(L"invalid_certificate_entry"); }
            DWORD length;
            WORD revision, type;
            std::memcpy(&length, bytes.data() + at, 4);
            std::memcpy(&revision, bytes.data() + at + 4, 2);
            std::memcpy(&type, bytes.data() + at + 6, 2);
            if (length < 8 || length > size - at) { return report(L"invalid_certificate_entry"); }
            const DWORD aligned = (length + 7u) & ~7u;
            if (aligned > size - at) { return report(L"invalid_certificate_entry"); }
            const auto* data = bytes.data() + at + 8;
            const DWORD body = length - 8;
            const auto extent = SequenceSize(data, body);
            const wchar_t* status = L"unsupported_certificate_entry";
            Evidence message{L"null"};
            if (revision == WIN_CERT_REVISION_2_0 && type == WIN_CERT_TYPE_PKCS_SIGNED_DATA)
            {
                if (!extent || aligned - 8 - extent > 7 ||
                    std::any_of(data + extent, data + (aligned - 8), [](BYTE b) { return b != 0; })) { status = L"invalid_message_extent"; }
                else if (check.messages >= MaxMessages) { status = L"message_limit"; }
                else { message = check.Message(data, extent, 0); status = message.verified ? L"verified" : L"unverified"; }
            }
            Append(entries, L"{\"entry_offset\":" + std::to_wstring(offset + at) + L",\"declared_bytes\":" + std::to_wstring(length) +
                L",\"revision\":" + std::to_wstring(revision) + L",\"certificate_type\":" + std::to_wstring(type) +
                L",\"status\":" + Quote(status) + L",\"message\":" + message.json + L"}");
            ++count;
            all &= message.verified;
            at += aligned;
        }
        if (offset + size != file.Bytes()) { return report(L"unqualified_certificate_table_placement"); }
        return report(all ? L"verified_embedded_signatures" : L"unverified_embedded_signatures", all);
    }
}
