#include "EtlCaptureStatement.h"
#include "CaptureClockWitness.h"
#include "ContentHash.h"
#include "EtlProfileRecord.h"
#include "P256Signature.h"
#include "TraceJsonFields.h"

#include <string_view>
#include <set>

namespace etl_profile
{
    namespace
    {
        using trace_json::Object;
        using mcpjson::Quote;

        int HexDigit(wchar_t ch)
        {
            if (ch >= L'0' && ch <= L'9') { return ch - L'0'; }
            if (ch >= L'a' && ch <= L'f') { return ch - L'a' + 10; }
            if (ch >= L'A' && ch <= L'F') { return ch - L'A' + 10; }
            return -1;
        }

        bool Decode64(std::string_view text, size_t maximum, std::vector<uint8_t>& out)
        {
            if (text.empty() || text.size() % 4 == 1 || text.size() * 6 / 8 > maximum) { return false; }
            unsigned value = 0, bits = 0;
            for (const char c : text)
            {
                unsigned digit = 0;
                if (c >= 'A' && c <= 'Z') { digit = c - 'A'; }
                else if (c >= 'a' && c <= 'z') { digit = c - 'a' + 26; }
                else if (c >= '0' && c <= '9') { digit = c - '0' + 52; }
                else if (c == '-') { digit = 62; }
                else if (c == '_') { digit = 63; }
                else { return false; }
                value = (value << 6) | digit;
                bits += 6;
                if (bits >= 8)
                {
                    bits -= 8;
                    out.push_back(static_cast<uint8_t>(value >> bits));
                    value &= (1u << bits) - 1;
                }
            }
            return value == 0;
        }

        bool JsonObject(const std::vector<uint8_t>& bytes, Object& fields)
        {
            if (bytes.empty() || bytes.front() != '{') { return false; }
            const std::string utf8(bytes.begin(), bytes.end());
            const auto text = mcpjson::Utf8ToWide(utf8);
            return mcpjson::WideToUtf8(text) == utf8 && trace_json::ReadObject(text, &fields);
        }

        bool Label(const std::wstring& raw, const wchar_t* expected)
        {
            std::wstring text;
            return trace_json::Text(raw, &text) && text == expected;
        }

        bool Id(const std::wstring& raw, std::wstring& json)
        {
            if (raw == L"null") { json = raw; return true; }
            std::wstring value;
            if (!trace_json::Text(raw, &value, 36) || value.size() != 36) { return false; }
            bool nonzero = false;
            for (size_t i = 0; i < value.size(); ++i)
            {
                const auto c = value[i];
                if (i == 8 || i == 13 || i == 18 || i == 23) { if (c != L'-') { return false; } }
                else
                {
                    if (std::wstring_view(L"0123456789abcdef").find(c) == std::wstring_view::npos) { return false; }
                    nonzero |= c != L'0';
                }
            }
            json = Quote(value);
            return nonzero;
        }

        bool Claims(const std::vector<uint8_t>& bytes, CaptureStatement& out)
        {
            Object f;
            if (!JsonObject(bytes, f) || !trace_json::HasFields(f, {L"schema", L"role", L"etl_sha256", L"etl_bytes",
                L"session_id", L"target_id", L"boot_id", L"se_system_profile_privilege_enabled", L"system_trace_enable_flags",
                L"sampled_profile_stack_requested", L"context_switch_stack_requested"}) ||
                !Label(f.at(L"schema"), L"kn.etl_capture_statement.v1")) { return false; }
            const bool controller = Label(f.at(L"role"), L"capture_controller");
            if (!controller && !Label(f.at(L"role"), L"archive_witness")) { return false; }
            std::wstring digest, session, target, boot;
            uint64_t size = 0, flags = 0;
            if (!trace_json::Text(f.at(L"etl_sha256"), &digest, 64) || digest.size() != 64 ||
                digest.find_first_not_of(L"0123456789abcdef") != std::wstring::npos ||
                !trace_json::Number(f.at(L"etl_bytes"), &size) || !size || size > MaxFileBytes ||
                !Id(f.at(L"session_id"), session) || !Id(f.at(L"target_id"), target) || !Id(f.at(L"boot_id"), boot) ||
                controller != (session != L"null") || (!controller && (target != L"null" || boot != L"null"))) { return false; }
            const auto& mask = f.at(L"system_trace_enable_flags");
            if (mask != L"null" && (!controller || !trace_json::Decimal(mask, &flags) || flags > UINT32_MAX)) { return false; }
            for (const auto* k : {L"se_system_profile_privilege_enabled", L"sampled_profile_stack_requested", L"context_switch_stack_requested"})
            {
                const auto& value = f.at(k);
                if (value != L"null" && (!controller || (value != L"true" && value != L"false"))) { return false; }
            }
            out.ClaimedEtlSha256 = digest;
            out.ClaimedBytes = size;
            out.SessionJson = session;
            out.TargetJson = target;
            out.BootJson = boot;
            out.CaptureController = controller;
            out.Claims = L"{\"role\":" + Quote(controller ? L"capture_controller" : L"archive_witness") +
                L",\"session_id\":" + session + L",\"target_id\":" + target + L",\"boot_id\":" + boot +
                L",\"system_trace_enable_flags\":" + mask + L",\"se_system_profile_privilege_enabled\":" +
                f.at(L"se_system_profile_privilege_enabled") + L",\"sampled_profile_stack_requested\":" +
                f.at(L"sampled_profile_stack_requested") + L",\"context_switch_stack_requested\":" +
                f.at(L"context_switch_stack_requested") + L"}";
            return true;
        }

        const wchar_t* SignedPayload(const std::vector<uint8_t>& file, const StatementAuthority& key, const wchar_t* type,
            size_t maximum, size_t payloadLimit, std::optional<bool>& verified, std::vector<uint8_t>& payload)
        {
            if (file.empty() || file.size() > maximum || key.PublicPoint.size() != 65) { return L"invalid_jws"; }
            std::string_view token(reinterpret_cast<const char*>(file.data()), file.size());
            if (token.back() == '\n')
            {
                token.remove_suffix(1);
                if (!token.empty() && token.back() == '\r') { token.remove_suffix(1); }
            }
            const auto first = token.find('.');
            if (first == token.npos) { return L"invalid_jws"; }
            const auto last = token.find('.', first + 1);
            if (last == token.npos) { return L"invalid_jws"; }
            std::vector<uint8_t> protectedHeader, signature;
            Object header;
            if (!Decode64(token.substr(0, first), 512, protectedHeader) || !JsonObject(protectedHeader, header) ||
                !trace_json::HasFields(header, {L"alg", L"typ"}) || !Label(header.at(L"alg"), L"ES256") ||
                !Label(header.at(L"typ"), type) ||
                !Decode64(token.substr(first + 1, last - first - 1), payloadLimit, payload) ||
                !Decode64(token.substr(last + 1), 64, signature) || signature.size() != 64) { return L"invalid_jws"; }

            BCRYPT_ECCKEY_BLOB publicHeader{BCRYPT_ECDSA_PUBLIC_P256_MAGIC, 32};
            std::vector<uint8_t> blob(sizeof(publicHeader));
            std::memcpy(blob.data(), &publicHeader, sizeof(publicHeader));
            blob.insert(blob.end(), key.PublicPoint.begin() + 1, key.PublicPoint.end());
            std::vector<uint8_t> digest;
            if (!p256_signature::Sha256(file.data(), last, &digest)) { return L"hash_unavailable"; }
            verified = p256_signature::VerifyP256Signature(blob, digest, signature);
            return *verified ? nullptr : L"signature_rejected";
        }

        bool Ulong(const std::wstring& raw, uint32_t& result)
        {
            uint64_t number = 0;
            if (!trace_json::Decimal(raw, &number) || number > UINT32_MAX) { return false; }
            result = static_cast<uint32_t>(number);
            return true;
        }

        bool NullableUlong(const std::wstring& raw, std::optional<uint32_t>& result)
        {
            if (raw == L"null") { return true; }
            uint32_t number = 0;
            if (!Ulong(raw, number)) { return false; }
            result = number;
            return true;
        }

        bool RotationClaims(const std::vector<uint8_t>& bytes, RotationInventory& out)
        {
            Object f;
            if (!JsonObject(bytes, f) || !trace_json::HasFields(f, {L"schema", L"role", L"session_id", L"stop", L"members"}) ||
                !Label(f.at(L"schema"), L"kn.etl_rotation_inventory.v1") ||
                !trace_json::Text(f.at(L"role"), &out.Role) || !Id(f.at(L"session_id"), out.SessionJson)) { return false; }
            const bool controller = out.Role == L"capture_controller";
            if ((!controller && out.Role != L"archive_witness") || controller != (out.SessionJson != L"null")) { return false; }
            if (f.at(L"stop") != L"null")
            {
                Object stop;
                uint32_t code = 0;
                if (!controller || !trace_json::Members(f.at(L"stop"), {L"win32_status", L"final_ordinal", L"events_lost", L"log_buffers_lost"}, &stop) ||
                    !Ulong(stop.at(L"win32_status"), code) || !NullableUlong(stop.at(L"final_ordinal"), out.FinalOrdinal) ||
                    !NullableUlong(stop.at(L"events_lost"), out.EventsLost) || !NullableUlong(stop.at(L"log_buffers_lost"), out.LogBuffersLost)) { return false; }
                out.StopWin32 = code;
                if (!code && (!out.FinalOrdinal || !*out.FinalOrdinal || *out.FinalOrdinal > MaxRotationMembers)) { return false; }
                if (code && (out.FinalOrdinal || out.EventsLost || out.LogBuffersLost)) { return false; }
            }
            std::vector<std::wstring> rows;
            if (!trace_json::Array(f.at(L"members"), MaxRotationMembers, &rows) || (rows.empty() && !out.FinalOrdinal)) { return false; }
            uint32_t previous = 0;
            for (const auto& raw : rows)
            {
                Object fields;
                RotationMember member;
                if (!trace_json::Members(raw, {L"ordinal", L"etl_bytes", L"etl_sha256"}, &fields) ||
                    !Ulong(fields.at(L"ordinal"), member.Ordinal) || member.Ordinal <= previous ||
                    member.Ordinal > out.FinalOrdinal.value_or(MaxRotationMembers) ||
                    !trace_json::Number(fields.at(L"etl_bytes"), &member.Bytes) || !member.Bytes || member.Bytes > MaxFileBytes ||
                    !trace_json::Text(fields.at(L"etl_sha256"), &member.Sha256, 64) || member.Sha256.size() != 64 ||
                    member.Sha256.find_first_not_of(L"0123456789abcdef") != std::wstring::npos ||
                    std::any_of(out.Members.begin(), out.Members.end(), [&](const auto& m) { return m.Sha256 == member.Sha256; })) { return false; }
                previous = member.Ordinal;
                out.Members.push_back(std::move(member));
            }
            return true;
        }

        const wchar_t* Boolean(std::optional<bool> value)
        {
            return !value ? L"null" : *value ? L"true" : L"false";
        }
    }

    static bool ParsePoint(const std::wstring& role, const std::wstring& hex, StatementAuthority& result)
    {
        result = {};
        if (hex.size() != 130 || hex.compare(0, 2, L"04")) { return false; }
        std::vector<uint8_t> key;
        for (size_t i = 0; i < hex.size(); i += 2)
        {
            const int high = HexDigit(hex[i]), low = HexDigit(hex[i + 1]);
            if (high < 0 || low < 0) { return false; }
            key.push_back(static_cast<uint8_t>((high << 4) | low));
        }
        result.Role = role;
        result.Sha256 = ContentHash::Bytes(key);
        result.PublicPoint = std::move(key);
        return !result.Sha256.empty();
    }

    bool ParseStatementAuthority(const std::wstring& role, const std::wstring& hex, StatementAuthority& result)
    {
        if (role != L"capture_controller" && role != L"archive_witness") { result = {}; return false; }
        return ParsePoint(role, hex, result);
    }

    bool ParseCanarySupervisor(const std::wstring& hex, StatementAuthority& result)
    {
        return ParsePoint(L"canary_supervisor", hex, result);
    }

    static bool MatchesWriterLifetime(const std::wstring& raw, const CanaryObservation& expected,
        CanarySupervision& result)
    {
        Object row;
        if (!trace_json::Members(raw, {
            L"source", L"writer_pid", L"writer_tid", L"thread_owner_pid", L"image_identity_matched",
            L"process_create_filetime", L"thread_create_filetime", L"thread_exit_filetime", L"process_exit_filetime",
            L"process_wait_before", L"thread_wait_before", L"process_wait_after", L"thread_wait_after",
            L"process_exit_code", L"thread_exit_code", L"supervisor_writer_ready_qpc", L"supervisor_writer_exit_observed_qpc"
        }, &row)) { return false; }
        const auto& writer = *expected.Writer;
        const auto pid = std::to_wstring(writer.Pid);
        return Label(row.at(L"source"), L"supervisor_held_handles") &&
            writer.Pid && writer.Pid != expected.ObserverPid && writer.Tid &&
            row.at(L"writer_pid") == pid && row.at(L"thread_owner_pid") == pid &&
            row.at(L"writer_tid") == std::to_wstring(writer.Tid) && row.at(L"image_identity_matched") == L"true" &&
            writer.ProcessCreated >= expected.ObserverCreated && writer.ThreadCreated >= writer.ProcessCreated &&
            writer.ThreadExited >= writer.ThreadCreated && expected.WriterExited >= writer.ThreadExited &&
            row.at(L"process_create_filetime") == Quote(std::to_wstring(writer.ProcessCreated)) &&
            row.at(L"thread_create_filetime") == Quote(std::to_wstring(writer.ThreadCreated)) &&
            row.at(L"thread_exit_filetime") == Quote(std::to_wstring(writer.ThreadExited)) &&
            row.at(L"process_exit_filetime") == Quote(std::to_wstring(expected.WriterExited)) &&
            row.at(L"process_wait_before") == L"258" && row.at(L"thread_wait_before") == L"258" &&
            row.at(L"process_wait_after") == L"0" && row.at(L"thread_wait_after") == L"0" &&
            row.at(L"process_exit_code") == L"0" && row.at(L"thread_exit_code") == L"0" &&
            trace_json::Number(row.at(L"supervisor_writer_ready_qpc"), &result.WriterReady) &&
            trace_json::Number(row.at(L"supervisor_writer_exit_observed_qpc"), &result.WriterExitObserved) &&
            expected.WitnessBegin <= writer.WitnessReady && writer.WitnessReady <= writer.Release &&
            writer.Release <= writer.ExitObserved && writer.ExitObserved <= expected.WitnessEnd &&
            static_cast<uint64_t>(writer.WitnessReady) <= result.WriterReady &&
            result.WriterReady <= static_cast<uint64_t>(writer.Release) &&
            static_cast<uint64_t>(expected.WitnessEnd) <= result.WriterExitObserved && result.WriterExitObserved <= result.End;
    }

    std::optional<CanarySupervision> VerifyCanarySupervision(const std::vector<uint8_t>& file,
        const StatementAuthority& key, const CanaryObservation& expected)
    {
        std::optional<bool> verified;
        std::vector<uint8_t> payload;
        Object fields;
        const bool lifetime = expected.Writer.has_value();
        const auto type = lifetime ? L"kn.etl_canary_supervision.v2+jws" : L"kn.etl_canary_supervision.v1+jws";
        if (key.Role != L"canary_supervisor" ||
            SignedPayload(file, key, type, MaxStatementBytes, 4096, verified, payload) ||
            !JsonObject(payload, fields) || !trace_json::HasFields(fields, {
                L"schema", L"role", L"observer_challenge", L"observer_python_sha256", L"observer_package_sha256",
                L"session_id", L"provider_id", L"etl_sha256", L"exe_sha256", L"canary_report_sha256",
                L"writer_witness_sha256", L"observer_pid", L"observer_create_filetime", L"observer_exit_filetime",
                L"observer_exit_code", L"qpc_frequency", L"supervisor_begin_qpc", L"supervisor_end_qpc"}, {L"writer_lifetime"}) ||
            (fields.count(L"writer_lifetime") != 0) != lifetime)
        { return std::nullopt; }

        const auto digest = [&](const wchar_t* field, const std::wstring& value) {
            return value.size() == 64 && value.find_first_not_of(L"0123456789abcdef") == std::wstring::npos &&
                fields.at(field) == Quote(value);
        };
        CanarySupervision result;
        if (!Label(fields.at(L"schema"), lifetime ? L"kn.etl_canary_supervision.v2" : L"kn.etl_canary_supervision.v1") ||
            !Label(fields.at(L"role"), L"canary_supervisor") ||
            !digest(L"observer_challenge", expected.Challenge) || expected.Challenge.find_first_not_of(L'0') == std::wstring::npos ||
            !digest(L"observer_python_sha256", expected.PythonSha256) || !digest(L"observer_package_sha256", expected.PackageSha256) ||
            !digest(L"etl_sha256", expected.EtlSha256) || !digest(L"exe_sha256", expected.ExeSha256) ||
            !digest(L"canary_report_sha256", expected.ReportSha256) || !digest(L"writer_witness_sha256", expected.WitnessSha256) ||
            fields.at(L"session_id") != Quote(expected.SessionId) || fields.at(L"provider_id") != Quote(expected.ProviderId) ||
            !expected.ObserverPid || fields.at(L"observer_pid") != std::to_wstring(expected.ObserverPid) ||
            !expected.ObserverCreated || fields.at(L"observer_create_filetime") != Quote(std::to_wstring(expected.ObserverCreated)) ||
            fields.at(L"observer_exit_code") != L"0" || expected.WriterExited < expected.ObserverCreated ||
            !trace_json::Number(fields.at(L"observer_exit_filetime"), &result.ObserverExited) ||
            result.ObserverExited < expected.WriterExited || result.ObserverExited > INT64_MAX ||
            expected.Frequency <= 0 || fields.at(L"qpc_frequency") != Quote(std::to_wstring(expected.Frequency)) ||
            expected.WitnessBegin <= 0 || expected.WitnessEnd < expected.WitnessBegin ||
            !trace_json::Number(fields.at(L"supervisor_begin_qpc"), &result.Begin) ||
            !trace_json::Number(fields.at(L"supervisor_end_qpc"), &result.End) || !result.Begin ||
            result.Begin > static_cast<uint64_t>(expected.WitnessBegin) ||
            result.End < static_cast<uint64_t>(expected.WitnessEnd) || result.End > INT64_MAX ||
            (lifetime && !MatchesWriterLifetime(fields.at(L"writer_lifetime"), expected, result)))
        { return std::nullopt; }
        return result;
    }

    CaptureStatement VerifyCaptureStatement(const std::vector<uint8_t>& file, const StatementAuthority& key,
        const std::wstring& etlSha256, uint64_t etlBytes)
    {
        CaptureStatement out;
        std::vector<uint8_t> payload;
        const auto failure = SignedPayload(file, key, L"kn.etl_capture_statement.v1+jws", MaxStatementBytes, 4096, out.SignatureValid, payload);
        if (failure) { out.Status = failure; return out; }
        if (!Claims(payload, out)) { out.Status = L"invalid_claims"; return out; }
        out.RoleMatches = out.CaptureController == (key.Role == L"capture_controller");
        out.EtlMatches = out.ClaimedEtlSha256 == etlSha256 && *out.ClaimedBytes == etlBytes;
        out.Status = !*out.RoleMatches ? L"signer_role_mismatch" : *out.EtlMatches ? L"bound" : L"etl_identity_mismatch";
        return out;
    }

    bool VerifyProcessorTraceStatement(const std::vector<uint8_t>& file, const StatementAuthority& key,
        const ProcessorTraceIdentity& expected)
    {
        std::optional<bool> verified;
        std::vector<uint8_t> payload;
        Object f;
        std::wstring session;
        uint64_t segmentBytes = 0, streamBytes = 0;
        if (key.Role != L"capture_controller" ||
            SignedPayload(file, key, L"kn.intel_pt_statement.v1+jws", MaxStatementBytes, 4096, verified, payload) ||
            !JsonObject(payload, f) || !trace_json::HasFields(f, {L"schema", L"role", L"session_id",
                L"source_id", L"producer", L"target_id", L"boot_id", L"vm_id", L"segment_sha256",
                L"segment_bytes", L"pt_stream_sha256", L"pt_stream_bytes", L"context_sha256"})) { return false; }
        const auto matches = [&](const wchar_t* name, const std::wstring& value) {
            std::wstring text;
            return trace_json::Text(f.at(name), &text) && text == value;
        };
        return Label(f.at(L"schema"), L"kn.intel_pt_statement.v1") && Label(f.at(L"role"), L"capture_controller") &&
            Id(f.at(L"session_id"), session) && session == Quote(expected.SessionId) &&
            matches(L"source_id", expected.SourceId) && matches(L"producer", expected.Producer) &&
            matches(L"target_id", expected.TargetId) && matches(L"boot_id", expected.BootId) &&
            matches(L"vm_id", expected.VmId) && matches(L"segment_sha256", expected.SegmentSha256) &&
            matches(L"pt_stream_sha256", expected.StreamSha256) && matches(L"context_sha256", expected.ContextSha256) &&
            trace_json::Number(f.at(L"segment_bytes"), &segmentBytes) && segmentBytes == expected.SegmentBytes &&
            trace_json::Number(f.at(L"pt_stream_bytes"), &streamBytes) && streamBytes == expected.StreamBytes;
    }

    std::optional<ProcessorTraceInventory> VerifyProcessorTraceInventory(const std::vector<uint8_t>& file,
        const StatementAuthority& key, const std::wstring& sessionId, const std::wstring& indexSha256,
        const std::vector<std::wstring>& statementHashes)
    {
        std::optional<bool> verified;
        std::vector<uint8_t> payload;
        Object root;
        std::wstring session;
        ProcessorTraceInventory result;
        std::vector<std::wstring> rows;
        const auto matches = [](const std::wstring& raw, const std::wstring& expected) {
            std::wstring hash;
            return expected.size() == 64 && expected.find_first_not_of(L"0123456789abcdef") == std::wstring::npos &&
                trace_json::Text(raw, &hash, 64) && hash == expected;
        };
        if (key.Role != L"capture_controller" || statementHashes.size() < 2 ||
            statementHashes.size() > MaxProcessorTraceSegments ||
            SignedPayload(file, key, L"kn.intel_pt_series_statement.v1+jws", MaxStatementBytes, 4096, verified, payload) ||
            !JsonObject(payload, root) || !trace_json::HasFields(root, {L"schema", L"role", L"session_id",
                L"pt_series_sha256", L"pt_capture_stop", L"pt_capture_segment_count", L"pt_capture_members"}) ||
            !Label(root.at(L"schema"), L"kn.intel_pt_series_statement.v1") ||
            !Label(root.at(L"role"), L"capture_controller") ||
            !Id(root.at(L"session_id"), session) || session != Quote(sessionId) ||
            !matches(root.at(L"pt_series_sha256"), indexSha256) ||
            !trace_json::Number(root.at(L"pt_capture_segment_count"), &result.SegmentCount) ||
            !trace_json::Array(root.at(L"pt_capture_members"), statementHashes.size(), &rows) ||
            rows.size() != statementHashes.size()) return std::nullopt;

        result.Completed = Label(root.at(L"pt_capture_stop"), L"completed");
        if (!result.Completed && !Label(root.at(L"pt_capture_stop"), L"interrupted")) return std::nullopt;
        uint64_t previous = 0;
        for (size_t i = 0; i < rows.size(); ++i)
        {
            Object entry;
            uint64_t ordinal = 0;
            if (!trace_json::Members(rows[i], {L"pt_capture_ordinal", L"statement_file_sha256"}, &entry) ||
                !trace_json::Number(entry.at(L"pt_capture_ordinal"), &ordinal) ||
                ordinal <= previous || ordinal > result.SegmentCount ||
                !matches(entry.at(L"statement_file_sha256"), statementHashes[i])) return std::nullopt;
            result.Ordinals.push_back(ordinal);
            previous = ordinal;
        }
        return result;
    }

    RotationInventory VerifyRotationInventory(const std::vector<uint8_t>& file, const StatementAuthority& key)
    {
        RotationInventory out;
        std::vector<uint8_t> payload;
        const auto failure = SignedPayload(file, key, L"kn.etl_rotation_inventory.v1+jws", MaxInventoryBytes, 12288, out.SignatureValid, payload);
        if (failure) { out.Status = failure; return out; }
        if (!RotationClaims(payload, out)) { out.Status = L"invalid_claims"; return out; }
        if (out.Role != key.Role) { out.Status = L"signer_role_mismatch"; return out; }
        out.Status = L"authenticated";
        out.Accepted = true;
        return out;
    }

    CaptureClockWitness VerifyCaptureClockWitness(const std::vector<uint8_t>& bytes, const StatementAuthority& key)
    {
        CaptureClockWitness out;
        out.KeySha256 = key.Sha256;
        std::vector<uint8_t> payload;
        const auto error = SignedPayload(bytes, key, L"kn.capture_clock_witness.v1+jws", MaxClockWitnessBytes,
            24576, out.SignatureValid, payload);
        if (error) { out.Status = error; return out; }
        out.Status = L"invalid_clock_claims";
        Object root;
        std::wstring epoch;
        uint64_t frequency = 0;
        std::vector<std::wstring> rows;
        const auto scope = [](const std::wstring& raw, std::wstring& value) {
            return trace_json::Text(raw, &value) && ValidClockId(value);
        };
        if (!JsonObject(payload, root) || !trace_json::HasFields(root, {L"schema", L"role", L"reference_epoch",
            L"qpc_frequency", L"members"}) || !Label(root.at(L"schema"), L"kn.capture_clock_witness.v1") ||
            !Label(root.at(L"role"), L"capture_controller") || key.Role != L"capture_controller" ||
            !scope(root.at(L"reference_epoch"), epoch) || !trace_json::Number(root.at(L"qpc_frequency"), &frequency) ||
            !frequency || frequency > INT64_MAX || !trace_json::Array(root.at(L"members"), 32, &rows) || rows.size() < 2) { return out; }
        std::set<std::wstring> requests;
        const auto exchange = [&](const std::wstring& raw, ClockExchange& e) {
            Object f;
            std::wstring request;
            return trace_json::Members(raw, {L"request_id", L"source_ms", L"send_qpc", L"receive_qpc"}, &f) &&
                scope(f.at(L"request_id"), request) && requests.insert(request).second &&
                trace_json::Number(f.at(L"source_ms"), &e.SourceMs) && trace_json::Number(f.at(L"send_qpc"), &e.SendQpc) &&
                trace_json::Number(f.at(L"receive_qpc"), &e.ReceiveQpc) && e.SendQpc <= e.ReceiveQpc && e.ReceiveQpc <= INT64_MAX;
        };
        decltype(out.Brackets) brackets;
        for (const auto& raw : rows)
        {
            Object f;
            CaptureClockBracket b;
            std::wstring digest;
            if (!trace_json::Members(raw, {L"payload_sha256", L"collector_scope", L"local_boot_id", L"native_epoch",
                L"before", L"after"}, &f) || !trace_json::Text(f.at(L"payload_sha256"), &digest, 64) || digest.size() != 64 ||
                digest.find_first_not_of(L"0123456789abcdef") != digest.npos ||
                !scope(f.at(L"collector_scope"), b.CollectorScope) || !scope(f.at(L"local_boot_id"), b.BootId) ||
                !trace_json::Number(f.at(L"native_epoch"), &b.NativeEpoch) || !exchange(f.at(L"before"), b.Before) ||
                !exchange(f.at(L"after"), b.After) || b.Before.SourceMs >= b.After.SourceMs ||
                b.Before.ReceiveQpc > b.After.SendQpc || !brackets.emplace(digest, b).second) { return out; }
        }
        // Strictly increasing readings of one boot's source clock must admit
        // a monotonic assignment inside all its signed reference intervals.
        for (const auto& left : brackets)
        {
            for (const auto& right : brackets)
            {
                const auto& a = left.second;
                const auto& b = right.second;
                if (a.CollectorScope != b.CollectorScope || a.BootId != b.BootId) { continue; }
                for (const auto* x : {&a.Before, &a.After})
                    for (const auto* y : {&b.Before, &b.After})
                        if (x->SourceMs < y->SourceMs && x->Earliest() > y->Latest())
                            { out.Status = L"source_clock_conflict"; return out; }
            }
        }
        out.Brackets = std::move(brackets);
        out.ClaimsJson = mcpjson::Utf8ToWide(std::string(payload.begin(), payload.end()));
        out.Status = L"authenticated";
        return out;
    }

    std::wstring CaptureStatement::Json(const StatementAuthority& key, bool pageMatches) const
    {
        const bool bound = pageMatches && Bound();
        return L"{\"status\":" + mcpjson::Quote(Status) + L",\"trusted_key_sha256\":" + mcpjson::Quote(key.Sha256) +
            L",\"expected_role\":" + mcpjson::Quote(key.Role) + L",\"role_matches\":" + Boolean(RoleMatches) +
            L",\"signed_role\":" + (RoleMatches.has_value() ? mcpjson::Quote(CaptureController ? L"capture_controller" : L"archive_witness") : L"null") +
            L",\"statement_file_sha256\":" + (FileSha256.empty() ? L"null" : mcpjson::Quote(FileSha256)) +
            L",\"signature_verified\":" + Boolean(SignatureValid) + L",\"etl_identity_matches\":" + Boolean(EtlMatches) +
            L",\"claimed_etl_sha256\":" + (ClaimedEtlSha256.empty() ? L"null" : mcpjson::Quote(ClaimedEtlSha256)) +
            L",\"claimed_etl_bytes\":" + (ClaimedBytes ? mcpjson::Quote(std::to_wstring(*ClaimedBytes)) : L"null") +
            L",\"bound_to_replayed_page\":" + Boolean(bound) + L",\"capture_controller_statement_authenticated\":" +
            Boolean(bound && CaptureController) + L",\"claims\":" + (bound ? Claims : L"null") + L"}";
    }
}
