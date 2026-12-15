#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace etl_profile
{
    constexpr size_t MaxStatementBytes = 8192;

    struct StatementAuthority
    {
        std::vector<uint8_t> PublicPoint;
        std::wstring Sha256, Role;
    };

    struct CaptureStatement
    {
        const wchar_t* Status = L"not_checked";
        std::wstring FileSha256, ClaimedEtlSha256, Claims;
        std::wstring SessionJson = L"null", TargetJson = L"null", BootJson = L"null";
        std::optional<bool> SignatureValid, RoleMatches, EtlMatches;
        std::optional<uint64_t> ClaimedBytes;
        bool CaptureController = false;

        bool Bound() const
        {
            return SignatureValid.value_or(false) && RoleMatches.value_or(false) && EtlMatches.value_or(false);
        }
        std::wstring Json(const StatementAuthority& key, bool pageMatches) const;
    };

    inline constexpr uint32_t MaxRotationMembers = 32;
    inline constexpr size_t MaxInventoryBytes = 16384;

    struct RotationMember
    {
        uint32_t Ordinal = 0;
        uint64_t Bytes = 0;
        std::wstring Sha256;
    };

    struct RotationInventory
    {
        const wchar_t* Status = L"invalid_jws";
        std::optional<bool> SignatureValid;
        bool Accepted = false;
        std::wstring Role, SessionJson;
        std::optional<uint32_t> StopWin32, FinalOrdinal, EventsLost, LogBuffersLost;
        std::vector<RotationMember> Members;
    };

    RotationInventory VerifyRotationInventory(const std::vector<uint8_t>& file, const StatementAuthority& key);

    // The caller supplies the trusted uncompressed SEC 1 point, independently of the JWS.
    bool ParseStatementAuthority(const std::wstring& role, const std::wstring& hex, StatementAuthority& result);

    // Separate role and input contract. A canary supervisor key must never
    // become an accepted role for a generic ETL or processor trace statement.
    bool ParseCanarySupervisor(const std::wstring& hex, StatementAuthority& result);

    struct CanaryWriterObservation
    {
        uint32_t Pid = 0, Tid = 0;
        uint64_t ProcessCreated = 0, ThreadCreated = 0, ThreadExited = 0;
        int64_t WitnessReady = 0, Release = 0, ExitObserved = 0;
    };

    struct CanaryObservation
    {
        std::wstring Challenge, PythonSha256, PackageSha256;
        std::wstring SessionId, ProviderId, EtlSha256, ExeSha256, ReportSha256, WitnessSha256;
        uint32_t ObserverPid = 0;
        uint64_t ObserverCreated = 0, WriterExited = 0;
        int64_t Frequency = 0, WitnessBegin = 0, WitnessEnd = 0;
        std::optional<CanaryWriterObservation> Writer;
    };

    struct CanarySupervision
    {
        uint64_t ObserverExited = 0, Begin = 0, End = 0;
        uint64_t WriterReady = 0, WriterExitObserved = 0;
    };

    std::optional<CanarySupervision> VerifyCanarySupervision(const std::vector<uint8_t>& file,
        const StatementAuthority& key, const CanaryObservation& expected);

    CaptureStatement VerifyCaptureStatement(const std::vector<uint8_t>& file, const StatementAuthority& key,
        const std::wstring& etlSha256, uint64_t etlBytes);

    // Expected identity comes from the operator and the leased replay inputs.
    struct ProcessorTraceIdentity
    {
        std::wstring SessionId, SourceId, Producer, TargetId, BootId, VmId;
        std::wstring SegmentSha256, StreamSha256, ContextSha256;
        uint64_t SegmentBytes, StreamBytes;
    };

    bool VerifyProcessorTraceStatement(const std::vector<uint8_t>& file, const StatementAuthority& key,
        const ProcessorTraceIdentity& expected);

    // A series statement commits to the entire index and the ordered signed
    // member files. Ordinals refer to slots in the controller's capture log.
    inline constexpr size_t MaxProcessorTraceSegments = 8;
    struct ProcessorTraceInventory
    {
        bool Completed = false;
        uint64_t SegmentCount = 0;
        std::vector<uint64_t> Ordinals;
    };

    std::optional<ProcessorTraceInventory> VerifyProcessorTraceInventory(const std::vector<uint8_t>& file,
        const StatementAuthority& key, const std::wstring& sessionId, const std::wstring& indexSha256,
        const std::vector<std::wstring>& statementHashes);
}
