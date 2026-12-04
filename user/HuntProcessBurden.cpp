#include "HuntProcessBurden.h"
#include "UserModeHunter.h"
#include "McpJson.h"
#include "TraceJsonFields.h"
#include "ContentHash.h"
#include "ReferenceArtifact.h"
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace
{
    constexpr uint64_t Hour = 36'000'000'000;
    constexpr size_t MaxTargets = 32;

    uint64_t AwakeNow()
    {
        // Late binding keeps the other commands available on installations without this clock.
        static const HMODULE clock = LoadLibraryExW(L"api-ms-win-core-realtime-l1-1-1.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        using Read = void (WINAPI*)(PULONGLONG);
        static const auto read = clock ? reinterpret_cast<Read>(GetProcAddress(clock, "QueryUnbiasedInterruptTimePrecise")) : nullptr;
        ULONGLONG now = 0;
        if (read) { read(&now); }
        return now;
    }

    uint64_t AwakeTick()
    {
        ULONGLONG tick = 0;
        return QueryUnbiasedInterruptTime(&tick) ? tick : 0;
    }

    std::wstring BirthTelemetry(HANDLE handle)
    {
        if (!handle) { return L"{\"status\":\"not_enrolled\"}"; }
        // Fixed prefix of PROCESS_TELEMETRY_ID_INFORMATION. Variable-length process metadata
        // follows the header and is never serialized.
        struct Prefix
        {
            ULONG HeaderSize, ProcessId;
            ULONGLONG StartKey, CreateTime, CreateInterruptTime, CreateUnbiasedInterruptTime;
        };
        static_assert(sizeof(Prefix) == 40);
        using Query = LONG (NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        static const auto query = reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
        if (!query) { return L"{\"status\":\"api_unavailable\"}"; }
        constexpr ULONG telemetryClass = 64;
        constexpr ULONG maxBytes = 1024 * 1024;
        constexpr LONG lengthMismatch = static_cast<LONG>(0xc0000004u);
        constexpr LONG tooSmall = static_cast<LONG>(0xc0000023u);
        constexpr LONG overflow = static_cast<LONG>(0x80000005u);
        ULONG needed = 0;
        std::vector<BYTE> buffer;
        LONG status = query(handle, telemetryClass, nullptr, 0, &needed);
        for (int retry = 0; retry < 2 && (status == lengthMismatch || status == tooSmall || status == overflow); ++retry)
        {
            if (needed < sizeof(Prefix) || needed > maxBytes || needed <= buffer.size()) { break; }
            buffer.resize(needed);
            status = query(handle, telemetryClass, buffer.data(), static_cast<ULONG>(buffer.size()), &needed);
        }
        if (status < 0) { return L"{\"status\":\"query_failed\",\"nt_status\":" + std::to_wstring(status) + L"}"; }
        if (needed < sizeof(Prefix) || needed > buffer.size()) { return L"{\"status\":\"invalid_header\"}"; }
        Prefix header{};
        std::memcpy(&header, buffer.data(), sizeof(header));
        if (header.HeaderSize < sizeof(Prefix) || header.HeaderSize > needed) { return L"{\"status\":\"invalid_header\"}"; }
        std::wostringstream out;
        out << L"{\"status\":\"returned\",\"header_bytes\":" << header.HeaderSize << L",\"returned_bytes\":" << needed
            << L",\"pid\":" << header.ProcessId << L",\"creation_filetime\":\"" << header.CreateTime
            << L"\",\"creation_tick_100ns\":\"" << header.CreateUnbiasedInterruptTime << L"\"}";
        return out.str();
    }

    const wchar_t* SignalState(HANDLE process)
    {
        if (!process) { return L"unavailable"; }
        switch (WaitForSingleObject(process, 0))
        {
        case WAIT_TIMEOUT: return L"live";
        case WAIT_OBJECT_0: return L"exited";
        default: return L"unavailable";
        }
    }

    bool SameTarget(const ObservationIdentity& identity, const ProcessHandleAction& opened, const std::wstring& boot)
    {
        return !boot.empty() && identity.BootId == boot && identity.ProcessId == opened.RequestedPid &&
            identity.CreateTime == opened.RequestedCreation;
    }

    std::wstring Ratio(uint64_t n, uint64_t d)
    {
        std::wostringstream json;
        json.imbue(std::locale::classic());
        json << L"{\"numerator\":\"" << n << L"\",\"denominator\":\"" << d
             << L"\",\"value\":" << std::setprecision(17) << static_cast<double>(n) / static_cast<double>(d) << L"}";
        return json.str();
    }
}

bool AddHuntBurdenTarget(HuntBurdenTargets& targets, const std::wstring& pidText, const std::wstring& createdText)
{
    uint64_t pid = 0, created = 0;
    if (targets.size() == MaxTargets || !trace_json::Decimal(pidText, &pid) || pid <= 4 || pid > MAXDWORD ||
        !trace_json::Decimal(createdText, &created) || !created ||
        std::any_of(targets.begin(), targets.end(), [pid](const auto& item) { return item.first == pid; }))
    {
        return false;
    }
    targets.emplace_back(static_cast<DWORD>(pid), created);
    return true;
}

uint64_t HuntProcessBurden::QpcBracket::ReadAwake(bool bracket)
{
    if (!bracket) { return AwakeNow(); }
    LARGE_INTEGER low{}, high{};
    const bool before = QueryPerformanceCounter(&low) != FALSE;
    const auto awake = AwakeNow();
    const bool after = QueryPerformanceCounter(&high) != FALSE;
    Before = before && low.QuadPart > 0 ? static_cast<uint64_t>(low.QuadPart) : 0;
    After = after && high.QuadPart > 0 ? static_cast<uint64_t>(high.QuadPart) : 0;
    return awake;
}

std::wstring HuntProcessBurden::QpcBracket::Json() const
{
    return L"[\"" + std::to_wstring(Before) + L"\",\"" + std::to_wstring(After) + L"\"]";
}

HuntProcessBurden::HuntProcessBurden(const HuntBurdenTargets& targets, unsigned rounds, unsigned pauseMs, bool imagePathOnly,
                                     bool latency, bool qpcWindows)
    : Boot(ObservationBootId()), PlannedRounds(rounds), PauseMs(pauseMs), ImagePathOnly(imagePathOnly), Latency(latency), QpcWindows(qpcWindows)
{
    for (const auto& [pid, created] : targets)
    {
        Target target;
        target.Process = std::make_unique<ObservedProcessHandle>(ControllerProcessHandles(), ProcessHandleSite::HuntProcessBurden, pid, created);
        auto& handle = *target.Process;
        if (!handle.Open(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE)) { target.OpenStatus = L"open_failed"; }
        else if (handle.Acquisition().Bound.Pid != pid || handle.Acquisition().Bound.Created != created)
        {
            target.OpenStatus = L"generation_unconfirmed";
        }
        else { target.OpenStatus = SignalState(handle.get()); }
        if (Latency) { target.BirthTelemetry = BirthTelemetry(target.OpenStatus == L"live" ? handle.get() : nullptr); }
        Targets.push_back(std::move(target));
    }
    LARGE_INTEGER frequency{};
    if (QpcWindows && QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0) { Frequency = frequency.QuadPart; }
    Begin = OriginQpc.ReadAwake(QpcWindows); // All opening handle checks precede the common measurement interval.
    if (Latency) { RoundBegin = Begin; RoundBeginTick = AwakeTick(); }
}

void HuntProcessBurden::SampleImagePaths()
{
    if (Latency) { RoundBegin = RoundBeginQpc.ReadAwake(QpcWindows); RoundBeginTick = AwakeTick(); }
    HuntResult result;
    std::vector<ImageSample> samples;
    for (const auto& target : Targets)
    {
        auto& handle = *target.Process;
        ImageSample sample{target.OpenStatus};
        if (sample.Status == L"live") { sample.Status = SignalState(handle.get()); }
        if (sample.Status == L"live")
        {
            HuntProcessRecord process;
            process.ProcessId = handle.Acquisition().RequestedPid;
            sample.Error = ReadHuntProcessImagePath(handle.get(), process.ApiImagePath);
            if (sample.Error) { sample.Status = L"image_query_failed"; }
            else if ((sample.Status = SignalState(handle.get())) == L"live")
            {
                auto& evidence = process.Observation;
                evidence.Identity.BootId = Boot;
                evidence.Identity.ProcessId = process.ProcessId;
                evidence.Identity.CreateTime = handle.Acquisition().Bound.Created;
                evidence.Source = L"QueryFullProcessImageNameW";
                evidence.Timestamp = ObservationFileTime();
                evidence.MonotonicMs = GetTickCount64();
                CollectHuntImagePathFindings(process, result);
                result.Processes.push_back(std::move(process));
            }
        }
        if (sample.Status != L"live") { result.CoverageComplete = false; }
        samples.push_back(std::move(sample));
    }
    RecordRound(result, &samples);
}

bool HuntProcessBurden::Enrolled() const
{
    return Begin && !Boot.empty() && !Targets.empty() && std::all_of(Targets.begin(), Targets.end(),
        [](const Target& target) { return target.OpenStatus == L"live"; });
}

void HuntProcessBurden::WaitForNextRound() const
{
    if (!PauseMs) { return; }
    if (!End) { Sleep(PauseMs); return; }
    const uint64_t delay = uint64_t{PauseMs} * 10000;
    uint64_t now = AwakeNow();
    while (now >= End && now - End < delay)
    {
        Sleep(static_cast<DWORD>((delay - (now - End) + 9999) / 10000));
        now = AwakeNow();
    }
}

void HuntProcessBurden::Abort(const wchar_t* reason)
{
    Failure = reason;
    Fence();
}

void HuntProcessBurden::Record(const HuntResult& source)
{
    RecordRound(source, nullptr);
}

void HuntProcessBurden::Fence()
{
    End = EndQpc.ReadAwake(QpcWindows); // Sample before fencing every held process and before rendering this round.
    if (Latency) { EndTick = AwakeTick(); }
    for (auto& target : Targets)
    {
        target.LastFence = SignalState(target.Process->get());
        if (target.OpenStatus == L"live" && target.LastFence == L"live" && !Boot.empty()) { target.LastLive = End; }
    }
}

void HuntProcessBurden::RecordRound(const HuntResult& source, const std::vector<ImageSample>* images)
{
    Fence();
    std::wostringstream out;
    out << L"{\"before_fence_100ns\":\"" << End << L"\",\"source_complete\":" << (source.CoverageComplete ? L"true" : L"false")
        << L",\"source_finding_count\":" << source.Findings.size();
    if (Latency)
    {
        out << L",\"observation_window\":{\"begin_100ns\":\"" << RoundBegin
            << L"\",\"begin_tick_100ns\":\"" << RoundBeginTick << L"\",\"end_tick_100ns\":\"" << EndTick << L"\"}";
    }
    if (images) { out << L",\"findings\":" << HuntFindingsJson(source.Findings, true); }
    if (QpcWindows) { out << L",\"qpc_window\":{\"begin\":" << RoundBeginQpc.Json() << L",\"end\":" << EndQpc.Json() << L"}"; }
    out << L",\"targets\":[";
    for (size_t i = 0; i < Targets.size(); ++i)
    {
        auto& target = Targets[i];
        const auto& opened = target.Process->Acquisition();
        const HuntProcessRecord* matched = nullptr;
        const HuntProcessRecord* original = nullptr;
        size_t generations = 0;
        for (const auto& row : source.Processes)
        {
            if (row.ProcessId != opened.RequestedPid) { continue; }
            ++generations;
            original = &row;
            if (SameTarget(row.Observation.Identity, opened, Boot) && !row.LifecycleChangedBeforeTriage) { matched = &row; }
        }
        const bool observed = target.OpenStatus == L"live" && matched && generations == 1;
        if (observed) { ++target.ObservedRounds; }
        if (i) { out << L","; }
        out << L"{\"pid\":" << opened.RequestedPid << L",\"fence\":" << mcpjson::Quote(target.LastFence)
            << L",\"source_generation_matches\":" << (observed ? L"true" : L"false");
        if (images)
        {
            const auto& sample = (*images)[i];
            out << L",\"image_status\":" << mcpjson::Quote(sample.Status) << L",\"image_win32_error\":" << sample.Error;
            if (original) { out << L",\"image_path\":" << mcpjson::Quote(original->ApiImagePath); }
        }
        out << L",\"finding_rows\":[";
        bool first = true;
        for (size_t row = 0; row < source.Findings.size(); ++row)
        {
            const auto& finding = source.Findings[row];
            if (finding.ProcessId != opened.RequestedPid) { continue; }
            const auto boot = finding.Evidence.find(L"boot_id"), created = finding.Evidence.find(L"process_create_time");
            const bool linked = observed && !finding.ClassName.empty() && SameTarget(finding.Observation.Identity, opened, Boot) &&
                boot != finding.Evidence.end() && boot->second == Boot &&
                created != finding.Evidence.end() && created->second == std::to_wstring(opened.RequestedCreation);
            if (linked) { ++target.FindingsByClass[finding.ClassName]; }
            else { ++target.UnboundFindings; }
            if (!first) { out << L","; }
            first = false;
            out << L"{\"index\":" << row << L",\"class\":" << mcpjson::Quote(finding.ClassName)
                << L",\"linked\":" << (linked ? L"true" : L"false") << L"}";
        }
        out << L"]}";
    }
    SourceComplete = SourceComplete && source.CoverageComplete;
    out << L"]}";
    Rounds.push_back(out.str());
}

std::wstring HuntProcessBurden::Finish(bool& complete)
{
    const uint64_t end = End;
    const bool timed = Begin && end > Begin;
    const uint64_t elapsed = timed ? end - Begin : 0;
    bool allTimes = timed && !Boot.empty() && !Targets.empty();
    complete = Failure.empty() && SourceComplete && Rounds.size() == PlannedRounds && !Rounds.empty();
    uint64_t ticks = 0, incidents = 0, links = 0, unbound = 0;
    std::wostringstream out;
    out << L"{\"schema\":\"kn.hunt_process_burden.v1\",\"scope\":\"" << (ImagePathOnly ? L"hunt_image_path" : L"selected_hunt_findings")
        << L"\",\"incident_key\":\"boot_pid_creation_finding_class\",\"boot_id\":" << mcpjson::Quote(Boot)
        << L",\"clock\":\"QueryUnbiasedInterruptTimePrecise\",\"begin_100ns\":\"" << Begin << L"\",\"end_100ns\":\"" << end
        << L"\",\"planned_rounds\":" << PlannedRounds << L",\"pause_ms\":" << PauseMs;
    if (Latency) { out << L",\"birth_clock\":\"ProcessTelemetryIdInformation.CreateUnbiasedInterruptTime\""; }
    if (QpcWindows) { out << L",\"qpc_clock\":{\"frequency\":\"" << Frequency << L"\",\"begin\":" << OriginQpc.Json() << L"}"; }
    out << L",\"capture_failure\":" << (Failure.empty() ? L"null" : mcpjson::Quote(Failure)) << L",\"rounds\":[";
    for (size_t i = 0; i < Rounds.size(); ++i) { if (i) { out << L","; } out << Rounds[i]; }
    out << L"],\"targets\":[";
    for (size_t i = 0; i < Targets.size(); ++i)
    {
        const auto& target = Targets[i];
        const auto& opened = target.Process->Acquisition();
        const std::wstring& close = target.LastFence;
        const bool held = !Boot.empty() && timed && target.OpenStatus == L"live" && close == L"live";
        const uint64_t lower = held ? elapsed : (timed && target.LastLive > Begin ? (std::min)(target.LastLive - Begin, elapsed) : 0);
        if (held && ticks <= UINT64_MAX - elapsed) { ticks += elapsed; }
        else { allTimes = false; }
        if (!held || target.ObservedRounds != PlannedRounds || target.UnboundFindings) { complete = false; }
        incidents += target.FindingsByClass.size();
        unbound += target.UnboundFindings;
        if (i) { out << L","; }
        out << L"{\"pid\":" << opened.RequestedPid << L",\"creation_filetime\":\"" << opened.RequestedCreation
            << L"\",\"handle_pid\":" << opened.Bound.Pid << L",\"handle_creation_filetime\":\"" << opened.Bound.Created
            << L"\",\"opening\":" << mcpjson::Quote(target.OpenStatus) << L",\"open_win32_error\":" << opened.Status
            << L",\"identity_win32_error\":" << opened.Bound.Error << L",\"closing\":" << mcpjson::Quote(close)
            << L",\"observed_rounds\":" << target.ObservedRounds << L",\"verified_minimum_100ns\":\"" << lower
            << L"\",\"observed_process_hours\":" << (held ? Ratio(elapsed, Hour) : L"null") << L",\"finding_rows_by_class\":{";
        bool first = true;
        for (const auto& [name, count] : target.FindingsByClass)
        {
            if (!first) { out << L","; }
            first = false;
            out << mcpjson::Quote(name) << L":" << count;
            links += count;
        }
        out << L"}";
        if (Latency) { out << L",\"process_birth\":" << target.BirthTelemetry; }
        out << L"}";
    }
    complete = complete && allTimes && ticks && incidents <= UINT64_MAX / Hour;
    out << L"],\"linked_finding_rows\":" << links << L",\"unbound_finding_rows\":" << unbound
        << L",\"linked_investigations\":" << incidents << L",\"observed_process_hours\":" << (allTimes ? Ratio(ticks, Hour) : L"null")
        << L",\"incidents_per_observed_process_hour\":" << (complete ? Ratio(incidents * Hour, ticks) : L"null")
        << L",\"complete\":" << (complete ? L"true" : L"false") << L"}";
    return out.str();
}

std::wstring PublishHuntBurdenReport(const std::wstring& path, const std::wstring& report, std::wstring* publication)
{
    std::error_code error;
    const auto destination = std::filesystem::absolute(path, error);
    const auto utf8 = mcpjson::WideToUtf8(report);
    const auto bytes = reinterpret_cast<const uint8_t*>(utf8.data());
    ContentHash hash;
    if (error || !hash.Add(bytes, utf8.size())) { return {}; }
    const auto digest = hash.Finish();
    if (digest.empty()) { return {}; }
    const auto begin = publication ? AwakeNow() : 0;
    const auto beginTick = publication ? AwakeTick() : 0;
    if (!PublishNewArtifactAt(destination.wstring(), bytes, utf8.size())) { return {}; }
    if (publication)
    {
        const auto end = AwakeNow();
        const auto endTick = AwakeTick();
        std::wostringstream out;
        out << L"{\"schema\":\"kn.hunt_observation_publication.v1\",\"source_sha256\":" << mcpjson::Quote(digest)
            << L",\"begin_100ns\":\"" << begin << L"\",\"end_100ns\":\"" << end
            << L"\",\"begin_tick_100ns\":\"" << beginTick << L"\",\"end_tick_100ns\":\"" << endTick << L"\"}";
        *publication = out.str();
    }
    return digest;
}

namespace
{
    bool NewOutput(const std::wstring& path)
    {
        return GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND;
    }

    bool WitnessPublication(const std::wstring& source, const std::wstring& admission, const std::wstring& witness,
                            const std::wstring& receipt)
    {
        const auto reader = ReadProcessHandleIdentity(GetCurrentProcess(), GetCurrentProcessId());
        if (!reader.Pid || !reader.Created) { return false; }
        const auto record = L"{\"schema\":\"kn.hunt_native_publication.v1\",\"admission_sha256\":" + mcpjson::Quote(admission) +
            L",\"reader_pid\":" + std::to_wstring(reader.Pid) + L",\"reader_creation_filetime\":\"" + std::to_wstring(reader.Created) +
            L"\",\"receipt_utf8\":" + mcpjson::Quote(receipt) + L"}";
        const auto pin = PublishHuntBurdenReport(source + L".publication.json", record);
        if (pin.empty() || PublishHuntBurdenReport(witness, L"hunt-native-publication " + admission + L" " + pin + L"\n").empty())
        {
            return false;
        }
        // Emit exactly the bytes retained in the descriptor, including the Windows line ending.
        const auto bytes = mcpjson::WideToUtf8(receipt);
        DWORD written = 0;
        return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) &&
            written == bytes.size();
    }
}

int RunHuntProcessBurden(const std::vector<std::wstring>& args)
{
    uint64_t rounds = 0, pause = 0;
    HuntBurdenTargets targets;
    bool notify = false, latency = false, qpcWindows = false;
    std::wstring path, admission, witness;
    const auto firstFlag = std::find_if(args.begin(), args.end(), [](const auto& arg) { return arg.rfind(L"--", 0) == 0; });
    const auto count = static_cast<size_t>(firstFlag - args.begin());
    if (count < 4 || count % 2 || !trace_json::Decimal(args[0], &rounds) || !rounds || rounds > 64 ||
        !trace_json::Decimal(args[1], &pause) || pause > 60000) { return 2; }
    for (size_t i = 2; i < count; i += 2)
    {
        if (!AddHuntBurdenTarget(targets, args[i], args[i + 1])) { return 2; }
    }
    for (size_t i = count; i < args.size(); ++i)
    {
        if (!notify && args[i] == L"--notify-round") { notify = true; }
        else if (!latency && args[i] == L"--latency") { latency = true; }
        else if (!qpcWindows && args[i] == L"--qpc-windows") { qpcWindows = true; }
        else if (path.empty() && args[i] == L"--output" && i + 1 < args.size() && !args[i + 1].empty() && args[i + 1].rfind(L"--", 0) != 0)
        {
            path = args[++i];
            if (!NewOutput(path)) { return 2; }
        }
        else if (admission.empty() && args[i] == L"--witness-publication" && i + 2 < args.size())
        {
            admission = args[++i];
            const auto& directory = args[++i];
            if (admission.size() != 64 || admission.find_first_not_of(L"0123456789abcdef") != std::wstring::npos ||
                directory.empty() || directory.rfind(L"--", 0) == 0) { return 2; }
            witness = (std::filesystem::path(directory) / (admission + L".hunt-witness")).wstring();
        }
        else { return 2; }
    }
    if (!admission.empty())
    {
        if (!latency || path.empty() || !NewOutput(path + L".publication.json") || !NewOutput(witness)) { return 2; }
        std::error_code error;
        const auto output = std::filesystem::absolute(path, error);
        if (error || std::filesystem::equivalent(output.parent_path(), std::filesystem::path(witness).parent_path(), error) || error) { return 2; }
    }
    if (qpcWindows && !latency) { return 2; }
    HuntProcessBurden trial(targets, static_cast<unsigned>(rounds), static_cast<unsigned>(pause), true, latency, qpcWindows);
    for (unsigned i = 0; i < rounds; ++i)
    {
        if (i) { trial.WaitForNextRound(); }
        trial.SampleImagePaths();
        if (notify) { std::cerr << "hunt-burden-round " << (i + 1) << std::endl; }
    }
    bool complete = false;
    const auto report = trial.Finish(complete);
    if (path.empty()) { std::cout << mcpjson::WideToUtf8(report) << std::endl; }
    else
    {
        std::wstring publication;
        const auto digest = PublishHuntBurdenReport(path, report, latency ? &publication : nullptr);
        if (digest.empty()) { return 2; }
        const auto receipt = L"{\"schema\":\"kn.hunt_process_burden_capture.v1\",\"source_sha256\":" + mcpjson::Quote(digest) +
            L",\"complete\":" + (complete ? L"true" : L"false") + (latency ? L",\"publication\":" + publication : L"") + L"}";
        if (!admission.empty())
        {
            if (!WitnessPublication(path, admission, witness, receipt + L"\r\n")) { return 2; }
        }
        else { std::cout << mcpjson::WideToUtf8(receipt) << std::endl; }
    }
    if (!std::cout) { return 2; }
    return complete ? 0 : 1;
}

bool HuntProcessBurdenSelfTest(std::wstring* control, bool latency)
{
    const DWORD pid = GetCurrentProcessId();
    const uint64_t created = ReadProcessHandleIdentity(GetCurrentProcess(), pid).Created;
    if (!created) { return false; }
    HuntBurdenTargets targets{{pid, created}};
    HuntProcessBurden trial(targets, 1, 0, false, latency);
    HuntResult scan;
    scan.Schema = L"kn-live-dbg.hunt.v1";
    scan.ModeText = L"self_test";
    scan.Warnings.push_back(L"Controlled finding rows for the process burden regression.");
    HuntProcessRecord process;
    process.ProcessId = pid;
    process.Observation.Identity = ObserveProcessIdentity(pid, GetCurrentProcess());
    scan.Processes.push_back(process);
    HuntFinding row;
    row.ProcessId = pid;
    row.ClassName = L"page_integrity";
    row.Observation = process.Observation;
    AppendObservationEvidence(row.Observation, &row.Evidence);
    scan.Findings = {row, row};
    row.ClassName = L"process_identity";
    scan.Findings.push_back(row);
    HuntFinding system;
    scan.Findings.push_back(system);
    trial.Record(scan);
    bool complete = false;
    const auto report = trial.Finish(complete);
    if (control) { *control = BuildHuntJson(scan, report); }
    if (!complete || report.find(L"\"linked_finding_rows\":3,\"unbound_finding_rows\":0,\"linked_investigations\":2") == report.npos ||
        BuildHuntJson(scan, report).find(L"\"process_burden\":" + report) == report.npos ||
        BuildHuntJson(scan).find(L"\"hunt_observation_identity\"") != report.npos) { return false; }

    HuntProcessBurden mismatch(targets, 1, 0, false);
    scan.Findings[0].Observation.Identity.CreateTime ^= 1;
    scan.Findings[1].Evidence[L"boot_id"] = L"another-boot";
    mismatch.Record(scan);
    const auto partial = mismatch.Finish(complete);
    if (complete || partial.find(L"\"unbound_finding_rows\":2") == partial.npos ||
        partial.find(L"\"incidents_per_observed_process_hour\":null") == partial.npos) { return false; }
    HuntProcessBurden lost(targets, 1, 0, false);
    lost.Abort(L"process_inventory_failed");
    const auto failure = lost.Finish(complete);
    return !complete && failure.find(L"\"capture_failure\":\"process_inventory_failed\",\"rounds\":[]") != failure.npos;
}
