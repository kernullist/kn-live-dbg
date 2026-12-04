#pragma once

#include "ProcessHandleObservation.h"
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

struct HuntResult;
using HuntBurdenTargets = std::vector<std::pair<DWORD, uint64_t>>;

bool AddHuntBurdenTarget(HuntBurdenTargets& targets, const std::wstring& pid, const std::wstring& created);

class HuntProcessBurden
{
public:
    HuntProcessBurden(const HuntBurdenTargets& targets, unsigned rounds, unsigned pauseMs, bool imagePathOnly,
                      bool latency = false, bool qpcWindows = false);
    bool Enrolled() const;
    void Abort(const wchar_t* reason);
    void SampleImagePaths();
    void WaitForNextRound() const;
    void Record(const HuntResult& source);
    std::wstring Finish(bool& complete);

private:
    struct Target
    {
        std::unique_ptr<ObservedProcessHandle> Process;
        std::wstring OpenStatus;
        std::wstring BirthTelemetry;
        std::wstring LastFence = L"unavailable";
        std::map<std::wstring, size_t> FindingsByClass;
        size_t ObservedRounds = 0;
        size_t UnboundFindings = 0;
        uint64_t LastLive = 0;
    };
    struct ImageSample
    {
        std::wstring Status;
        DWORD Error = ERROR_SUCCESS;
    };
    void RecordRound(const HuntResult& source, const std::vector<ImageSample>* images);
    void Fence();
    struct QpcBracket
    {
        uint64_t Before = 0, After = 0;
        uint64_t ReadAwake(bool bracket);
        std::wstring Json() const;
    };
    std::vector<Target> Targets;
    std::wstring Boot;
    std::wstring Failure;
    unsigned PlannedRounds, PauseMs;
    bool ImagePathOnly, Latency, QpcWindows, SourceComplete = true;
    uint64_t Frequency = 0;
    QpcBracket OriginQpc, RoundBeginQpc, EndQpc;
    uint64_t Begin, End = 0;
    uint64_t RoundBegin = 0, RoundBeginTick = 0, EndTick = 0;
    std::vector<std::wstring> Rounds;
};

int RunHuntProcessBurden(const std::vector<std::wstring>& args);
std::wstring PublishHuntBurdenReport(const std::wstring& path, const std::wstring& report, std::wstring* publication = nullptr);
bool HuntProcessBurdenSelfTest(std::wstring* control = nullptr, bool latency = false);
