#pragma once

#include "ThreatIntelSubscriber.h"
#include <string>

inline std::optional<TiSubscriberStats> SampleMcpTiStats(const TiSubscriber& subscriber, bool cancellable)
{
    if (cancellable) { return subscriber.TrySnapshotStats(); }
    return subscriber.SnapshotStats();
}

inline std::wstring BuildMcpTiStatsJson(const TiSubscriberStats& stats)
{
    std::wstring out = L"{\"schema\":\"kn-live-dbg.ti-stats.v1\",\"active\":";
    out += stats.Active ? L"true" : L"false";
    out += L",\"eventsReceived\":" + std::to_wstring(stats.EventsReceived);
    out += L",\"eventsKept\":" + std::to_wstring(stats.EventsKept);
    out += L",\"eventsDropped\":" + std::to_wstring(stats.EventsDropped);
    out += L",\"tiSessionLoss\":" + BuildTiSessionLossJson(stats.SessionLoss);
    out += L",\"tiExcludedCallbacks\":" + BuildTiExcludedCallbacksJson(stats.ExcludedCallbacks);
    out += L",\"eventsSelfExcluded\":" + std::to_wstring(stats.EventsSelfExcluded);
    out += L",\"eventsWatchMatched\":" + std::to_wstring(stats.EventsWatchMatched);
    out += L",\"eventsLogged\":" + std::to_wstring(stats.EventsLogged);
    out += L",\"logWriteFailures\":" + std::to_wstring(stats.LogWriteFailures);
    out += L",\"lastLogError\":" + std::to_wstring(stats.LastLogError);
    out += L",\"logBytesWritten\":" + std::to_wstring(stats.LogBytesWritten);
    out += L",\"logRotations\":" + std::to_wstring(stats.LogRotations);
    out += L",\"keywordMode\":\"all\"";
    out += L",\"matchAnyKeyword\":" + std::to_wstring(stats.MatchAnyKeyword);
    out += L",\"matchAllKeyword\":" + std::to_wstring(stats.MatchAllKeyword);
    out += L"}";
    return out;
}
