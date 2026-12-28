#include "TimelineStore.h"
#include "TimelineDrainTiming.h"
#include "TimelineImageBacking.h"
#include "DeviceClient.h"
#include "../shared/TimelineDrainCounters.h"
#include "../shared/KnLiveDbgIoctl.h"
#include "ObservationWindows.h"
#include "ProcessLoggingObservation.h"

#include "SnapshotDiff.h"
#include "SnapshotJson.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cwchar>
#include <iterator>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace
{
    uint64_t DrainClockUs() noexcept
    {
        using namespace std::chrono;
        return static_cast<uint64_t>(duration_cast<microseconds>(steady_clock::now().time_since_epoch()).count());
    }

    constexpr size_t kMinTimelineCapacity = 1024;
    constexpr size_t kMaxTimelineCapacity = 1u << 22;

    std::wstring HexU64(uint64_t value)
    {
        std::wstringstream stream;
        stream << L"0x" << std::hex << value << std::dec;
        return stream.str();
    }

    void AppendEventKeyPart(std::wstring* key, const std::wstring& value)
    {
        if (key != nullptr)
        {
            *key += std::to_wstring(value.size());
            *key += L":";
            *key += value;
            *key += L"|";
        }
    }

    void AppendEventKeyPart(std::wstring* key, uint64_t value)
    {
        AppendEventKeyPart(key, std::to_wstring(value));
    }

    bool TimelineEventKeySkipsEvidence(const std::wstring& name)
    {
        bool skip = false;
        std::wstring lowered = TimelineToLower(name);

        if (lowered == L"mode" || lowered == L"source")
        {
            skip = true;
        }

        return skip;
    }

    std::wstring TimelineEventKey(const TimelineEvent& event)
    {
        std::wstring key;

        AppendEventKeyPart(&key, event.TimestampFileTime);
        AppendEventKeyPart(&key, event.TimestampUtc);
        AppendEventKeyPart(&key, event.Source);
        AppendEventKeyPart(&key, event.Domain);
        AppendEventKeyPart(&key, event.Action);
        AppendEventKeyPart(&key, event.ProcessId);
        AppendEventKeyPart(&key, event.ThreadId);
        AppendEventKeyPart(&key, event.TargetProcessId);
        AppendEventKeyPart(&key, event.Entity);
        AppendEventKeyPart(&key, event.Summary);
        AppendEventKeyPart(&key, event.Risk);
        AppendEventKeyPart(&key, event.Confidence);

        for (const auto& item : event.Evidence)
        {
            if (!TimelineEventKeySkipsEvidence(item.first))
            {
                AppendEventKeyPart(&key, item.first);
                AppendEventKeyPart(&key, item.second);
            }
        }

        return key;
    }

    std::wstring TiTaskText(const TiEventRecord& event)
    {
        std::wstring text = event.TaskName;
        if (text.empty())
        {
            text = L"Task" + std::to_wstring(static_cast<uint32_t>(event.TaskId));
        }
        return text;
    }

    bool TimelineTextContainsAny(
        const std::wstring& text,
        const wchar_t* const* needles,
        size_t count,
        std::wstring* matched)
    {
        bool found = false;

        for (size_t index = 0; index < count; ++index)
        {
            if (needles[index] != nullptr &&
                text.find(needles[index]) != std::wstring::npos)
            {
                if (matched != nullptr)
                {
                    *matched = needles[index];
                }
                found = true;
                break;
            }
        }

        return found;
    }

    std::wstring TiEventClassificationText(const TiEventRecord& event)
    {
        std::wstring text = TiTaskText(event);
        text += L" ";
        text += event.TaskName;
        text += L" ";
        text += event.OpcodeName;
        text += L" ";
        text += event.ImagePath;
        text += L" ";
        text += event.TargetImageBase;
        text += L" ";
        text += event.RawPayloadHex;

        for (const TiPayloadField& field : event.Payload)
        {
            text += L" ";
            text += field.Name;
            text += L" ";
            text += field.Value;
            text += L" ";
            text += field.TypeName;
        }

        return TimelineToLower(text);
    }

    std::wstring TiEventCursorKey(const TiEventRecord& event)
    {
        std::wstring key;

        AppendEventKeyPart(&key, event.Timestamp);
        AppendEventKeyPart(&key, event.ProcessId);
        AppendEventKeyPart(&key, event.ProcessBootId);
        AppendEventKeyPart(&key, event.ProcessCreateTime);
        AppendEventKeyPart(&key, event.ThreadId);
        AppendEventKeyPart(&key, event.TargetProcessId);
        AppendEventKeyPart(&key, static_cast<uint64_t>(event.TaskId));
        AppendEventKeyPart(&key, static_cast<uint64_t>(event.Version));
        AppendEventKeyPart(&key, static_cast<uint64_t>(event.Level));
        AppendEventKeyPart(&key, static_cast<uint64_t>(event.Opcode));
        AppendEventKeyPart(&key, static_cast<uint64_t>(event.Channel));
        AppendEventKeyPart(&key, event.Keyword);
        AppendEventKeyPart(&key, event.TaskName);
        AppendEventKeyPart(&key, event.OpcodeName);
        AppendEventKeyPart(&key, event.ImagePath);
        AppendEventKeyPart(&key, event.TargetImageBase);
        AppendEventKeyPart(&key, event.RawPayloadHex);
        if (event.EtwHeader) { AppendEventKeyPart(&key, BuildTiEtwHeaderJson(event.EtwHeader)); }

        for (const TiPayloadField& field : event.Payload)
        {
            AppendEventKeyPart(&key, field.Name);
            AppendEventKeyPart(&key, field.Value);
            AppendEventKeyPart(&key, field.TypeName);
        }

        return key;
    }

    struct TiTimelineClassification
    {
        std::wstring Risk;
        std::wstring Category;
        std::wstring Reason;
    };

    TiTimelineClassification ClassifyTiTimelineEvent(const TiEventRecord& event)
    {
        TiTimelineClassification classification = {};
        classification.Risk = L"info";
        classification.Category = L"general";
        classification.Reason = L"default";

        static const wchar_t* const criticalTerms[] =
        {
            L"writevirtualmemory",
            L"writevm",
            L"ntwritevirtualmemory",
            L"queueuserapc",
            L"setthreadcontext",
            L"createremotethread",
            L"terminateprocess",
            L"suspendprocess",
            L"processimpairment",
            L"setwindowshook",
            L"suspendthread"
        };
        static const wchar_t* const warningTerms[] =
        {
            L"allocvm",
            L"virtualalloc",
            L"protectvm",
            L"virtualprotect",
            L"mapview",
            L"openprocess",
            L"duplicatehandle",
            L"loadimage",
            L"imageload",
            L"image-load",
            L"load image",
            L"driver",
            L"deviceiocontrol",
            L"section"
        };

        std::wstring text = TiEventClassificationText(event);
        std::wstring matched;
        if (TimelineTextContainsAny(
                text,
                criticalTerms,
                sizeof(criticalTerms) / sizeof(criticalTerms[0]),
                &matched))
        {
            classification.Risk = L"critical";
            classification.Category = L"process-impairment";
            classification.Reason = matched;
        }
        else if (TimelineTextContainsAny(
                     text,
                     warningTerms,
                     sizeof(warningTerms) / sizeof(warningTerms[0]),
                     &matched))
        {
            classification.Risk = L"warning";
            classification.Category = L"process-or-image-operation";
            classification.Reason = matched;
        }

        if (!event.DecodedByTdh && classification.Risk == L"info" && !event.RawPayloadHex.empty())
        {
            classification.Category = L"raw-ti-event";
            classification.Reason = L"raw-payload";
        }

        return classification;
    }

    bool ParsePidFromText(const std::wstring& text, uint32_t* pid)
    {
        bool ok = false;
        do
        {
            if (pid == nullptr || text.empty() || text.find(L'-') != std::wstring::npos)
            {
                break;
            }

            wchar_t* end = nullptr;
            errno = 0;
            unsigned long long value = wcstoull(text.c_str(), &end, 0);
            if (end == text.c_str() || end != text.c_str() + text.size() || errno == ERANGE)
            {
                break;
            }
            if (value == 0 || value > 0xffffffffull)
            {
                break;
            }

            *pid = static_cast<uint32_t>(value);
            ok = true;
        } while (false);

        return ok;
    }

    uint32_t SnapshotRecordPid(const SnapshotRecord& record)
    {
        uint32_t pid = 0;
        static const wchar_t* kPidKeys[] =
        {
            L"pid",
            L"process_id",
            L"owner_pid",
            L"target_pid",
            L"source_pid"
        };

        for (const wchar_t* key : kPidKeys)
        {
            auto it = record.Evidence.find(key);
            if (it != record.Evidence.end() && ParsePidFromText(it->second, &pid))
            {
                break;
            }
        }

        return pid;
    }

    std::wstring SnapshotRecordSummary(const SnapshotRecord& record)
    {
        std::wstring summary = record.Display;
        if (summary.empty())
        {
            summary = record.Identity;
        }
        if (summary.empty())
        {
            summary = record.Domain;
        }
        return summary;
    }

    void AddEvidenceIfPresent(
        std::map<std::wstring, std::wstring>* evidence,
        const std::wstring& key,
        const std::wstring& value)
    {
        if (evidence != nullptr && !value.empty())
        {
            (*evidence)[key] = value;
        }
    }

    uint32_t TimelineRiskRankValue(const std::wstring& risk)
    {
        uint32_t rank = 0;
        std::wstring lowered = TimelineToLower(risk);
        if (lowered == L"critical" || lowered == L"high")
        {
            rank = 4;
        }
        else if (lowered == L"medium" || lowered == L"warning")
        {
            rank = 3;
        }
        else if (lowered == L"low")
        {
            rank = 2;
        }
        else if (lowered == L"info")
        {
            rank = 1;
        }
        return rank;
    }

    void RaiseTimelineEventRisk(TimelineEvent* event, const std::wstring& risk)
    {
        if (event != nullptr && TimelineRiskRankValue(risk) > TimelineRiskRankValue(event->Risk))
        {
            event->Risk = risk;
        }
    }

    std::wstring GraphNodeId(const std::wstring& kind, const std::wstring& label)
    {
        return TimelineToLower(kind) + L":" + TimelineToLower(label);
    }

    std::wstring ProcessLabel(uint32_t pid)
    {
        return std::to_wstring(pid);
    }

    struct TimelineImageRef
    {
        std::wstring Value;
        bool LinkSourceProcess = false;
        bool LinkTargetProcess = false;
    };

    bool EvidenceValueByKey(
        const TimelineEvent& event,
        const std::wstring& key,
        std::wstring* value)
    {
        bool found = false;
        std::wstring wanted = TimelineToLower(key);

        for (const auto& item : event.Evidence)
        {
            if (TimelineToLower(item.first) == wanted)
            {
                if (value != nullptr)
                {
                    *value = item.second;
                }
                found = true;
                break;
            }
        }

        return found;
    }

    std::wstring TimelineCanonicalEvidenceKey(const std::wstring& key)
    {
        std::wstring out;
        out.reserve(key.size());
        for (wchar_t c : key)
        {
            if (c >= L'A' && c <= L'Z')
            {
                c = static_cast<wchar_t>(c + (L'a' - L'A'));
            }
            if ((c >= L'a' && c <= L'z') ||
                (c >= L'0' && c <= L'9'))
            {
                out.push_back(c);
            }
        }
        return out;
    }

    bool CanonicalEvidenceKeyMatches(
        const std::wstring& candidate,
        const std::wstring& wanted)
    {
        bool matched = false;
        std::wstring candidateKey = TimelineCanonicalEvidenceKey(candidate);
        std::wstring wantedKey = TimelineCanonicalEvidenceKey(wanted);

        if (!candidateKey.empty() && !wantedKey.empty())
        {
            matched = candidateKey == wantedKey ||
                candidateKey == (L"payload" + wantedKey);
        }

        return matched;
    }

    bool EvidenceValueByAnyCanonicalKey(
        const TimelineEvent& event,
        const wchar_t* const* keys,
        size_t count,
        std::wstring* value)
    {
        bool found = false;

        for (const auto& item : event.Evidence)
        {
            for (size_t index = 0; index < count; ++index)
            {
                if (keys[index] != nullptr &&
                    CanonicalEvidenceKeyMatches(item.first, keys[index]))
                {
                    if (value != nullptr)
                    {
                        *value = item.second;
                    }
                    found = true;
                    break;
                }
            }
            if (found)
            {
                break;
            }
        }

        return found;
    }

    void AddEvidenceIfMissing(
        TimelineEvent* event,
        const std::wstring& key,
        const std::wstring& value)
    {
        if (event != nullptr && !value.empty())
        {
            std::wstring existing;
            if (!EvidenceValueByKey(*event, key, &existing) || existing.empty())
            {
                event->Evidence[key] = value;
            }
        }
    }

    bool EvidenceValueByAnyKey(
        const TimelineEvent& event,
        const wchar_t* const* keys,
        size_t count,
        std::wstring* value)
    {
        bool found = false;

        for (size_t index = 0; index < count; ++index)
        {
            if (keys[index] != nullptr && EvidenceValueByKey(event, keys[index], value))
            {
                found = true;
                break;
            }
        }

        return found;
    }

    bool TryGetEvidencePidAny(
        const TimelineEvent& event,
        const wchar_t* const* keys,
        size_t count,
        uint32_t* pid)
    {
        bool ok = false;
        std::wstring value;

        if (EvidenceValueByAnyKey(event, keys, count, &value))
        {
            ok = ParsePidFromText(value, pid);
        }

        return ok;
    }

    std::wstring TimelineEventTextLower(const TimelineEvent& event)
    {
        std::wstring text = event.Source;
        text += L" ";
        text += event.Domain;
        text += L" ";
        text += event.Action;
        text += L" ";
        text += event.Entity;
        text += L" ";
        text += event.Summary;
        for (const auto& item : event.Evidence)
        {
            text += L" ";
            text += item.first;
            text += L" ";
            text += item.second;
        }
        return TimelineToLower(text);
    }

    bool TimelineEventContainsAny(
        const TimelineEvent& event,
        const wchar_t* const* terms,
        size_t count,
        std::wstring* matched)
    {
        return TimelineTextContainsAny(TimelineEventTextLower(event), terms, count, matched);
    }

    bool TimelineLowerEndsWith(const std::wstring& value, const std::wstring& suffix)
    {
        bool matched = false;
        std::wstring lowered = TimelineToLower(value);
        std::wstring loweredSuffix = TimelineToLower(suffix);

        if (lowered.size() >= loweredSuffix.size() &&
            lowered.compare(lowered.size() - loweredSuffix.size(), loweredSuffix.size(), loweredSuffix) == 0)
        {
            matched = true;
        }

        return matched;
    }

    bool TimelinePathLooksExecutable(const std::wstring& value)
    {
        static const wchar_t* const extensions[] =
        {
            L".exe",
            L".dll",
            L".sys",
            L".scr",
            L".com",
            L".bat",
            L".cmd",
            L".ps1",
            L".vbs",
            L".js",
            L".msi"
        };
        bool matched = false;

        for (const wchar_t* extension : extensions)
        {
            if (TimelineLowerEndsWith(value, extension))
            {
                matched = true;
                break;
            }
        }

        return matched;
    }

    bool TimelineRegistryPathLooksPersistent(const std::wstring& value)
    {
        static const wchar_t* const terms[] =
        {
            L"\\run",
            L"\\runonce",
            L"\\services\\",
            L"image file execution options",
            L"\\ifeo\\",
            L"appinit_dlls",
            L"\\winlogon\\",
            L"\\winsock\\",
            L"\\shell\\open\\command",
            L"\\taskcache\\",
            L"\\policies\\explorer\\run"
        };
        std::wstring lowered = TimelineToLower(value);
        std::wstring matched;

        return TimelineTextContainsAny(lowered, terms, sizeof(terms) / sizeof(terms[0]), &matched);
    }

    void EnsureTimelineFamily(TimelineEvent* event, const std::wstring& family)
    {
        AddEvidenceIfMissing(event, L"analysis_family", family);
        AddEvidenceIfMissing(event, L"timeline_category", family);
    }

    std::wstring FirstEvidenceValue(
        const TimelineEvent& event,
        const wchar_t* const* keys,
        size_t count)
    {
        std::wstring value;
        EvidenceValueByAnyKey(event, keys, count, &value);
        return value;
    }

    std::wstring FirstEvidenceValueLoose(
        const TimelineEvent& event,
        const wchar_t* const* keys,
        size_t count)
    {
        std::wstring value;
        if (!EvidenceValueByAnyKey(event, keys, count, &value))
        {
            EvidenceValueByAnyCanonicalKey(event, keys, count, &value);
        }
        return value;
    }

    void AddEvidenceAliasIfPresent(
        TimelineEvent* event,
        const std::wstring& normalizedKey,
        const wchar_t* const* keys,
        size_t count)
    {
        do
        {
            if (event == nullptr)
            {
                break;
            }

            std::wstring value = FirstEvidenceValueLoose(*event, keys, count);
            if (!value.empty())
            {
                AddEvidenceIfMissing(event, normalizedKey, value);
            }
        } while (false);
    }

    bool TimelineSummaryContainsFragment(
        const std::wstring& summary,
        const std::wstring& name)
    {
        return TimelineToLower(summary).find(TimelineToLower(name) + L"=") != std::wstring::npos;
    }

    void AppendTimelineSummaryField(
        TimelineEvent* event,
        const std::wstring& name,
        const std::wstring& value)
    {
        if (event != nullptr &&
            !name.empty() &&
            !value.empty() &&
            !TimelineSummaryContainsFragment(event->Summary, name))
        {
            event->Summary += L" " + name + L"=" + value;
        }
    }

    void NormalizeTiPayloadAliases(TimelineEvent* event)
    {
        do
        {
            if (event == nullptr)
            {
                break;
            }

            static const wchar_t* const sourcePidKeys[] =
            {
                L"source_pid",
                L"calling_process_id",
                L"callingprocessid",
                L"caller_process_id",
                L"callerprocessid",
                L"source_process_id",
                L"sourceprocessid",
                L"client_process_id",
                L"clientprocessid"
            };
            static const wchar_t* const targetPidKeys[] =
            {
                L"target_pid",
                L"target_process_id",
                L"targetprocessid",
                L"victim_pid",
                L"victimprocessid",
                L"destination_pid",
                L"destinationprocessid"
            };
            static const wchar_t* const sourceTidKeys[] =
            {
                L"source_tid",
                L"calling_thread_id",
                L"callingthreadid",
                L"caller_thread_id",
                L"callerthreadid",
                L"source_thread_id",
                L"sourcethreadid"
            };
            static const wchar_t* const targetTidKeys[] =
            {
                L"target_tid",
                L"target_thread_id",
                L"targetthreadid"
            };
            static const wchar_t* const desiredAccessKeys[] =
            {
                L"desired_access",
                L"desiredaccess",
                L"requested_access",
                L"requestedaccess",
                L"access_mask",
                L"accessmask"
            };
            static const wchar_t* const grantedAccessKeys[] =
            {
                L"granted_access",
                L"grantedaccess",
                L"handle_access",
                L"handleaccess"
            };
            static const wchar_t* const startAddressKeys[] =
            {
                L"start_address",
                L"startaddress",
                L"thread_start_address",
                L"threadstartaddress",
                L"win32_start_address",
                L"win32startaddress"
            };
            static const wchar_t* const objectNameKeys[] =
            {
                L"object_name",
                L"objectname",
                L"target_object_name",
                L"targetobjectname",
                L"name"
            };
            static const wchar_t* const sectionKeys[] =
            {
                L"section_name",
                L"sectionname",
                L"section_object",
                L"sectionobject"
            };

            AddEvidenceAliasIfPresent(
                event,
                L"source_pid",
                sourcePidKeys,
                sizeof(sourcePidKeys) / sizeof(sourcePidKeys[0]));
            AddEvidenceAliasIfPresent(
                event,
                L"target_pid",
                targetPidKeys,
                sizeof(targetPidKeys) / sizeof(targetPidKeys[0]));
            AddEvidenceAliasIfPresent(
                event,
                L"source_tid",
                sourceTidKeys,
                sizeof(sourceTidKeys) / sizeof(sourceTidKeys[0]));
            AddEvidenceAliasIfPresent(
                event,
                L"target_tid",
                targetTidKeys,
                sizeof(targetTidKeys) / sizeof(targetTidKeys[0]));
            AddEvidenceAliasIfPresent(
                event,
                L"desired_access",
                desiredAccessKeys,
                sizeof(desiredAccessKeys) / sizeof(desiredAccessKeys[0]));
            AddEvidenceAliasIfPresent(
                event,
                L"granted_access",
                grantedAccessKeys,
                sizeof(grantedAccessKeys) / sizeof(grantedAccessKeys[0]));
            AddEvidenceAliasIfPresent(
                event,
                L"start_address",
                startAddressKeys,
                sizeof(startAddressKeys) / sizeof(startAddressKeys[0]));
            AddEvidenceAliasIfPresent(
                event,
                L"object_name",
                objectNameKeys,
                sizeof(objectNameKeys) / sizeof(objectNameKeys[0]));
            AddEvidenceAliasIfPresent(
                event,
                L"section_name",
                sectionKeys,
                sizeof(sectionKeys) / sizeof(sectionKeys[0]));
        } while (false);
    }

    void NormalizeProcessIdentity(TimelineEvent* event)
    {
        do
        {
            if (event == nullptr)
            {
                break;
            }

            static const wchar_t* const targetPidKeys[] =
            {
                L"target_pid",
                L"target_process_id",
                L"targetprocessid",
                L"victim_pid",
                L"destination_pid"
            };
            if (event->TargetProcessId == 0)
            {
                uint32_t targetPid = 0;
                if (TryGetEvidencePidAny(
                        *event,
                        targetPidKeys,
                        sizeof(targetPidKeys) / sizeof(targetPidKeys[0]),
                        &targetPid))
                {
                    event->TargetProcessId = targetPid;
                }
            }
            if (event->TargetProcessId != 0)
            {
                AddEvidenceIfMissing(event, L"target_pid", std::to_wstring(event->TargetProcessId));
            }

            if (event->Origin == TimelineOrigin::SnapshotDiff ||
                (event->Origin == TimelineOrigin::Snapshot && event->Evidence.count(L"boot_id") == 0))
            {
                break;
            }

            if (event->ProcessId != 0)
            {
                std::wstring bootId;
                EvidenceValueByKey(*event, L"boot_id", &bootId);
                std::wstring createTime;
                EvidenceValueByKey(*event, L"create_time", &createTime);
                std::wstring sequence;
                EvidenceValueByKey(*event, L"sequence", &sequence);

                std::wstring id;
                if (!bootId.empty())
                {
                    id += L"boot:" + bootId + L"|";
                }
                id += L"pid:" + std::to_wstring(event->ProcessId);
                if (!createTime.empty())
                {
                    id += L"|create:" + createTime;
                    AddEvidenceIfMissing(event, L"process_instance_id_basis", L"pid-create-time");
                }
                else if (!sequence.empty() && TimelineToLower(event->Action) == L"process-create")
                {
                    id += L"|seq:" + sequence;
                    AddEvidenceIfMissing(event, L"process_instance_id_basis", L"pid-create-sequence");
                }
                else
                {
                    AddEvidenceIfMissing(event, L"process_instance_id_basis", L"pid-only");
                }
                AddEvidenceIfMissing(event, L"process_instance_id", id);
            }

            if (event->TargetProcessId != 0)
            {
                std::wstring bootId;
                EvidenceValueByKey(*event, L"boot_id", &bootId);
                std::wstring targetCreateTime;
                EvidenceValueByKey(*event, L"target_create_time", &targetCreateTime);

                std::wstring id;
                if (!bootId.empty())
                {
                    id += L"boot:" + bootId + L"|";
                }
                id += L"pid:" + std::to_wstring(event->TargetProcessId);
                if (!targetCreateTime.empty())
                {
                    id += L"|create:" + targetCreateTime;
                }
                AddEvidenceIfMissing(event, L"target_process_instance_id", id);
            }
        } while (false);
    }

    std::wstring DetectCrossProcessOperation(const TimelineEvent& event)
    {
        struct OperationTerm
        {
            const wchar_t* Term;
            const wchar_t* Operation;
        };
        static const OperationTerm terms[] =
        {
            {L"writevirtualmemory", L"writevm"},
            {L"writevm", L"writevm"},
            {L"ntwritevirtualmemory", L"writevm"},
            {L"readvirtualmemory", L"readvm"},
            {L"readvm", L"readvm"},
            {L"allocvm", L"allocvm"},
            {L"virtualalloc", L"allocvm"},
            {L"protectvm", L"protectvm"},
            {L"virtualprotect", L"protectvm"},
            {L"mapview", L"mapview"},
            {L"queueuserapc", L"queueuserapc"},
            {L"setthreadcontext", L"setthreadcontext"},
            {L"createremotethread", L"createremotethread"},
            {L"openprocess", L"openprocess"},
            {L"duplicatehandle", L"duplicatehandle"},
            {L"suspendprocess", L"suspend"},
            {L"resumeprocess", L"resume"},
            {L"terminateprocess", L"terminate"}
        };

        std::wstring operation;
        std::wstring text = TimelineEventTextLower(event);
        for (const OperationTerm& term : terms)
        {
            if (text.find(term.Term) != std::wstring::npos)
            {
                operation = term.Operation;
                break;
            }
        }
        return operation;
    }

    void NormalizeCrossProcessEvidence(TimelineEvent* event)
    {
        do
        {
            if (event == nullptr)
            {
                break;
            }

            std::wstring operation = DetectCrossProcessOperation(*event);
            if (operation.empty())
            {
                break;
            }
            if (event->TargetProcessId == 0)
            {
                std::wstring targetImage;
                if (!EvidenceValueByKey(*event, L"target_image", &targetImage) || targetImage.empty())
                {
                    break;
                }
            }

            AddEvidenceIfMissing(event, L"cross_process_operation", operation);
            EnsureTimelineFamily(event, L"cross-process");
            static const wchar_t* const criticalOps[] =
            {
                L"writevm",
                L"queueuserapc",
                L"setthreadcontext",
                L"createremotethread",
                L"terminate"
            };
            bool critical = false;
            for (const wchar_t* op : criticalOps)
            {
                if (operation == op)
                {
                    critical = true;
                    break;
                }
            }
            RaiseTimelineEventRisk(event, critical ? L"critical" : L"warning");
        } while (false);
    }

    void NormalizeNetworkEvidence(TimelineEvent* event)
    {
        do
        {
            if (event == nullptr)
            {
                break;
            }

            static const wchar_t* const hostKeys[] =
            {
                L"remote_host",
                L"remote_ip",
                L"destination_ip",
                L"dst_ip",
                L"dest_ip",
                L"server_ip",
                L"ip",
                L"address",
                L"payload.DestinationAddress",
                L"payload.RemoteAddress"
            };
            static const wchar_t* const portKeys[] =
            {
                L"remote_port",
                L"destination_port",
                L"dst_port",
                L"dest_port",
                L"server_port",
                L"port",
                L"payload.DestinationPort",
                L"payload.RemotePort"
            };
            static const wchar_t* const queryKeys[] =
            {
                L"dns_query",
                L"query_name",
                L"query",
                L"hostname",
                L"host",
                L"payload.QueryName"
            };

            std::wstring host = FirstEvidenceValue(*event, hostKeys, sizeof(hostKeys) / sizeof(hostKeys[0]));
            std::wstring port = FirstEvidenceValue(*event, portKeys, sizeof(portKeys) / sizeof(portKeys[0]));
            std::wstring query = FirstEvidenceValue(*event, queryKeys, sizeof(queryKeys) / sizeof(queryKeys[0]));
            std::wstring loweredDomain = TimelineToLower(event->Domain);
            std::wstring text = TimelineEventTextLower(*event);
            bool networkLike = loweredDomain == L"network" ||
                loweredDomain == L"dns" ||
                loweredDomain == L"socket" ||
                text.find(L"tcp") != std::wstring::npos ||
                text.find(L"udp") != std::wstring::npos ||
                text.find(L"connect") != std::wstring::npos ||
                text.find(L"accept") != std::wstring::npos ||
                text.find(L"listen") != std::wstring::npos ||
                text.find(L"dns") != std::wstring::npos;

            if (!host.empty())
            {
                AddEvidenceIfMissing(event, L"remote_host", host);
                std::wstring endpoint = host;
                if (!port.empty())
                {
                    endpoint += L":" + port;
                    AddEvidenceIfMissing(event, L"remote_port", port);
                }
                AddEvidenceIfMissing(event, L"network_endpoint", endpoint);
                if (event->Entity.empty() && networkLike)
                {
                    event->Entity = endpoint;
                }
            }

            if (!query.empty())
            {
                AddEvidenceIfMissing(event, L"dns_query", query);
                if (event->Entity.empty())
                {
                    event->Entity = query;
                }
            }

            if (networkLike && (!host.empty() || !query.empty()))
            {
                EnsureTimelineFamily(event, query.empty() ? L"network" : L"dns");
            }
        } while (false);
    }

    void NormalizeFileEvidence(TimelineEvent* event)
    {
        do
        {
            if (event == nullptr)
            {
                break;
            }

            static const wchar_t* const pathKeys[] =
            {
                L"file_path",
                L"path",
                L"target_file",
                L"filename",
                L"name",
                L"image_path",
                L"payload.FileName"
            };
            std::wstring path = FirstEvidenceValue(*event, pathKeys, sizeof(pathKeys) / sizeof(pathKeys[0]));
            std::wstring text = TimelineEventTextLower(*event);
            bool fileLike = TimelineToLower(event->Domain) == L"file" ||
                text.find(L"createfile") != std::wstring::npos ||
                text.find(L"writefile") != std::wstring::npos ||
                text.find(L"rename") != std::wstring::npos ||
                text.find(L"deletefile") != std::wstring::npos ||
                text.find(L"file-create") != std::wstring::npos ||
                text.find(L"file-write") != std::wstring::npos ||
                text.find(L"file-delete") != std::wstring::npos;

            if (!path.empty() && fileLike)
            {
                AddEvidenceIfMissing(event, L"file_path", path);
                if (event->Entity.empty())
                {
                    event->Entity = path;
                }
                EnsureTimelineFamily(event, L"file-artifact");
                if (TimelinePathLooksExecutable(path))
                {
                    AddEvidenceIfMissing(event, L"file_executable", L"true");
                    RaiseTimelineEventRisk(event, L"warning");
                }
                if (TimelineToLower(path).find(L"zone.identifier") != std::wstring::npos)
                {
                    AddEvidenceIfMissing(event, L"zone_identifier", L"true");
                }
            }
        } while (false);
    }

    void NormalizeRegistryEvidence(TimelineEvent* event)
    {
        do
        {
            if (event == nullptr)
            {
                break;
            }

            static const wchar_t* const keyKeys[] =
            {
                L"registry_key",
                L"key_path",
                L"key",
                L"path",
                L"payload.KeyName"
            };
            std::wstring key = FirstEvidenceValue(*event, keyKeys, sizeof(keyKeys) / sizeof(keyKeys[0]));
            bool registryLike = TimelineToLower(event->Domain) == L"registry" ||
                TimelineEventTextLower(*event).find(L"registry") != std::wstring::npos ||
                TimelineEventTextLower(*event).find(L"regset") != std::wstring::npos;

            if (!key.empty() && registryLike)
            {
                AddEvidenceIfMissing(event, L"registry_key", key);
                if (event->Entity.empty())
                {
                    event->Entity = key;
                }
                EnsureTimelineFamily(event, L"registry");
                if (TimelineRegistryPathLooksPersistent(key))
                {
                    event->Evidence[L"registry_persistence"] = L"true";
                    event->Evidence[L"analysis_family"] = L"registry-persistence";
                    event->Evidence[L"timeline_category"] = L"registry-persistence";
                    RaiseTimelineEventRisk(event, L"warning");
                }
            }
        } while (false);
    }

    void NormalizeServiceTaskWmiEvidence(TimelineEvent* event)
    {
        do
        {
            if (event == nullptr)
            {
                break;
            }

            static const wchar_t* const serviceKeys[] =
            {
                L"service_name",
                L"driver_service",
                L"payload.ServiceName"
            };
            static const wchar_t* const looseServiceKeys[] =
            {
                L"service"
            };
            static const wchar_t* const taskKeys[] =
            {
                L"scheduled_task",
                L"task_name",
                L"task_path"
            };
            static const wchar_t* const wmiKeys[] =
            {
                L"wmi_consumer",
                L"wmi_filter",
                L"wmi_binding",
                L"payload.Consumer",
                L"payload.Filter",
                L"payload.Binding"
            };
            static const wchar_t* const strictWmiKeys[] =
            {
                L"wmi_consumer",
                L"wmi_filter",
                L"wmi_binding"
            };

            std::wstring service = FirstEvidenceValue(*event, serviceKeys, sizeof(serviceKeys) / sizeof(serviceKeys[0]));
            std::wstring task;
            std::wstring wmi;
            std::wstring domain = TimelineToLower(event->Domain);
            std::wstring text = TimelineEventTextLower(*event);
            bool serviceLike = domain == L"service" ||
                text.find(L"createservice") != std::wstring::npos ||
                text.find(L"service-control") != std::wstring::npos ||
                text.find(L"service config") != std::wstring::npos;
            bool taskLike = domain == L"task" ||
                domain == L"scheduled-task" ||
                text.find(L"scheduled task") != std::wstring::npos ||
                text.find(L"register-task") != std::wstring::npos;
            bool wmiLike = domain == L"wmi" ||
                text.find(L"wmi") != std::wstring::npos ||
                text.find(L"__eventconsumer") != std::wstring::npos ||
                text.find(L"eventfilter") != std::wstring::npos ||
                text.find(L"filtertoconsumerbinding") != std::wstring::npos;

            if (taskLike)
            {
                task = FirstEvidenceValue(*event, taskKeys, sizeof(taskKeys) / sizeof(taskKeys[0]));
                if (task.empty())
                {
                    task = event->Entity;
                }
            }
            else
            {
                static const wchar_t* const strictTaskKeys[] =
                {
                    L"scheduled_task",
                    L"task_path"
                };
                task = FirstEvidenceValue(
                    *event,
                    strictTaskKeys,
                    sizeof(strictTaskKeys) / sizeof(strictTaskKeys[0]));
            }

            if (service.empty() && serviceLike)
            {
                service = FirstEvidenceValue(
                    *event,
                    looseServiceKeys,
                    sizeof(looseServiceKeys) / sizeof(looseServiceKeys[0]));
            }

            wmi = FirstEvidenceValue(*event, strictWmiKeys, sizeof(strictWmiKeys) / sizeof(strictWmiKeys[0]));
            if (wmi.empty() && wmiLike)
            {
                wmi = FirstEvidenceValue(*event, wmiKeys, sizeof(wmiKeys) / sizeof(wmiKeys[0]));
            }

            if (!service.empty() || serviceLike)
            {
                if (!service.empty())
                {
                    AddEvidenceIfMissing(event, L"service_name", service);
                    if (event->Entity.empty())
                    {
                        event->Entity = service;
                    }
                }
                EnsureTimelineFamily(event, L"service-persistence");
                RaiseTimelineEventRisk(event, L"warning");
            }

            if (!task.empty() || taskLike)
            {
                if (!task.empty())
                {
                    AddEvidenceIfMissing(event, L"scheduled_task", task);
                    if (event->Entity.empty())
                    {
                        event->Entity = task;
                    }
                }
                EnsureTimelineFamily(event, L"task-persistence");
                RaiseTimelineEventRisk(event, L"warning");
            }

            if (!wmi.empty() || wmiLike)
            {
                if (!wmi.empty())
                {
                    AddEvidenceIfMissing(event, L"wmi_entity", wmi);
                    if (event->Entity.empty())
                    {
                        event->Entity = wmi;
                    }
                }
                EnsureTimelineFamily(event, L"wmi-persistence");
                RaiseTimelineEventRisk(event, L"warning");
            }
        } while (false);
    }

    void NormalizeMemoryEvidence(TimelineEvent* event)
    {
        do
        {
            if (event == nullptr)
            {
                break;
            }

            static const wchar_t* const addressKeys[] =
            {
                L"vad_address",
                L"memory_address",
                L"base_address",
                L"baseaddress",
                L"allocation_base",
                L"allocationbase",
                L"allocation_base_address",
                L"allocationbaseaddress",
                L"virtual_address",
                L"virtualaddress",
                L"view_base",
                L"viewbase",
                L"payload.BaseAddress",
                L"payload.AllocationBase",
                L"payload.AllocationBaseAddress",
                L"payload.VirtualAddress",
                L"payload.ViewBase"
            };
            static const wchar_t* const sizeKeys[] =
            {
                L"allocation_size",
                L"allocationsize",
                L"region_size",
                L"regionsize",
                L"view_size",
                L"viewsize",
                L"number_of_bytes",
                L"numberofbytes",
                L"byte_count",
                L"bytecount",
                L"buffer_length",
                L"bufferlength",
                L"size",
                L"length",
                L"payload.RegionSize",
                L"payload.AllocationSize",
                L"payload.ViewSize",
                L"payload.NumberOfBytes",
                L"payload.Size",
                L"payload.Length"
            };
            static const wchar_t* const protectionKeys[] =
            {
                L"protection",
                L"protect",
                L"page_protection",
                L"pageprotection",
                L"memory_protection",
                L"memoryprotection",
                L"new_protection",
                L"newprotection",
                L"old_protection",
                L"oldprotection",
                L"win32_protect",
                L"win32protect",
                L"payload.Protection",
                L"payload.Protect",
                L"payload.NewProtection",
                L"payload.OldProtection",
                L"payload.Win32Protect"
            };
            static const wchar_t* const allocationTypeKeys[] =
            {
                L"allocation_type",
                L"allocationtype",
                L"alloc_type",
                L"alloctype",
                L"payload.AllocationType",
                L"payload.AllocType"
            };

            std::wstring address = FirstEvidenceValueLoose(*event, addressKeys, sizeof(addressKeys) / sizeof(addressKeys[0]));
            std::wstring allocationSize = FirstEvidenceValueLoose(*event, sizeKeys, sizeof(sizeKeys) / sizeof(sizeKeys[0]));
            std::wstring protection = FirstEvidenceValueLoose(*event, protectionKeys, sizeof(protectionKeys) / sizeof(protectionKeys[0]));
            std::wstring allocationType = FirstEvidenceValueLoose(
                *event,
                allocationTypeKeys,
                sizeof(allocationTypeKeys) / sizeof(allocationTypeKeys[0]));
            std::wstring domain = TimelineToLower(event->Domain);
            std::wstring text = TimelineEventTextLower(*event);
            bool memoryLike = domain == L"memory" ||
                domain == L"vad" ||
                domain == L"vad-dkom" ||
                text.find(L"allocvm") != std::wstring::npos ||
                text.find(L"virtualalloc") != std::wstring::npos ||
                text.find(L"protectvm") != std::wstring::npos ||
                text.find(L"virtualprotect") != std::wstring::npos ||
                text.find(L"writevm") != std::wstring::npos ||
                text.find(L"readvm") != std::wstring::npos ||
                text.find(L"mapview") != std::wstring::npos ||
                text.find(L"section") != std::wstring::npos ||
                text.find(L"rw->rx") != std::wstring::npos ||
                text.find(L"rwx") != std::wstring::npos ||
                text.find(L"private executable") != std::wstring::npos ||
                text.find(L"private_executable") != std::wstring::npos ||
                text.find(L"hollow") != std::wstring::npos ||
                text.find(L"module stomp") != std::wstring::npos;

            if (memoryLike)
            {
                if (!address.empty())
                {
                    AddEvidenceIfMissing(event, L"memory_address", address);
                    AppendTimelineSummaryField(event, L"addr", address);
                    if (event->Entity.empty())
                    {
                        event->Entity = address;
                    }
                }
                if (!allocationSize.empty())
                {
                    AddEvidenceIfMissing(event, L"allocation_size", allocationSize);
                    AppendTimelineSummaryField(event, L"size", allocationSize);
                }
                if (!protection.empty())
                {
                    AddEvidenceIfMissing(event, L"protection", protection);
                    AppendTimelineSummaryField(event, L"protect", protection);
                }
                if (!allocationType.empty())
                {
                    AddEvidenceIfMissing(event, L"allocation_type", allocationType);
                }
                EnsureTimelineFamily(event, L"memory-executable");
                RaiseTimelineEventRisk(event, L"warning");
            }
        } while (false);
    }

    void NormalizeSnapshotDiffEvidence(TimelineEvent* event)
    {
        do
        {
            if (event == nullptr)
            {
                break;
            }

            std::wstring diffKind;
            bool diffLike = TimelineToLower(event->Source) == L"snapshot-diff" ||
                TimelineToLower(event->Domain) == L"snapshot-diff" ||
                EvidenceValueByKey(*event, L"diff_kind", &diffKind);
            if (diffLike)
            {
                event->Evidence[L"analysis_family"] = L"snapshot-diff";
                event->Evidence[L"timeline_category"] = L"snapshot-diff";
                if (!diffKind.empty())
                {
                    AddEvidenceIfMissing(event, L"snapshot_diff_kind", diffKind);
                }
                if (!event->Entity.empty())
                {
                    AddEvidenceIfMissing(event, L"snapshot_diff_subject", event->Entity);
                }
                RaiseTimelineEventRisk(event, L"warning");
            }
        } while (false);
    }

    void NormalizeTimelineEvent(TimelineEvent* event)
    {
        do
        {
            if (event == nullptr)
            {
                break;
            }
            if (event->Risk.empty())
            {
                event->Risk = L"info";
            }
            if (event->Confidence.empty())
            {
                event->Confidence = L"observed";
            }

            NormalizeTiPayloadAliases(event);
            NormalizeProcessIdentity(event);
            NormalizeCrossProcessEvidence(event);
            NormalizeNetworkEvidence(event);
            NormalizeFileEvidence(event);
            NormalizeRegistryEvidence(event);
            NormalizeServiceTaskWmiEvidence(event);
            NormalizeMemoryEvidence(event);
            NormalizeSnapshotDiffEvidence(event);
        } while (false);
    }

    void AddImageRef(
        std::map<std::wstring, TimelineImageRef>* refs,
        const std::wstring& value,
        bool linkSourceProcess,
        bool linkTargetProcess)
    {
        if (refs != nullptr && !value.empty())
        {
            std::wstring key = TimelineToLower(value);
            auto it = refs->find(key);
            if (it == refs->end())
            {
                TimelineImageRef ref = {};
                ref.Value = value;
                it = refs->insert(std::make_pair(key, ref)).first;
            }
            it->second.LinkSourceProcess = it->second.LinkSourceProcess || linkSourceProcess;
            it->second.LinkTargetProcess = it->second.LinkTargetProcess || linkTargetProcess;
        }
    }

    std::vector<TimelineImageRef> TimelineEventImageRefs(const TimelineEvent& event)
    {
        std::map<std::wstring, TimelineImageRef> refs;
        std::vector<TimelineImageRef> values;
        std::wstring value;

        if (EvidenceValueByKey(event, L"image", &value))
        {
            AddImageRef(&refs, value, true, false);
        }
        if (EvidenceValueByKey(event, L"image_path", &value))
        {
            AddImageRef(&refs, value, true, false);
        }
        if (EvidenceValueByKey(event, L"target_image", &value))
        {
            AddImageRef(&refs, value, false, true);
        }
        if (EvidenceValueByKey(event, L"process_image_context", &value))
        {
            AddImageRef(&refs, value, true, false);
        }
        std::wstring loweredDomain = TimelineToLower(event.Domain);
        if (loweredDomain == L"process" ||
            loweredDomain == L"image" ||
            loweredDomain == L"driver" ||
            loweredDomain == L"module")
        {
            AddImageRef(&refs, event.Entity, true, false);
        }

        for (const auto& item : refs)
        {
            values.push_back(item.second);
        }

        return values;
    }

    bool TimelineIsObserverRow(const TimelineEvent& event)
    {
        return _wcsicmp(event.Source.c_str(), L"observer") == 0 || _wcsicmp(event.Domain.c_str(), L"observer_action") == 0;
    }

    void EnrichTimelineEventProcessContext(
        TimelineEvent* event,
        const std::deque<TimelineEvent>& existingEvents)
    {
        do
        {
            if (event == nullptr ||
                event->ProcessId == 0 ||
                TimelineToLower(event->Domain) != L"thread")
            {
                break;
            }

            std::wstring existingContext;
            if (EvidenceValueByKey(*event, L"process_image_context", &existingContext) &&
                !existingContext.empty())
            {
                break;
            }

            for (auto it = existingEvents.rbegin(); it != existingEvents.rend(); ++it)
            {
                if (it->ProcessId != event->ProcessId || TimelineIsObserverRow(*it) ||
                    it->Origin == TimelineOrigin::Snapshot || it->Origin == TimelineOrigin::SnapshotDiff ||
                    ((event->Origin == TimelineOrigin::KernelRing || event->Origin == TimelineOrigin::EtwHeader) &&
                        it->Origin != TimelineOrigin::KernelRing && it->Origin != TimelineOrigin::EtwHeader))
                {
                    continue;
                }

                std::vector<TimelineImageRef> images = TimelineEventImageRefs(*it);
                if (!images.empty())
                {
                    AddEvidenceIfMissing(event, L"process_image_context", images.front().Value);
                    break;
                }
                if (TimelineToLower(it->Domain) == L"process" && !it->Entity.empty())
                {
                    AddEvidenceIfMissing(event, L"process_image_context", it->Entity);
                    break;
                }
            }
        } while (false);
    }

    bool TimelineEventMatchesImage(const TimelineEvent& event, const std::wstring& image)
    {
        bool matched = false;
        std::wstring needle = TimelineToLower(image);

        do
        {
            if (needle.empty())
            {
                matched = true;
                break;
            }

            std::vector<TimelineImageRef> images = TimelineEventImageRefs(event);
            for (const TimelineImageRef& imageRef : images)
            {
                if (TimelineToLower(imageRef.Value).find(needle) != std::wstring::npos)
                {
                    matched = true;
                    break;
                }
            }
            if (matched)
            {
                break;
            }

            if (TimelineToLower(event.Entity).find(needle) != std::wstring::npos ||
                TimelineToLower(event.Summary).find(needle) != std::wstring::npos)
            {
                matched = true;
                break;
            }

            for (const auto& item : event.Evidence)
            {
                if (TimelineToLower(item.second).find(needle) != std::wstring::npos)
                {
                    matched = true;
                    break;
                }
            }
        } while (false);

        return matched;
    }

    bool TimelineEventMatchesGraphQuery(
        const TimelineEvent& event,
        const TimelineGraphQueryOptions& options)
    {
        bool matched = true;

        if (!options.Source.empty() &&
            TimelineToLower(event.Source) != TimelineToLower(options.Source))
        {
            matched = false;
        }
        if (matched &&
            !options.Domain.empty() &&
            TimelineToLower(event.Domain) != TimelineToLower(options.Domain))
        {
            matched = false;
        }
        if (matched &&
            options.HasProcessId &&
            event.ProcessId != options.ProcessId &&
            event.TargetProcessId != options.ProcessId)
        {
            matched = false;
        }
        if (matched &&
            !options.Image.empty() &&
            !TimelineEventMatchesImage(event, options.Image))
        {
            matched = false;
        }

        return matched;
    }

    void AddGraphNode(
        std::map<std::wstring, TimelineGraphNode>* nodes,
        std::set<std::wstring>* eventNodes,
        const std::wstring& kind,
        const std::wstring& label)
    {
        if (nodes != nullptr && eventNodes != nullptr && !label.empty())
        {
            std::wstring id = GraphNodeId(kind, label);
            auto it = nodes->find(id);
            if (it == nodes->end())
            {
                TimelineGraphNode node = {};
                node.Id = id;
                node.Kind = kind;
                node.Label = label;
                it = nodes->insert(std::make_pair(id, node)).first;
            }
            if (eventNodes->insert(id).second)
            {
                ++it->second.EventCount;
            }
        }
    }

    void AddGraphEdge(
        std::map<std::wstring, TimelineGraphEdge>* edges,
        std::set<std::wstring>* eventEdges,
        const std::wstring& from,
        const std::wstring& to,
        const std::wstring& kind,
        uint64_t eventId)
    {
        if (edges != nullptr &&
            eventEdges != nullptr &&
            !from.empty() &&
            !to.empty() &&
            from != to)
        {
            std::wstring key = from + L"\n" + to + L"\n" + kind;
            auto it = edges->find(key);
            if (it == edges->end())
            {
                TimelineGraphEdge edge = {};
                edge.From = from;
                edge.To = to;
                edge.Kind = kind;
                it = edges->insert(std::make_pair(key, edge)).first;
            }
            if (eventEdges->insert(key).second)
            {
                ++it->second.EventCount;
                if (it->second.FirstEventId == 0 || eventId < it->second.FirstEventId)
                {
                    it->second.FirstEventId = eventId;
                }
                if (eventId > it->second.LastEventId)
                {
                    it->second.LastEventId = eventId;
                }
            }
        }
    }

    bool TryGetEvidencePid(const TimelineEvent& event, const std::wstring& key, uint32_t* pid)
    {
        bool ok = false;
        std::wstring value;

        if (EvidenceValueByKey(event, key, &value))
        {
            ok = ParsePidFromText(value, pid);
        }

        return ok;
    }

    bool SnapshotEvidenceValueByKey(
        const SnapshotRecord& record,
        const std::wstring& key,
        std::wstring* value)
    {
        bool found = false;
        std::wstring wanted = TimelineToLower(key);

        for (const auto& item : record.Evidence)
        {
            if (TimelineToLower(item.first) == wanted)
            {
                if (value != nullptr)
                {
                    *value = item.second;
                }
                found = true;
                break;
            }
        }

        return found;
    }

    bool SnapshotRecordPid(const SnapshotRecord& record, const std::wstring& key, uint32_t* pid)
    {
        bool ok = false;
        std::wstring value;

        if (SnapshotEvidenceValueByKey(record, key, &value))
        {
            ok = ParsePidFromText(value, pid);
        }

        return ok;
    }

    void AddLowerImageVariants(std::set<std::wstring>* values, const std::wstring& value)
    {
        if (values != nullptr && !value.empty())
        {
            std::wstring lowered = TimelineToLower(value);
            values->insert(lowered);

            size_t slash = lowered.find_last_of(L"\\/");
            if (slash != std::wstring::npos && slash + 1 < lowered.size())
            {
                values->insert(lowered.substr(slash + 1));
            }
        }
    }

    struct ReconcileEndpoint
    {
        uint32_t Pid = 0;
        std::set<std::wstring> Images;
        bool HasLabels() const { return Pid != 0 || !Images.empty(); }
    };

    struct ReconcileRecordEndpoints
    {
        ReconcileEndpoint Owner, Target;
    };

    ReconcileRecordEndpoints SnapshotEndpoints(const SnapshotRecord& record)
    {
        ReconcileRecordEndpoints result;
        for (const auto* key : {L"pid", L"process_id", L"owner_pid", L"source_pid"})
        {
            if (SnapshotRecordPid(record, key, &result.Owner.Pid) && result.Owner.Pid != 0) { break; }
        }
        SnapshotRecordPid(record, L"target_pid", &result.Target.Pid);
        std::wstring value;
        for (const auto* key : {L"image", L"image_path", L"path"})
        {
            if (SnapshotEvidenceValueByKey(record, key, &value)) { AddLowerImageVariants(&result.Owner.Images, value); }
        }
        if (SnapshotEvidenceValueByKey(record, L"target_image", &value)) { AddLowerImageVariants(&result.Target.Images, value); }
        return result;
    }

    struct ReconcileLabelIndex
    {
        std::map<uint32_t, std::set<std::wstring>> ByPid;
        std::set<std::wstring> Images;

        void Add(uint32_t pid, const std::set<std::wstring>& names)
        {
            Images.insert(names.begin(), names.end());
            if (pid != 0) { ByPid[pid].insert(names.begin(), names.end()); }
        }

        bool Matches(const ReconcileEndpoint& endpoint) const
        {
            const auto* names = &Images;
            if (endpoint.Pid != 0)
            {
                const auto found = ByPid.find(endpoint.Pid);
                if (found == ByPid.end()) { return false; }
                if (endpoint.Images.empty()) { return true; }
                names = &found->second;
            }
            for (const auto& image : endpoint.Images) { if (names->count(image)) { return true; } }
            return false;
        }
    };

    std::wstring ReconcileBootComparison(const SnapshotDocument& document)
    {
        if (!document.SameBootOnly) { return L"comparison_disabled"; }
        if (document.BootSource != SnapshotBootSource::LocalCapture && document.BootSource != SnapshotBootSource::LocalReceipt)
        {
            return L"unverified_snapshot";
        }
        const auto& local = ObservationBootId();
        if (!SnapshotHasBootGuid(document.BootId) || !SnapshotHasBootGuid(local)) { return L"boot_unknown"; }
        return document.BootId == local ? L"same_local_boot" : L"different_boot";
    }

    bool TimelineEventMatchesReconcile(
        const TimelineEvent& event,
        const TimelineReconcileOptions& options)
    {
        bool matched = true;
        if (!options.Source.empty() &&
            TimelineToLower(event.Source) != TimelineToLower(options.Source))
        {
            matched = false;
        }
        if (matched &&
            !options.Domain.empty() &&
            TimelineToLower(event.Domain) != TimelineToLower(options.Domain))
        {
            matched = false;
        }
        const uint32_t targetPid = event.Origin == TimelineOrigin::KernelRing || event.Origin == TimelineOrigin::EtwHeader ?
            event.AcquiredTargetPid : event.TargetProcessId;
        if (matched && options.HasProcessId && (options.ProcessId == 0 ? (event.ProcessId != 0 || targetPid != 0) :
            (event.ProcessId != options.ProcessId && targetPid != options.ProcessId)))
        {
            matched = false;
        }
        return matched;
    }

    uint32_t ReconcileRiskRank(const std::wstring& risk)
    {
        uint32_t rank = 0;
        std::wstring lowered = TimelineToLower(risk);
        if (lowered == L"critical" || lowered == L"high")
        {
            rank = 3;
        }
        else if (lowered == L"medium")
        {
            rank = 2;
        }
        else if (lowered == L"low")
        {
            rank = 1;
        }
        return rank;
    }

    bool ReconcileFindingLess(
        const TimelineReconcileFinding& a,
        const TimelineReconcileFinding& b)
    {
        uint32_t ra = ReconcileRiskRank(a.Risk);
        uint32_t rb = ReconcileRiskRank(b.Risk);
        if (ra != rb)
        {
            return ra > rb;
        }
        if (a.Kind != b.Kind)
        {
            return a.Kind < b.Kind;
        }
        if (a.Domain != b.Domain)
        {
            return a.Domain < b.Domain;
        }
        return std::tie(a.Subject, a.EventId, a.ProcessId, a.Risk, a.Confidence, a.Summary, a.Evidence) <
            std::tie(b.Subject, b.EventId, b.ProcessId, b.Risk, b.Confidence, b.Summary, b.Evidence);
    }

    uint32_t TimelineAnalysisRiskRank(const std::wstring& risk)
    {
        return TimelineRiskRankValue(risk);
    }

    bool TimelineAnalysisEventLess(const TimelineEvent& a, const TimelineEvent& b)
    {
        bool less = false;

        do
        {
            if (a.TimestampFileTime != 0 &&
                b.TimestampFileTime != 0 &&
                a.TimestampFileTime != b.TimestampFileTime)
            {
                less = a.TimestampFileTime < b.TimestampFileTime;
                break;
            }
            less = a.EventId < b.EventId;
        } while (false);

        return less;
    }

    uint64_t TimelineAnalysisDelta100ns(uint64_t a, uint64_t b)
    {
        uint64_t delta = static_cast<uint64_t>(-1);
        if (a != 0 && b != 0)
        {
            delta = a >= b ? a - b : b - a;
        }
        return delta;
    }

    std::wstring TimelineAnalysisDeltaMsText(uint64_t delta100ns)
    {
        std::wstring text;
        if (delta100ns != static_cast<uint64_t>(-1))
        {
            text = std::to_wstring(delta100ns / 10000);
        }
        return text;
    }

    std::wstring TimelineThreadKey(uint32_t pid, uint32_t tid)
    {
        return std::to_wstring(pid) + L":" + std::to_wstring(tid);
    }

    bool TimelineActionIs(const TimelineEvent& event, const std::wstring& action)
    {
        return TimelineToLower(event.Action) == action;
    }

    bool TimelineEventIsProcessCreate(const TimelineEvent& event)
    {
        return TimelineToLower(event.Domain) == L"process" &&
            TimelineActionIs(event, L"process-create");
    }

    bool TimelineEventIsProcessExit(const TimelineEvent& event)
    {
        return TimelineToLower(event.Domain) == L"process" &&
            TimelineActionIs(event, L"process-exit");
    }

    bool TimelineEventIsThreadCreate(const TimelineEvent& event)
    {
        return TimelineToLower(event.Domain) == L"thread" &&
            TimelineActionIs(event, L"thread-create");
    }

    bool TimelineEventIsThreadExit(const TimelineEvent& event)
    {
        return TimelineToLower(event.Domain) == L"thread" &&
            TimelineActionIs(event, L"thread-exit");
    }

    bool TimelineEventIsImageLoad(const TimelineEvent& event)
    {
        return TimelineToLower(event.Domain) == L"image" &&
            TimelineActionIs(event, L"image-load");
    }

    bool TimelineEventIsRiskyTi(const TimelineEvent& event)
    {
        bool risky = false;
        if (TimelineToLower(event.Source) == L"ti" &&
            TimelineAnalysisRiskRank(event.Risk) >= 3)
        {
            risky = true;
        }
        return risky;
    }

    uint32_t TimelineCorrelationPid(const TimelineEvent& event)
    {
        uint32_t pid = event.TargetProcessId;
        if (pid == 0)
        {
            pid = event.ProcessId;
        }
        return pid;
    }

    bool TimelineAnalysisFindingLess(
        const TimelineAnalysisFinding& a,
        const TimelineAnalysisFinding& b)
    {
        uint32_t ra = TimelineAnalysisRiskRank(a.Risk);
        uint32_t rb = TimelineAnalysisRiskRank(b.Risk);
        if (ra != rb)
        {
            return ra > rb;
        }
        if (a.FirstEventId != b.FirstEventId)
        {
            return a.FirstEventId < b.FirstEventId;
        }
        if (a.Kind != b.Kind)
        {
            return a.Kind < b.Kind;
        }
        return a.Summary < b.Summary;
    }

    void AddShortLifetimeFinding(
        std::vector<TimelineAnalysisFinding>* findings,
        const TimelineEvent& startEvent,
        const TimelineEvent& endEvent,
        const std::wstring& kind,
        const std::wstring& risk,
        uint64_t threshold100ns)
    {
        do
        {
            if (findings == nullptr ||
                startEvent.TimestampFileTime == 0 ||
                endEvent.TimestampFileTime == 0)
            {
                break;
            }

            uint64_t delta = TimelineAnalysisDelta100ns(
                startEvent.TimestampFileTime,
                endEvent.TimestampFileTime);
            if (delta > threshold100ns)
            {
                break;
            }

            TimelineAnalysisFinding finding = {};
            finding.Kind = kind;
            finding.Risk = risk;
            finding.Confidence = L"event-backed";
            finding.FirstEventId = startEvent.EventId;
            finding.LastEventId = endEvent.EventId;
            finding.ProcessId = startEvent.ProcessId != 0 ? startEvent.ProcessId : endEvent.ProcessId;
            finding.ThreadId = startEvent.ThreadId != 0 ? startEvent.ThreadId : endEvent.ThreadId;
            finding.Summary = kind + L" pid=" + std::to_wstring(finding.ProcessId);
            if (finding.ThreadId != 0)
            {
                finding.Summary += L" tid=" + std::to_wstring(finding.ThreadId);
            }
            finding.Evidence[L"delta_ms"] = TimelineAnalysisDeltaMsText(delta);
            finding.Evidence[L"start_action"] = startEvent.Action;
            finding.Evidence[L"end_action"] = endEvent.Action;
            findings->push_back(std::move(finding));
        } while (false);
    }

    void AddCorrelationFinding(
        std::vector<TimelineAnalysisFinding>* findings,
        const TimelineEvent& tiEvent,
        const TimelineEvent& liveEvent,
        const std::wstring& kind,
        uint64_t threshold100ns)
    {
        do
        {
            if (findings == nullptr ||
                tiEvent.TimestampFileTime == 0 ||
                liveEvent.TimestampFileTime == 0)
            {
                break;
            }

            uint64_t delta = TimelineAnalysisDelta100ns(
                tiEvent.TimestampFileTime,
                liveEvent.TimestampFileTime);
            if (delta > threshold100ns)
            {
                break;
            }

            TimelineAnalysisFinding finding = {};
            finding.Kind = kind;
            finding.Risk = TimelineAnalysisRiskRank(tiEvent.Risk) >= 4 ? L"critical" : L"warning";
            finding.Confidence = L"correlated";
            finding.FirstEventId = std::min(tiEvent.EventId, liveEvent.EventId);
            finding.LastEventId = std::max(tiEvent.EventId, liveEvent.EventId);
            finding.ProcessId = liveEvent.ProcessId;
            finding.ThreadId = liveEvent.ThreadId;
            finding.TargetProcessId = tiEvent.TargetProcessId;
            finding.Summary = kind + L" pid=" + std::to_wstring(TimelineCorrelationPid(tiEvent));
            finding.Evidence[L"delta_ms"] = TimelineAnalysisDeltaMsText(delta);
            finding.Evidence[L"ti_action"] = tiEvent.Action;
            finding.Evidence[L"ti_event_id"] = std::to_wstring(tiEvent.EventId);
            finding.Evidence[L"live_action"] = liveEvent.Action;
            finding.Evidence[L"live_event_id"] = std::to_wstring(liveEvent.EventId);
            if (!liveEvent.Entity.empty())
            {
                finding.Evidence[L"live_entity"] = liveEvent.Entity;
            }
            findings->push_back(std::move(finding));
        } while (false);
    }

    void AddGenericCorrelationFinding(
        std::vector<TimelineAnalysisFinding>* findings,
        const TimelineEvent& anchorEvent,
        const TimelineEvent& relatedEvent,
        const std::wstring& kind,
        uint64_t threshold100ns)
    {
        do
        {
            if (findings == nullptr ||
                anchorEvent.TimestampFileTime == 0 ||
                relatedEvent.TimestampFileTime == 0)
            {
                break;
            }

            uint64_t delta = TimelineAnalysisDelta100ns(
                anchorEvent.TimestampFileTime,
                relatedEvent.TimestampFileTime);
            if (delta > threshold100ns)
            {
                break;
            }

            TimelineAnalysisFinding finding = {};
            finding.Kind = kind;
            finding.Risk =
                TimelineAnalysisRiskRank(anchorEvent.Risk) >= TimelineAnalysisRiskRank(relatedEvent.Risk) ?
                anchorEvent.Risk :
                relatedEvent.Risk;
            if (finding.Risk.empty())
            {
                finding.Risk = L"warning";
            }
            finding.Confidence = L"correlated";
            finding.FirstEventId = std::min(anchorEvent.EventId, relatedEvent.EventId);
            finding.LastEventId = std::max(anchorEvent.EventId, relatedEvent.EventId);
            finding.ProcessId = anchorEvent.ProcessId != 0 ? anchorEvent.ProcessId : relatedEvent.ProcessId;
            finding.ThreadId = anchorEvent.ThreadId != 0 ? anchorEvent.ThreadId : relatedEvent.ThreadId;
            finding.TargetProcessId = anchorEvent.TargetProcessId != 0 ? anchorEvent.TargetProcessId : relatedEvent.TargetProcessId;
            finding.Summary = kind;
            if (finding.ProcessId != 0)
            {
                finding.Summary += L" pid=" + std::to_wstring(finding.ProcessId);
            }
            finding.Evidence[L"delta_ms"] = TimelineAnalysisDeltaMsText(delta);
            finding.Evidence[L"anchor_action"] = anchorEvent.Action;
            finding.Evidence[L"anchor_event_id"] = std::to_wstring(anchorEvent.EventId);
            finding.Evidence[L"related_action"] = relatedEvent.Action;
            finding.Evidence[L"related_event_id"] = std::to_wstring(relatedEvent.EventId);
            static const wchar_t* const familyKeys[] =
            {
                L"analysis_family"
            };
            AddEvidenceIfPresent(
                &finding.Evidence,
                L"anchor_family",
                FirstEvidenceValue(anchorEvent, familyKeys, sizeof(familyKeys) / sizeof(familyKeys[0])));
            AddEvidenceIfPresent(
                &finding.Evidence,
                L"related_family",
                FirstEvidenceValue(relatedEvent, familyKeys, sizeof(familyKeys) / sizeof(familyKeys[0])));
            findings->push_back(std::move(finding));
        } while (false);
    }

    void AddSemanticEventFinding(
        std::vector<TimelineAnalysisFinding>* findings,
        const TimelineEvent& event)
    {
        do
        {
            if (findings == nullptr)
            {
                break;
            }

            std::wstring family;
            if (!EvidenceValueByKey(event, L"analysis_family", &family) || family.empty())
            {
                break;
            }

            std::wstring kind;
            std::wstring summary;
            std::wstring risk = event.Risk.empty() ? L"info" : event.Risk;
            bool add = true;
            if (family == L"cross-process")
            {
                kind = L"cross-process-manipulation";
                std::wstring operation;
                EvidenceValueByKey(event, L"cross_process_operation", &operation);
                summary = L"cross-process " + (operation.empty() ? event.Action : operation);
            }
            else if (family == L"network" || family == L"dns")
            {
                if (TimelineAnalysisRiskRank(event.Risk) < 3)
                {
                    add = false;
                }
                kind = L"network-dns-activity";
                summary = family + L" activity";
            }
            else if (family == L"file-artifact")
            {
                std::wstring executable;
                if (TimelineAnalysisRiskRank(event.Risk) < 3 &&
                    (!EvidenceValueByKey(event, L"file_executable", &executable) || executable != L"true"))
                {
                    add = false;
                }
                kind = L"executable-file-artifact";
                summary = L"file artifact";
            }
            else if (family == L"registry-persistence")
            {
                kind = L"registry-persistence-change";
                summary = L"registry persistence change";
            }
            else if (family == L"service-persistence")
            {
                kind = L"service-persistence-change";
                summary = L"service persistence change";
            }
            else if (family == L"task-persistence")
            {
                kind = L"scheduled-task-change";
                summary = L"scheduled task change";
            }
            else if (family == L"wmi-persistence")
            {
                kind = L"wmi-persistence-change";
                summary = L"WMI persistence change";
            }
            else if (family == L"memory-executable")
            {
                kind = L"memory-executable-transition";
                summary = L"memory executable transition";
            }
            else if (family == L"snapshot-diff")
            {
                kind = L"snapshot-diff-milestone";
                summary = L"snapshot diff milestone";
            }
            else
            {
                add = false;
            }

            if (!add || kind.empty())
            {
                break;
            }

            TimelineAnalysisFinding finding = {};
            finding.Kind = kind;
            finding.Risk = risk;
            finding.Confidence = event.Confidence.empty() ? L"event-backed" : event.Confidence;
            finding.FirstEventId = event.EventId;
            finding.LastEventId = event.EventId;
            finding.ProcessId = event.ProcessId;
            finding.ThreadId = event.ThreadId;
            finding.TargetProcessId = event.TargetProcessId;
            finding.Summary = summary;
            if (event.ProcessId != 0)
            {
                finding.Summary += L" pid=" + std::to_wstring(event.ProcessId);
            }
            if (event.TargetProcessId != 0)
            {
                finding.Summary += L" target_pid=" + std::to_wstring(event.TargetProcessId);
            }
            if (!event.Entity.empty())
            {
                finding.Evidence[L"entity"] = event.Entity;
            }
            finding.Evidence[L"event_id"] = std::to_wstring(event.EventId);
            finding.Evidence[L"source"] = event.Source;
            finding.Evidence[L"domain"] = event.Domain;
            finding.Evidence[L"action"] = event.Action;
            for (const auto& item : event.Evidence)
            {
                if (finding.Evidence.size() >= 20)
                {
                    break;
                }
                AddEvidenceIfPresent(&finding.Evidence, item.first, item.second);
            }
            findings->push_back(std::move(finding));
        } while (false);
    }

    void AddTimelineGraphEvent(
        const TimelineEvent& event,
        std::map<std::wstring, TimelineGraphNode>* nodes,
        std::map<std::wstring, TimelineGraphEdge>* edges)
    {
        std::set<std::wstring> eventNodes;
        std::set<std::wstring> eventEdges;

        std::wstring sourceLabel = event.Source.empty() ? L"<unknown>" : event.Source;
        std::wstring domainLabel = event.Domain.empty() ? L"<unknown>" : event.Domain;
        std::wstring sourceId = GraphNodeId(L"source", sourceLabel);
        std::wstring domainId = GraphNodeId(L"domain", domainLabel);
        AddGraphNode(nodes, &eventNodes, L"source", sourceLabel);
        AddGraphNode(nodes, &eventNodes, L"domain", domainLabel);
        AddGraphEdge(edges, &eventEdges, sourceId, domainId, L"source-domain", event.EventId);

        if (auto backing = TimelineImageBackingEdge(event))
        {
            const auto& digest = backing->ImageBacking->OriginalSha256;
            AddGraphNode(nodes, &eventNodes, L"image-mapping", digest);
            const auto& identity = backing->ImageBacking->VolumeFileIdentity;
            if (identity.empty()) { AddGraphNode(nodes, &eventNodes, L"file-object-at-load", digest); }
            else { AddGraphNode(nodes, &eventNodes, L"volume-file", identity + L":" + digest); }
            AddGraphEdge(edges, &eventEdges, sourceId, backing->From, L"source-observes-mapping", event.EventId);
            const auto key = backing->From + L"\n" + backing->To + L"\n" + backing->Kind;
            edges->emplace(key, std::move(*backing));
        }

        std::wstring processId;
        if (event.ProcessId != 0)
        {
            std::wstring label = ProcessLabel(event.ProcessId);
            processId = GraphNodeId(L"process", label);
            AddGraphNode(nodes, &eventNodes, L"process", label);
            AddGraphEdge(edges, &eventEdges, sourceId, processId, L"source-observes-process", event.EventId);
            AddGraphEdge(
                edges,
                &eventEdges,
                processId,
                domainId,
                TimelineToLower(event.Source) == L"snapshot" ? L"snapshot-record" : L"process-domain",
                event.EventId);
        }

        std::wstring targetProcessId;
        if (event.TargetProcessId != 0)
        {
            std::wstring label = ProcessLabel(event.TargetProcessId);
            targetProcessId = GraphNodeId(L"process", label);
            AddGraphNode(nodes, &eventNodes, L"process", label);
            AddGraphEdge(edges, &eventEdges, sourceId, targetProcessId, L"source-observes-process", event.EventId);
            if (!processId.empty())
            {
                AddGraphEdge(
                    edges,
                    &eventEdges,
                    processId,
                    targetProcessId,
                    TimelineToLower(event.Source) == L"ti" ? L"ti-targets-process" : L"targets-process",
                    event.EventId);
            }

            std::wstring operation;
            if (!processId.empty() && EvidenceValueByKey(event, L"cross_process_operation", &operation))
            {
                AddGraphEdge(
                    edges,
                    &eventEdges,
                    processId,
                    targetProcessId,
                    L"cross-process-" + operation,
                    event.EventId);
            }
        }

        uint32_t sourcePid = 0;
        std::wstring sourceOperation;
        if ((TryGetEvidencePid(event, L"source_pid", &sourcePid) ||
             TryGetEvidencePid(event, L"creator_pid", &sourcePid)) &&
            sourcePid != 0 &&
            sourcePid != event.ProcessId)
        {
            std::wstring sourceProcessLabel = ProcessLabel(sourcePid);
            std::wstring sourceProcessId = GraphNodeId(L"process", sourceProcessLabel);
            std::wstring destinationProcessId = !targetProcessId.empty() ? targetProcessId : processId;
            AddGraphNode(nodes, &eventNodes, L"process", sourceProcessLabel);
            AddGraphEdge(edges, &eventEdges, sourceId, sourceProcessId, L"source-observes-process", event.EventId);
            if (!destinationProcessId.empty())
            {
                if (!EvidenceValueByKey(event, L"cross_process_operation", &sourceOperation) ||
                    sourceOperation.empty())
                {
                    sourceOperation = L"creator";
                }
                AddGraphEdge(
                    edges,
                    &eventEdges,
                    sourceProcessId,
                    destinationProcessId,
                    L"cross-process-" + sourceOperation,
                    event.EventId);
            }
        }

        uint32_t parentPid = 0;
        if (event.ProcessId != 0 &&
            (TryGetEvidencePid(event, L"parent_pid", &parentPid) ||
             TryGetEvidencePid(event, L"ppid", &parentPid) ||
             TryGetEvidencePid(event, L"parent_process_id", &parentPid) ||
             TryGetEvidencePid(event, L"inherited_from_pid", &parentPid)) &&
            parentPid != event.ProcessId)
        {
            std::wstring parentLabel = ProcessLabel(parentPid);
            std::wstring parentId = GraphNodeId(L"process", parentLabel);
            AddGraphNode(nodes, &eventNodes, L"process", parentLabel);
            AddGraphEdge(edges, &eventEdges, parentId, processId, L"parent-child", event.EventId);
        }

        std::vector<TimelineImageRef> images = TimelineEventImageRefs(event);
        for (const TimelineImageRef& imageRef : images)
        {
            std::wstring imageId = GraphNodeId(L"image", imageRef.Value);
            AddGraphNode(nodes, &eventNodes, L"image", imageRef.Value);
            AddGraphEdge(edges, &eventEdges, sourceId, imageId, L"source-observes-image", event.EventId);
            if (!processId.empty() && imageRef.LinkSourceProcess)
            {
                AddGraphEdge(edges, &eventEdges, processId, imageId, L"process-loads-image", event.EventId);
            }
            if (!targetProcessId.empty() && imageRef.LinkTargetProcess)
            {
                AddGraphEdge(edges, &eventEdges, targetProcessId, imageId, L"process-loads-image", event.EventId);
            }
        }

        auto addEvidenceEntity =
            [&](const wchar_t* const* keys, size_t keyCount, const std::wstring& kind, const std::wstring& edgeKind)
        {
            std::wstring value = FirstEvidenceValue(event, keys, keyCount);
            if (value.empty())
            {
                return;
            }

            std::wstring id = GraphNodeId(kind, value);
            AddGraphNode(nodes, &eventNodes, kind, value);
            AddGraphEdge(edges, &eventEdges, sourceId, id, L"source-observes-" + kind, event.EventId);
            if (!processId.empty())
            {
                AddGraphEdge(edges, &eventEdges, processId, id, edgeKind, event.EventId);
            }
            else if (!targetProcessId.empty())
            {
                AddGraphEdge(edges, &eventEdges, targetProcessId, id, edgeKind, event.EventId);
            }
        };

        static const wchar_t* const hostKeys[] = {L"network_endpoint", L"remote_host"};
        static const wchar_t* const dnsKeys[] = {L"dns_query"};
        static const wchar_t* const fileKeys[] = {L"file_path"};
        static const wchar_t* const registryKeys[] = {L"registry_key"};
        static const wchar_t* const serviceKeys[] = {L"service_name"};
        static const wchar_t* const taskKeys[] = {L"scheduled_task"};
        static const wchar_t* const wmiKeys[] = {L"wmi_entity"};
        static const wchar_t* const memoryKeys[] = {L"memory_address", L"vad_address"};
        static const wchar_t* const snapshotDiffKeys[] = {L"snapshot_diff_subject"};

        addEvidenceEntity(hostKeys, sizeof(hostKeys) / sizeof(hostKeys[0]), L"host", L"process-connects-host");
        addEvidenceEntity(dnsKeys, sizeof(dnsKeys) / sizeof(dnsKeys[0]), L"dns", L"process-queries-dns");
        addEvidenceEntity(fileKeys, sizeof(fileKeys) / sizeof(fileKeys[0]), L"file", L"process-touches-file");
        addEvidenceEntity(registryKeys, sizeof(registryKeys) / sizeof(registryKeys[0]), L"registry", L"process-modifies-registry");
        addEvidenceEntity(serviceKeys, sizeof(serviceKeys) / sizeof(serviceKeys[0]), L"service", L"process-controls-service");
        addEvidenceEntity(taskKeys, sizeof(taskKeys) / sizeof(taskKeys[0]), L"task", L"process-controls-task");
        addEvidenceEntity(wmiKeys, sizeof(wmiKeys) / sizeof(wmiKeys[0]), L"wmi", L"process-controls-wmi");
        addEvidenceEntity(memoryKeys, sizeof(memoryKeys) / sizeof(memoryKeys[0]), L"memory", L"process-changes-memory");
        addEvidenceEntity(snapshotDiffKeys, sizeof(snapshotDiffKeys) / sizeof(snapshotDiffKeys[0]), L"snapshot-diff", L"snapshot-diff-record");
    }
}

static std::wstring TimelineImageSignatureLevelName(uint32_t level)
{
    switch (level)
    {
    case 0: return L"unchecked";
    case 1: return L"unsigned";
    case 2: return L"enterprise";
    case 4: return L"authenticode";
    case 6: return L"store";
    case 7: return L"antimalware";
    case 8: return L"microsoft";
    case 12: return L"windows";
    case 14: return L"windows_tcb";
    default: return L"level_" + std::to_wstring(level);
    }
}

static std::wstring TimelineImageSignatureTypeName(uint32_t type)
{
    switch (type)
    {
    case 0: return L"none";
    case 1: return L"embedded";
    case 2: return L"cache";
    case 3: return L"catalog_cached";
    case 4: return L"catalog_uncached";
    case 5: return L"catalog_hint";
    case 6: return L"package_catalog";
    case 7: return L"ppl_mitigated";
    default: return L"type_" + std::to_wstring(type);
    }
}

static std::wstring TimelineLiveEventTypeText(uint32_t type)
{
    std::wstring text = L"unknown";
    if (type == KNDBG_TIMELINE_EVENT_PROCESS_CREATE)
    {
        text = L"process-create";
    }
    else if (type == KNDBG_TIMELINE_EVENT_PROCESS_EXIT)
    {
        text = L"process-exit";
    }
    else if (type == KNDBG_TIMELINE_EVENT_IMAGE_LOAD)
    {
        text = L"image-load";
    }
    else if (type == KNDBG_TIMELINE_EVENT_THREAD_CREATE)
    {
        text = L"thread-create";
    }
    else if (type == KNDBG_TIMELINE_EVENT_THREAD_EXIT)
    {
        text = L"thread-exit";
    }
    return text;
}

TimelineEvent BuildTimelineEventFromLiveEvent(const TimelineLiveEvent& live)
{
    TimelineEvent event = {};
    event.TimestampFileTime = live.Timestamp100ns;
    event.Source = L"kernel-live";
    if (live.Type == KNDBG_TIMELINE_EVENT_IMAGE_LOAD)
    {
        event.Domain = L"image";
    }
    else if (live.Type == KNDBG_TIMELINE_EVENT_THREAD_CREATE ||
             live.Type == KNDBG_TIMELINE_EVENT_THREAD_EXIT)
    {
        event.Domain = L"thread";
    }
    else
    {
        event.Domain = L"process";
    }
    event.Action = TimelineLiveEventTypeText(live.Type);
    event.ProcessId = live.ProcessId;
    event.ThreadId = live.ThreadId;
    event.Entity = live.ImagePath;
    if (event.Entity.empty())
    {
        if (event.Domain == L"thread" && live.ThreadId != 0)
        {
            event.Entity = L"pid:" + std::to_wstring(live.ProcessId) +
                L" tid:" + std::to_wstring(live.ThreadId);
        }
        else
        {
            event.Entity = L"pid:" + std::to_wstring(live.ProcessId);
        }
    }
    event.Summary = event.Action + L" pid=" + std::to_wstring(live.ProcessId);
    if (live.ThreadId != 0 && event.Domain == L"thread")
    {
        event.Summary += L" tid=" + std::to_wstring(live.ThreadId);
    }
    if ((event.Domain == L"thread" || event.Domain == L"process") &&
        live.CreatorProcessId != 0)
    {
        event.Summary += L" creator_pid=" + std::to_wstring(live.CreatorProcessId);
        event.Evidence[L"creator_pid"] = std::to_wstring(live.CreatorProcessId);
        event.Evidence[L"source_pid"] = std::to_wstring(live.CreatorProcessId);
        if (live.CreatorThreadId != 0)
        {
            event.Summary += L" creator_tid=" + std::to_wstring(live.CreatorThreadId);
            event.Evidence[L"creator_tid"] = std::to_wstring(live.CreatorThreadId);
        }
        if (event.Domain == L"thread" &&
            live.CreatorProcessId != live.ProcessId)
        {
            event.Risk = L"warning";
            event.Evidence[L"remote_thread"] = L"true";
            event.Evidence[L"target_pid"] = std::to_wstring(live.ProcessId);
            event.Evidence[L"cross_process_operation"] = L"createremotethread";
            event.Evidence[L"analysis_family"] = L"cross-process";
            event.Evidence[L"timeline_category"] = L"cross-process";
        }
    }
    if (live.ParentProcessId != 0)
    {
        event.Summary += L" parent_pid=" + std::to_wstring(live.ParentProcessId);
        event.Evidence[L"parent_pid"] = std::to_wstring(live.ParentProcessId);
        if (event.Domain == L"process" && live.CreatorProcessId != 0)
        {
            event.Evidence[L"parent_differs_from_creator"] =
                live.ParentProcessId != live.CreatorProcessId ? L"true" : L"false";
        }
    }
    if (!live.ImagePath.empty())
    {
        event.Summary += L" image=" + live.ImagePath;
        event.Evidence[L"image_path"] = live.ImagePath;
    }
    if (live.ImageBase != 0)
    {
        event.Evidence[L"image_base"] = SnapshotHex(live.ImageBase, 16);
    }
    if (live.ImageSize != 0)
    {
        event.Evidence[L"image_size"] = SnapshotHex(live.ImageSize, 16);
    }
    if (live.FileObject != 0)
    {
        event.Evidence[L"file_object"] = SnapshotHex(live.FileObject, 16);
    }
    if (live.Type == KNDBG_TIMELINE_EVENT_IMAGE_LOAD)
    {
        RecordTimelineImageFileQuery(event, live);
        if ((live.Flags & KNDBG_TIMELINE_IMAGE_FLAG_SYSTEM_MODE) != 0)
        {
            event.Evidence[L"system_mode"] = L"true";
        }
        if ((live.Flags & KNDBG_TIMELINE_IMAGE_FLAG_PARTIAL_MAP) != 0)
        {
            event.Evidence[L"partial_map"] = L"true";
        }
        if ((live.Flags & KNDBG_TIMELINE_IMAGE_FLAG_EXTENDED) != 0)
        {
            event.Evidence[L"extended_info"] = L"true";
        }
        const uint32_t sigLevel =
            (live.Flags & KNDBG_TIMELINE_IMAGE_SIGLEVEL_MASK) >>
            KNDBG_TIMELINE_IMAGE_SIGLEVEL_SHIFT;
        const uint32_t sigType =
            (live.Flags & KNDBG_TIMELINE_IMAGE_SIGTYPE_MASK) >>
            KNDBG_TIMELINE_IMAGE_SIGTYPE_SHIFT;
        event.Evidence[L"signature_level"] = TimelineImageSignatureLevelName(sigLevel);
        event.Evidence[L"signature_type"] = TimelineImageSignatureTypeName(sigType);
    }
    if (event.Risk.empty())
    {
        event.Risk = L"info";
    }
    event.Confidence = L"kernel-callback";
    event.Evidence[L"sequence"] = std::to_wstring(live.Sequence);
    event.Evidence[L"type"] = std::to_wstring(live.Type);
    if (live.ThreadId != 0)
    {
        event.Evidence[L"tid"] = std::to_wstring(live.ThreadId);
    }
    return event;
}

TimelineStore::TimelineStore() :
    TimelineStore(262144)
{
}

TimelineStore::TimelineStore(size_t capacity)
{
    SetCapacity(capacity);
}

std::shared_ptr<const TimelineReviewWindow> TimelineStore::CaptureReviewWindow() const
{
    auto window = std::make_shared<TimelineReviewWindow>();
    std::lock_guard<std::mutex> lock(Mutex);
    if (!ReviewPrefix) { ReviewPrefix = std::make_shared<TimelineReviewWindow::Prefix>(); }
    window->Identity = ReviewPrefix;
    window->Stats.Stored = Events.size();
    window->Stats.Capacity = MaxEvents;
    window->Stats.NextEventId = NextEventId;
    window->Stats.Dropped = DroppedEvents;
    window->Stats.TiRing = TiRing;
    if (!Events.empty())
    {
        window->First = Events.front().EventId;
        window->Last = Events.back().EventId;
    }
    return window;
}

bool TimelineStore::RetainsLocked(const TimelineReviewWindow& window) const
{
    return window.Identity && window.Identity == ReviewPrefix && window.Stored() <= Events.size();
}

bool TimelineStore::Retains(const TimelineReviewWindow& window) const
{
    std::lock_guard<std::mutex> lock(Mutex);
    return RetainsLocked(window);
}

// Resolve the reviewed prefix under the same lock as the scan. A check at
// confirmation alone would leave a gap before and between individual reads.
size_t TimelineStore::ReadCountLocked(TimelineScanBudget* budget) const
{
    if (!budget || !budget->Window) { return Events.size(); }
    if (budget->Expired || !RetainsLocked(*budget->Window))
    {
        budget->Expired = true;
        budget->Incomplete = true;
        return 0;
    }
    ++budget->Reads;
    return static_cast<size_t>(budget->Window->Stored());
}

void TimelineStore::Clear()
{
    std::lock_guard<std::mutex> readLock(TiReadMutex);
    std::lock_guard<std::mutex> lock(Mutex);
    ReviewPrefix.reset();
    Groups.clear();
    Events.clear();
    EventKeysInOrder.clear();
    EventKeys.clear();
    LiveRemoved = LiveAssigned;
    LiveBase += NextEventId - 1;
    ++LiveGeneration;
    NextEventId = 1;
    TiObserverCursor = 0;
    LiveObserverCursor = 0;
    ProcessHandleCursor = 0;
    ProcessLoggingCursor = 0;
    DroppedEvents = 0;
    TiRing = {};
    TiRingTimestamp = 0;
    TiRecentCursorInitialized = false;
    TiRecentCursorSequence = 0;
    TiRecentCursorTimestamp = 0;
    TiRecentCursorBoundaryKeys.clear();
}

void TimelineStore::SetCapacity(size_t capacity)
{
    std::lock_guard<std::mutex> lock(Mutex);
    if (capacity < kMinTimelineCapacity)
    {
        capacity = kMinTimelineCapacity;
    }
    if (capacity > kMaxTimelineCapacity)
    {
        capacity = kMaxTimelineCapacity;
    }

    MaxEvents = capacity;
    while (Events.size() > MaxEvents)
    {
        DropOldestEventLocked();
        ++DroppedEvents;
    }
}

size_t TimelineStore::Capacity() const
{
    std::lock_guard<std::mutex> lock(Mutex);
    return MaxEvents;
}

uint64_t TimelineStore::GetTiRecentCursorTimestamp(bool* initialized) const
{
    std::lock_guard<std::mutex> lock(Mutex);
    if (initialized != nullptr)
    {
        *initialized = TiRing.Sampled || TiRecentCursorInitialized;
    }
    return TiRing.Sampled ? TiRingTimestamp : TiRecentCursorTimestamp;
}

uint64_t TimelineStore::GetTiRecentCursorSequence(bool* initialized) const
{
    std::lock_guard<std::mutex> lock(Mutex);
    if (initialized != nullptr)
    {
        *initialized = TiRing.Sampled || TiRecentCursorInitialized;
    }
    return TiRing.Sampled ? TiRing.Cursor : TiRecentCursorSequence;
}

uint64_t TimelineStore::Dropped() const
{
    std::lock_guard<std::mutex> lock(Mutex);
    return DroppedEvents;
}

TimelineIngestResult TimelineStore::IngestTiRing(TiSubscriber& subscriber, const std::wstring& mode, size_t maxAdd)
{
    std::lock_guard<std::mutex> readLock(TiReadMutex);
    const bool recent = TimelineToLower(mode) != L"all";
    TiSequenceSnapshot page;
    bool cursorReset = false;
    if (recent)
    {
        const size_t fetch = maxAdd == 0 ? 0 : maxAdd + (std::min)(size_t{256}, SIZE_MAX - maxAdd);
        page = subscriber.RecentAfterSequenceWithStatus(TiRing.Cursor, fetch, true,
            TiRing.Sampled ? std::optional<uint64_t>(UINT64_MAX) : std::nullopt);
        if (page.CursorAhead)
        {
            cursorReset = true;
            page = subscriber.RecentAfterSequenceWithStatus(0, fetch, true);
        }
    }
    else
    {
        page.Records = subscriber.Recent(maxAdd, false);
    }

    std::lock_guard<std::mutex> lock(Mutex);
    TimelineIngestResult result;
    result.TiRingRecords = page.Records.size();
    const uint64_t beforeDropped = DroppedEvents;
    if (recent)
    {
        if (cursorReset)
        {
            ++TiRing.CursorResets;
            TiRing.Cursor = 0;
            TiRingTimestamp = 0;
            result.Warnings.push_back(L"TI cursor exceeded the last assigned sequence. Started a new baseline.");
        }
        if (TiRing.Sampled && TiRing.Generation != 0 && TiRing.Generation != page.Generation)
        {
            ++TiRing.GenerationChanges;
            result.Warnings.push_back(L"The TI subscriber generation changed between recent reads.");
        }
        // The ring contains a contiguous suffix of assigned sequences. On
        // an empty ring the assigned high-water mark still witnesses a clear.
        const uint64_t unavailableThrough = page.EarliestAvailableSequence == 0 ?
            page.LatestAssignedSequence : page.EarliestAvailableSequence - 1;
        if (page.ReaderGap)
        {
            TiRing.MissingSequences += (std::min)(page.MissingBeforeFirst, UINT64_MAX - TiRing.MissingSequences);
            result.Warnings.push_back(L"TI recent ring sequences " + std::to_wstring(page.ReaderGap->FirstSequence) +
                L" through " + std::to_wstring(page.ReaderGap->LastSequence) + L" are no longer available.");
            TiRing.LastReaderGap = std::move(page.ReaderGap);
        }
        TiRing.Sampled = true;
        TiRing.Generation = page.Generation;
        TiRing.GenerationFirstSequence = page.GenerationFirstSequence;
        TiRing.SessionLoss = page.SessionLoss;
        if (page.SessionLoss.HasReportedLoss()) { TiRing.LastPositiveSessionLoss = page.SessionLoss; }
        TiRing.ExcludedCallbacks = page.ExcludedCallbacks;
        if (page.ExcludedCallbacks.HasLossNotice()) { TiRing.LastCallbackLoss = page.ExcludedCallbacks; }
        TiRing.Cursor = (std::max)(TiRing.Cursor, unavailableThrough);
    }
    for (const auto& item : page.Records)
    {
        if (maxAdd && result.Added >= maxAdd) { break; }
        if (AddTiRecordLocked(item, mode)) { ++result.Added; }
        ++result.SourceRecords;
        if (recent)
        {
            if (item.Sequence < page.GenerationFirstSequence) { TiRing.ReadEarlierGeneration = true; }
            TiRing.Cursor = item.Sequence;
            TiRingTimestamp = (std::max)(TiRingTimestamp, item.Timestamp);
        }
    }
    if (recent && (page.HasMore || result.SourceRecords < page.Records.size()))
    {
        result.Warnings.push_back(L"More retained TI records follow the recent cursor.");
    }
    result.Dropped = DroppedEvents - beforeDropped;
    return result;
}

bool TimelineStore::AddTiRecordLocked(const TiEventRecord& item, const std::wstring& mode)
{
    TimelineEvent event = {};
    event.TimestampFileTime = item.Timestamp;
    event.Source = L"ti";
    event.Domain = L"threat-intelligence";
    event.Action = TiTaskText(item);
    event.ProcessId = item.ProcessId;
    event.ThreadId = item.ThreadId;
    event.TargetProcessId = item.TargetProcessId;
    event.Entity = event.Action;
    event.Summary = event.Action;
    if (!item.ImagePath.empty())
    {
        event.Summary += L" image=" + item.ImagePath;
    }
    if (item.TargetProcessId != 0)
    {
        event.Summary += L" target_pid=" + std::to_wstring(item.TargetProcessId);
    }

    TiTimelineClassification classification = ClassifyTiTimelineEvent(item);
    event.Risk = classification.Risk;
    event.Confidence = item.DecodedByTdh ? L"tdh-decoded" : L"raw";
    event.Evidence[L"mode"] = mode;
    event.Evidence[L"ti_action"] = event.Action;
    event.Evidence[L"classification"] = classification.Category;
    event.Evidence[L"classification_reason"] = classification.Reason;
    event.Evidence[L"task_id"] = std::to_wstring(static_cast<uint32_t>(item.TaskId));
    if (item.EtwHeader) { event.Evidence[L"ti_etw_header_json"] = BuildTiEtwHeaderJson(item.EtwHeader); }
    event.Evidence[L"level"] = std::to_wstring(static_cast<uint32_t>(item.Level));
    event.Evidence[L"opcode"] = std::to_wstring(static_cast<uint32_t>(item.Opcode));
    event.Evidence[L"channel"] = std::to_wstring(static_cast<uint32_t>(item.Channel));
    if (item.Sequence != 0)
    {
        event.Evidence[L"ti_sequence"] = std::to_wstring(item.Sequence);
    }
    if (item.Keyword != 0)
    {
        event.Evidence[L"keyword"] = HexU64(item.Keyword);
    }
    AddEvidenceIfPresent(&event.Evidence, L"task_name", item.TaskName);
    AddEvidenceIfPresent(&event.Evidence, L"opcode_name", item.OpcodeName);
    AddEvidenceIfPresent(&event.Evidence, L"image_path", item.ImagePath);
    AddEvidenceIfPresent(&event.Evidence, L"target_image", item.TargetImageBase);
    AddEvidenceIfPresent(&event.Evidence, L"raw_payload_hex", item.RawPayloadHex);

    event.Evidence[L"payload_field_count"] = std::to_wstring(item.Payload.size());
    for (size_t index = 0; index < item.Payload.size(); ++index)
    {
        std::wstring key = L"payload." + item.Payload[index].Name;
        if (!item.Payload[index].Value.empty())
        {
            event.Evidence[key] = item.Payload[index].Value;
        }
        if (!item.Payload[index].TypeName.empty())
        {
            event.Evidence[L"payload_type." + item.Payload[index].Name] = item.Payload[index].TypeName;
        }
    }

    // Only the subscriber's typed header generation can grant access.
    // TargetProcessId comes from payload interpretation and is a distinct role.
    const ObservationIdentity lifetime{item.ProcessBootId, item.ProcessId, item.ProcessCreateTime};
    const bool qualified = IsRetainedProcessLifetime(lifetime) && item.Timestamp >= lifetime.CreateTime;
    const bool localHeader = qualified && lifetime.BootId == ObservationBootId();
    return AddEventLocked(std::move(event), localHeader ? TimelineOrigin::EtwHeader : TimelineOrigin::EtwUnbound,
        qualified ? &lifetime : nullptr);
}

TimelineIngestResult TimelineStore::IngestThreatIntel(
    const std::vector<TiEventRecord>& events,
    const std::wstring& mode,
    size_t maxAdd)
{
    TimelineIngestResult result = {};

    std::lock_guard<std::mutex> lock(Mutex);
    uint64_t beforeDropped = DroppedEvents;
    bool useCursor = TimelineToLower(mode) != L"all";
    size_t skippedByCursor = 0;
    size_t truncatedByMaxAdd = 0;
    uint64_t maxSequence = TiRecentCursorSequence;
    uint64_t maxTimestamp = TiRecentCursorTimestamp;
    std::set<std::wstring> maxTimestampKeys = TiRecentCursorBoundaryKeys;

    for (const TiEventRecord& item : events)
    {
        std::wstring cursorKey;
        if (useCursor && TiRecentCursorInitialized)
        {
            // Prefer ring Sequence so out-of-order ETW timestamps are not
            // permanently skipped. Fall back to timestamp+boundary keys only
            // for synthetic/unsequenced records (Sequence==0).
            if (item.Sequence != 0)
            {
                if (item.Sequence <= TiRecentCursorSequence)
                {
                    ++skippedByCursor;
                    continue;
                }
            }
            else if (item.Timestamp != 0)
            {
                if (item.Timestamp < TiRecentCursorTimestamp)
                {
                    ++skippedByCursor;
                    continue;
                }
                if (item.Timestamp == TiRecentCursorTimestamp)
                {
                    cursorKey = TiEventCursorKey(item);
                    if (TiRecentCursorBoundaryKeys.find(cursorKey) != TiRecentCursorBoundaryKeys.end())
                    {
                        ++skippedByCursor;
                        continue;
                    }
                }
            }
        }

        // Cap newly added events. Stop before consuming this item so the
        // recent cursor does not jump past unprocessed ring records.
        if (maxAdd != 0 && result.Added >= maxAdd)
        {
            ++truncatedByMaxAdd;
            break;
        }

        ++result.SourceRecords;

        if (AddTiRecordLocked(item, mode)) { ++result.Added; }

        if (item.Sequence > maxSequence)
        {
            maxSequence = item.Sequence;
        }
        if (item.Timestamp > maxTimestamp)
        {
            maxTimestamp = item.Timestamp;
            maxTimestampKeys.clear();
        }
        if (item.Timestamp != 0 && item.Timestamp == maxTimestamp)
        {
            if (cursorKey.empty())
            {
                cursorKey = TiEventCursorKey(item);
            }
            maxTimestampKeys.insert(cursorKey);
        }
    }

    if (maxSequence > TiRecentCursorSequence ||
        maxTimestamp > TiRecentCursorTimestamp ||
        (!TiRecentCursorInitialized && result.SourceRecords != 0))
    {
        TiRecentCursorSequence = maxSequence;
        TiRecentCursorTimestamp = maxTimestamp;
        TiRecentCursorBoundaryKeys = std::move(maxTimestampKeys);
        TiRecentCursorInitialized = true;
    }
    else if (TiRecentCursorInitialized &&
             maxSequence == TiRecentCursorSequence &&
             maxTimestamp == TiRecentCursorTimestamp)
    {
        TiRecentCursorBoundaryKeys = std::move(maxTimestampKeys);
    }

    if (skippedByCursor != 0)
    {
        result.Warnings.push_back(
            L"ti recent cursor skipped " + std::to_wstring(skippedByCursor) +
            L" previously ingested ring records; use '!timeline ingest ti all' to rescan the ring");
    }
    if (truncatedByMaxAdd != 0)
    {
        result.Warnings.push_back(
            L"ti ingest stopped after maxAdd=" + std::to_wstring(maxAdd) +
            L" added events; cursor advanced only through processed records so the remainder can be ingested next");
    }

    result.Dropped = DroppedEvents - beforeDropped;
    return result;
}

// Preserve colliding record fields under a separate prefix, including fields
// that already use that prefix. Only the document reader supplies boot evidence.
static void CopySnapshotRecordEvidence(TimelineEvent& row, const SnapshotRecord& record)
{
    for (const auto& field : record.Evidence)
    {
        const auto& key = field.first;
        auto canonical = TimelineCanonicalEvidenceKey(key);
        if (canonical.compare(0, 7, L"payload") == 0) { canonical.erase(0, 7); }
        const bool reserved = key.compare(0, 7, L"record.") == 0 || canonical == L"bootid" || canonical == L"reportedbootid" ||
            canonical == L"processinstanceid" || canonical == L"processinstanceidbasis" || canonical == L"targetprocessinstanceid";
        row.Evidence.emplace(reserved ? L"record." + key : key, field.second);
    }
}

static void SetSnapshotBootEvidence(TimelineEvent& row, const SnapshotDocument& document)
{
    row.SnapshotBoot = document.BootSource;
    const bool verified = document.SameBootOnly && SnapshotHasBootGuid(document.BootId) &&
        (document.BootSource == SnapshotBootSource::LocalCapture || document.BootSource == SnapshotBootSource::LocalReceipt);
    AddEvidenceIfPresent(&row.Evidence, verified ? L"boot_id" : L"reported_boot_id", document.BootId);
}

TimelineIngestResult TimelineStore::IngestSnapshot(
    const SnapshotDocument& document,
    const std::wstring& sourceName)
{
    TimelineIngestResult result = {};
    result.SourceRecords = document.Processes.size() + document.Records.size();

    std::lock_guard<std::mutex> lock(Mutex);
    uint64_t beforeDropped = DroppedEvents;

    for (const SnapshotProcessRecord& process : document.Processes)
    {
        TimelineEvent event = {};
        event.TimestampUtc = document.TimestampUtc;
        event.Source = L"snapshot";
        event.Domain = L"process";
        event.Action = L"observed";
        event.ProcessId = process.ProcessId;
        event.Entity = process.Identity.empty() ? process.ImageName : process.Identity;
        event.Summary = L"snapshot process " + process.ImageName;
        event.Risk = L"info";
        event.Confidence = L"snapshot";
        event.Evidence[L"source"] = sourceName;
        AddEvidenceIfPresent(&event.Evidence, L"label", document.Label);
        SetSnapshotBootEvidence(event, document);
        AddEvidenceIfPresent(&event.Evidence, L"image", process.ImageName);
        AddEvidenceIfPresent(&event.Evidence, L"identity", process.Identity);
        if (process.Eprocess != 0)
        {
            event.Evidence[L"eprocess"] = HexU64(process.Eprocess);
        }
        if (process.DirectoryTableBase != 0)
        {
            event.Evidence[L"dtb"] = HexU64(process.DirectoryTableBase);
        }
        if (process.UserDirectoryTableBase != 0)
        {
            event.Evidence[L"user_dtb"] = HexU64(process.UserDirectoryTableBase);
        }
        if (process.HasCreateTime)
        {
            event.Evidence[L"create_time"] = std::to_wstring(process.CreateTime);
        }

        if (AddEventLocked(std::move(event), TimelineOrigin::Snapshot))
        {
            ++result.Added;
        }
    }

    for (const SnapshotRecord& record : document.Records)
    {
        TimelineEvent event = {};
        event.TimestampUtc = document.TimestampUtc;
        event.Source = L"snapshot";
        event.Domain = record.Domain.empty() ? L"snapshot" : record.Domain;
        event.Action = L"observed";
        event.ProcessId = SnapshotRecordPid(record);
        event.Entity = record.Identity;
        event.Summary = SnapshotRecordSummary(record);
        event.Risk = record.Risk.empty() ? L"info" : record.Risk;
        event.Confidence = record.Volatile ? L"volatile-snapshot" : L"snapshot";
        CopySnapshotRecordEvidence(event, record);
        event.Evidence[L"source"] = sourceName;
        AddEvidenceIfPresent(&event.Evidence, L"label", document.Label);
        SetSnapshotBootEvidence(event, document);
        AddEvidenceIfPresent(&event.Evidence, L"display", record.Display);
        if (!record.Tags.empty())
        {
            std::wstring tags;
            for (size_t i = 0; i < record.Tags.size(); ++i)
            {
                if (i > 0)
                {
                    tags += L",";
                }
                tags += record.Tags[i];
            }
            event.Evidence[L"tags"] = tags;
        }

        if (AddEventLocked(std::move(event), TimelineOrigin::Snapshot))
        {
            ++result.Added;
        }
    }

    for (const auto& item : document.DomainWarnings)
    {
        for (const std::wstring& warning : item.second)
        {
            result.Warnings.push_back(item.first + L": " + warning);
        }
    }

    result.Dropped = DroppedEvents - beforeDropped;
    return result;
}

TimelineIngestResult TimelineStore::IngestSnapshotDiff(
    const SnapshotDiffResult& diff,
    const std::wstring& sourceName)
{
    TimelineIngestResult result = {};
    result.SourceRecords = diff.Findings.size();

    std::lock_guard<std::mutex> lock(Mutex);
    uint64_t beforeDropped = DroppedEvents;

    for (const SnapshotDiffFinding& finding : diff.Findings)
    {
        const SnapshotRecord& record = finding.NewRecord;
        TimelineEvent event = {};
        event.Source = L"snapshot-diff";
        event.Domain = record.Domain.empty() ? L"snapshot-diff" : record.Domain;
        event.Action = finding.Kind.empty() ? L"diff" : finding.Kind;
        event.ProcessId = SnapshotRecordPid(record);
        event.Entity = record.Identity.empty() ? record.Display : record.Identity;
        event.Summary = L"snapshot-diff " + event.Action;
        if (!event.Domain.empty())
        {
            event.Summary += L" domain=" + event.Domain;
        }
        if (!event.Entity.empty())
        {
            event.Summary += L" " + event.Entity;
        }
        event.Risk = record.Risk.empty() ? L"warning" : record.Risk;
        event.Confidence = L"snapshot-diff";
        CopySnapshotRecordEvidence(event, record);
        event.Evidence[L"source"] = sourceName;
        event.Evidence[L"diff_kind"] = event.Action;
        event.Evidence[L"snapshot_boot_comparison"] = diff.BootBasis;
        AddEvidenceIfPresent(&event.Evidence, L"baseline_label", diff.BaselineLabel);
        AddEvidenceIfPresent(&event.Evidence, L"current_label", diff.CurrentLabel);
        AddEvidenceIfPresent(&event.Evidence, L"display", record.Display);
        AddEvidenceIfPresent(&event.Evidence, L"identity", record.Identity);
        AddEvidenceIfPresent(&event.Evidence, L"snapshot_diff_subject", event.Entity);
        AddEvidenceIfPresent(&event.Evidence, L"old_risk", finding.OldRecord.Risk);
        AddEvidenceIfPresent(&event.Evidence, L"new_risk", record.Risk);

        if (AddEventLocked(std::move(event), TimelineOrigin::SnapshotDiff))
        {
            ++result.Added;
        }
    }

    for (const std::wstring& warning : diff.Warnings)
    {
        result.Warnings.push_back(warning);
    }

    result.Dropped = DroppedEvents - beforeDropped;
    return result;
}

template <typename Snapshot, typename Add>
static TimelineIngestResult CopyObserverActions(const Snapshot& snapshot, uint64_t& cursor, const wchar_t* source, Add add)
{
    TimelineIngestResult result{};
    if (snapshot.Actions.empty() || snapshot.Total <= cursor) { return result; }
    const uint64_t first = snapshot.Actions.front().Sequence;
    if (first > 1 && first - 1 > cursor)
    {
        result.Warnings.push_back(std::to_wstring(first - 1 - cursor) + L" " + source + L" observer actions evicted before ingest");
    }
    for (const auto& action : snapshot.Actions)
    {
        if (action.Sequence <= cursor) { continue; }
        ++result.SourceRecords;
        if (add(action)) { ++result.Added; }
        cursor = action.Sequence;
    }
    return result;
}

TimelineIngestResult TimelineStore::IngestTiObserverActions(const TiObserverSnapshot& snapshot)
{
    std::lock_guard<std::mutex> lock(Mutex);
    const uint64_t before = DroppedEvents;
    auto result = CopyObserverActions(snapshot, TiObserverCursor, L"TI", [&](const TiObserverAction& action) {
        TimelineEvent row;
        row.TimestampFileTime = action.ReturnedFileTime;
        row.Source = L"observer";
        row.Domain = L"observer_action";
        row.Entity = L"etw:KnLiveDbg-Ti";
        row.ProcessId = snapshot.ControllerPid;
        const wchar_t* effect = L"";
        switch (action.Request)
        {
        case TiObserverRequest::StartSession: row.Action = L"etw.session.start"; effect = L"allocate_session_buffers"; break;
        case TiObserverRequest::EnableProvider: row.Action = L"etw.provider.enable"; effect = L"change_provider_delivery"; break;
        case TiObserverRequest::OpenConsumer: row.Action = L"etw.consumer.open"; effect = L"allocate_consumer"; break;
        case TiObserverRequest::CloseConsumer: row.Action = L"etw.consumer.close"; effect = L"end_consumer_delivery"; break;
        case TiObserverRequest::QuerySession: row.Action = L"etw.session.query"; effect = L"read_session_properties"; break;
        case TiObserverRequest::StopSession: row.Action = L"etw.session.stop"; effect = L"stop_session_and_provider_delivery"; break;
        }
        const wchar_t* outcome = action.Status == ERROR_SUCCESS ? L"succeeded" : L"failed";
        if (action.Request == TiObserverRequest::StartSession && action.Status == ERROR_ALREADY_EXISTS) { outcome = L"collision"; }
        if (action.Request == TiObserverRequest::QuerySession && action.IdentityMismatch) { outcome = L"ownership_mismatch"; }
        if (action.Request == TiObserverRequest::CloseConsumer && action.Status == ERROR_CTX_CLOSE_PENDING) { outcome = L"close_pending"; }
        if (action.Request == TiObserverRequest::StopSession && action.Status == ERROR_MORE_DATA) { outcome = L"stopped_properties_truncated"; }
        if (action.Request == TiObserverRequest::StopSession && action.Status == ERROR_ACTIVE_CONNECTIONS) { outcome = L"stop_in_progress"; }
        if ((action.Request == TiObserverRequest::StopSession || action.Request == TiObserverRequest::QuerySession) &&
            action.Status == ERROR_WMI_INSTANCE_NOT_FOUND) { outcome = L"already_absent"; }
        row.Summary = row.Action + L" " + outcome;
        row.Evidence = {{L"schema", L"kn.observer_action.v1"}, {L"actor", L"controller"}, {L"outcome", outcome},
            {L"controller_create_time", std::to_wstring(snapshot.ControllerCreateTime)}, {L"sequence", std::to_wstring(action.Sequence)},
            {L"generation", std::to_wstring(action.Generation)}, {L"requested_utc_filetime", std::to_wstring(action.StartedFileTime)},
            {L"returned_utc_filetime", std::to_wstring(action.ReturnedFileTime)}, {L"status_domain", L"win32"},
            {L"status", std::to_wstring(action.Status)}, {L"possible_observer_effect", effect}, {L"effect_verified", L"false"}};
        if (action.Request == TiObserverRequest::EnableProvider) { row.Evidence[L"provider"] = L"Microsoft-Windows-Threat-Intelligence"; }
        return AddEventLocked(std::move(row), TimelineOrigin::Controller);
    });
    result.Dropped = DroppedEvents - before;
    return result;
}

TimelineIngestResult TimelineStore::IngestLiveObserverActions(const TimelineControlSnapshot& snapshot)
{
    std::lock_guard<std::mutex> lock(Mutex);
    const uint64_t before = DroppedEvents;
    auto result = CopyObserverActions(snapshot, LiveObserverCursor, L"live callback", [&](const TimelineControlObservation& action) {
        TimelineEvent row;
        row.Source = L"observer";
        row.Domain = L"observer_action";
        row.Entity = L"driver:KnLiveDbg/timeline";
        row.ProcessId = snapshot.ControllerPid;
        row.TimestampFileTime = action.ReturnedUtc;
        const wchar_t* effect = L"unknown";
        switch (action.Request.Action)
        {
        case KNDBG_TIMELINE_CONTROL_START: row.Action = L"timeline.callbacks.start"; effect = L"initialize_or_reset_ring_and_register_callbacks"; break;
        case KNDBG_TIMELINE_CONTROL_START_IMAGE_FILES: row.Action = L"timeline.callbacks.start"; effect = L"register_callbacks_and_hold_image_files_for_metadata"; break;
        case KNDBG_TIMELINE_CONTROL_STOP: row.Action = L"timeline.callbacks.stop"; effect = L"stop_callback_delivery_and_unregister"; break;
        case KNDBG_TIMELINE_CONTROL_CLEAR: row.Action = L"timeline.ring.clear"; effect = L"discard_queued_events"; break;
        default: row.Action = L"timeline.control.unknown"; break;
        }
        const wchar_t* outcome = L"transport_failed";
        if (action.Reply == TimelineControlReply::LegacyAck) { outcome = L"legacy_acknowledged"; }
        if (action.Reply == TimelineControlReply::InvalidReply) { outcome = L"outcome_unconfirmed"; }
        row.Evidence = {{L"schema", L"kn.observer_action.v1"}, {L"actor", L"controller"},
            {L"sequence", std::to_wstring(action.Sequence)}, {L"controller_create_time", std::to_wstring(snapshot.ControllerCreateTime)},
            {L"device_epoch", std::to_wstring(action.DeviceEpoch)}, {L"requested_utc_filetime", std::to_wstring(action.RequestedUtc)},
            {L"returned_utc_filetime", std::to_wstring(action.ReturnedUtc)}, {L"request_action", std::to_wstring(action.Request.Action)},
            {L"requested_capacity", std::to_wstring(action.Request.Capacity)}, {L"returned_bytes", std::to_wstring(action.ReturnedBytes)},
            {L"win32_status", std::to_wstring(action.Win32Status)}, {L"status_domain", L"win32"}, {L"status", std::to_wstring(action.Win32Status)},
            {L"possible_observer_effect", effect}, {L"effect_verified", L"false"}};
        if (action.RequestId) { row.Evidence[L"request_id"] = std::to_wstring(action.RequestId); }
        if (action.Reply == TimelineControlReply::Detailed) { outcome = L"outcome_unconfirmed"; }
        if (action.Reply == TimelineControlReply::Detailed && action.Request.Flags == KNDBG_TIMELINE_CONTROL_WANT_RECEIPT &&
            ValidateTimelineControlReply(action))
        {
            const auto& receipt = action.Receipt;
            outcome = receipt.OperationStatus == 0 ? L"succeeded" : L"failed";
            row.Evidence[L"status_domain"] = L"ntstatus";
            row.Evidence[L"status"] = HexU64(receipt.OperationStatus);
            row.Evidence[L"callback_state_source"] = L"driver_control_receipt";
            row.Evidence[L"before_flags"] = HexU64(receipt.BeforeFlags);
            row.Evidence[L"after_flags"] = HexU64(receipt.AfterFlags);
            row.Evidence[L"callback_calls"] = std::to_wstring(receipt.CallCount);
            for (uint32_t i = 0; i < receipt.CallCount; ++i)
            {
                const auto& call = receipt.Calls[i];
                const auto prefix = L"call." + std::to_wstring(i + 1) + L".";
                row.Evidence[prefix + L"callback"] = call.CallbackFlag == timeline_callbacks::Process ? L"process" :
                    (call.CallbackFlag == timeline_callbacks::Image ? L"image" : L"thread");
                row.Evidence[prefix + L"request"] = call.Remove ? L"unregister" : L"register";
                row.Evidence[prefix + L"ntstatus"] = HexU64(call.NtStatus);
                row.Evidence[prefix + L"requested_utc_filetime"] = std::to_wstring(call.RequestedUtcFileTime);
                row.Evidence[prefix + L"returned_utc_filetime"] = std::to_wstring(call.ReturnedUtcFileTime);
            }
        }
        row.Evidence[L"outcome"] = outcome;
        row.Summary = row.Action + L" " + outcome;
        return AddEventLocked(std::move(row), TimelineOrigin::Controller);
    });
    result.Dropped = DroppedEvents - before;
    return result;
}

TimelineIngestResult TimelineStore::IngestProcessLoggingActions(const ProcessLoggingSnapshot& snapshot)
{
    std::lock_guard<std::mutex> lock(Mutex);
    const auto before = DroppedEvents;
    auto result = CopyObserverActions(snapshot, ProcessLoggingCursor, L"process logging", [&](const ProcessLoggingAction& item) {
        TimelineEvent row;
        row.Source = L"observer";
        row.Domain = L"observer_action";
        row.Entity = L"process_logging:controller";
        row.ProcessId = snapshot.ControllerPid;
        row.TimestampFileTime = item.ReturnedUtc;
        row.Action = item.RequestedFlags ? L"process.logging.enable" : L"process.logging.cleanup";
        const bool native = item.Step == ProcessLoggingStep::ControlOpenFailed || item.Step == ProcessLoggingStep::ApiUnavailable ||
            item.Step == ProcessLoggingStep::NativeReturned;
        const bool operationStatus = item.HasOperationStatus() || item.Step == ProcessLoggingStep::DriverInconsistentReply;
        const wchar_t* outcome = L"unconfirmed";
        switch (item.Step)
        {
        case ProcessLoggingStep::ControlOpenFailed: outcome = L"control_open_failed"; break;
        case ProcessLoggingStep::ApiUnavailable: outcome = L"api_unavailable"; break;
        case ProcessLoggingStep::DriverNotSubmitted: outcome = L"not_submitted"; break;
        case ProcessLoggingStep::DriverTransportFailed: outcome = L"transport_failed"; break;
        case ProcessLoggingStep::DriverInvalidEnvelope: outcome = L"invalid_reply"; break;
        case ProcessLoggingStep::DriverInconsistentReply: outcome = L"inconsistent_reply"; break;
        case ProcessLoggingStep::NativeReturned:
        case ProcessLoggingStep::DriverReturned:
            if (item.NtStatus == STATUS_PENDING) { outcome = L"pending"; }
            else if (item.Unconfirmed()) { outcome = L"status_unconfirmed"; }
            else { outcome = item.ReportedSuccess() ? L"success_reported" : L"failure_reported"; }
            break;
        }
        auto& fields = row.Evidence;
        const wchar_t* statusDomain = operationStatus ? L"ntstatus" : L"win32";
        if (item.Step == ProcessLoggingStep::DriverNotSubmitted) { statusDomain = L"controller_win32"; }
        fields = {{L"schema", L"kn.observer_action.v1"}, {L"actor", L"controller"}, {L"backend", native ? L"user" : L"driver"},
            {L"sequence", std::to_wstring(item.Sequence)}, {L"controller_create_time", std::to_wstring(snapshot.ControllerCreateTime)},
            {L"requested_pid", std::to_wstring(item.Subject.Pid)}, {L"requested_create_time", std::to_wstring(item.Subject.Created)},
            {L"identity_acquisition_id", std::to_wstring(item.Subject.IdentityAcquisition)}, {L"requested_flags", HexU64(item.RequestedFlags)},
            {L"requested_utc_filetime", std::to_wstring(item.RequestedUtc)}, {L"returned_utc_filetime", std::to_wstring(item.ReturnedUtc)},
            {L"status_domain", statusDomain}, {L"status", std::to_wstring(operationStatus ? item.NtStatus : item.Win32Status)},
            {L"outcome", outcome}, {L"effect_verified", L"false"}, {L"possible_observer_effect", L"change_process_event_logging"}};
        if (!ObservationBootId().empty()) { fields[L"target_boot_id"] = ObservationBootId(); }
        if (item.ControlOpenSequence) { fields[L"control_open_sequence"] = std::to_wstring(item.ControlOpenSequence); }
        if (item.ExpectedDeviceEpoch) { fields[L"requested_device_epoch"] = std::to_wstring(item.ExpectedDeviceEpoch); }
        if (item.DeviceEpoch) { fields[L"device_epoch"] = std::to_wstring(item.DeviceEpoch); }
        if (!native && item.Step != ProcessLoggingStep::DriverNotSubmitted)
        {
            fields[L"transport_win32_status"] = std::to_wstring(item.Win32Status);
            fields[L"returned_bytes"] = std::to_wstring(item.ReturnedBytes);
        }
        if (operationStatus)
        {
            fields[L"information_class"] = std::to_wstring(item.InformationClass);
            fields[native ? L"submitted_flags" : L"driver_reported_flags"] = HexU64(item.CallFlags);
            if (item.ReportedSuccess())
            {
                fields[L"reported_scope"] = item.InformationClass == KNDBG_PROCESS_INFO_ENABLE_READWRITEVM_LOGGING ?
                    L"read_write_vm_only" : L"requested_flags";
            }
        }
        row.Summary = row.Action + L" " + outcome;
        return AddEventLocked(std::move(row), TimelineOrigin::Controller);
    });
    result.Dropped = DroppedEvents - before;
    return result;
}

static const wchar_t* ProcessHandleSiteName(ProcessHandleSite site)
{
    switch (site)
    {
    case ProcessHandleSite::SelfProbe: return L"owned_capability_probe";
    case ProcessHandleSite::IdentityLookup: return L"identity_lookup";
    case ProcessHandleSite::ObservationSource: return L"observation_source";
    case ProcessHandleSite::TiImageLookup: return L"ti_image_lookup";
    case ProcessHandleSite::KmonUserInventory: return L"kmon_user_inventory";
    case ProcessHandleSite::HuntPublicDetails: return L"hunt_public_details";
    case ProcessHandleSite::HuntPackageIdentity: return L"hunt_package_identity";
    case ProcessHandleSite::LayoutCollection: return L"layout_collection";
    case ProcessHandleSite::LayoutVerification: return L"layout_verification";
    case ProcessHandleSite::ImageSweep: return L"image_sweep";
    case ProcessHandleSite::ReferenceVerification: return L"reference_verification";
    case ProcessHandleSite::PageCapture: return L"page_capture";
    case ProcessHandleSite::DiagnosticIdentity: return L"diagnostic_identity";
    case ProcessHandleSite::WatchMaintenance: return L"watch_maintenance";
    case ProcessHandleSite::WatchPromotion: return L"watch_promotion";
    case ProcessHandleSite::LoggingIdentity: return L"logging_identity";
    case ProcessHandleSite::LoggingControl: return L"logging_control";
    case ProcessHandleSite::HandleSnapshotBefore: return L"handle_snapshot_before";
    case ProcessHandleSite::HandleSnapshotAfter: return L"handle_snapshot_after";
    case ProcessHandleSite::HandleGraphOwner: return L"handle_graph_owner";
    case ProcessHandleSite::DirectImageCapture: return L"direct_image_capture";
    case ProcessHandleSite::HuntProcessBurden: return L"hunt_process_burden";
    }
    return L"unknown";
}

TimelineIngestResult TimelineStore::IngestProcessHandleActions(const ProcessHandleSnapshot& snapshot)
{
    std::lock_guard<std::mutex> lock(Mutex);
    const auto before = DroppedEvents;
    auto result = CopyObserverActions(snapshot, ProcessHandleCursor, L"process handle", [&](const ProcessHandleAction& item) {
        TimelineEvent row;
        row.Source = L"observer";
        row.Domain = L"observer_action";
        row.Entity = L"process_handle:controller";
        row.ProcessId = snapshot.ControllerPid;
        row.TimestampFileTime = item.ReturnedUtc;
        const auto outcome = item.Succeeded ? L"succeeded" : L"failed";
        auto& fields = row.Evidence;
        fields = {{L"schema", L"kn.observer_action.v1"}, {L"actor", L"controller"}, {L"handle_site", ProcessHandleSiteName(item.Site)},
            {L"sequence", std::to_wstring(item.Sequence)}, {L"controller_create_time", std::to_wstring(snapshot.ControllerCreateTime)},
            {L"requested_pid", std::to_wstring(item.RequestedPid)}, {L"outcome", outcome}, {L"effect_verified", L"false"},
            {L"status_domain", L"win32"}, {L"status", std::to_wstring(item.Status)},
            {L"requested_utc_filetime", std::to_wstring(item.RequestedUtc)}, {L"returned_utc_filetime", std::to_wstring(item.ReturnedUtc)}};
        if (item.RequestedCreation) { fields[L"requested_create_time"] = std::to_wstring(item.RequestedCreation); }
        if (item.AcquisitionId) { fields[L"acquisition_id"] = std::to_wstring(item.AcquisitionId); }
        if (item.ParentAcquisitionId) { fields[L"parent_acquisition_id"] = std::to_wstring(item.ParentAcquisitionId); }
        if (item.AcquisitionId)
        {
            fields[L"identity_observed_at"] = L"acquisition";
            fields[L"identity_win32_status"] = std::to_wstring(item.Bound.Error);
            if (item.Bound.Pid) { fields[L"observed_pid"] = std::to_wstring(item.Bound.Pid); }
            if (item.Bound.Created) { fields[L"observed_create_time"] = std::to_wstring(item.Bound.Created); }
        }
        switch (item.Call)
        {
        case ProcessHandleCall::Open:
            row.Action = L"process.handle.open";
            fields[L"possible_observer_effect"] = L"acquire_process_reference";
            fields[L"requested_access"] = HexU64(item.DesiredAccess);
            break;
        case ProcessHandleCall::Duplicate:
            row.Action = L"process.handle.duplicate";
            fields[L"possible_observer_effect"] = L"acquire_duplicate_reference";
            fields[L"access_mode"] = L"same_as_source";
            fields[L"duplicate_options"] = HexU64(DUPLICATE_SAME_ACCESS);
            break;
        case ProcessHandleCall::Close:
            row.Action = L"process.handle.close";
            fields[L"possible_observer_effect"] = L"release_process_reference";
            break;
        }
        if (item.Call != ProcessHandleCall::Close) { fields[L"inherit_handle"] = L"false"; }
        row.Summary = row.Action + L" " + outcome;
        return AddEventLocked(std::move(row), TimelineOrigin::Controller);
    });
    result.Dropped = DroppedEvents - before;
    return result;
}

TimelineStore::LiveDrain::LiveDrain(TimelineStore& owner) : Store(owner) {}

TimelineStore::LiveDrain::~LiveDrain()
{
    if (Pending)
    {
        // Includes conversion failures and the uncommitted suffix if a
        // store operation threw. Already assigned IDs stay accounted for.
        std::lock_guard<std::mutex> lock(Store.Mutex);
        Store.Admission.Pending -= Pending;
        Store.Admission.Abandoned += Pending;
    }
}

bool TimelineStore::LiveDrain::Read(std::mutex& io, TimelineLiveStatus& status, const Reader& reader)
{
    if (Started) { throw std::logic_error("timeline drain already attempted"); }
    Started = true;
    const auto queued = DrainClockUs();
    std::lock_guard<std::mutex> serial(io);
    const auto entered = DrainClockUs();
    bool ok = false;
    try { ok = reader(&Rows, &status); }
    catch (...)
    {
        const auto returned = DrainClockUs();
        std::lock_guard<std::mutex> lock(Store.Mutex);
        ++Store.Admission.Failures;
        Store.TimeDrainLocked(queued, entered, returned, false, false, 0);
        throw;
    }
    const auto returned = DrainClockUs();
    std::lock_guard<std::mutex> lock(Store.Mutex);
    auto& state = Store.Admission;
    if (!ok)
    {
        // The driver may already have consumed rows. No reliable length
        // is available when the IO or response decoder fails.
        ++state.Failures;
        Store.TimeDrainLocked(queued, entered, returned, false, false, 0);
        return false;
    }

    const DrainSample& prior = state.Last;
    DrainSample sample{status.NextSequence, status.Count, status.Dropped, Rows.size()};
    sample.Connection = status.Connection;
    sample.Counters = status.Counters;
    const auto& now = sample.Counters;
    const auto& before = prior.Counters;
    if (sample.Connection) { ++state.CounterSamples; }
    // Check every transition, including the first since arm. Equal end
    // points cannot conceal a missing receipt in the middle of a run.
    if (state.Samples && (prior.Connection != sample.Connection ||
        (sample.Connection && (now.Generation != before.Generation ||
            now.Overwritten < before.Overwritten || now.ThreadShed < before.ThreadShed ||
            now.Drained < before.Drained || now.Drained - before.Drained < sample.Rows))))
    {
        ++state.CounterBreaks;
    }
    // A response returns the oldest consecutive rows and the number left.
    // Reject arithmetic underflow, including a first sequence of zero.
    sample.Valid = sample.Next > sample.Remaining && sample.Next - sample.Remaining > sample.Rows
        && (!sample.Connection || timeline_drain::Consistent(now, sample.Next, sample.Remaining, sample.Dropped, sample.Rows));
    if (sample.Valid)
    {
        const auto first = sample.Next - sample.Remaining - sample.Rows;
        for (size_t i = 0; i < Rows.size(); ++i)
        {
            if (Rows[i].Sequence != first + i) { sample.Valid = false; break; }
        }
        if (sample.Valid && prior.Valid &&
            (sample.Dropped < prior.Dropped || sample.Next < prior.Next || first < prior.Next - prior.Remaining))
        {
            ++state.Regressions;
        }
    }
    if (!sample.Valid) { ++state.Invalid; }
    if (!state.Samples) { state.First = sample; }
    state.Last = sample;
    ++state.Samples;
    state.Rows += sample.Rows;
    state.Pending += sample.Rows;
    Pending = sample.Rows;
    Store.TimeDrainLocked(queued, entered, returned, true, sample.Valid, sample.Rows);
    Ready = true;
    return true;
}

TimelineIngestResult TimelineStore::LiveDrain::Ingest()
{
    if (!Ready) { throw std::logic_error("timeline drain unavailable"); }
    Ready = false;
    return Store.IngestKernelRows(Rows, &Pending);
}

TimelineIngestResult TimelineStore::IngestKernelLive(const std::vector<TimelineLiveEvent>& events)
{
    return IngestKernelRows(events, nullptr);
}

TimelineIngestResult TimelineStore::IngestKernelRows(const std::vector<TimelineLiveEvent>& events, uint64_t* pending)
{
    TimelineIngestResult result = {};
    result.SourceRecords = events.size();
    std::vector<TimelineEvent> rows;
    rows.reserve(events.size());
    for (const auto& item : events) { rows.push_back(BuildTimelineEventFromLiveEvent(item)); }
    std::lock_guard<std::mutex> lock(Mutex);
    const uint64_t before = DroppedEvents;
    for (auto& row : rows)
    {
        if (AddEventLocked(std::move(row), TimelineOrigin::KernelRing)) { ++result.Added; }
        if (pending)
        {
            --*pending;
            --Admission.Pending;
        }
        else { ++Admission.Direct; }
    }
    result.Dropped = DroppedEvents - before;
    return result;
}

TimelineIngestResult TimelineStore::IngestEvents(
    const std::vector<TimelineEvent>& events)
{
    TimelineIngestResult result = {};
    result.SourceRecords = events.size();

    std::lock_guard<std::mutex> lock(Mutex);
    uint64_t beforeDropped = DroppedEvents;
    for (const TimelineEvent& item : events)
    {
        TimelineEvent event = item;
        if (AddEventLocked(std::move(event), TimelineOrigin::Supplied))
        {
            ++result.Added;
        }
    }

    result.Dropped = DroppedEvents - beforeDropped;
    return result;
}

std::vector<TimelineEvent> TimelineStore::Query(const TimelineQueryOptions& options) const
{
    return Query(options, nullptr);
}

std::vector<TimelineEvent> TimelineStore::Query(const TimelineQueryOptions& options, uint64_t* totalStored) const
{
    return Query(options, totalStored, nullptr);
}

std::vector<TimelineEvent> TimelineStore::Query(const TimelineQueryOptions& options, uint64_t* totalStored, TimelineScanBudget* budget) const
{
    std::vector<TimelineEvent> out;
    std::lock_guard<std::mutex> lock(Mutex);
    const auto count = ReadCountLocked(budget);
    if (totalStored != nullptr) { *totalStored = count; }

    auto matches = [&options](const TimelineEvent& event) -> bool
    {
        bool matched = true;
        if (!options.Source.empty() &&
            TimelineToLower(event.Source) != TimelineToLower(options.Source))
        {
            matched = false;
        }
        if (matched &&
            !options.Domain.empty() &&
            TimelineToLower(event.Domain) != TimelineToLower(options.Domain))
        {
            matched = false;
        }
        if (matched &&
            options.HasProcessId &&
            event.ProcessId != options.ProcessId &&
            event.TargetProcessId != options.ProcessId)
        {
            matched = false;
        }
        return matched;
    };

    auto collect = [&](auto begin, auto end)
    {
        for (auto it = begin; it != end; ++it)
        {
            if (budget && !budget->Visit()) { break; }
            if (matches(*it))
            {
                out.push_back(*it);
                if (options.Limit != 0 && out.size() >= options.Limit)
                {
                    break;
                }
            }
        }
    };
    const auto past = Events.cbegin() + static_cast<std::ptrdiff_t>(count);
    if (options.NewestFirst) { collect(std::make_reverse_iterator(past), Events.crend()); }
    else { collect(Events.cbegin(), past); }

    return out;
}

std::vector<TimelineSourceRow> TimelineStore::QuerySource(const std::wstring& grantedSource, const TimelineQueryOptions& options,
    uint64_t& stored, TimelineScanBudget& budget, const ObservationIdentity* target) const
{
    std::vector<TimelineSourceRow> rows;
    std::lock_guard<std::mutex> lock(Mutex);
    stored = 0;
    if (grantedSource.empty() || (!options.Source.empty() && options.Source != grantedSource) ||
        (target && (!IsRetainedProcessLifetime(*target) || (options.HasProcessId && options.ProcessId != target->ProcessId)))) { return rows; }
    const auto found = Groups.find(target ? GroupKey{grantedSource, target->ProcessId, target->BootId, target->CreateTime} :
        GroupKey{grantedSource, 0, L"", 0});
    if (found == Groups.end()) { return rows; }
    stored = found->second.size();
    const auto domain = TimelineToLower(options.Domain);
    const auto label = [](const std::wstring& text) -> std::optional<std::wstring>
    {
        if (text.size() > TimelineSourceRow::MaxLabelUnits) { return std::nullopt; }
        return text;
    };
    auto collect = [&](auto begin, auto end)
    {
        for (auto it = begin; it != end && rows.size() < options.Limit; ++it)
        {
            if (!budget.Visit()) { break; }
            const TimelineEvent& event = **it;
            if ((!domain.empty() && (domain.size() != event.Domain.size() || TimelineToLower(event.Domain) != domain)) ||
                (options.HasProcessId && options.ProcessId != event.ProcessId && options.ProcessId != event.TargetProcessId)) { continue; }
            rows.push_back({event.TimestampFileTime, event.ProcessId, event.ThreadId, target ? 0u : event.TargetProcessId, label(event.Domain), label(event.Action)});
        }
    };
    if (options.NewestFirst) { collect(found->second.rbegin(), found->second.rend()); }
    else { collect(found->second.begin(), found->second.end()); }
    return rows;
}

std::vector<ObservationIdentity> TimelineStore::RetainedTargets(const std::wstring& source, uint32_t pid, bool& more,
    const ObservationIdentity* after) const
{
    std::vector<ObservationIdentity> result;
    more = false;
    if (source != L"ti" || pid <= 4 || (after && (!IsRetainedProcessLifetime(*after) || after->ProcessId != pid))) { return result; }
    std::lock_guard<std::mutex> lock(Mutex);
    auto at = after ? Groups.upper_bound({source, pid, after->BootId, after->CreateTime}) : Groups.lower_bound({source, pid, L"", 0});
    for (; at != Groups.end(); ++at)
    {
        const auto& [label, subject, boot, created] = at->first;
        if (label != source || subject != pid) { break; }
        if (result.size() == 64) { more = true; break; }
        result.push_back({boot, subject, created});
    }
    return result;
}

TimelineStore::LiveKind TimelineStore::ClassifyLive(const TimelineEvent& event) noexcept
{
    // Match the analysis worker's ASCII tokens, including their full
    // length. No allocations after the dedup key and ID have committed.
    const auto matches = [](std::wstring_view value, std::wstring_view token) noexcept
    {
        if (value.size() != token.size()) { return false; }
        for (size_t i = 0; i < value.size(); ++i)
        {
            const auto c = value[i];
            const auto lower = c >= L'A' && c <= L'Z' ? c + (L'a' - L'A') : c;
            if (lower != token[i]) { return false; }
        }
        return true;
    };
    if (!matches(event.Source, L"kernel-live")) { return OtherSource; }
    const bool ring = event.Origin == TimelineOrigin::KernelRing;
    if (event.ProcessId > 4)
    {
        if (matches(event.Action, L"process-create")) { return ring ? RingCreate : LabelCreate; }
        if (matches(event.Action, L"process-exit")) { return ring ? RingExit : LabelExit; }
    }
    return ring ? RingOther : LabelOther;
}

void TimelineStore::TimeDrainLocked(uint64_t queued, uint64_t entered, uint64_t returned,
    bool success, bool usable, uint64_t rows) noexcept
{
    if (DrainWindows.empty()) { return; }
    const auto published = DrainClockUs();
    for (const auto& slot : DrainWindows)
    {
        if (auto observer = slot.lock())
            { observer->Observe(queued, entered, returned, published, success, usable, rows); }
    }
}

TimelineStore::LivePosition TimelineStore::LiveTailLocked() const
{
    return {LiveGeneration, LiveBase, NextEventId - 1, LiveAssigned, Admission, {}};
}

TimelineStore::LivePosition TimelineStore::BeginLive(DrainWatch& watch)
{
    auto observer = std::make_shared<TimelineDrainTiming>();
    std::lock_guard<std::mutex> lock(Mutex);
    DrainWindows.erase(std::remove_if(DrainWindows.begin(), DrainWindows.end(),
        [](const auto& slot) { return slot.expired(); }), DrainWindows.end());
    DrainWindows.emplace_back(observer);
    watch.Window = std::move(observer);
    watch.Window->Begin(DrainClockUs());
    return LiveTailLocked();
}

TimelineStore::LivePosition TimelineStore::EndLive(DrainWatch& watch)
{
    std::lock_guard<std::mutex> lock(Mutex);
    auto fence = LiveTailLocked();
    if (!watch.Window) { return fence; }
    for (auto slot = DrainWindows.begin(); slot != DrainWindows.end(); ++slot)
    {
        if (slot->lock() != watch.Window) { continue; }
        watch.Window->Finish(DrainClockUs());
        DrainWindows.erase(slot);
        fence.Timing = std::move(watch.Window);
        break;
    }
    return fence;
}

TimelineStore::LivePosition TimelineStore::LiveTail() const
{
    std::lock_guard<std::mutex> lock(Mutex);
    return LiveTailLocked();
}

TimelineStore::LivePage TimelineStore::ReadLivePage(
    LivePosition after, size_t limit, const LivePosition* through) const
{
    LivePage page{after, {}};
    if (!limit || (through && after.At(*through))) { return page; }
    std::lock_guard<std::mutex> lock(Mutex);
    if (after.Generation > LiveGeneration ||
        (after.Generation == LiveGeneration && (after.Base != LiveBase || after.EventId >= NextEventId)) ||
        (through && (through->Generation > LiveGeneration || through->Generation < after.Generation ||
            (through->Generation == after.Generation && through->EventId < after.EventId) ||
            (through->Generation == LiveGeneration && (through->Base != LiveBase || through->EventId >= NextEventId)))))
    {
        throw std::invalid_argument("invalid timeline read window");
    }
    // A clear after the stop snapshot destroyed the entire unread suffix.
    // Never fill it using recycled IDs from the replacement generation.
    if (through && through->Generation != LiveGeneration)
    {
        page.Before = *through;
        return page;
    }

    const uint64_t last = through ? through->EventId : NextEventId - 1;
    const uint64_t consumed = after.Generation == LiveGeneration ? after.EventId : 0;
    const uint64_t evicted = Events.empty() ? last : (std::min)(last, Events.front().EventId - 1);
    if (through && evicted == last)
    {
        // Retention may have advanced even beyond the frozen end. Using
        // LiveRemoved here would charge later arrivals to this window.
        page.Before = *through;
        return page;
    }
    if (after.Generation != LiveGeneration || consumed < evicted)
    {
        page.Before = {LiveGeneration, LiveBase, evicted, LiveRemoved};
    }
    // IDs are consecutive within a generation. Only front eviction and
    // clear remove rows. Copy the bounded slice under the same lock.
    if (page.Before.EventId < last)
    {
        const size_t start = static_cast<size_t>(page.Before.EventId + 1 - Events.front().EventId);
        const size_t count = (std::min)(limit, static_cast<size_t>(last - page.Before.EventId));
        page.Rows.assign(Events.cbegin() + start, Events.cbegin() + start + count);
    }
    return page;
}

std::vector<TimelineEvent> TimelineStore::RecentAfterEventId(uint64_t minExclusive, size_t maxCount) const
{
    std::vector<TimelineEvent> out;
    std::lock_guard<std::mutex> lock(Mutex);
    for (const TimelineEvent& event : Events)
    {
        if (event.EventId <= minExclusive)
        {
            continue;
        }
        out.push_back(event);
        if (maxCount != 0 && out.size() >= maxCount)
        {
            break;
        }
    }
    return out;
}

std::vector<TimelineEvent> TimelineStore::AllEvents() const
{
    std::lock_guard<std::mutex> lock(Mutex);
    return std::vector<TimelineEvent>(Events.begin(), Events.end());
}

TimelineGraphResult TimelineStore::BuildGraph(const TimelineGraphQueryOptions& options) const
{
    return BuildGraph(options, nullptr);
}

TimelineGraphResult TimelineStore::BuildGraph(const TimelineGraphQueryOptions& options, TimelineScanBudget* budget) const
{
    TimelineGraphResult result = {};
    result.Options = options;
    std::map<std::wstring, TimelineGraphNode> nodes;
    std::map<std::wstring, TimelineGraphEdge> edges;
    std::vector<TimelineEvent> events;

    {
        std::lock_guard<std::mutex> lock(Mutex);
        const auto count = ReadCountLocked(budget);
        result.TotalEvents = count;
        auto collect = [&](auto begin, auto end)
        {
            for (auto it = begin; it != end; ++it)
            {
                if (budget && !budget->Visit()) { break; }
                if (!TimelineEventMatchesGraphQuery(*it, options)) { continue; }
                if (options.Limit != 0 && events.size() == options.Limit)
                {
                    result.Truncated = true;
                    break;
                }
                events.push_back(*it);
            }
        };
        const auto past = Events.cbegin() + static_cast<std::ptrdiff_t>(count);
        if (options.NewestFirst) { collect(std::make_reverse_iterator(past), Events.crend()); }
        else { collect(Events.cbegin(), past); }
    }
    result.MatchedEvents = events.size();
    if (budget && budget->IsIncomplete()) { return result; }
    for (const TimelineEvent& event : events)
    {
        if (budget && budget->CheckCancellation()) { return {}; }
        AddTimelineGraphEvent(event, &nodes, &edges);
    }

    for (const auto& item : nodes)
    {
        if (budget && budget->CheckCancellation()) { return {}; }
        result.Nodes.push_back(item.second);
    }
    for (const auto& item : edges)
    {
        if (budget && budget->CheckCancellation()) { return {}; }
        result.Edges.push_back(item.second);
    }

    return result;
}

TimelineReconcileResult TimelineStore::ReconcileSnapshot(
    const SnapshotDocument& document,
    const TimelineReconcileOptions& options,
    TimelineScanBudget* budget) const
{
    TimelineReconcileResult result = {};
    result.Options = options;
    result.SnapshotLabel = document.Label.empty() ? L"<snapshot>" : document.Label;
    result.SnapshotProcesses = document.Processes.size();
    result.SnapshotRecords = document.Records.size();
    result.LiveDropped = options.LiveDropped.value_or(0);
    const auto retainFinding = [&](TimelineReconcileFinding finding)
    {
        auto& rows = result.Findings;
        if (options.Limit == 0) { rows.push_back(std::move(finding)); return; }
        if (rows.size() == options.Limit)
        {
            result.Truncated = true;
            if (!ReconcileFindingLess(finding, rows.front())) { return; }
            std::pop_heap(rows.begin(), rows.end(), ReconcileFindingLess);
            rows.pop_back();
        }
        rows.push_back(std::move(finding));
        std::push_heap(rows.begin(), rows.end(), ReconcileFindingLess);
    };

    result.SnapshotBootSource = SnapshotBootSourceName(document.BootSource);
    result.BootComparison = ReconcileBootComparison(document);
    const bool sameBoot = result.BootComparison == L"same_local_boot";

    ReconcileLabelIndex inventory, observed;
    struct SnapshotGeneration { std::set<uint64_t> Creations, KnownExits; };
    std::map<uint32_t, SnapshotGeneration> generations;
    for (const auto& process : document.Processes)
    {
        std::set<std::wstring> names;
        AddLowerImageVariants(&names, process.ImageName);
        inventory.Add(process.ProcessId, names);
        if (process.ProcessId != 0)
        {
            auto& lifetime = generations[process.ProcessId];
            lifetime.Creations.insert(process.HasCreateTime ? process.CreateTime : 0);
            if (process.HasExitTime && process.ExitTime != 0) { lifetime.KnownExits.insert(process.ExitTime); }
        }
    }
    for (const auto& record : document.Records)
    {
        const auto endpoints = SnapshotEndpoints(record);
        inventory.Add(endpoints.Owner.Pid, endpoints.Owner.Images);
        inventory.Add(endpoints.Target.Pid, endpoints.Target.Images);
    }

    struct ReconcileEvent
    {
        uint64_t EventId, TimestampFileTime, HeaderCreateTime;
        uint32_t ProcessId, AcquiredTargetPid;
        TimelineOrigin Origin;
        std::wstring Source, Domain, Action, SourceImage, TargetImage;
    };
    std::vector<ReconcileEvent> events;
    const auto source = TimelineToLower(options.Source);
    const auto domain = TimelineToLower(options.Domain);
    const bool nonTargetFilter = source == L"observer" || source == L"snapshot" || source == L"snapshot-diff" ||
        domain == L"observer_action";
    {
        std::lock_guard<std::mutex> lock(Mutex);
        const auto count = ReadCountLocked(budget);
        if (budget && budget->WindowExpired()) { return {}; }
        const auto* window = budget ? budget->ReviewWindow() : nullptr;
        result.TimelineEvents = count;
        result.TimelineDropped = window ? window->Stats.Dropped : DroppedEvents;
        result.TiRing = window ? window->Stats.TiRing : TiRing;
        auto it = Events.cbegin();
        for (size_t i = 0; i < count; ++i, ++it)
        {
            if (budget && !budget->Visit()) { return {}; }
            const auto& event = *it;
            if (!TimelineEventMatchesReconcile(event, options)) { continue; }
            if (event.Origin == TimelineOrigin::Snapshot || event.Origin == TimelineOrigin::SnapshotDiff) { ++result.SnapshotEvents; }
            else if (event.Origin == TimelineOrigin::Controller || TimelineIsObserverRow(event)) { ++result.ObserverEvents; }
            else if (event.Origin != TimelineOrigin::KernelRing && event.Origin != TimelineOrigin::EtwHeader) { ++result.UnboundEvents; }
            else
            {
                ++result.LocalTargetEvents;
                if (!sameBoot) { continue; }
                const auto image = event.Evidence.find(L"image_path"), target = event.Evidence.find(L"target_image");
                events.push_back({event.EventId, event.TimestampFileTime, event.HeaderCreateTime, event.ProcessId, event.AcquiredTargetPid,
                    event.Origin, event.Source, event.Domain, event.Action, image == event.Evidence.end() ? L"" : image->second,
                    target == event.Evidence.end() ? L"" : target->second});
            }
        }
    }
    result.ComparedEvents = events.size();
    const bool kernelInScope = (source.empty() || source == L"kernel-live") &&
        (domain.empty() || domain == L"process" || domain == L"image" || domain == L"thread");
    const bool kernelReportedLoss = kernelInScope && result.LiveDropped != 0;
    const bool kernelLossUnknown = kernelInScope && !options.LiveDropped.has_value();
    const bool tiInScope = (source.empty() || source == L"ti") && (domain.empty() || domain == L"threat-intelligence");
    const bool tiMissing = tiInScope && result.TiRing.MissingSequences != 0;
    const bool tiDiscontinuous = tiInScope &&
        (result.TiRing.GenerationChanges || result.TiRing.CursorResets || result.TiRing.ReadEarlierGeneration);
    const bool tiSessionLost = tiInScope && result.TiRing.LastPositiveSessionLoss.HasReportedLoss();
    const bool tiCallbackLoss = tiInScope && result.TiRing.LastCallbackLoss.HasLossNotice();
    const bool tiSessionUnknown = tiInScope && !result.TiRing.SessionLoss.LatestSucceeded();
    const wchar_t* absenceConfidence = L"no-live-event";
    if (kernelReportedLoss || result.TimelineDropped || tiMissing || tiSessionLost || tiCallbackLoss) { absenceConfidence = L"loss-limited"; }
    else if (tiDiscontinuous) { absenceConfidence = L"source-discontinuous"; }
    else if (kernelLossUnknown || tiSessionUnknown) { absenceConfidence = L"coverage-unknown"; }
    for (const auto& event : events)
    {
        const auto reportEvent = [&](const wchar_t* kind, const wchar_t* confidence, const wchar_t* summary,
            std::wstring subject, uint32_t pid, const wchar_t* role)
        {
            TimelineReconcileFinding finding;
            finding.Kind = kind;
            finding.Domain = event.Domain;
            finding.Subject = std::move(subject);
            finding.Risk = event.Action == L"image-load" ? L"medium" : L"low";
            finding.Confidence = confidence;
            finding.Summary = summary;
            finding.EventId = event.EventId;
            finding.ProcessId = pid;
            finding.Evidence = {{L"action", event.Action}, {L"source", event.Source},
                {L"acquisition", TimelineOriginName(event.Origin)}, {L"role", role}};
            retainFinding(std::move(finding));
        };

        const auto generation = generations.find(event.ProcessId);
        if (event.HeaderCreateTime != 0 && generation != generations.end() && !generation->second.Creations.count(0))
        {
            const auto& lifetime = generation->second;
            const bool compatibleExit = lifetime.KnownExits.empty() ||
                (lifetime.KnownExits.size() == 1 && event.TimestampFileTime <= *lifetime.KnownExits.begin());
            const bool matched = compatibleExit && lifetime.Creations.size() == 1 && *lifetime.Creations.begin() == event.HeaderCreateTime;
            if (matched) { ++result.GenerationMatches; } else { ++result.GenerationConflicts; }
            reportEvent(matched ? L"event-process-generation-match" : L"event-process-generation-conflict",
                matched ? L"same-boot-generation" : L"conflicting-generation",
                matched ? L"ETW header PID and creation time match the snapshot process on this boot" :
                    L"ETW header time or generation conflicts with the recorded process lifetime",
                L"pid:" + std::to_wstring(event.ProcessId), event.ProcessId, L"header");
        }
        else if (event.HeaderCreateTime != 0) { ++result.UnassessedGenerations; }
        if (event.ProcessId != 0 && event.Action != L"process-exit" && !inventory.ByPid.count(event.ProcessId))
        {
            reportEvent(L"event-without-snapshot-process", L"event-backed", L"snapshot inventory has no reported PID label for this event",
                L"pid:" + std::to_wstring(event.ProcessId), event.ProcessId, L"source");
        }
        // Only images reported by the acquisition adapter enter the comparison.
        // A previous timeline row may have supplied display context for a thread.
        const auto observeEndpoint = [&](uint32_t pid, const std::wstring& image, const wchar_t* role)
        {
            std::set<std::wstring> names;
            if (!image.empty())
            {
                AddLowerImageVariants(&names, image);
                if (!inventory.Matches({0, names}))
                {
                    reportEvent(L"event-without-snapshot-image", L"event-backed", L"snapshot inventory has no matching image label",
                        image, pid, role);
                }
            }
            observed.Add(pid, names);
        };
        observeEndpoint(event.ProcessId, event.SourceImage, L"source");
        observeEndpoint(event.AcquiredTargetPid, event.TargetImage, L"target");
    }

    if (nonTargetFilter)
    {
        result.Warnings.push_back(L"The selected source describes a snapshot or controller action. Select a target event source for comparison.");
    }
    if (!sameBoot && !nonTargetFilter)
    {
        result.Warnings.push_back(L"The snapshot and local target events have no verified common boot. See bootComparison.");
    }
    for (const auto& record : document.Records)
    {
        if (nonTargetFilter) { break; }
        if ((!domain.empty() && TimelineToLower(record.Domain) != domain) ||
            ReconcileRiskRank(record.Risk) < 2) { continue; }
        const auto endpoints = SnapshotEndpoints(record);
        if (options.HasProcessId && (options.ProcessId == 0 ? (endpoints.Owner.Pid != 0 || endpoints.Target.Pid != 0) :
            (endpoints.Owner.Pid != options.ProcessId && endpoints.Target.Pid != options.ProcessId))) { continue; }

        TimelineReconcileFinding finding;
        finding.Domain = record.Domain;
        finding.Subject = record.Identity.empty() ? record.Display : record.Identity;
        finding.ProcessId = options.HasProcessId ? options.ProcessId :
            (endpoints.Owner.Pid != 0 ? endpoints.Owner.Pid : endpoints.Target.Pid);
        finding.Risk = record.Risk;
        AddEvidenceIfPresent(&finding.Evidence, L"display", record.Display);
        AddEvidenceIfPresent(&finding.Evidence, L"identity", record.Identity);
        unsigned endpointsChecked = 0, matching = 0;
        for (const auto* endpoint : {&endpoints.Owner, &endpoints.Target})
        {
            if (endpoint->HasLabels())
            {
                ++endpointsChecked;
                if (observed.Matches(*endpoint)) { ++matching; }
            }
        }
        if (!sameBoot || result.ComparedEvents == 0 || endpointsChecked == 0)
        {
            finding.Kind = L"snapshot-record-unassessed";
            finding.Confidence = L"coverage-unknown";
            finding.Summary = L"snapshot record has insufficient evidence for target event comparison";
            finding.Evidence[L"reason"] = !sameBoot ? result.BootComparison :
                (result.ComparedEvents == 0 ? L"no_comparable_events" : L"no_endpoint_labels");
            ++result.UnassessedRecords;
        }
        else
        {
            finding.Evidence[L"endpoints_searched"] = std::to_wstring(endpointsChecked);
            finding.Evidence[L"endpoints_with_candidate"] = std::to_wstring(matching);
            if (matching == endpointsChecked)
            {
                finding.Kind = L"snapshot-record-candidate";
                finding.Confidence = L"candidate-only";
                finding.Summary = L"selected events contain candidate labels for each reported endpoint";
                ++result.CandidateRecords;
            }
            else
            {
                finding.Kind = L"snapshot-record-without-event";
                finding.Confidence = absenceConfidence;
                finding.Summary = L"selected events lack a candidate for one or more reported endpoints";
                if (kernelReportedLoss) { finding.Evidence[L"live_dropped"] = std::to_wstring(result.LiveDropped); }
                if (kernelLossUnknown) { finding.Evidence[L"kernel_ring_loss_status"] = options.KernelRingLossStatus(); }
                if (result.TimelineDropped) { finding.Evidence[L"timeline_dropped"] = std::to_wstring(result.TimelineDropped); }
                if (tiMissing) { finding.Evidence[L"ti_ring_missing_sequences"] = std::to_wstring(result.TiRing.MissingSequences); }
                if (tiSessionLost)
                {
                    finding.Evidence[L"ti_session_loss_generation"] = std::to_wstring(result.TiRing.LastPositiveSessionLoss.Generation);
                }
                if (tiSessionUnknown)
                {
                    finding.Evidence[L"ti_session_loss_status"] = result.TiRing.SessionLoss.Attempt == TiLossRequest::None ?
                        L"not_sampled" : L"unavailable";
                }
                if (tiDiscontinuous)
                {
                    finding.Evidence[L"ti_generation_changes"] = std::to_wstring(result.TiRing.GenerationChanges);
                    finding.Evidence[L"ti_cursor_resets"] = std::to_wstring(result.TiRing.CursorResets);
                    if (result.TiRing.ReadEarlierGeneration) { finding.Evidence[L"ti_read_earlier_generation"] = L"true"; }
                }
                if (tiCallbackLoss)
                {
                    finding.Evidence[L"ti_callback_loss_generation"] = std::to_wstring(result.TiRing.LastCallbackLoss.Generation);
                }
            }
        }
        retainFinding(std::move(finding));
    }

    if (kernelReportedLoss || result.TimelineDropped)
    {
        result.Warnings.push_back(L"Event loss or timeline eviction limits coverage of the selected records.");
    }
    if (kernelLossUnknown) { result.Warnings.push_back(L"The kernel ring loss count is unknown for this comparison."); }
    if (tiMissing) { result.Warnings.push_back(L"Some assigned TI ring sequences were unavailable to the recent reader."); }
    if (tiSessionLost) { result.Warnings.push_back(L"A TI session reported event or buffer loss. The counters cover the whole session."); }
    if (tiCallbackLoss) { result.Warnings.push_back(L"The TI consumer received a session loss notification without an event count."); }
    if (tiSessionUnknown) { result.Warnings.push_back(L"This comparison has no current TI session loss measurement."); }
    if (tiDiscontinuous) { result.Warnings.push_back(L"TI recent reads cross a subscriber generation boundary or a sequence reset."); }
    for (const auto& item : document.DomainWarnings)
    {
        for (const std::wstring& warning : item.second)
        {
            result.Warnings.push_back(item.first + L": " + warning);
        }
    }

    std::sort(result.Findings.begin(), result.Findings.end(), ReconcileFindingLess);
    return result;
}

TimelineAnalysisResult TimelineStore::AnalyzeLiveSignals(size_t limit) const
{
    static const uint64_t kShortProcessLifetime100ns = 2ull * 1000ull * 1000ull * 10ull;
    static const uint64_t kShortThreadLifetime100ns = 500ull * 1000ull * 10ull;
    static const uint64_t kCorrelationWindow100ns = 5ull * 1000ull * 1000ull * 10ull;

    TimelineAnalysisResult result = {};
    result.Limit = limit;
    const size_t hardFindingLimit = limit == 0 ? 4096 : std::max<size_t>(limit * 4, 256);
    std::vector<TimelineEvent> events = AllEvents();
    result.TotalEvents = events.size();

    std::sort(events.begin(), events.end(), TimelineAnalysisEventLess);

    std::map<uint32_t, TimelineEvent> processCreates;
    std::map<std::wstring, TimelineEvent> threadCreates;
    std::map<uint32_t, std::vector<const TimelineEvent*>> threadActivityByPid;
    std::map<uint32_t, std::vector<const TimelineEvent*>> imageLoadsByPid;
    std::map<uint32_t, std::vector<const TimelineEvent*>> networkActivityByPid;
    std::map<uint32_t, std::vector<const TimelineEvent*>> suspiciousActivityByPid;
    std::vector<const TimelineEvent*> tiEvents;

    for (const TimelineEvent& event : events)
    {
        if (TimelineIsObserverRow(event)) { continue; }
        if (TimelineEventIsProcessCreate(event) && event.ProcessId != 0)
        {
            processCreates[event.ProcessId] = event;
        }
        else if (TimelineEventIsProcessExit(event) && event.ProcessId != 0)
        {
            auto it = processCreates.find(event.ProcessId);
            if (it != processCreates.end())
            {
                if (result.Findings.size() < hardFindingLimit)
                {
                    AddShortLifetimeFinding(
                        &result.Findings,
                        it->second,
                        event,
                        L"short-lived-process",
                        L"medium",
                        kShortProcessLifetime100ns);
                }
                else
                {
                    result.Truncated = true;
                }
                processCreates.erase(it);
            }
        }

        if (TimelineEventIsThreadCreate(event) && event.ProcessId != 0 && event.ThreadId != 0)
        {
            threadCreates[TimelineThreadKey(event.ProcessId, event.ThreadId)] = event;
            if (event.TimestampFileTime != 0)
            {
                threadActivityByPid[event.ProcessId].push_back(&event);
            }
        }
        else if (TimelineEventIsThreadExit(event) && event.ProcessId != 0 && event.ThreadId != 0)
        {
            std::wstring key = TimelineThreadKey(event.ProcessId, event.ThreadId);
            auto it = threadCreates.find(key);
            if (it != threadCreates.end())
            {
                if (result.Findings.size() < hardFindingLimit)
                {
                    AddShortLifetimeFinding(
                        &result.Findings,
                        it->second,
                        event,
                        L"short-lived-thread",
                        L"medium",
                        kShortThreadLifetime100ns);
                }
                else
                {
                    result.Truncated = true;
                }
                threadCreates.erase(it);
            }
            if (event.TimestampFileTime != 0)
            {
                threadActivityByPid[event.ProcessId].push_back(&event);
            }
        }

        if (TimelineEventIsImageLoad(event) && event.ProcessId != 0 && event.TimestampFileTime != 0)
        {
            imageLoadsByPid[event.ProcessId].push_back(&event);
        }

        if (TimelineEventIsRiskyTi(event))
        {
            tiEvents.push_back(&event);
        }

        std::wstring family;
        EvidenceValueByKey(event, L"analysis_family", &family);
        if (event.TimestampFileTime != 0 && event.ProcessId != 0)
        {
            if (family == L"network" || family == L"dns")
            {
                networkActivityByPid[event.ProcessId].push_back(&event);
            }
            else if (TimelineAnalysisRiskRank(event.Risk) >= 3)
            {
                suspiciousActivityByPid[event.ProcessId].push_back(&event);
            }
        }

        if (result.Findings.size() < hardFindingLimit)
        {
            AddSemanticEventFinding(&result.Findings, event);
        }
        else
        {
            result.Truncated = true;
        }
    }

    auto eventPointerLess = [](const TimelineEvent* a, const TimelineEvent* b) -> bool
    {
        return TimelineAnalysisEventLess(*a, *b);
    };
    for (auto& item : threadActivityByPid)
    {
        std::sort(item.second.begin(), item.second.end(), eventPointerLess);
    }
    for (auto& item : imageLoadsByPid)
    {
        std::sort(item.second.begin(), item.second.end(), eventPointerLess);
    }
    for (auto& item : networkActivityByPid)
    {
        std::sort(item.second.begin(), item.second.end(), eventPointerLess);
    }
    for (auto& item : suspiciousActivityByPid)
    {
        std::sort(item.second.begin(), item.second.end(), eventPointerLess);
    }

    auto addNearbyEvents =
        [&result, hardFindingLimit](
            const TimelineEvent& tiEvent,
            const std::vector<const TimelineEvent*>& liveEvents,
            const std::wstring& kind)
    {
        if (tiEvent.TimestampFileTime == 0)
        {
            return;
        }

        uint64_t minTime = 0;
        if (tiEvent.TimestampFileTime > kCorrelationWindow100ns)
        {
            minTime = tiEvent.TimestampFileTime - kCorrelationWindow100ns;
        }
        uint64_t maxTime = static_cast<uint64_t>(-1);
        if (tiEvent.TimestampFileTime <= static_cast<uint64_t>(-1) - kCorrelationWindow100ns)
        {
            maxTime = tiEvent.TimestampFileTime + kCorrelationWindow100ns;
        }

        auto it = std::lower_bound(
            liveEvents.begin(),
            liveEvents.end(),
            minTime,
            [](const TimelineEvent* event, uint64_t timestamp) -> bool
            {
                return event->TimestampFileTime < timestamp;
            });

        while (it != liveEvents.end())
        {
            const TimelineEvent* liveEvent = *it;
            if (liveEvent == nullptr || liveEvent->TimestampFileTime > maxTime)
            {
                break;
            }
            if (result.Findings.size() >= hardFindingLimit)
            {
                result.Truncated = true;
                break;
            }
            AddCorrelationFinding(
                &result.Findings,
                tiEvent,
                *liveEvent,
                kind,
                kCorrelationWindow100ns);
            ++it;
        }
    };

    auto addNearbyGenericEvents =
        [&result, hardFindingLimit](
            const TimelineEvent& anchorEvent,
            const std::vector<const TimelineEvent*>& relatedEvents,
            const std::wstring& kind)
    {
        if (anchorEvent.TimestampFileTime == 0)
        {
            return;
        }

        uint64_t minTime = 0;
        if (anchorEvent.TimestampFileTime > kCorrelationWindow100ns)
        {
            minTime = anchorEvent.TimestampFileTime - kCorrelationWindow100ns;
        }
        uint64_t maxTime = static_cast<uint64_t>(-1);
        if (anchorEvent.TimestampFileTime <= static_cast<uint64_t>(-1) - kCorrelationWindow100ns)
        {
            maxTime = anchorEvent.TimestampFileTime + kCorrelationWindow100ns;
        }

        auto it = std::lower_bound(
            relatedEvents.begin(),
            relatedEvents.end(),
            minTime,
            [](const TimelineEvent* event, uint64_t timestamp) -> bool
            {
                return event->TimestampFileTime < timestamp;
            });

        while (it != relatedEvents.end())
        {
            const TimelineEvent* relatedEvent = *it;
            if (relatedEvent == nullptr || relatedEvent->TimestampFileTime > maxTime)
            {
                break;
            }
            if (relatedEvent->EventId == anchorEvent.EventId)
            {
                ++it;
                continue;
            }
            if (result.Findings.size() >= hardFindingLimit)
            {
                result.Truncated = true;
                break;
            }
            AddGenericCorrelationFinding(
                &result.Findings,
                anchorEvent,
                *relatedEvent,
                kind,
                kCorrelationWindow100ns);
            ++it;
        }
    };

    for (const TimelineEvent* tiEvent : tiEvents)
    {
        if (tiEvent == nullptr)
        {
            continue;
        }
        if (result.Findings.size() >= hardFindingLimit)
        {
            result.Truncated = true;
            break;
        }

        uint32_t pid = TimelineCorrelationPid(*tiEvent);
        if (pid == 0)
        {
            continue;
        }

        auto threadIt = threadActivityByPid.find(pid);
        if (threadIt != threadActivityByPid.end())
        {
            addNearbyEvents(*tiEvent, threadIt->second, L"ti-near-thread-activity");
        }

        auto imageIt = imageLoadsByPid.find(pid);
        if (imageIt != imageLoadsByPid.end())
        {
            addNearbyEvents(*tiEvent, imageIt->second, L"ti-near-image-load");
        }
    }

    for (const auto& item : suspiciousActivityByPid)
    {
        auto networkIt = networkActivityByPid.find(item.first);
        if (networkIt == networkActivityByPid.end())
        {
            continue;
        }
        for (const TimelineEvent* suspiciousEvent : item.second)
        {
            if (suspiciousEvent == nullptr)
            {
                continue;
            }
            if (result.Findings.size() >= hardFindingLimit)
            {
                result.Truncated = true;
                break;
            }
            addNearbyGenericEvents(
                *suspiciousEvent,
                networkIt->second,
                L"network-near-suspicious-activity");
        }
    }

    std::sort(result.Findings.begin(), result.Findings.end(), TimelineAnalysisFindingLess);
    if (limit != 0 && result.Findings.size() > limit)
    {
        result.Findings.resize(limit);
        result.Truncated = true;
    }

    return result;
}

uint64_t TimelineStore::PeekNextEventId() const
{
    std::lock_guard<std::mutex> lock(Mutex);
    return NextEventId;
}

TimelineStats TimelineStore::GetStats() const
{
    return GetStats(nullptr);
}

TimelineStats TimelineStore::GetStats(TimelineScanBudget* budget) const
{
    TimelineStats stats = {};
    std::lock_guard<std::mutex> lock(Mutex);

    const auto count = ReadCountLocked(budget);
    if (budget && budget->WindowExpired()) { return {}; }
    if (budget && budget->Window) { stats = budget->Window->Stats; }
    else
    {
        stats.Stored = count;
        stats.Capacity = MaxEvents;
        stats.NextEventId = NextEventId;
        stats.Dropped = DroppedEvents;
        stats.TiRing = TiRing;
    }
    auto it = Events.cbegin();
    for (size_t i = 0; i < count; ++i, ++it)
    {
        if (budget && !budget->Visit()) { break; }
        const auto& event = *it;
        ++stats.BySource[event.Source.empty() ? L"<unknown>" : event.Source];
        ++stats.ByDomain[event.Domain.empty() ? L"<unknown>" : event.Domain];
    }

    return stats;
}

bool TimelineStore::ExportJsonl(const std::wstring& path, std::wstring* error) const
{
    std::vector<TimelineEvent> events = AllEvents();
    return WriteSnapshotTextFile(path, BuildTimelineJsonl(events), error);
}

bool TimelineStore::AddEventLocked(TimelineEvent event, TimelineOrigin origin, const ObservationIdentity* target)
{
    event.Origin = origin;
    if (origin != TimelineOrigin::Snapshot) { event.SnapshotBoot = SnapshotBootSource::Unspecified; }
    event.AcquiredTargetPid = origin == TimelineOrigin::EtwHeader || origin == TimelineOrigin::KernelRing ? event.TargetProcessId : 0;
    event.HeaderCreateTime = origin == TimelineOrigin::EtwHeader && target ? target->CreateTime : 0;
    if (origin == TimelineOrigin::Controller)
    {
        // The PID belongs to the controller. Target-image enrichment or
        // anomaly inference from an unrelated event would change its meaning.
        event.Evidence[L"ingest_origin"] = L"local_controller";
        event.Risk = L"info";
        event.Confidence = L"controller_reported";
    }
    else
    {
        if (TimelineIsObserverRow(event))
        {
            // Evidence lookup accepts aliases and case variants. None of those
            // spellings can grant a supplied record local controller provenance.
            for (auto it = event.Evidence.begin(); it != event.Evidence.end(); )
            {
                if (TimelineCanonicalEvidenceKey(it->first) == L"ingestorigin") { it = event.Evidence.erase(it); }
                else { ++it; }
            }
            event.Evidence[L"ingest_origin"] = L"supplied_record";
        }
        else { EnrichTimelineEventProcessContext(&event, Events); }
        NormalizeTimelineEvent(&event);
    }
    auto key = TimelineEventKey(event);
    AppendEventKeyPart(&key, static_cast<uint64_t>(origin));
    if (origin == TimelineOrigin::EtwHeader || origin == TimelineOrigin::KernelRing) { AppendEventKeyPart(&key, event.AcquiredTargetPid); }
    if (origin == TimelineOrigin::Snapshot) { AppendEventKeyPart(&key, static_cast<uint64_t>(event.SnapshotBoot)); }
    if (target)
    {
        // An identical unbound import cannot occupy the trusted row's dedup slot.
        key = L"header-lifetime.v1|" + target->BootId + L"|" + std::to_wstring(target->CreateTime) + L"|" + key;
    }
    const auto inserted = EventKeys.insert(std::move(key));
    if (!inserted.second)
    {
        ++Admission.Duplicates[ClassifyLive(event)];
        return false;
    }

    // Publish the dedup key and source pointer together with the retained row.
    const size_t before = Events.size();
    auto source = Groups.end(), lifetime = Groups.end();
    bool sourceLinked = false;
    try
    {
        EventKeysInOrder.push_back({*inserted.first, Groups.end(), Groups.end()});
        Events.push_back(std::move(event));
        source = Groups.try_emplace(GroupKey{Events.back().Source, 0, L"", 0}).first;
        source->second.push_back(&Events.back());
        sourceLinked = true;
        EventKeysInOrder.back().Source = source;
        if (target)
        {
            lifetime = Groups.try_emplace(GroupKey{Events.back().Source, target->ProcessId, target->BootId, target->CreateTime}).first;
            lifetime->second.push_back(&Events.back());
            EventKeysInOrder.back().Lifetime = lifetime;
        }
    }
    catch (...)
    {
        if (lifetime != Groups.end() && lifetime->second.empty()) { Groups.erase(lifetime); }
        if (sourceLinked) { source->second.pop_back(); }
        if (source != Groups.end() && source->second.empty()) { Groups.erase(source); }
        if (Events.size() > before) { Events.pop_back(); }
        if (EventKeysInOrder.size() > before) { EventKeysInOrder.pop_back(); }
        EventKeys.erase(inserted.first);
        throw;
    }
    Events.back().EventId = NextEventIdLocked();
    ++LiveAssigned[ClassifyLive(Events.back())];
    while (Events.size() > MaxEvents)
    {
        DropOldestEventLocked();
        ++DroppedEvents;
    }

    return true;
}

void TimelineStore::DropOldestEventLocked()
{
    if (Events.empty()) { return; }
    ReviewPrefix.reset();
    const auto& keys = EventKeysInOrder.front();
    for (auto group : {keys.Source, keys.Lifetime})
    {
        if (group == Groups.end()) { continue; }
        group->second.pop_front();
        if (group->second.empty()) { Groups.erase(group); }
    }
    EventKeys.erase(keys.Dedup);
    EventKeysInOrder.pop_front();
    ++LiveRemoved[ClassifyLive(Events.front())];
    Events.pop_front();
}

uint64_t TimelineStore::NextEventIdLocked()
{
    uint64_t eventId = NextEventId;
    ++NextEventId;
    return eventId;
}
