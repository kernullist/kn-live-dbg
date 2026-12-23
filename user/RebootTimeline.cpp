#include "RebootEvent.h"
#include "WheaEvent.h"
#include "McpJson.h"
#include <string_view>

namespace
{
    using mcpjson::Quote;
    constexpr int64_t TicksPerSecond = 10000000, UnixEpoch = 116444736000000000;

    std::optional<bool> SameSecond(int64_t raw, int64_t epoch, std::optional<ULONG> seconds)
    {
        // DbgEng can return S_OK with zero when a dump does not supply this clock.
        if (raw <= epoch || !seconds || !*seconds) { return {}; }
        const auto whole = (raw - epoch) / TicksPerSecond;
        if (!whole || whole > UINT32_MAX) { return {}; }
        return whole == *seconds;
    }

    template<class T> std::wstring DecimalString(std::optional<T> value)
    {
        return value ? Quote(std::to_wstring(*value)) : L"null";
    }

    const wchar_t* Agreement(std::optional<bool> value)
    {
        return !value ? L"null" : *value ? L"true" : L"false";
    }

    std::wstring Bounds(int64_t earliest, int64_t latest)
    {
        return L"{\"minimum\":" + Quote(std::to_wstring(earliest)) + L",\"maximum\":" + Quote(std::to_wstring(latest)) + L"}";
    }
}

RebootTimeline CompareRebootTime(const SavedCrashClock& dump, const RebootEventComparison& event)
{
    RebootTimeline result;
    const auto wall = SameSecond(dump.systemTime, UnixEpoch, dump.debuggerUnixSeconds);
    const auto uptime = SameSecond(dump.upTime, 0, dump.debuggerUptimeSeconds);
    const bool eventUsable = event.typedFileTime && *event.typedFileTime && *event.typedFileTime <= INT64_MAX;
    const auto agrees = eventUsable && event.xmlFileTime ? std::optional<bool>(*event.xmlFileTime == *event.typedFileTime) : std::nullopt;
    std::wstring delta = L"null", boot = L"null";
    const wchar_t* status;
    if (wall.value_or(false))
    {
        const auto start = UnixEpoch + static_cast<int64_t>(*dump.debuggerUnixSeconds) * TicksPerSecond;
        result.recordedSecond = RebootTimeline::Bounds{start, start + TicksPerSecond - 1};
    }
    if (!event.dumpQualified) { status = L"dump_stop_unqualified"; }
    else if (!wall) { status = L"dump_time_unavailable"; }
    else if (!*wall) { status = L"dump_time_conflict"; }
    else
    {
        result.dumpSecond = result.recordedSecond;
        const auto start = result.dumpSecond->first, end = result.dumpSecond->last;
        if (uptime.value_or(false))
        {
            const auto duration = static_cast<int64_t>(*dump.debuggerUptimeSeconds) * TicksPerSecond;
            result.estimatedBoot = RebootTimeline::Bounds{start - (duration + TicksPerSecond - 1), end - duration};
            boot = Bounds(result.estimatedBoot->first, result.estimatedBoot->last);
        }
        if (!agrees) { status = L"event_time_unavailable"; }
        else if (!*agrees) { status = L"event_time_conflict"; }
        else
        {
            const auto when = static_cast<int64_t>(*event.typedFileTime);
            delta = Bounds(when - end, when - start);
            if (when < start) { result.order = RebootTimeline::Order::AfterEvent; status = L"dump_after_event"; }
            else if (when > end) { result.order = RebootTimeline::Order::BeforeEvent; status = L"dump_before_event"; }
            else { result.order = RebootTimeline::Order::SameSecond; status = L"same_recorded_second"; }
        }
    }
    result.report = L"{\"schema\":\"kn.reboot_timeline.v1\",\"status\":" + Quote(status) +
        L",\"header_system_filetime\":" + Quote(std::to_wstring(dump.systemTime)) +
        L",\"header_uptime_100ns\":" + Quote(std::to_wstring(dump.upTime)) +
        L",\"dbgeng_unix_seconds\":" + DecimalString(dump.debuggerUnixSeconds) +
        L",\"dbgeng_uptime_seconds\":" + DecimalString(dump.debuggerUptimeSeconds) +
        L",\"dump_time_seconds_agree\":" + Agreement(wall) + L",\"dump_uptime_seconds_agree\":" + Agreement(uptime) +
        L",\"event_xml_filetime\":" + DecimalString(event.xmlFileTime) + L",\"event_typed_filetime\":" + DecimalString(event.typedFileTime) +
        L",\"event_time_win32_error\":" + (event.timeError ? std::to_wstring(*event.timeError) : L"null") +
        L",\"event_time_fields_agree\":" + Agreement(agrees) + L",\"event_minus_dump_100ns\":" + delta +
        L",\"estimated_dump_boot_filetime\":" + boot + L",\"clock_correspondence_verified\":false}";
    return result;
}

std::optional<int64_t> RebootClockChange::Delta() const
{
    if (std::wstring_view(status) != L"observed" || !oldTime || !newTime || oldTime != typedOldTime || newTime != typedNewTime ||
        !*oldTime || !*newTime || *oldTime > INT64_MAX || *newTime > INT64_MAX) { return {}; }
    return static_cast<int64_t>(*newTime) - static_cast<int64_t>(*oldTime);
}

std::wstring RebootClockHistory::Json() const
{
    std::wstring rows;
    for (const auto& c : changes)
    {
        if (!rows.empty()) { rows += L","; }
        rows += L"{\"record_id\":" + Quote(std::to_wstring(c.recordId)) + L",\"version\":" +
            (c.version ? std::to_wstring(*c.version) : L"null") + L",\"status\":" + Quote(c.status) +
            L",\"clock_old_filetime\":" + DecimalString(c.oldTime) + L",\"clock_new_filetime\":" + DecimalString(c.newTime) +
            L",\"clock_typed_old_filetime\":" + DecimalString(c.typedOldTime) + L",\"clock_typed_new_filetime\":" + DecimalString(c.typedNewTime) +
            L",\"clock_delta_100ns\":" + DecimalString(c.Delta()) + L",\"win32_error\":" + (c.error ? std::to_wstring(*c.error) : L"null") + L"}";
    }
    return L"{\"schema\":\"kn.reboot_clock_history.v1\",\"status\":" + Quote(status) +
        L",\"first_record_id\":" + Quote(std::to_wstring(first)) + L",\"last_record_id\":" + Quote(std::to_wstring(last)) +
        L",\"requested_record_ids\":" + (ValidWindow(first, last) ? std::to_wstring(last - first + 1) : L"null") +
        L",\"records_read\":" + std::to_wstring(recordsRead) +
        L",\"same_channel_and_computer_records\":" + std::to_wstring(scopedRecords) + L",\"unclassified_records\":" + std::to_wstring(unclassified) +
        L",\"saved_window_complete\":" + (complete ? L"true" : L"false") + L",\"win32_error\":" + (error ? std::to_wstring(*error) : L"null") +
        L",\"changes\":[" + rows + L"],\"dump_clock_correspondence_verified\":false}";
}

std::wstring RebootClockHistory::Hypothesis() const
{
    bool forward = false, backward = false;
    for (const auto& change : changes)
    {
        const auto delta = change.Delta();
        if (delta) { forward |= *delta > 0; backward |= *delta < 0; }
    }
    const wchar_t* state = forward && backward ? L"forward_and_backward_steps_observed" : backward ? L"backward_step_observed" :
        forward ? L"forward_step_observed" : complete ? L"no_step_in_saved_window" : L"unresolved";
    const std::wstring evidence = L"[\"/reboot_event/log_sha256\",\"/clock_history/changes\",\"/clock_history/status\"]";
    return L"{\"candidate\":\"wall_clock_step_in_saved_restart_window\",\"state\":" + Quote(state) +
        L",\"support\":" + (forward || backward ? evidence : L"[]") + L",\"contrary\":" +
        (complete && !forward && !backward ? evidence : L"[]") +
        L",\"missing\":[" + (complete ? std::wstring() : L"\"/clock_history/status\",") +
        L"\"/clock_history/dump_clock_correspondence_verified\"],\"next\":\"verify_boot_and_clock_provenance_for_the_dump\"}";
}

bool RebootBootStart::Qualified() const
{
    return std::wstring_view(status) == L"observed" && !error && version == 0u && xmlTime && *xmlTime && *xmlTime <= INT64_MAX &&
        xmlTime == typedTime;
}

void RebootBootWindow::ObserveRecord(uint64_t id, bool inScope)
{
    if (!inScope) { contiguousFrom = 0; }
    else if (!contiguousFrom || id - 1 != lastRead) { contiguousFrom = id; }
    lastRead = id;
}

namespace
{
    std::wstring StartJson(const std::optional<RebootBootStart>& start)
    {
        if (!start) { return L"null"; }
        return L"{\"boot_start_record_id\":" + Quote(std::to_wstring(start->recordId)) + L",\"version\":" +
            (start->version ? std::to_wstring(*start->version) : L"null") + L",\"status\":" + Quote(start->status) +
            L",\"boot_start_xml_filetime\":" + DecimalString(start->xmlTime) +
            L",\"boot_start_typed_filetime\":" + DecimalString(start->typedTime) +
            L",\"win32_error\":" + (start->error ? std::to_wstring(*start->error) : L"null") + L"}";
    }

    struct BootClockChanges
    {
        unsigned steps = 0, unresolved = 0;
        std::wstring Json() const
        {
            return L"{\"nonzero_steps\":" + std::to_wstring(steps) + L",\"unresolved_changes\":" + std::to_wstring(unresolved) + L"}";
        }
    };
}

RebootBootAssessment CompareRebootBootWindow(const RebootClockHistory& history, const RebootTimeline& timeline,
    const RebootEventComparison& event)
{
    RebootBootAssessment result;
    const RebootBootWindow empty;
    const auto& b = history.boots ? *history.boots : empty;
    const auto& previous = b.previousStart;
    const auto& receiving = b.receivingStart;
    BootClockChanges priorClock, receivingClock;
    for (const auto& change : history.changes)
    {
        if (!receiving || change.recordId > history.last) { continue; }
        const bool afterStart = change.recordId >= receiving->recordId;
        if (!afterStart && (!previous || change.recordId < previous->recordId)) { continue; }
        auto& segment = afterStart ? receivingClock : priorClock;
        const auto delta = change.Delta();
        if (!delta) { ++segment.unresolved; }
        else if (*delta) { ++segment.steps; }
    }
    const std::wstring_view scan(history.status);
    const bool drained = scan == L"saved_window_observed" || scan == L"partial_saved_window";
    const bool covered = drained && previous && receiving && event.recordId == history.last && previous->recordId < receiving->recordId &&
        receiving->recordId < history.last && b.lastRead == history.last && b.contiguousFrom && b.contiguousFrom <= previous->recordId;
    const wchar_t* status = L"boot_window_observed";
    if (!history.boots || !drained) { status = L"history_unavailable"; }
    else if (!previous || !receiving) { status = L"two_start_records_unavailable"; }
    else if (!covered) { status = L"boot_record_coverage_incomplete"; }
    else if (!previous->Qualified() || !receiving->Qualified()) { status = L"boot_start_unqualified"; }
    else if (b.earlierRestart > receiving->recordId || b.lastShutdown > receiving->recordId) { status = L"ambiguous_receiving_boot"; }
    else if (priorClock.unresolved || receivingClock.unresolved) { status = L"boot_clock_change_unresolved"; }
    else if (priorClock.steps || receivingClock.steps) { status = L"boot_clock_step_observed"; }
    else if (!event.typedFileTime || !*event.typedFileTime || *event.typedFileTime > INT64_MAX ||
        event.xmlFileTime != event.typedFileTime) { status = L"restart_time_unqualified"; }
    else if (*previous->typedTime >= *receiving->typedTime || *receiving->typedTime > *event.typedFileTime)
    { status = L"boot_marker_order_conflict"; }

    const wchar_t* position = L"unresolved";
    result.observed = std::wstring_view(status) == L"boot_window_observed";
    if (result.observed && event.dumpQualified && timeline.dumpSecond)
    {
        const auto lower = static_cast<int64_t>(*previous->typedTime), upper = static_cast<int64_t>(*receiving->typedTime);
        const auto& second = *timeline.dumpSecond;
        if (second.last < lower) { position = L"before_previous_start"; result.insidePrevious = false; }
        else if (second.first >= upper) { position = L"at_or_after_receiving_start"; result.insidePrevious = false; }
        else if (second.first >= lower && second.last < upper) { position = L"within_previous_boot_window"; result.insidePrevious = true; }
        else if (second.first < lower && second.last >= upper) { position = L"overlaps_both_starts"; }
        else { position = second.first < lower ? L"overlaps_previous_start" : L"overlaps_receiving_start"; }
        if (timeline.estimatedBoot)
        { result.previousStartInEstimate = timeline.estimatedBoot->first <= lower && lower <= timeline.estimatedBoot->last; }
    }
    const auto id = [](uint64_t value) { return value ? Quote(std::to_wstring(value)) : L"null"; };
    result.report = L"{\"schema\":\"kn.reboot_boot_window.v1\",\"status\":" + Quote(status) +
        L",\"previous_start\":" + StartJson(previous) + L",\"receiving_start\":" + StartJson(receiving) +
        L",\"contiguous_from_record_id\":" + id(b.contiguousFrom) + L",\"last_read_record_id\":" + id(b.lastRead) +
        L",\"boot_suffix_complete\":" + (covered ? L"true" : L"false") +
        L",\"last_shutdown_marker_id\":" + id(b.lastShutdown) + L",\"earlier_restart_record_id\":" + id(b.earlierRestart) +
        L",\"previous_clock_changes\":" + (previous && receiving ? priorClock.Json() : L"null") +
        L",\"receiving_clock_changes\":" + (receiving ? receivingClock.Json() : L"null") +
        L",\"dump_position\":" + Quote(position) + L",\"previous_start_in_estimated_boot\":" + Agreement(result.previousStartInEstimate) +
        L",\"same_host_boot_verified\":false}";
    return result;
}

// Record sequence and publication time answer separate questions. In particular,
// an error reported during startup can describe hardware state from an earlier boot.
WheaBootAssessment CompareWheaBootWindow(const RebootClockHistory& history, const RebootTimeline& timeline,
    const RebootBootAssessment& boots, const RebootEventComparison& restart,
    const WheaArchive& row, const WheaEventComparison& comparison)
{
    WheaBootAssessment result;
    const wchar_t* sequence = L"unresolved";
    const wchar_t* timestamp = L"unresolved";
    const wchar_t* order = L"unresolved";
    std::optional<bool> previousById, previousByTime;
    std::wstring delta = L"null";
    const auto assess = [&]() -> const wchar_t* {
        if (row.failure || !comparison.archived || !comparison.eventAvailable) { return L"whea_event_unavailable"; }
        if (row.digest.empty() || row.digest != restart.logDigest || !row.bytes || row.bytes != restart.logBytes)
        { return L"archive_identity_conflict"; }
        // Only a strictly increasing, drained set containing every requested ID
        // proves that the separately selected record has the anchor's System label.
        if (!history.complete || !RebootClockHistory::ValidWindow(history.first, history.last) ||
            history.last != restart.recordId || history.recordsRead != history.last - history.first + 1 ||
            history.scopedRecords != history.recordsRead || history.unclassified ||
            row.recordId < history.first || row.recordId >= history.last)
        { return L"saved_window_incomplete"; }
        if (!boots.observed || !history.boots || !history.boots->previousStart || !history.boots->receivingStart)
        { return L"boot_window_unavailable"; }
        const auto& prior = *history.boots->previousStart;
        const auto& receiving = *history.boots->receivingStart;
        if (!prior.Qualified() || !receiving.Qualified() || !restart.typedFileTime || !*restart.typedFileTime ||
            restart.typedFileTime != restart.xmlFileTime || *restart.typedFileTime > INT64_MAX ||
            prior.recordId < history.first || prior.recordId >= receiving.recordId || receiving.recordId >= history.last ||
            *prior.typedTime >= *receiving.typedTime || *receiving.typedTime > *restart.typedFileTime)
        { return L"boot_window_unavailable"; }
        if (row.recordId <= prior.recordId || row.recordId == receiving.recordId)
        { return L"whea_record_outside_boot_pair"; }
        previousById = row.recordId < receiving.recordId;
        sequence = *previousById ? L"previous" : L"receiving";
        if (!row.fileTime || row.fileTime > INT64_MAX) { return L"whea_timestamp_unavailable"; }
        if (row.fileTime < *prior.typedTime || row.fileTime > *restart.typedFileTime)
        {
            timestamp = row.fileTime < *prior.typedTime ? L"before_previous_start" : L"after_restart_record";
            return L"whea_timestamp_outside_boot_pair";
        }
        previousByTime = row.fileTime < *receiving.typedTime;
        timestamp = *previousByTime ? L"previous" : L"receiving";
        if (previousById != previousByTime) { return L"whea_sequence_time_conflict"; }
        if (history.boots->lastShutdown > prior.recordId) { return L"shutdown_marker_observed"; }
        if (!comparison.samePayload) { return L"dump_record_unavailable"; }
        if (!*comparison.samePayload) { return L"whea_payload_conflict"; }
        if (!restart.sameStop) { return L"restart_tuple_unavailable"; }
        if (!*restart.sameStop) { return L"restart_tuple_conflict"; }
        if (!boots.insidePrevious || !timeline.dumpSecond) { return L"dump_placement_unresolved"; }
        if (!*boots.insidePrevious) { return L"dump_outside_previous_window"; }
        if (!boots.previousStartInEstimate) { return L"dump_uptime_unavailable"; }
        if (!*boots.previousStartInEstimate) { return L"dump_uptime_conflict"; }
        const auto& interval = *timeline.dumpSecond;
        if (interval.first <= 0 || interval.first > interval.last ||
            interval.first < static_cast<int64_t>(*prior.typedTime) ||
            interval.last >= static_cast<int64_t>(*receiving.typedTime)) { return L"dump_placement_unresolved"; }
        const auto when = static_cast<int64_t>(row.fileTime);
        order = when < interval.first ? L"before_dump_second" :
            when > interval.last ? L"after_dump_second" : L"within_dump_second";
        delta = Bounds(when - interval.last, when - interval.first);
        result.complete = true;
        return L"compared";
    };
    const auto status = assess();
    const bool placed = previousById && previousByTime && previousById == previousByTime;
    const bool prior = placed && *previousById;
    result.report = L"{\"schema\":\"kn.whea_boot_window.v1\",\"status\":" + Quote(status) +
        L",\"whea_record_window\":" + Quote(sequence) + L",\"whea_timestamp_window\":" + Quote(timestamp) +
        L",\"whea_publication_order\":" + Quote(order) + L",\"whea_minus_dump_100ns\":" + delta +
        L",\"fault_occurrence_time_verified\":false,\"same_host_boot_verified\":false}";
    const std::wstring evidence = L"[\"/whea_event/whea_archive/log_sha256\",\"/whea_event/event\","
        L"\"/reboot_event/event\",\"/clock_history/saved_window_complete\",\"/boot_window/previous_start\","
        L"\"/boot_window/receiving_start\",\"/whea_window/whea_record_window\",\"/whea_window/whea_timestamp_window\"]";
    result.hypothesis = L"{\"candidate\":\"whea_publication_between_saved_starts\",\"state\":" +
        Quote(!placed ? L"unresolved" : prior ? L"between_saved_starts" : L"during_receiving_startup") +
        L",\"support\":" + (prior ? evidence : L"[]") + L",\"contrary\":" + (placed && !prior ? evidence : L"[]") +
        L",\"missing\":" + (placed ? L"[]" : L"[\"/whea_window/status\"]") +
        L",\"next\":" + Quote(placed ? L"verify_error_occurrence_and_dump_origin_separately" :
            L"inspect_archive_coverage_and_clock_changes") + L"}";
    return result;
}

StorageWindowAssessment CompareStorageWindow(const RebootClockHistory& history, const RebootTimeline& timeline,
    const RebootBootAssessment& boots, const RebootEventComparison& restart, const SavedCrashStop* recorded,
    std::optional<bool> driverName, uint64_t selected)
{
    StorageWindowAssessment result;
    const StorageResetEvent empty;
    const auto& row = history.storage ? *history.storage : empty;
    const wchar_t* sequence = L"unresolved";
    const wchar_t* timestamp = L"unresolved";
    const wchar_t* order = L"unresolved";
    std::optional<bool> previous;
    std::wstring delta = L"null";
    // A byte-for-byte stop tuple agreement does not override dump qualification.
    const auto same = recorded && restart.eventStop && restart.eventStop->code ?
        std::optional<bool>(*recorded == *restart.eventStop) : std::nullopt;
    const bool observed = history.complete && selected == row.recordId && std::wstring_view(row.status) == L"observed" &&
        !row.error && row.port && row.typedTime && *row.typedTime && *row.typedTime <= INT64_MAX &&
        row.typedTime == row.xmlTime && !row.payloadDigest.empty() && !row.xmlDigest.empty();
    const auto assess = [&]() -> const wchar_t* {
        if (!history.complete || !RebootClockHistory::ValidWindow(history.first, history.last) ||
            history.last != restart.recordId || history.recordsRead != history.last - history.first + 1 ||
            history.scopedRecords != history.recordsRead || history.unclassified || restart.logDigest.empty() ||
            selected < history.first || selected >= history.last) { return L"saved_window_incomplete"; }
        if (!observed) { return L"storage_event_unavailable"; }
        if (!boots.observed || !history.boots || !history.boots->previousStart || !history.boots->receivingStart ||
            !restart.typedFileTime || restart.xmlFileTime != restart.typedFileTime)
        { return L"boot_window_unavailable"; }
        const auto& first = *history.boots->previousStart;
        const auto& next = *history.boots->receivingStart;
        if (!first.Qualified() || !next.Qualified() || selected <= first.recordId || selected == next.recordId)
        { return L"storage_record_outside_boot_pair"; }
        const bool beforeStart = selected < next.recordId;
        sequence = beforeStart ? L"previous" : L"receiving";
        if (*row.typedTime < *first.typedTime || *row.typedTime > *restart.typedFileTime)
        { return L"storage_timestamp_outside_boot_pair"; }
        const bool earlier = *row.typedTime < *next.typedTime;
        timestamp = earlier ? L"previous" : L"receiving";
        if (earlier != beforeStart) { return L"storage_sequence_time_conflict"; }
        if (history.boots->lastShutdown > first.recordId) { return L"shutdown_marker_observed"; }
        previous = earlier;
        if (!same) { return L"restart_tuple_unavailable"; }
        if (!*same) { return L"restart_tuple_conflict"; }
        if (!driverName) { return L"driver_text_unavailable"; }
        if (!restart.dumpQualified || restart.sameStop != true) { return L"dump_stop_unqualified"; }
        if (!timeline.dumpSecond || boots.insidePrevious != true) { return L"dump_placement_unresolved"; }
        if (!boots.previousStartInEstimate) { return L"dump_uptime_unavailable"; }
        if (!*boots.previousStartInEstimate) { return L"dump_uptime_conflict"; }
        const auto t = static_cast<int64_t>(*row.typedTime);
        const auto& bounds = *timeline.dumpSecond;
        order = t < bounds.first ? L"before_dump_second" :
            t > bounds.last ? L"after_dump_second" : L"within_dump_second";
        delta = Bounds(t - bounds.last, t - bounds.first);
        result.complete = true;
        return L"compared";
    };
    const auto status = assess();
    const auto& second = timeline.recordedSecond;
    std::wstring event = L"null";
    if (observed)
    {
        event = L"{\"provider\":\"stornvme\",\"event_id\":129,\"version\":0,\"qualifiers\":32772,\"level\":3,"
            L"\"raid_port_number\":" + std::to_wstring(*row.port) + L",\"storage_xml_filetime\":" + DecimalString(row.xmlTime) +
            L",\"storage_typed_filetime\":" + DecimalString(row.typedTime) +
            L",\"storage_xml_sha256\":" + Quote(row.xmlDigest) + L",\"storage_binary_sha256\":" + Quote(row.payloadDigest) + L"}";
    }
    result.report = L"{\"schema\":\"kn.storage_reset_window.v1\",\"status\":" + Quote(status) +
        L",\"storage_record_id\":" + Quote(std::to_wstring(selected)) + L",\"storage_record_status\":" + Quote(row.status) +
        L",\"storage_win32_error\":" + (row.error ? std::to_wstring(*row.error) : L"null") +
        L",\"storage_event\":" + event + L",\"storage_record_window\":" + Quote(sequence) +
        L",\"storage_timestamp_window\":" + Quote(timestamp) + L",\"recorded_tuple_equal\":" + Agreement(same) +
        L",\"storage_provider_in_driver_text\":" + Agreement(observed ? driverName : std::nullopt) +
        L",\"stored_dump_second\":" + (second ? Bounds(second->first, second->last) : L"null") +
        L",\"storage_publication_order\":" + Quote(order) + L",\"storage_minus_dump_100ns\":" + delta +
        L",\"same_device_verified\":false,\"same_host_boot_verified\":false,\"reset_cause_verified\":false}";
    // This hypothesis describes the event archive alone. Keep the cross-file
    // comparison separate even when the driver label and stop tuple agree.
    const std::wstring paths = L"[\"/reboot_event/log_sha256\",\"/storage_window/storage_record_id\","
        L"\"/storage_window/storage_event\",\"/clock_history/saved_window_complete\",\"/boot_window/previous_start\","
        L"\"/boot_window/receiving_start\",\"/storage_window/storage_record_window\",\"/storage_window/storage_timestamp_window\"]";
    result.hypothesis = L"{\"candidate\":\"storage_reset_between_saved_starts\",\"state\":" +
        Quote(!previous ? L"unresolved" : *previous ? L"between_saved_starts" : L"during_receiving_startup") +
        L",\"support\":" + (previous == true ? paths : L"[]") + L",\"contrary\":" + (previous == false ? paths : L"[]") +
        L",\"missing\":" + (previous ? L"[]" : L"[\"/storage_window/status\"]") +
        L",\"next\":\"check_device_identity_and_compare_host_storage_logs\"}";
    return result;
}
