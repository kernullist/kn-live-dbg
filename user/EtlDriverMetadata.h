#pragma once

#include "EtlDriverRecords.h"

namespace etl_platform
{
    bool ValidDriverName(std::wstring_view name);

    class DriverScan
    {
    public:
        explicit DriverScan(const DriverRequest& request) : selection(request) {}
        void Observe(const EVENT_RECORD& event, ULONG ordinal);
        PlatformComparison Compare(const PlatformOrigin& origin);
    private:
        const DriverRequest& selection;
        etl_profile::ImageIndex images;
        etl_profile::BuildIndex builds;
        std::vector<DriverVersionRow> versions;
        std::map<ULONG, ImageRecordWitness> buildRows;
        ImageRecordWitness loader;
        std::optional<etl_profile::ImageEvent> selected;
        const wchar_t* selectionIssue = L"record_not_seen";
        ULONG omittedVersions = 0;
    };
}
