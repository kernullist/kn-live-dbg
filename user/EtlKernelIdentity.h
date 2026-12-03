#pragma once

#include "EtlBuildEvidence.h"
#include "EtlKernelPaths.h"
#include "EtlPlatform.h"

namespace etl_platform
{
    class KernelScan
    {
    public:
        void Observe(const EVENT_RECORD& event, ULONG ordinal);
        PlatformComparison Compare(const KernelRequest& request, const PlatformOrigin& origin);

    private:
        etl_profile::ImageIndex images;
        etl_profile::BuildIndex builds;
        kernel_records::KernelPaths paths;
        std::map<ULONG, ImageRecordWitness> rows;
        void Remember(const EVENT_RECORD& event, ULONG ordinal);
    };
}
