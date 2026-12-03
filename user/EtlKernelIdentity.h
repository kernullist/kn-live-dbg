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
        KernelResult Compare(const KernelRequest& request, const PlatformOrigin& origin);

    private:
        struct Witness
        {
            ULONG record;
            USHORT bytes, logger;
            UCHAR opcode, version;
            std::wstring digest;
            std::wstring Json() const;
        };
        etl_profile::ImageIndex images;
        etl_profile::BuildIndex builds;
        kernel_records::KernelPaths paths;
        std::map<ULONG, Witness> rows;
        void Remember(const EVENT_RECORD& event, ULONG ordinal);
    };
}
