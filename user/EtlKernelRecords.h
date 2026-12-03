#pragma once

#include "EtlBuildEvidence.h"
#include "EtlKernelPaths.h"
#include "EtlPlatform.h"

namespace etl_platform::kernel_records
{
    using etl_profile::BuildEndpoint;
    using etl_profile::BuildIndex;
    using etl_profile::BuildStampPresent;
    using etl_profile::ImageEvent;
    using etl_profile::ImageIndex;

    inline const wchar_t* KernelName(std::wstring_view path)
    {
        const auto sep = path.find_last_of(L"\\/");
        const auto leaf = path.substr(sep == path.npos ? 0 : sep + 1);
        for (const auto name : {L"ntoskrnl.exe", L"ntkrnlmp.exe", L"ntkrnlpa.exe", L"ntkrpamp.exe"})
        { if (EqualName(leaf, name)) { return name; } }
        return nullptr;
    }

    struct Point
    {
        const ImageEvent* image = nullptr;
        const wchar_t* name = nullptr;
        BuildEndpoint endpoint;
        PathProof directory;
    };

    struct Recorded
    {
        Point first, last, issue;
        ULONG count = 0, otherPid = 0, checksum = 0, stamp = 0;
        const wchar_t* problem = nullptr;
        void Reject(const wchar_t* reason, const Point& point)
        {
            if (!problem) { problem = reason; issue = point; }
        }
    };

    inline Recorded Select(const ImageIndex& images, const BuildIndex& builds, const KernelPaths& paths, const PlatformOrigin& origin)
    {
        Recorded record;
        for (const auto& image : images.events)
        {
            const auto path = images.Name(image);
            const auto name = KernelName(path);
            if (!name) { continue; }
            if (image.pid) { ++record.otherPid; continue; }
            const Point point{&image, name, builds.At(image, true), paths.Resolve(path, image.logger)};
            if (!record.count) { record.first = point; }
            ++record.count;
            record.last = point;
            const auto& first = *record.first.image;
            const auto& endpoint = point.endpoint;
            if (!point.directory.basis) { record.Reject(L"kernel_path_unqualified", point); }
            if (!origin.logger || image.logger != *origin.logger || image.width != origin.pointerBytes)
            { record.Reject(L"kernel_logger_or_width_unqualified", point); }
            if (!endpoint.qualified)
            {
                if (builds.Complete() && !builds.unsupported && !builds.pidConflicts) { record.Reject(endpoint.relation, point); }
                continue;
            }
            if (!endpoint.rsds.first->age) { record.Reject(L"empty_debug_age", point); }
            const auto prior = record.first.endpoint.rsds.first;
            if (first.base != image.base || first.size != image.size || !EqualName(record.first.name, name) ||
                (prior && (prior->age != endpoint.rsds.first->age || !IsEqualGUID(prior->guid, endpoint.rsds.first->guid))))
            { record.Reject(L"kernel_records_disagree", point); }
            const auto stamp = BuildStampPresent(endpoint.info.first->stamp) ? endpoint.info.first->stamp : image.stamp;
            if ((record.checksum && image.checksum && image.checksum != record.checksum) ||
                (record.stamp && BuildStampPresent(stamp) && record.stamp != stamp))
            { record.Reject(L"kernel_records_disagree", point); }
            if (image.checksum) { record.checksum = image.checksum; }
            if (BuildStampPresent(stamp)) { record.stamp = stamp; }
        }
        return record;
    }
}
