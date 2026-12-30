// Explicit lab only. Link against the controller objects except main.
// Only qualify and close the existing device. No symbol engine or surface walk.
#include "user/KernelMonitor.h"
#include "tools/native-connection-selftest.h"
#include <iostream>
#include <sstream>
#include <string_view>

namespace
{
    enum class Action
    {
        Keep,
        Close,
        Replace
    };

    bool Exercise(DeviceClient& device, std::ostream& report)
    {
        using native_connection_tests::Open;
        using native_connection_tests::Close;
        uint64_t previous = 0;
        for (unsigned depth = 0; depth <= static_cast<unsigned>(KmonCallbackSection::Finalize); ++depth)
        {
            for (const auto action : {Action::Keep, Action::Close, Action::Replace})
            {
                if (!Open(device, previous))
                {
                    return false;
                }
                const auto before = device.ObservationEpoch();
                unsigned transitions = 0;
                const bool passed = KmonCallbackEpochSelfTest(device, depth, [&]()
                    {
                        if (++transitions != 1 || device.ObservationEpoch() != before)
                        {
                            return false;
                        }
                        if (action == Action::Keep)
                        {
                            return true;
                        }
                        return Close(device) && (action == Action::Close || Open(device, before));
                    });
                const auto after = device.ObservationEpoch();
                if ((after && !Close(device)) || !passed || transitions != 1 ||
                    (action == Action::Keep && after != before) || (action == Action::Close && after) ||
                    (action == Action::Replace && after <= before))
                {
                    return false;
                }
                previous = after ? after : before;
                const char* name = action == Action::Keep ? "keep" : action == Action::Close ? "close" : "replace";
                report << "{\"sections\":" << depth << ",\"action\":\"" << name
                    << "\",\"before\":" << before << ",\"after\":" << after
                    << ",\"controlled_prefix\":true,\"surface_walk\":false,\"passed\":true}\n";
            }
        }
        return report.good() && !device.IsOpen();
    }
}

int wmain(int argc, wchar_t** argv)
{
    if (argc != 2 || std::wstring_view(argv[1]) != L"--owned-callback-epochs")
    {
        return 2;
    }
    DeviceClient device;
    std::ostringstream report;
    bool passed = false;
    try
    {
        passed = Exercise(device, report);
    }
    catch (...)
    {
        std::cerr << "Callback connection test raised an exception\n";
    }
    if (device.IsOpen())
    {
        if (!native_connection_tests::Close(device))
        {
            std::cerr << "Could not close the lab connection\n";
        }
        return 1;
    }
    if (!passed)
    {
        std::cerr << "Callback connection check failed\n";
        return 1;
    }
    std::cout << report.str() << std::flush;
    return std::cout.good() ? 0 : 1;
}
