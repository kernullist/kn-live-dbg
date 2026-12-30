// Exercise the same header through the controller's include order.
#include "../user/KernelMonitor.h"

uint64_t KmonPeerQueryEpoch()
{
    return KmonHuntIndex().Epoch();
}

KmonHuntQueryPage KmonPeerQuery(const KmonHuntIndex& index, const std::wstring& cursor)
{
    return index.Query(101, {}, {1, cursor});
}
