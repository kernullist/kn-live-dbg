#pragma once

#include "../../user/EtlProfileRecord.h"

namespace etl_profile
{
    inline constexpr GUID TcpTransfers = {0x9a280ac0, 0xc8e0, 0x11d1, {0x84, 0xe2, 0x00, 0xc0, 0x4f, 0xb9, 0x98, 0xa2}};
    inline constexpr GUID UdpTransfers = {0xbf3a50c5, 0xa9c9, 0x4988, {0xa0, 0x05, 0x2d, 0xf0, 0xb7, 0xc8, 0x0f, 0x80}};

    struct Transfer
    {
        uint32_t pid = 0;
        uint32_t bytes = 0;
        uint8_t width = 0;
        bool tcp = false;
    };

    // Project only the two ULONG counters common to classic v2 Send and Recv.
    inline Match DecodeTransfer(const EVENT_RECORD& event, Transfer& row)
    {
        const auto& h = event.EventHeader;
        const auto op = h.EventDescriptor.Opcode;
        const bool tcp = IsEqualGUID(h.ProviderId, TcpTransfers);
        if ((!tcp && !IsEqualGUID(h.ProviderId, UdpTransfers)) ||
            (op != 10 && op != 11 && op != 26 && op != 27)) { return Match::Other; }

        const auto width = ClassicPointerWidth(h, 2);
        // A v2 producer can use a 32-bit or native-sized trailing identifier.
        const auto base = 24u + (op >= 26 ? 24u : 0u) + (tcp && (op == 10 || op == 26) ? 8u : 0u);
        if (!width || !event.UserData || (event.ExtendedDataCount && !event.ExtendedData) ||
            (event.UserDataLength != base + 4 && event.UserDataLength != base + width)) { return Match::Unsupported; }
        row.tcp = tcp;
        row.width = width;
        std::memcpy(&row.pid, event.UserData, sizeof(row.pid));
        std::memcpy(&row.bytes, static_cast<const uint8_t*>(event.UserData) + 4, sizeof(row.bytes));
        return Match::Decoded;
    }
}
