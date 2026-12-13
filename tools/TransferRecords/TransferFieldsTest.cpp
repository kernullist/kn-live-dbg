// Synthetic classic headers exercise width, version and length cases absent in the public ETLs.
#include "TransferFields.h"
#include <cstdio>
#include <initializer_list>

int main()
{
    using namespace etl_profile;
    unsigned checks = 0;
    for (const auto& provider : {TcpTransfers, UdpTransfers})
    {
        for (const int op : {10, 11, 26, 27})
        {
            for (const int width : {4, 8})
            {
                BYTE data[65]{};
                const uint32_t pid = 17, bytes = 0xfedcba98;
                std::memcpy(data+1, &pid, sizeof(pid));
                std::memcpy(data+5, &bytes, sizeof(bytes));
                EVENT_RECORD r{};
                auto& h = r.EventHeader;
                h.ProviderId = provider;
                h.EventDescriptor.Opcode = static_cast<UCHAR>(op);
                h.EventDescriptor.Version = 2;
                const auto flag = width == 8 ? EVENT_HEADER_FLAG_64_BIT_HEADER : EVENT_HEADER_FLAG_32_BIT_HEADER;
                h.Flags = static_cast<USHORT>(flag | EVENT_HEADER_FLAG_CLASSIC_HEADER);
                const bool tcp = IsEqualGUID(provider, TcpTransfers);
                const int shortLength = (op == 10 || op == 26) && tcp ? (op == 10 ? 36 : 60) : (op < 26 ? 28 : 52);
                r.UserData = data+1;
                Transfer row;
                for (int n = 0; n <= 64; ++n)
                {
                    r.UserDataLength = static_cast<USHORT>(n);
                    const auto expected = n == shortLength || (width == 8 && n == shortLength+4);
                    if (DecodeTransfer(r, row) != (expected ? Match::Decoded : Match::Unsupported)) { return 1; }
                    if (expected && (row.pid != pid || row.bytes != bytes || row.tcp != tcp || row.width != width)) { return 2; }
                    ++checks;
                }
                r.UserDataLength = static_cast<USHORT>(shortLength);
                for (const int v : {0, 1, 3, 255})
                {
                    h.EventDescriptor.Version = static_cast<UCHAR>(v);
                    if (DecodeTransfer(r, row) != Match::Unsupported) { return 3; }
                    ++checks;
                }
                h.EventDescriptor.Version = 2;
                r.UserData = nullptr;
                if (DecodeTransfer(r, row) != Match::Unsupported) { return 4; }
                r.UserData = data+1;
                r.ExtendedDataCount = 1;
                if (DecodeTransfer(r, row) != Match::Unsupported) { return 5; }
                r.ExtendedDataCount = 0;
                h.Flags = EVENT_HEADER_FLAG_CLASSIC_HEADER;
                if (DecodeTransfer(r, row) != Match::Unsupported) { return 6; }
                h.ProviderId = ThreadProvider;
                if (DecodeTransfer(r, row) != Match::Other) { return 7; }
                h.ProviderId = provider;
                h.EventDescriptor.Opcode = 14;
                if (DecodeTransfer(r, row) != Match::Other) { return 8; }
                checks += 5;
            }
        }
    }
    std::printf("%u transfer checks passed\n", checks);
}
