// Boundary checks for the AMD64 saved-stop decoder. No debugger session is required.
#include "../user/CrashFaultSite.h"
#include <array>
#include <iostream>
#include <string_view>

int main()
{
    using namespace crash_site;
    unsigned cases = 0;
    for (const uint32_t code : {0xau, 0xd1u, 0x50u, 0x124u, 0u})
    {
        for (const uint32_t build : {0u, 9600u, 10240u, 14393u, 26100u})
        {
            for (const std::optional<uint32_t> observed : std::array<std::optional<uint32_t>, 3>{build, build+1, std::nullopt})
            {
                for (uint64_t n = 0; n < 256; ++n)
                {
                    for (uint64_t op : {n, n | (uint64_t{1} << 32)})
                    {
                        const wchar_t* actual = Access(code, op, build, observed);
                        std::wstring_view want;
                        if (code == 0xa || code == 0xd1)
                        {
                            if (op == 0) { want = L"read"; }
                            if (op == 1) { want = L"write"; }
                            if (op == 8 || (code == 0xd1 && op == 2)) { want = L"execute"; }
                        }
                        if (code == 0x50)
                        {
                            if (op == 0) { want = L"read"; }
                            if (observed == build && build == 9600 && op == 1) { want = L"write"; }
                            if (observed == build && (build == 14393 || build == 26100))
                            {
                                if (op == 2) { want = L"write"; }
                                if (op == 16) { want = L"execute"; }
                            }
                        }
                        if (want.empty() ? actual != nullptr : !actual || want != actual) { return 1; }
                        ++cases;
                    }
                }
            }
        }
    }
    unsigned ranges = 0;
    for (uint64_t address = 0; address <= 36; ++address)
    {
        for (unsigned start = 1; start <= 28; ++start)
        {
            for (unsigned length = 1; length <= 8; ++length)
            {
                Matches m;
                if (!m.Observe(0, 12, 8, address) || !m.Observe(1, start, length, address)) { return 2; }
                const bool a = address >= 12 && address < 20;
                const bool b = address >= start && address < start+length;
                if (m.count != unsigned(a)+unsigned(b) || m.Confirms(0, 12, 8) != (a && !b) ||
                    m.Confirms(1, start, length) != (b && !a) || m.Confirms(2, 12, 8) ||
                    m.Confirms(0, 12, 9) || m.Confirms(0, 11, 8)) { return 3; }
                ++ranges;
            }
        }
    }
    Matches edge;
    if (edge.Observe(0, 0, 8, 0) || edge.Observe(0, UINT64_MAX, 1, 0) || edge.Observe(0, 1, 0, 1) ||
        edge.Observe(0, UINT64_MAX-2, 4, 0) || !edge.Observe(0, UINT64_MAX-2, 3, UINT64_MAX) ||
        !edge.Confirms(0, UINT64_MAX-2, 3)) { return 4; }
    std::cout << cases << " operation encodings, " << ranges << " address comparisons and range limits passed.\n";
    return 0;
}
