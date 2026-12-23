// Synthetic AMD64 return relationships that a particular DbgEng version might never emit.
#include "../user/WheaDriverStack.h"
#include <iostream>
#include <string_view>

int main()
{
    using Stack = WheaDriverStack;
    constexpr uint64_t top = 0xffff800000003000ull;
    constexpr uint64_t ip = 0xffff800000123000ull;
    const Stack::Layout stack{0x3000, 24, top};
    std::vector<uint8_t> block(stack.length);
    std::memcpy(block.data() + 16, &ip, 8);
    const Stack::Caller match{1, top, top + 24, ip, ip, true};
    unsigned results = 0;
    auto check = [&](Stack::Caller c, bool anchored, uint64_t record, std::wstring_view want,
        std::optional<DWORD> position = {}, std::optional<bool> agreement = {}) {
        std::optional<DWORD> offset;
        std::optional<bool> equal;
        const auto state = Stack::CheckSlot(c, anchored, stack, block, record, 8, offset, equal);
        ++results;
        return state == want && offset == position && equal == agreement;
    };
    if (!check(match, true, top + 24, L"word_matches_return", 16, true) ||
        !check(match, true, top + 8, L"word_matches_return", 16, true) ||
        !check(match, true, top + 9, L"overlaps_error_record") ||
        !check(match, true, top + 23, L"overlaps_error_record") ||
        !check(match, false, top, L"stack_top_unconfirmed") ||
        !check({1, top, top + 8, ip, ip, false}, true, top + 24, L"caller_range_unconfirmed") ||
        !check({1, top, top + 8, ip, ip, true}, true, top + 24, L"saved_word_conflict", 0, false) ||
        !check({1, top, top + 8, 0, ip, true}, true, top + 24, L"previous_return_unavailable") ||
        !check({1, top, top + 8, ip + 1, ip, true}, true, top + 24, L"previous_return_conflict")) { return 1; }

    for (const auto sp : {top - 8, top, top + 1, top + 23})
    {
        if (!check({1, top, sp, ip, ip, true}, true, top, L"invalid_stack_step")) { return 2; }
    }
    if (!check({1, top - 8, top + 8, ip, ip, true}, true, top, L"outside_stack_block") ||
        !check({1, top, top + 32, ip, ip, true}, true, top, L"outside_stack_block")) { return 3; }

    // Compare the interval predicate with a byte-by-byte oracle at the top of the address space.
    unsigned cases = 0;
    constexpr uint64_t base = UINT64_MAX - 63;
    for (unsigned word = 0; word < 64; word += 8)
    {
        for (unsigned first = 0; first < 64; ++first)
        {
            for (unsigned length = 1; first + length <= 64; ++length)
            {
                bool intersects = false;
                for (unsigned i = first; i < first + length; ++i)
                {
                    if (i >= word && i < word + 8) { intersects = true; }
                }
                if (Stack::TouchesRecord(base + word, base + first, length) != intersects) { return 4; }
                ++cases;
            }
        }
    }
    std::cout << results << " return checks and " << cases << " record intersections passed.\n";
    return 0;
}
