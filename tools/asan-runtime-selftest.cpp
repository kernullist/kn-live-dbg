#include <Windows.h>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <vector>

namespace
{
#if defined(__SANITIZE_ADDRESS__)
    constexpr bool Instrumented = true;
#elif defined(__clang__)
    constexpr bool Instrumented = __has_feature(address_sanitizer);
#else
    constexpr bool Instrumented = false;
#endif

    template<class Execute, class Finish>
    __declspec(noinline) void Dispatch(Execute execute, Finish finish)
    {
        try
        {
            execute();
        }
        catch (...)
        {
            finish();
            throw;
        }
    }
}

int main(int argc, char** argv)
{
    int result = 2;
    do
    {
        if (argc != 2)
        {
            break;
        }
        const bool startup = std::strcmp(argv[1], "startup") == 0;
        const bool simple = std::strcmp(argv[1], "throw") == 0;
        const bool nested = std::strcmp(argv[1], "rethrow") == 0;
        if (!startup && !simple && !nested)
        {
            break;
        }
        std::fprintf(stderr, "runtime control entered: %s\n", argv[1]);
        const std::vector<unsigned> allocation(256, 42);
        bool passed = allocation.at(255) == 42;
        unsigned finished = 0;
        if (!startup)
        {
            bool caught = false;
            const auto fault = []()
            {
                throw std::runtime_error("owned runtime fault");
            };
            const auto finish = [&]()
            {
                ++finished;
            };
            try
            {
                if (simple)
                {
                    fault();
                }
                else
                {
                    Dispatch([&]()
                    {
                        Dispatch(fault, finish);
                    }, finish);
                }
            }
            catch (const std::runtime_error&)
            {
                caught = true;
            }
            passed = passed && caught && finished == (nested ? 2u : 0u);
        }
        const bool loaded = GetModuleHandleW(L"clang_rt.asan_dynamic-x86_64.dll") != nullptr;
        if (passed)
        {
            std::printf("{\"mode\":\"%s\",\"instrumented\":%s,\"runtime_loaded\":%s,\"finished\":%u}\n",
                argv[1], Instrumented ? "true" : "false", loaded ? "true" : "false", finished);
        }
        result = passed ? 0 : 1;
    }
    while (false);
    return result;
}
