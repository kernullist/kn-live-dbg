#pragma once

#include <chrono>
#include <cstdint>

// Private in-process observations. Never serialize these into an artifact
// or subtract a provider timestamp, GetTickCount64 or a raw QPC counter.
inline uint64_t ObservationPublicationNowUs() noexcept
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}
