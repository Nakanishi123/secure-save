#pragma once

#include <array>
#include <cstddef>
#include <savedata/savedata.hpp>

namespace savedata::detail {

void wipe(void* memory, std::size_t size) noexcept;

template <std::size_t Size>
struct Secret {
    std::array<Byte, Size> bytes{};

    Secret() = default;
    ~Secret() { wipe(bytes.data(), bytes.size()); }
    Secret(const Secret&) = delete;
    Secret& operator=(const Secret&) = delete;
};

class WipeGuard {
   public:
    explicit WipeGuard(MutableByteView bytes) noexcept : bytes_(bytes) {}
    ~WipeGuard() { wipe(bytes_.data(), bytes_.size()); }
    WipeGuard(const WipeGuard&) = delete;
    WipeGuard& operator=(const WipeGuard&) = delete;

    void release() noexcept { bytes_ = {}; }

   private:
    MutableByteView bytes_;
};

}  // namespace savedata::detail
