#include "random.hpp"

#include <stdexcept>

namespace savedata::detail {

void validate_random(RandomSource random) {
    if (random.callback == nullptr) {
        throw std::invalid_argument("SaveData RNG callback is required");
    }
}

extern "C" int savedata_fill_kem_random(void* context, Byte* output, std::size_t size) noexcept {
    const auto& source = *static_cast<const RandomSource*>(context);
    try {
        return source.callback(source.context, output, size) ? 0 : -1;
    } catch (...) {
        return -1;
    }
}

void fill_random(RandomSource random, MutableByteView output) {
    if (savedata_fill_kem_random(&random, output.data(), output.size()) != 0) {
        throw std::runtime_error("SaveData RNG failed");
    }
}

}  // namespace savedata::detail
