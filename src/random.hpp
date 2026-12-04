#pragma once

#include <savedata/savedata.hpp>

namespace savedata::detail {

void validate_random(RandomSource random);
void fill_random(RandomSource random, MutableByteView output);
extern "C" int savedata_fill_kem_random(void* context, Byte* output, std::size_t size) noexcept;

}  // namespace savedata::detail
