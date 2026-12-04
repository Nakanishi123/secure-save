#pragma once

#include <array>
#include <cstddef>
#include <savedata/savedata.hpp>
#include <span>

namespace savedata::detail {

inline constexpr std::size_t max_input_size = 64 * 1024 * 1024;
inline constexpr std::size_t lzma_properties_size = 5;
inline constexpr std::size_t min_lzma_stream_size = 5;
inline constexpr std::size_t max_dictionary_size = 64 * 1024 * 1024;
using LzmaProperties = std::array<Byte, lzma_properties_size>;

// size is at most max_input_size. The slack also accommodates empty streams.
constexpr std::size_t compressed_limit(std::size_t size) noexcept { return 2 * size + 65536; }

void validate_compression_level(int level);
[[nodiscard]] Bytes compress(ByteView data, int level, LzmaProperties& properties);
[[nodiscard]] Bytes decompress(ByteView compressed,
                               std::span<const Byte, lzma_properties_size> properties,
                               std::size_t expected_size);

}  // namespace savedata::detail
