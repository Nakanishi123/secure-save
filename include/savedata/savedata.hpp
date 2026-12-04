#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace savedata {

using Byte = std::uint8_t;
using Bytes = std::vector<Byte>;
using ByteView = std::span<const Byte>;

inline constexpr std::size_t key_size = 32;
inline constexpr std::size_t seed_size = 24;
inline constexpr std::size_t encrypted_overhead = 40;

// Supply a dedicated key and a fresh CSPRNG-generated seed for each encryption with that key.
[[nodiscard]] Bytes encrypt(ByteView data, ByteView key, ByteView seed);

// Throws std::invalid_argument on size errors and std::runtime_error on MAC failure.
[[nodiscard]] Bytes decrypt(ByteView encrypted_data, ByteView key);

}  // namespace savedata
