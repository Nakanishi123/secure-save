#pragma once

#include <array>
#include <cstddef>
#include <savedata/savedata.hpp>
#include <span>

namespace savedata::detail {

inline constexpr std::size_t public_key_size = 261120;
inline constexpr std::size_t secret_key_size = 6492;
inline constexpr std::size_t kem_ciphertext_size = 96;
inline constexpr std::size_t shared_secret_size = 32;
using KemCiphertext = std::array<Byte, kem_ciphertext_size>;

void validate_public_key(ByteView public_key);
void validate_secret_key(ByteView secret_key);
[[nodiscard]] KemCiphertext encapsulate(ByteView public_key, RandomSource random,
                                        std::span<Byte, shared_secret_size> shared_secret);
void decapsulate(ByteView secret_key, std::span<const Byte, kem_ciphertext_size> ciphertext,
                 std::span<Byte, shared_secret_size> shared_secret);

}  // namespace savedata::detail
