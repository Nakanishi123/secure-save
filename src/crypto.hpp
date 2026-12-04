#pragma once

#include <array>
#include <cstddef>
#include <savedata/savedata.hpp>
#include <span>

#include "kem.hpp"

namespace savedata::detail {

inline constexpr std::size_t aead_key_size = 32;
inline constexpr std::size_t nonce_size = 24;
inline constexpr std::size_t tag_size = 16;
using Nonce = std::array<Byte, nonce_size>;

void derive_key(std::span<Byte, aead_key_size> key,
                std::span<const Byte, shared_secret_size> shared_secret) noexcept;
void lock(MutableByteView payload, std::span<Byte, tag_size> tag,
          std::span<const Byte, aead_key_size> key, std::span<const Byte, nonce_size> nonce,
          ByteView aad) noexcept;
void unlock(MutableByteView output, ByteView payload, std::span<const Byte, tag_size> tag,
            std::span<const Byte, aead_key_size> key, std::span<const Byte, nonce_size> nonce,
            ByteView aad);

}  // namespace savedata::detail
