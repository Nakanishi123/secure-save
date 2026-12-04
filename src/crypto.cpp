#include "crypto.hpp"

#include <stdexcept>

#include "monocypher-ed25519.h"
#include "monocypher.h"

namespace savedata::detail {

void derive_key(std::span<Byte, aead_key_size> key,
                std::span<const Byte, shared_secret_size> shared_secret) noexcept {
    constexpr char info[] = "SaveData/v1/348864/XChaCha20-Poly1305";
    constexpr Byte empty_salt = 0;
    crypto_sha512_hkdf(key.data(), key.size(), shared_secret.data(), shared_secret.size(),
                       &empty_salt, 0, reinterpret_cast<const Byte*>(info), sizeof(info) - 1);
}

void lock(MutableByteView payload, std::span<Byte, tag_size> tag,
          std::span<const Byte, aead_key_size> key, std::span<const Byte, nonce_size> nonce,
          ByteView aad) noexcept {
    crypto_aead_lock(payload.data(), tag.data(), key.data(), nonce.data(), aad.data(), aad.size(),
                     payload.data(), payload.size());
}

void unlock(MutableByteView output, ByteView payload, std::span<const Byte, tag_size> tag,
            std::span<const Byte, aead_key_size> key, std::span<const Byte, nonce_size> nonce,
            ByteView aad) {
    if (crypto_aead_unlock(output.data(), tag.data(), key.data(), nonce.data(), aad.data(),
                           aad.size(), payload.data(), payload.size()) != 0) {
        throw std::runtime_error("SaveData authentication failed");
    }
}

}  // namespace savedata::detail
