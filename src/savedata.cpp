#include <array>
#include <savedata/savedata.hpp>
#include <stdexcept>

#include "monocypher.h"

namespace savedata {
namespace {

namespace mono = savedata_monocypher;

constexpr std::size_t mac_size = encrypted_overhead - seed_size;
constexpr std::size_t max_hash_iterations = 1024;

struct Secret {
    std::array<Byte, key_size> bytes{};

    Secret() = default;
    ~Secret() { mono::crypto_wipe(bytes.data(), bytes.size()); }
    Secret(const Secret&) = delete;
    Secret& operator=(const Secret&) = delete;
};

void validate_key(ByteView key) {
    if (key.size() != key_size) {
        throw std::invalid_argument("SaveData requires a 32-byte key");
    }
}

void derive_key(std::span<Byte, key_size> output, ByteView key,
                std::span<const Byte, seed_size> hashed_seed) noexcept {
    Secret hash;
    auto& h = hash.bytes;
    mono::crypto_blake2b_keyed(h.data(), h.size(), key.data(), key.size(), hashed_seed.data(),
                               hashed_seed.size());
    for (std::size_t i = 0; i < max_hash_iterations; ++i) {
        if ((h.back() & 0x0f) == 0x0a) {
            break;
        }
        // BLAKE2b permits the output to overlap the input.
        mono::crypto_blake2b(h.data(), h.size(), h.data(), h.size());
    }
    mono::crypto_blake2b_keyed(output.data(), output.size(), key.data(), key.size(), h.data(),
                               h.size());
}

}  // namespace

Bytes encrypt(ByteView data, ByteView key, ByteView seed) {
    validate_key(key);
    if (seed.size() != seed_size) {
        throw std::invalid_argument("SaveData requires a 24-byte seed");
    }

    Bytes output;
    if (data.size() > output.max_size() - encrypted_overhead) {
        throw std::length_error("SaveData encrypted data exceeds the buffer size limit");
    }
    output.resize(encrypted_overhead + data.size());

    const auto wire = std::span(output);
    const auto hashed_seed = wire.first<seed_size>();
    const auto mac = wire.subspan<seed_size, mac_size>();
    const auto ciphertext = wire.subspan<encrypted_overhead>();

    mono::crypto_blake2b_keyed(hashed_seed.data(), hashed_seed.size(), key.data(), key.size(),
                               seed.data(), seed.size());
    Secret encryption_key;
    derive_key(encryption_key.bytes, key, hashed_seed);
    mono::crypto_aead_lock(ciphertext.data(), mac.data(), encryption_key.bytes.data(),
                           hashed_seed.data(), nullptr, 0, data.data(), data.size());
    return output;
}

Bytes decrypt(ByteView encrypted_data, ByteView key) {
    validate_key(key);
    if (encrypted_data.size() < encrypted_overhead) {
        throw std::invalid_argument("SaveData encrypted data is shorter than 40 bytes");
    }

    const auto hashed_seed = encrypted_data.first<seed_size>();
    const auto mac = encrypted_data.subspan<seed_size, mac_size>();
    const auto ciphertext = encrypted_data.subspan<encrypted_overhead>();

    Bytes plaintext(ciphertext.size());
    Secret encryption_key;
    derive_key(encryption_key.bytes, key, hashed_seed);
    // Monocypher authenticates the ciphertext before writing to plaintext.
    if (mono::crypto_aead_unlock(plaintext.data(), mac.data(), encryption_key.bytes.data(),
                                 hashed_seed.data(), nullptr, 0, ciphertext.data(),
                                 ciphertext.size()) != 0) {
        throw std::runtime_error("SaveData authentication failed");
    }
    return plaintext;
}

}  // namespace savedata
