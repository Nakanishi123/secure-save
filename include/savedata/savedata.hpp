#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace savedata {

using Byte = std::uint8_t;
using Bytes = std::vector<Byte>;
using ByteView = std::span<const Byte>;
using MutableByteView = std::span<Byte>;
using RandomCallback = bool (*)(void* context, Byte* output, std::size_t size);

struct RandomSource {
    // Fill all requested bytes from a CSPRNG. Return false on failure.
    RandomCallback callback = nullptr;
    void* context = nullptr;
};

struct KeyPair {
    Bytes public_key;
    Bytes secret_key;
};

struct EncodeOptions {
    int compression_level = 5;
};

struct DecodeOptions {
    std::size_t max_output_size = 64 * 1024 * 1024;
};

[[nodiscard]] KeyPair generate_keypair(RandomSource random);
[[nodiscard]] Bytes encode(ByteView data, ByteView public_key, RandomSource random,
                           const EncodeOptions& options = {});
[[nodiscard]] Bytes decode(ByteView data, ByteView secret_key, const DecodeOptions& options = {});

}  // namespace savedata
