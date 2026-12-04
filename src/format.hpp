#pragma once

#include <cstddef>
#include <cstdint>
#include <savedata/savedata.hpp>

#include "compression.hpp"
#include "crypto.hpp"

namespace savedata::detail {

inline constexpr std::size_t aad_size = 128;
inline constexpr std::size_t header_size = aad_size + tag_size;
inline constexpr std::size_t payload_prefix_size = 8 + lzma_properties_size;
inline constexpr std::size_t fixed_overhead = header_size + payload_prefix_size;

struct Frame {
    ByteView aad;
    std::span<const Byte, kem_ciphertext_size> kem_ciphertext;
    std::span<const Byte, nonce_size> nonce;
    std::span<const Byte, tag_size> tag;
    ByteView encrypted_payload;
};

struct Payload {
    std::size_t original_size;
    std::span<const Byte, lzma_properties_size> properties;
    ByteView compressed;
};

void write_header(std::span<Byte, aad_size> header, const KemCiphertext& ciphertext,
                  const Nonce& nonce);
void write_payload(MutableByteView payload, std::uint64_t original_size,
                   const LzmaProperties& properties, ByteView compressed);
[[nodiscard]] Frame read_frame(ByteView data, std::size_t max_output_size);
[[nodiscard]] Payload read_payload(ByteView payload, std::size_t max_output_size);

}  // namespace savedata::detail
