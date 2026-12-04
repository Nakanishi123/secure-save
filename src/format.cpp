#include "format.hpp"

#include <algorithm>
#include <array>
#include <ranges>
#include <stdexcept>

namespace savedata::detail {
namespace {

constexpr std::array<Byte, 8> identifier{0x53, 0x56, 0x44, 0x54, 1, 1, 0, 0};
constexpr std::size_t nonce_offset = identifier.size() + kem_ciphertext_size;
static_assert(nonce_offset + nonce_size == aad_size);
static_assert(fixed_overhead == 157);

}  // namespace

void write_header(std::span<Byte, aad_size> header, const KemCiphertext& ciphertext,
                  const Nonce& nonce) {
    std::ranges::copy(identifier, header.begin());
    std::ranges::copy(ciphertext, header.subspan<identifier.size()>().begin());
    std::ranges::copy(nonce, header.subspan<nonce_offset>().begin());
}

void write_payload(MutableByteView payload, std::uint64_t original_size,
                   const LzmaProperties& properties, ByteView compressed) {
    for (auto& byte : payload.first<8>()) {
        byte = static_cast<Byte>(original_size);
        original_size >>= 8;
    }
    std::ranges::copy(properties, payload.subspan<8>().begin());
    std::ranges::copy(compressed, payload.subspan<payload_prefix_size>().begin());
}

Frame read_frame(ByteView data, std::size_t max_output_size) {
    if (data.size() < fixed_overhead + min_lzma_stream_size ||
        !std::ranges::equal(data.first<identifier.size()>(), identifier)) {
        throw std::invalid_argument("Invalid SaveData v1 header or truncated frame");
    }
    if (data.size() - fixed_overhead >
        compressed_limit(std::min(max_input_size, max_output_size))) {
        throw std::length_error("SaveData encrypted payload limit exceeded");
    }
    return {data.first<aad_size>(), data.subspan<identifier.size(), kem_ciphertext_size>(),
            data.subspan<nonce_offset, nonce_size>(), data.subspan<aad_size, tag_size>(),
            data.subspan<header_size>()};
}

Payload read_payload(ByteView payload, std::size_t max_output_size) {
    if (payload.size() < payload_prefix_size + min_lzma_stream_size) {
        throw std::invalid_argument("Truncated SaveData payload");
    }
    std::uint64_t size = 0;
    for (const auto byte : payload.first<8>() | std::views::reverse) {
        size = (size << 8) | byte;
    }
    if (size > max_output_size || size > Bytes{}.max_size()) {
        throw std::length_error("SaveData expanded size limit exceeded");
    }
    return {static_cast<std::size_t>(size), payload.subspan<8, lzma_properties_size>(),
            payload.subspan<payload_prefix_size>()};
}

}  // namespace savedata::detail
