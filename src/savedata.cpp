#include <savedata/savedata.hpp>
#include <stdexcept>

#include "compression.hpp"
#include "crypto.hpp"
#include "format.hpp"
#include "kem.hpp"
#include "random.hpp"
#include "secure_memory.hpp"

namespace savedata {

Bytes encode(ByteView data, ByteView public_key, RandomSource random,
             const EncodeOptions& options) {
    using namespace detail;
    validate_public_key(public_key);
    validate_random(random);
    validate_compression_level(options.compression_level);
    if (data.size() > max_input_size) {
        throw std::length_error("SaveData input size limit exceeded");
    }

    LzmaProperties properties{};
    auto compressed = compress(data, options.compression_level, properties);
    WipeGuard compressed_guard(compressed);
    Bytes output(fixed_overhead + compressed.size());
    auto wire = MutableByteView(output);
    auto payload = wire.subspan<header_size>();
    WipeGuard payload_guard(payload);
    write_payload(payload, data.size(), properties, compressed);

    Secret<aead_key_size> key;
    KemCiphertext ciphertext;
    {
        Secret<shared_secret_size> shared_secret;
        ciphertext = encapsulate(public_key, random, shared_secret.bytes);
        derive_key(key.bytes, shared_secret.bytes);
    }
    Nonce nonce{};
    fill_random(random, nonce);

    const auto aad = wire.first<aad_size>();
    write_header(aad, ciphertext, nonce);
    lock(payload, wire.subspan<aad_size, tag_size>(), key.bytes, nonce, aad);
    payload_guard.release();
    return output;
}

Bytes decode(ByteView data, ByteView secret_key, const DecodeOptions& options) {
    using namespace detail;
    validate_secret_key(secret_key);
    const auto frame = read_frame(data, options.max_output_size);
    Bytes plaintext(frame.encrypted_payload.size());
    WipeGuard guard(plaintext);

    {
        Secret<aead_key_size> key;
        {
            Secret<shared_secret_size> shared_secret;
            decapsulate(secret_key, frame.kem_ciphertext, shared_secret.bytes);
            derive_key(key.bytes, shared_secret.bytes);
        }
        unlock(plaintext, frame.encrypted_payload, frame.tag, key.bytes, frame.nonce, frame.aad);
    }

    const auto payload = read_payload(plaintext, options.max_output_size);
    return decompress(payload.compressed, payload.properties, payload.original_size);
}

}  // namespace savedata
