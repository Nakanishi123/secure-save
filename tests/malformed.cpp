#include <array>
#include <limits>

#include "crypto.hpp"
#include "format.hpp"
#include "kem.hpp"
#include "secure_memory.hpp"
#include "support.hpp"

int main() {
    using namespace savedata;
    using namespace savedata::test;
    using namespace savedata::detail;
    TestRandom random;
    const auto keys = generate_keypair(random.source());
    const Bytes data(1024 * 1024, 0x7f);
    const auto encoded = encode(data, keys.public_key, random.source());

    for (std::size_t length = 0; length < encoded.size(); ++length) {
        rejects<std::exception>(
            [&] { (void)decode(ByteView(encoded).first(length), keys.secret_key); },
            "accepted a truncated frame");
    }
    rejects<std::length_error>([&] { (void)decode(encoded, keys.secret_key, {data.size() - 1}); },
                               "accepted a compressed bomb above the output limit");
    check(decode(encoded, keys.secret_key, {data.size()}) == data, "rejected exact output limit");

    const auto frame = read_frame(encoded, max_input_size);
    Secret<shared_secret_size> shared_secret;
    Secret<aead_key_size> key;
    decapsulate(keys.secret_key, frame.kem_ciphertext, shared_secret.bytes);
    derive_key(key.bytes, shared_secret.bytes);
    Bytes plaintext(frame.encrypted_payload.size());
    unlock(plaintext, frame.encrypted_payload, frame.tag, key.bytes, frame.nonce, frame.aad);

    const auto authenticated = [&](ByteView payload) {
        Bytes changed(encoded.begin(), encoded.begin() + header_size);
        changed.insert(changed.end(), payload.begin(), payload.end());
        auto wire = MutableByteView(changed);
        lock(wire.subspan<header_size>(), wire.subspan<aad_size, tag_size>(), key.bytes,
             frame.nonce, wire.first<aad_size>());
        return changed;
    };

    auto payload = plaintext;
    std::ranges::fill(MutableByteView(payload).first<8>(), 0xff);
    rejects<std::length_error>(
        [&] {
            (void)decode(authenticated(payload), keys.secret_key,
                         {std::numeric_limits<std::size_t>::max()});
        },
        "accepted an output size outside vector limits");
    payload = plaintext;
    payload[12] = 0x80;
    rejects<std::length_error>([&] { (void)decode(authenticated(payload), keys.secret_key); },
                               "accepted an oversized LZMA dictionary");
    payload[8] = 0xff;
    rejects<std::runtime_error>([&] { (void)decode(authenticated(payload), keys.secret_key); },
                                "accepted invalid LZMA properties");

    payload = plaintext;
    payload.push_back(0);
    rejects<std::runtime_error>([&] { (void)decode(authenticated(payload), keys.secret_key); },
                                "accepted trailing LZMA bytes");
    payload = plaintext;
    ++payload[0];
    rejects<std::runtime_error>([&] { (void)decode(authenticated(payload), keys.secret_key); },
                                "accepted mismatched decompressed size");
    rejects<std::runtime_error>(
        [&] {
            (void)decode(authenticated(ByteView(plaintext).first(plaintext.size() - 1)),
                         keys.secret_key);
        },
        "accepted an authenticated truncated LZMA stream");

    const Bytes too_large(compressed_limit(0) + fixed_overhead + 1, 0);
    auto excessive = too_large;
    std::ranges::copy(ByteView(encoded).first<aad_size>(), excessive.begin());
    rejects<std::length_error>([&] { (void)decode(excessive, keys.secret_key, {0}); },
                               "accepted oversized ciphertext with small decode limit");
}
