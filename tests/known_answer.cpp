#include <array>

#include "crypto.hpp"
#include "support.hpp"

int main() {
    using namespace savedata;
    using namespace savedata::test;
    using namespace savedata::detail;

    std::array<Byte, shared_secret_size> ikm{};
    for (std::size_t i = 0; i < ikm.size(); ++i) {
        ikm[i] = static_cast<Byte>(i);
    }
    std::array<Byte, aead_key_size> derived{};
    derive_key(derived, ikm);
    // Independently generated with HMAC-SHA512 extract and expand.
    check(
        std::ranges::equal(
            derived, from_hex("b9d11c4c3e5ec013c5ab8de3657f2f59c928bcf26bf9eeb6e2177bcd2c8ca0d8")),
        "v1 HKDF domain separation mismatch");

    // Monocypher 4.0.3 tests/tis-ci-vectors.h, aead_ietf vector #2.
    const auto key = from_hex("8019e8999c815c5723dbfbde05e6c71f118afc0dedb5b9f8dea398b2d764bca6");
    const auto nonce = from_hex("8dfc023a9821939d389e38a072cf1b413bb1517c3fe83abe");
    auto message = from_hex("86");
    const auto fixed_key = ByteView(key).first<aead_key_size>();
    const auto fixed_nonce = ByteView(nonce).first<nonce_size>();
    std::array<Byte, tag_size> tag{};
    lock(message, tag, fixed_key, fixed_nonce, {});
    check(message == from_hex("a0"), "XChaCha20 ciphertext mismatch");
    check(std::ranges::equal(tag, from_hex("374190382975907a68e8a341faa0772a")),
          "Poly1305 tag mismatch");
    Bytes recovered(message.size());
    unlock(recovered, message, tag, fixed_key, fixed_nonce, {});
    check(recovered == from_hex("86"), "XChaCha20-Poly1305 unlock mismatch");
}
