#include "kem.hpp"

#include <stdexcept>

#include "mceliece_random.h"
#include "mceliece_sizes.h"
#include "random.hpp"
#include "secure_memory.hpp"

namespace savedata::detail {

static_assert(public_key_size == crypto_kem_348864_PUBLICKEYBYTES);
static_assert(secret_key_size == crypto_kem_348864_SECRETKEYBYTES);
static_assert(kem_ciphertext_size == crypto_kem_348864_CIPHERTEXTBYTES);
static_assert(shared_secret_size == crypto_kem_348864_BYTES);

void validate_public_key(ByteView public_key) {
    if (public_key.size() != public_key_size) {
        throw std::invalid_argument("Invalid Classic McEliece-348864 public key size");
    }
}

void validate_secret_key(ByteView secret_key) {
    if (secret_key.size() != secret_key_size) {
        throw std::invalid_argument("Invalid Classic McEliece-348864 secret key size");
    }
}

KemCiphertext encapsulate(ByteView public_key, RandomSource random,
                          std::span<Byte, shared_secret_size> shared_secret) {
    KemCiphertext ciphertext{};
    if (savedata_mceliece_operation_enc(ciphertext.data(), shared_secret.data(), public_key.data(),
                                        savedata_fill_kem_random, &random) != 0) {
        throw std::runtime_error("SaveData RNG failed during encapsulation");
    }
    return ciphertext;
}

void decapsulate(ByteView secret_key, std::span<const Byte, kem_ciphertext_size> ciphertext,
                 std::span<Byte, shared_secret_size> shared_secret) {
    // Implicit rejection also produces a shared secret. AEAD checks its validity.
    if (savedata_mceliece_operation_dec(shared_secret.data(), ciphertext.data(),
                                        secret_key.data()) != 0) {
        throw std::runtime_error("SaveData decapsulation failed");
    }
}

}  // namespace savedata::detail

namespace savedata {

KeyPair generate_keypair(RandomSource random) {
    using namespace detail;
    validate_random(random);
    KeyPair keys{Bytes(public_key_size), Bytes(secret_key_size)};
    WipeGuard guard(keys.secret_key);
    if (savedata_mceliece_operation_keypair(keys.public_key.data(), keys.secret_key.data(),
                                            savedata_fill_kem_random, &random) != 0) {
        throw std::runtime_error("SaveData RNG failed during key generation");
    }
    guard.release();
    return keys;
}

}  // namespace savedata
