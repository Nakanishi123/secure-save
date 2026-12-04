#include "crypto.hpp"
#include "format.hpp"
#include "kem.hpp"
#include "secure_memory.hpp"
#include "support.hpp"

namespace {

using namespace savedata;
using namespace savedata::detail;

constexpr DecodeOptions limits{4096};

struct Fixture {
    KeyPair keys;
    Bytes encoded;
    Secret<aead_key_size> key;

    Fixture() {
        test::TestRandom random{0x53445654};
        keys = generate_keypair(random.source());
        encoded = encode({}, keys.public_key, random.source());
        const auto frame = read_frame(encoded, limits.max_output_size);
        Secret<shared_secret_size> shared;
        decapsulate(keys.secret_key, frame.kem_ciphertext, shared.bytes);
        derive_key(key.bytes, shared.bytes);
    }
};

void try_decode(ByteView data, ByteView secret_key) {
    Bytes plaintext;
    try {
        plaintext = decode(data, secret_key, limits);
    } catch (const std::invalid_argument&) {
        return;
    } catch (const std::length_error&) {
        return;
    } catch (const std::runtime_error&) {
        return;
    }
    test::check(plaintext.size() <= limits.max_output_size, "decode limit exceeded");
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    static const Fixture fixture;
    const ByteView input(data, size);
    if (input.empty()) {
        return 0;
    }
    if (input.front() == 0) {
        try_decode(input.subspan(1), fixture.keys.secret_key);
    } else {
        Bytes encoded(fixture.encoded.begin(), fixture.encoded.begin() + header_size);
        encoded.insert(encoded.end(), input.begin() + 1, input.end());
        auto wire = MutableByteView(encoded);
        const auto aad = wire.first<aad_size>();
        lock(wire.subspan<header_size>(), wire.subspan<aad_size, tag_size>(), fixture.key.bytes,
             aad.last<nonce_size>(), aad);
        try_decode(encoded, fixture.keys.secret_key);
    }
    return 0;
}
