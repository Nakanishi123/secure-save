#include <array>

#include "support.hpp"

int main() {
    using namespace savedata;
    using namespace savedata::test;

    TestRandom random;
    const auto keys = generate_keypair(random.source());
    Bytes noise(1024 * 1024);
    TestRandom::fill(&random, noise.data(), noise.size());
    const std::array inputs{Bytes{}, Bytes{0xff}, Bytes{0, 1, 2, 3, 255}, std::move(noise),
                            Bytes(64 * 1024 * 1024, 0xa5)};
    for (const auto& input : inputs) {
        const auto encoded = encode(input, keys.public_key, random.source());
        check(decode(encoded, keys.secret_key) == input, "round trip failed");
    }

    const Bytes input{1, 2, 3};
    const auto first = encode(input, keys.public_key, random.source());
    const auto second = encode(input, keys.public_key, random.source());
    check(first != second, "repeated encryption reused the frame");
    check(!std::ranges::equal(ByteView(first).subspan<8, 96>(), ByteView(second).subspan<8, 96>()),
          "repeated encryption reused the KEM ciphertext");
    check(!std::ranges::equal(ByteView(first).subspan<104, 24>(),
                              ByteView(second).subspan<104, 24>()),
          "repeated encryption reused the nonce");
}
