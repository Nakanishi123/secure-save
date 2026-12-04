#include <array>

#include "support.hpp"

int main() {
    using namespace savedata;
    using namespace savedata::test;
    TestRandom random;
    const auto keys = generate_keypair(random.source());
    const auto encoded = encode(Bytes{1, 2, 3}, keys.public_key, random.source());

    for (const auto offset : std::array<std::size_t, 5>{0, 4, 5, 6, 7}) {
        auto changed = encoded;
        changed[offset] ^= 0x80;
        rejects<std::invalid_argument>([&] { (void)decode(changed, keys.secret_key); },
                                       "accepted a changed header");
    }
    for (const auto offset : std::array<std::size_t, 5>{8, 104, 128, 144, encoded.size() - 1}) {
        auto changed = encoded;
        changed[offset] ^= 0x80;
        rejects<std::runtime_error>([&] { (void)decode(changed, keys.secret_key); },
                                    "accepted tampered authenticated bytes");
    }
}
