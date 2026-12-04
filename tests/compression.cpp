#include "compression.hpp"

#include "support.hpp"

int main() {
    using namespace savedata;
    using namespace savedata::test;
    using namespace savedata::detail;

    TestRandom random;
    Bytes noise(4096);
    TestRandom::fill(&random, noise.data(), noise.size());
    const Bytes repeated(8192, 1);
    const Bytes empty{};
    for (int level = 0; level <= 9; ++level) {
        for (const auto* input : {&empty, &repeated, static_cast<const Bytes*>(&noise)}) {
            LzmaProperties properties{};
            const auto compressed = compress(*input, level, properties);
            check(decompress(compressed, properties, input->size()) == *input,
                  "LZMA round trip failed");
            if (input == &noise) {
                check(compressed.size() > input->size(), "incompressible test did not expand");
            }
        }
    }
    const auto keys = generate_keypair(random.source());
    for (const auto level : {-1, 10}) {
        rejects<std::invalid_argument>(
            [&] { (void)encode({}, keys.public_key, random.source(), {level}); },
            "accepted invalid compression level");
    }
    const Bytes too_large(max_input_size + 1);
    rejects<std::length_error>([&] { (void)encode(too_large, keys.public_key, random.source()); },
                               "accepted oversized encode input");
    const auto encoded = encode(empty, keys.public_key, random.source());
    check(decode(encoded, keys.secret_key, {0}).empty(),
          "zero output limit rejected an empty save");
}
