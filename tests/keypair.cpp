#include "kem.hpp"
#include "secure_memory.hpp"
#include "support.hpp"

int main() {
    using namespace savedata;
    using namespace savedata::test;
    using namespace savedata::detail;

    TestRandom random;
    const auto keys = generate_keypair(random.source());
    check(keys.public_key.size() == public_key_size, "public key size");
    check(keys.secret_key.size() == secret_key_size, "secret key size");

    Secret<shared_secret_size> sender;
    Secret<shared_secret_size> recipient;
    const auto ciphertext = encapsulate(keys.public_key, random.source(), sender.bytes);
    decapsulate(keys.secret_key, ciphertext, recipient.bytes);
    check(sender.bytes == recipient.bytes, "KEM shared secrets differ");

    TestRandom different{2};
    const auto wrong = generate_keypair(different.source());
    check(keys.secret_key != wrong.secret_key, "two RNGs produced identical keys");
    const auto encrypted = encode(Bytes{42}, keys.public_key, random.source());
    rejects<std::runtime_error>([&] { (void)decode(encrypted, wrong.secret_key); },
                                "accepted a wrong secret key");

    rejects<std::invalid_argument>(
        [&] { (void)encode({}, ByteView(keys.public_key).subspan(1), random.source()); },
        "accepted a short public key");
    rejects<std::invalid_argument>([&] { (void)decode(encrypted, {}); }, "accepted an empty key");
}
