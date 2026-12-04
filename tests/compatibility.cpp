#include "support.hpp"

// The wire fixture uses libmceliece's 348864 KEM, Python hmac/lzma, and libsodium AEAD.
// The applications under test reconstruct the fixture key from the same test-only seed.
int main() {
    using namespace savedata;
    using namespace savedata::test;
    TestRandom random{0x53445654};
    const auto keys = generate_keypair(random.source());
    const auto frame = from_hex(
        "5356445401010000d75fede0d260b0cfda33876e8da2895adf4a050036e248a13eb2f551d691"
        "3aa8ae8f9be28f14a28e2d2120b54d7781991a4bf55116c12d672fd43628fa693fc9195344e8"
        "c6fdfdf02f160111e64c79cd599b3b92592022799c85ff43a397f40700010203040506070809"
        "0a0b0c0d0e0f10111213141516170c37a9859680fe0a27263665022e70b5c08202ea7c093868"
        "de3ab96c2efe6eef212e3cdabcb50a60929d85573e552c42c158f2688da38573186b07e6b62a"
        "9a1a0c149b51f5");
    const auto expected = from_hex("536176654461746120763100696e646570656e64656e74206672616d65ff");
    check(decode(frame, keys.secret_key) == expected,
          "failed to read an independently assembled v1 frame");
}
