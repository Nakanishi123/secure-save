#include <array>
#include <cstddef>
#include <savedata/savedata.hpp>
#include <stdexcept>
#include <string_view>

namespace {

using savedata::Bytes;
using savedata::ByteView;
using savedata::decrypt;
using savedata::encrypt;
using savedata::encrypted_overhead;
using savedata::key_size;
using savedata::seed_size;

void check(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template <class Error, class Operation>
void rejects(Operation operation, const char* message) {
    try {
        operation();
    } catch (const Error&) {
        return;
    }
    check(false, message);
}

Bytes from_hex(std::string_view hex) {
    check(hex.size() % 2 == 0, "invalid hex length");
    constexpr std::string_view digits = "0123456789abcdef";
    Bytes bytes;
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const auto high = digits.find(hex[i]);
        const auto low = digits.find(hex[i + 1]);
        check(high < 16 && low < 16, "invalid hex byte");
        bytes.push_back(static_cast<savedata::Byte>(high * 16 + low));
    }
    return bytes;
}

void check_known_answers(ByteView key) {
    // Generated independently using Python hashlib and libsodium's XChaCha20-Poly1305.
    const auto empty_seed = from_hex("000102030405060708090a0b0c0d0e0f1011121314151617");
    const auto empty_wire = from_hex(
        "da9ff05f4dc421338fca895fdda9edfc21042095f75b8693"
        "09af3dd7957c3e817c9b435508d329b4");
    check(encrypt({}, key, empty_seed) == empty_wire, "zero-iteration vector mismatch");
    check(decrypt(empty_wire, key).empty(), "empty ciphertext did not decrypt to empty data");

    const auto seed = from_hex("0102030405060708090a0b0c0d0e0f101112131415161718");
    const auto data = from_hex("000306090c0f1215181b1e2124272a2d303336393c3f4245484b4e5154575a");
    const auto wire = from_hex(
        "fcb1d4d3e7594d67512cb130ed8ab68e19cc19c1f288d6529"
        "c1d7b0155e01943f6f1ae4d6642897fb"
        "e1e9eff95a58055b028af97a5c9e7cd4166d4672541c708c0e487d1db7b6a");
    check(encrypt(data, key, seed) == wire, "ten-iteration vector mismatch");
    check(decrypt(wire, key) == data, "fixed ciphertext failed to decrypt");
}

void check_roundtrips(ByteView key) {
    std::array<savedata::Byte, seed_size> seed{};
    for (const auto size : std::array<std::size_t, 6>{0, 1, 63, 64, 65, 1024 * 1024}) {
        const Bytes data(size, 0xa5);
        const auto wire = encrypt(data, key, seed);
        check(wire.size() == size + encrypted_overhead, "incorrect encrypted size");
        check(decrypt(wire, key) == data, "round trip failed");
        ++seed.front();
    }
}

void check_rejections(const Bytes& key) {
    const Bytes seed(seed_size, 0x7f);
    const auto wire = encrypt(Bytes{0x00, 0x80, 0xff}, key, seed);
    for (std::size_t i = 0; i < wire.size(); ++i) {
        auto altered = wire;
        altered[i] ^= 0x80;
        rejects<std::runtime_error>([&] { (void)decrypt(altered, key); }, "accepted tampered data");
    }

    for (std::size_t size = 0; size < encrypted_overhead; ++size) {
        rejects<std::invalid_argument>([&] { (void)decrypt(ByteView(wire).first(size), key); },
                                       "accepted data shorter than 40 bytes");
    }
    for (std::size_t size = encrypted_overhead; size < wire.size(); ++size) {
        rejects<std::runtime_error>([&] { (void)decrypt(ByteView(wire).first(size), key); },
                                    "accepted truncated ciphertext");
    }

    auto extended = wire;
    extended.push_back(0);
    rejects<std::runtime_error>([&] { (void)decrypt(extended, key); }, "accepted appended data");

    auto wrong_key = key;
    wrong_key.front() ^= 1;
    rejects<std::runtime_error>([&] { (void)decrypt(wire, wrong_key); }, "accepted wrong key");

    for (const auto size : std::array{key_size - 1, key_size + 1}) {
        const Bytes wrong_size_key(size);
        rejects<std::invalid_argument>([&] { (void)encrypt({}, wrong_size_key, seed); },
                                       "encrypt accepted wrong key size");
        rejects<std::invalid_argument>([&] { (void)decrypt(wire, wrong_size_key); },
                                       "decrypt accepted wrong key size");
    }
    for (const auto size : std::array{seed_size - 1, seed_size + 1}) {
        const Bytes wrong_size_seed(size);
        rejects<std::invalid_argument>([&] { (void)encrypt({}, key, wrong_size_seed); },
                                       "encrypt accepted wrong seed size");
    }
}

}  // namespace

int main() {
    const auto key = from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    check_known_answers(key);
    check_roundtrips(key);
    check_rejections(key);
}
