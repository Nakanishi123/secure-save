#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <savedata/savedata.hpp>
#include <source_location>
#include <stdexcept>
#include <string>
#include <string_view>

namespace savedata::test {

inline void check(bool condition, std::string_view message,
                  std::source_location location = std::source_location::current()) {
    if (!condition) {
        throw std::runtime_error(std::string(location.file_name()) + ":" +
                                 std::to_string(location.line()) + ": " + std::string(message));
    }
}

template <class Error, class Function>
void rejects(Function operation, std::string_view message,
             std::source_location location = std::source_location::current()) {
    try {
        operation();
    } catch (const Error&) {
        return;
    }
    check(false, message, location);
}

// Deterministic test data only.
struct TestRandom {
    std::uint64_t state = 1;
    std::size_t calls = 0;

    [[nodiscard]] RandomSource source() { return {fill, this}; }

    static bool fill(void* context, Byte* output, std::size_t size) {
        auto& self = *static_cast<TestRandom*>(context);
        ++self.calls;
        for (auto& byte : MutableByteView(output, size)) {
            self.state ^= self.state << 13;
            self.state ^= self.state >> 7;
            self.state ^= self.state << 17;
            byte = static_cast<Byte>(self.state);
        }
        return true;
    }
};

inline Bytes from_hex(std::string_view hex) {
    check(hex.size() % 2 == 0, "invalid hex length");
    constexpr std::string_view digits = "0123456789abcdef";
    Bytes bytes;
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const auto high = digits.find(hex[i]);
        const auto low = digits.find(hex[i + 1]);
        check(high < 16 && low < 16, "invalid hex byte");
        bytes.push_back(static_cast<Byte>(high * 16 + low));
    }
    return bytes;
}

}  // namespace savedata::test
