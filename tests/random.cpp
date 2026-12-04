#include <exception>
#include <thread>

#include "support.hpp"

namespace {
using namespace savedata;
using namespace savedata::test;

struct FailingRandom {
    TestRandom random;
    std::size_t fail_on_call = 1;
    bool fail_on_nonce = false;
    bool fail_on_retry = false;
    bool throw_on_failure = false;

    static bool fill(void* context, Byte* output, std::size_t size) {
        auto& self = *static_cast<FailingRandom*>(context);
        if (self.fail_on_retry && self.random.calls == 0) {
            // A buffer full of zeros forces gen_e to reject duplicate positions.
            std::ranges::fill(MutableByteView(output, size), 0);
            ++self.random.calls;
            return true;
        }
        const bool ok = TestRandom::fill(&self.random, output, size);
        if ((self.fail_on_nonce && size == 24) || self.random.calls == self.fail_on_call) {
            if (self.throw_on_failure) {
                throw std::runtime_error("test callback exception");
            }
            return false;
        }
        return ok;
    }
};

Bytes concurrent_work(std::uint64_t seed) {
    TestRandom random{seed};
    const auto keys = generate_keypair(random.source());
    const Bytes input{1, 2, 3, 4, 5};
    const auto encrypted = encode(input, keys.public_key, random.source());
    check(decode(encrypted, keys.secret_key) == input, "concurrent round trip failed");
    return encrypted;
}

}  // namespace

int main() {
    TestRandom random;
    const auto keys = generate_keypair(random.source());
    rejects<std::invalid_argument>([] { (void)generate_keypair({}); }, "accepted null RNG");
    rejects<std::invalid_argument>([&] { (void)encode({}, keys.public_key, {}); },
                                   "accepted null RNG");

    for (const bool throws : {false, true}) {
        FailingRandom failure;
        failure.throw_on_failure = throws;
        rejects<std::runtime_error>(
            [&] { (void)generate_keypair({FailingRandom::fill, &failure}); },
            "keygen ignored failure");
        check(failure.random.calls == 1, "keygen retried after RNG failure");
        failure.random.calls = 0;
        rejects<std::runtime_error>(
            [&] { (void)encode({}, keys.public_key, {FailingRandom::fill, &failure}); },
            "encapsulation ignored failure");
        check(failure.random.calls == 1, "encapsulation retried after RNG failure");
    }
    FailingRandom retry;
    retry.fail_on_call = 2;
    retry.fail_on_retry = true;
    rejects<std::runtime_error>(
        [&] { (void)encode({}, keys.public_key, {FailingRandom::fill, &retry}); },
        "encapsulation retried a failed RNG");
    check(retry.random.calls == 2, "wrong RNG call count for rejected error vector");

    FailingRandom nonce;
    nonce.fail_on_call = 0;
    nonce.fail_on_nonce = true;
    rejects<std::runtime_error>(
        [&] { (void)encode({}, keys.public_key, {FailingRandom::fill, &nonce}); },
        "nonce generation ignored failure");

    Bytes first;
    std::exception_ptr first_error;
    std::jthread worker([&] {
        try {
            first = concurrent_work(10);
        } catch (...) {
            first_error = std::current_exception();
        }
    });
    const auto second = concurrent_work(20);
    worker.join();
    if (first_error) {
        std::rethrow_exception(first_error);
    }
    check(first == concurrent_work(10) && second == concurrent_work(20),
          "concurrent operations interfered with independent RNGs");
}
