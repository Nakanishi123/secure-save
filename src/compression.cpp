#include "compression.hpp"

#include <algorithm>
#include <cstdlib>
#include <new>
#include <stdexcept>

#include "LzmaDec.h"
#include "LzmaEnc.h"
#include "secure_memory.hpp"

namespace savedata::detail {
namespace {

static_assert(LZMA_PROPS_SIZE == lzma_properties_size);
static_assert(sizeof(std::size_t) >= 4);

// The one-shot decoder uses the output buffer as its dictionary. This separate limit
// caps the SDK's probability table allocation even for adversarial authenticated properties.
constexpr std::size_t decoder_budget = 1024 * 1024;
constexpr std::size_t encoder_budget = 768 * std::size_t{1024 * 1024};

struct LzmaAllocator : ISzAlloc {
    explicit LzmaAllocator(std::size_t budget)
        : ISzAlloc{allocate, deallocate}, remaining(budget) {}

    mutable std::size_t remaining;

   private:
    struct alignas(std::max_align_t) Allocation {
        std::size_t size;
    };

    static void* allocate(ISzAllocPtr self, std::size_t size) noexcept {
        auto& allocator = *static_cast<const LzmaAllocator*>(self);
        if (size == 0 || allocator.remaining < sizeof(Allocation) ||
            size > allocator.remaining - sizeof(Allocation)) {
            return nullptr;
        }
        const auto total = sizeof(Allocation) + size;
        auto* memory = std::malloc(total);
        if (memory == nullptr) {
            return nullptr;
        }
        auto* header = new (memory) Allocation{size};
        allocator.remaining -= total;
        return header + 1;
    }

    static void deallocate(ISzAllocPtr self, void* address) noexcept {
        if (address == nullptr) {
            return;
        }
        auto* header = static_cast<Allocation*>(address) - 1;
        auto& allocator = *static_cast<const LzmaAllocator*>(self);
        allocator.remaining += sizeof(Allocation) + header->size;
        wipe(address, header->size);
        std::free(header);
    }
};

}  // namespace

void validate_compression_level(int level) {
    if (level < 0 || level > 9) {
        throw std::invalid_argument("LZMA compression level must be between 0 and 9");
    }
}

Bytes compress(ByteView data, int level, LzmaProperties& properties) {
    CLzmaEncProps options{};
    LzmaEncProps_Init(&options);
    options.level = level;
    options.numThreads = 1;
    options.reduceSize = data.size();
    LzmaEncProps_Normalize(&options);
    options.dictSize = std::min(options.dictSize, static_cast<UInt32>(max_dictionary_size));

    const auto max_capacity = compressed_limit(data.size());
    auto capacity = data.size() + data.size() / 16 + 65536;
    const Byte empty_input = 0;
    const auto* input = data.empty() ? &empty_input : data.data();
    LzmaAllocator allocator(encoder_budget);

    for (;;) {
        Bytes compressed(capacity);
        WipeGuard guard(compressed);
        auto compressed_size = compressed.size();
        auto properties_size = properties.size();
        const auto result =
            LzmaEncode(compressed.data(), &compressed_size, input, data.size(), &options,
                       properties.data(), &properties_size, 1, nullptr, &allocator, &allocator);
        if (result == SZ_OK && properties_size == properties.size()) {
            guard.release();
            compressed.resize(compressed_size);
            return compressed;
        }
        if (result != SZ_ERROR_OUTPUT_EOF || capacity == max_capacity) {
            throw std::runtime_error("SaveData LZMA compression failed");
        }
        capacity = max_capacity;
    }
}

Bytes decompress(ByteView compressed, std::span<const Byte, lzma_properties_size> properties,
                 std::size_t expected_size) {
    CLzmaProps decoded_properties{};
    if (LzmaProps_Decode(&decoded_properties, properties.data(), lzma_properties_size) != SZ_OK) {
        throw std::runtime_error("Invalid SaveData LZMA properties");
    }
    if (decoded_properties.dicSize > max_dictionary_size) {
        throw std::length_error("SaveData LZMA dictionary limit exceeded");
    }

    Bytes output(expected_size);
    WipeGuard guard(output);
    Byte empty_output = 0;
    auto* destination = output.empty() ? &empty_output : output.data();
    auto output_size = output.size();
    auto input_size = compressed.size();
    ELzmaStatus status = LZMA_STATUS_NOT_SPECIFIED;
    LzmaAllocator allocator(decoder_budget);
    const auto result =
        LzmaDecode(destination, &output_size, compressed.data(), &input_size, properties.data(),
                   lzma_properties_size, LZMA_FINISH_END, &status, &allocator);
    if (result != SZ_OK || output_size != expected_size || input_size != compressed.size() ||
        (status != LZMA_STATUS_FINISHED_WITH_MARK &&
         status != LZMA_STATUS_MAYBE_FINISHED_WITHOUT_MARK)) {
        throw std::runtime_error("Invalid SaveData LZMA stream");
    }
    guard.release();
    return output;
}

}  // namespace savedata::detail
