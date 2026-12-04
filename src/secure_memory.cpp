#include "secure_memory.hpp"

#include "monocypher.h"

namespace savedata::detail {

void wipe(void* memory, std::size_t size) noexcept {
    if (size != 0) {
        crypto_wipe(memory, size);
    }
}

}  // namespace savedata::detail
