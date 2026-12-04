set(savedata_generated "${CMAKE_CURRENT_BINARY_DIR}/savedata_generated")
file(MAKE_DIRECTORY "${savedata_generated}")

set(monocypher_dir "${CMAKE_CURRENT_SOURCE_DIR}/third_party/monocypher")
if(NOT EXISTS "${monocypher_dir}/src/monocypher.c")
    message(FATAL_ERROR "Monocypher sources are missing. Run git submodule update --init first.")
endif()
set(mono_namespace "${savedata_generated}/monocypher_namespace.h")
set(mono_definitions "#pragma once\n")
foreach(header IN ITEMS monocypher.h optional/monocypher-ed25519.h)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${monocypher_dir}/src/${header}")
    file(STRINGS "${monocypher_dir}/src/${header}" declarations
        REGEX "^(void|int|uint[0-9]+_t|extern const [a-z0-9_]+)[ 	]+crypto_")
    foreach(declaration IN LISTS declarations)
        string(REGEX REPLACE "^[a-z0-9_ ]+[ 	]+(crypto_[a-z0-9_]+)[ (;].*$" "\\1" symbol "${declaration}")
        string(APPEND mono_definitions "#define ${symbol} savedata_mono_${symbol}\n")
    endforeach()
endforeach()
file(CONFIGURE OUTPUT "${mono_namespace}" CONTENT "${mono_definitions}")

add_library(savedata_monocypher OBJECT
    "${monocypher_dir}/src/monocypher.c"
    "${monocypher_dir}/src/optional/monocypher-ed25519.c")
target_include_directories(savedata_monocypher PRIVATE "${monocypher_dir}/src")
savedata_vendor(savedata_monocypher "${mono_namespace}")
