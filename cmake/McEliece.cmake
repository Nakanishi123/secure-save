set(mceliece_dir "${CMAKE_CURRENT_SOURCE_DIR}/third_party/libmceliece-20260622")
set(mceliece_gen "${savedata_generated}/mceliece")
set(kem_dir "${mceliece_dir}/crypto_kem/348864")
file(MAKE_DIRECTORY "${mceliece_gen}")

# Some vec files are upstream symlinks to shared scalar files under avx.
# Copy from their canonical paths so Git checkouts without symlinks also work.
foreach(file IN ITEMS benes.c benes.h bm.c bm.h consts.data controlbits.c decrypt.c decrypt.h
        encrypt.c encrypt.h fft.c fft.h fft_consts.h fft_powers.h fft_scalars_2x.h fft_tr.c
        fft_tr.h kem_dec.c kem_enc.c kem_keypair.c operations.h pk_gen.c powers.data scalars_2x.data
        shared-fft_consts.c shared-fft_powers.c shared-fft_scalars_2x.c sk_gen.c transpose.h util.h
        vec.c vec.h)
    configure_file("${kem_dir}/vec/${file}" "${mceliece_gen}/${file}" COPYONLY)
    if(file MATCHES "\\.c$")
        list(APPEND kem_sources "${mceliece_gen}/${file}")
    endif()
endforeach()
foreach(file IN ITEMS controlbits.h fft_scalars.h gf.c gf.h gf_2m_mul.c gf_2m_mul2.c gf_2mt_mul.c
        gf_params.h hash.h params.h pk_gen.h scalars.data shared-fft_scalars.c sk_gen.h)
    configure_file("${kem_dir}/avx/${file}" "${mceliece_gen}/${file}" COPYONLY)
    if(file MATCHES "\\.c$")
        list(APPEND kem_sources "${mceliece_gen}/${file}")
    endif()
endforeach()

set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${mceliece_dir}/api")
file(STRINGS "${mceliece_dir}/api" kem_sizes REGEX "^#define crypto_kem_348864_[A-Z]+ [0-9]+$")
string(JOIN "\n" kem_sizes ${kem_sizes})
file(CONFIGURE OUTPUT "${savedata_generated}/mceliece_sizes.h" CONTENT "${kem_sizes}\n")

foreach(bits IN ITEMS 8 16 32 64)
    foreach(sign IN ITEMS int uint)
        list(APPEND kem_sources "${mceliece_dir}/cryptoint/${sign}${bits}_optblocker.c")
    endforeach()
endforeach()

file(CONFIGURE OUTPUT "${mceliece_gen}/crypto_sort.h" CONTENT
    "#pragma once\nvoid crypto_sort(void *, long long);\n")
file(CONFIGURE OUTPUT "${mceliece_gen}/crypto_xof.h" CONTENT
    "#pragma once\nvoid crypto_xof(unsigned char *, long long, const unsigned char *, long long);\n")
foreach(bits IN ITEMS 16 32 64)
    set(symbol "savedata_mceliece_sort_int${bits}")
    file(CONFIGURE OUTPUT "${mceliece_gen}/crypto_sort_int${bits}.h" CONTENT
        "#define crypto_sort_int${bits} ${symbol}\nvoid ${symbol}(void *, long long);\n")
    set(source "${mceliece_gen}/sort_int${bits}.c")
    file(CONFIGURE OUTPUT "${source}" CONTENT
        "#define crypto_sort ${symbol}\n#include \"${mceliece_dir}/crypto_sort/int${bits}/portable4/sort.c\"\n")
    list(APPEND kem_sources "${source}")
endforeach()
foreach(xof IN ITEMS shake256 bitwrite16)
    set(symbol "savedata_mceliece_xof_${xof}")
    file(CONFIGURE OUTPUT "${mceliece_gen}/crypto_xof_${xof}.h" CONTENT
        "#define crypto_xof_${xof} ${symbol}\nvoid ${symbol}(unsigned char *, long long, const unsigned char *, long long);\n")
    if(xof STREQUAL "shake256")
        set(upstream "shake256/unrollround/shake256.c")
    else()
        set(upstream "bitwrite16/ref/write.c")
    endif()
    set(source "${mceliece_gen}/${xof}.c")
    file(CONFIGURE OUTPUT "${source}" CONTENT
        "#define crypto_xof ${symbol}\n#include \"${mceliece_dir}/crypto_xof/${upstream}\"\n")
    list(APPEND kem_sources "${source}")
endforeach()

add_library(savedata_mceliece OBJECT ${kem_sources})
target_include_directories(savedata_mceliece PRIVATE
    "${mceliece_gen}" "${mceliece_dir}/cryptoint" "${mceliece_dir}/include-build"
    "${monocypher_dir}/src" "${CMAKE_CURRENT_SOURCE_DIR}/src")
savedata_vendor(savedata_mceliece "${CMAKE_CURRENT_SOURCE_DIR}/src/mceliece_namespace.h" "${mono_namespace}")
if(NOT MSVC)
    # Match the upstream C build's signed integer semantics.
    target_compile_options(savedata_mceliece PRIVATE -fwrapv)
endif()
