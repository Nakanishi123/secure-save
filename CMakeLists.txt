cmake_minimum_required(VERSION 3.20)
project(SaveData VERSION 1.0.0 LANGUAGES C CXX)

option(SAVEDATA_BUILD_TESTS "Build SaveData tests" OFF)

function(savedata_force_include target)
    foreach(header IN LISTS ARGN)
        if(MSVC)
            target_compile_options(${target} PRIVATE "/FI${header}")
        else()
            target_compile_options(${target} PRIVATE "SHELL:-include \"${header}\"")
        endif()
    endforeach()
endfunction()

function(savedata_vendor target)
    set_target_properties(${target} PROPERTIES
        C_STANDARD 11 C_STANDARD_REQUIRED YES C_EXTENSIONS NO
        POSITION_INDEPENDENT_CODE ON C_VISIBILITY_PRESET hidden)
    savedata_force_include(${target} ${ARGN})
endfunction()

include(cmake/Monocypher.cmake)
include(cmake/Lzma.cmake)
include(cmake/McEliece.cmake)

add_library(savedata STATIC
    src/savedata.cpp src/compression.cpp src/kem.cpp src/crypto.cpp
    src/random.cpp src/format.cpp src/secure_memory.cpp
    $<TARGET_OBJECTS:savedata_monocypher>
    $<TARGET_OBJECTS:savedata_lzma>
    $<TARGET_OBJECTS:savedata_mceliece>)
savedata_force_include(savedata "${mono_namespace}" "${lzma_namespace}")
target_compile_features(savedata PUBLIC cxx_std_20)
target_include_directories(savedata PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>")
target_include_directories(savedata PRIVATE
    "${savedata_generated}" "${monocypher_dir}/src" "${monocypher_dir}/src/optional" "${lzma_dir}")
set_target_properties(savedata PROPERTIES CXX_EXTENSIONS NO POSITION_INDEPENDENT_CODE ON)

if(SAVEDATA_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
