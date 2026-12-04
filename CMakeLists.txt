cmake_minimum_required(VERSION 3.20)
project(SaveData VERSION 1.0.0 LANGUAGES CXX)

option(SAVEDATA_BUILD_TESTS "Build SaveData tests" OFF)

set(monocypher_dir "${CMAKE_CURRENT_SOURCE_DIR}/third_party/monocypher/src")
set(monocypher_source "${monocypher_dir}/monocypher.c")
if(NOT EXISTS "${monocypher_source}")
    message(FATAL_ERROR "Monocypher sources are missing. Run git submodule update --init.")
endif()

# Use Monocypher's C++ namespace to avoid symbol collisions in the static archive.
set_source_files_properties("${monocypher_source}" PROPERTIES LANGUAGE CXX)
add_library(savedata STATIC src/savedata.cpp "${monocypher_source}")
target_compile_features(savedata PUBLIC cxx_std_20)
target_compile_definitions(savedata PRIVATE MONOCYPHER_CPP_NAMESPACE=savedata_monocypher)
target_include_directories(savedata
    PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
    PRIVATE "${monocypher_dir}")
set_target_properties(savedata PROPERTIES CXX_EXTENSIONS NO POSITION_INDEPENDENT_CODE ON)

if(SAVEDATA_BUILD_TESTS)
    enable_testing()
    add_executable(savedata_test tests/savedata.cpp)
    target_link_libraries(savedata_test PRIVATE savedata)
    set_target_properties(savedata_test PROPERTIES CXX_EXTENSIONS NO)
    add_test(NAME savedata.crypto COMMAND savedata_test)
endif()
