find_package(Threads REQUIRED)
foreach(test IN ITEMS roundtrip keypair random tampering malformed compression compatibility known_answer)
    add_executable(savedata_test_${test} "${test}.cpp")
    target_link_libraries(savedata_test_${test} PRIVATE savedata)
    target_include_directories(savedata_test_${test} PRIVATE
        "${PROJECT_SOURCE_DIR}/src" "${savedata_generated}"
        "${monocypher_dir}/src" "${monocypher_dir}/src/optional")
    set_target_properties(savedata_test_${test} PROPERTIES CXX_EXTENSIONS NO)
    add_test(NAME savedata.${test} COMMAND savedata_test_${test})
endforeach()
target_link_libraries(savedata_test_random PRIVATE Threads::Threads)

add_executable(savedata_test_mceliece_kat mceliece_kat.c)
target_link_libraries(savedata_test_mceliece_kat PRIVATE savedata)
target_include_directories(savedata_test_mceliece_kat PRIVATE
    "${PROJECT_SOURCE_DIR}/src" "${savedata_generated}" "${monocypher_dir}/src")
savedata_force_include(savedata_test_mceliece_kat "${mono_namespace}")
set_target_properties(savedata_test_mceliece_kat PROPERTIES C_STANDARD 11 C_EXTENSIONS NO)
add_test(NAME savedata.mceliece_kat COMMAND savedata_test_mceliece_kat)

add_executable(savedata_test_monocypher
    "${monocypher_dir}/tests/tis-ci.c" "${monocypher_dir}/tests/utils.c")
target_include_directories(savedata_test_monocypher PRIVATE
    "${monocypher_dir}/src" "${monocypher_dir}/src/optional")
savedata_vendor(savedata_test_monocypher "${mono_namespace}")
target_link_libraries(savedata_test_monocypher PRIVATE savedata)
add_test(NAME savedata.monocypher_upstream COMMAND savedata_test_monocypher)
