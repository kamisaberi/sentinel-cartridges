cmake_minimum_required(VERSION 3.20)
project(sentinel_cartridges VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(-O3 -Wall -Wextra -Wpedantic -Werror)
endif()

include(GNUInstallDirs)
find_package(SentinelCenturyPillars REQUIRED PATHS /usr/local/lib/cmake/SentinelCenturyPillars)
set(SENTINEL_SDK_INCLUDE_DIR "/home/kami/blackbox-sentinel/include")

function(add_century_cartridge TARGET_NAME FAMILY_DIR SOURCE_FILE)
    add_library(${TARGET_NAME} SHARED ${SOURCE_FILE})
    target_include_directories(${TARGET_NAME} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${SENTINEL_SDK_INCLUDE_DIR}
    )
    target_link_libraries(${TARGET_NAME} PRIVATE SentinelCenturyPillars::sentinel_century_pillars)
    set_target_properties(${TARGET_NAME} PROPERTIES PREFIX "" OUTPUT_NAME "${TARGET_NAME}")
    install(TARGETS ${TARGET_NAME}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}/sentinel-cartridges/${FAMILY_DIR}
    )
endfunction()

add_century_cartridge(core_trust_formal_plugin core_trust_formal plugins/core_trust_formal_plugin.cpp)
add_century_cartridge(energy_nuclear_plugin    energy_nuclear    plugins/energy_nuclear_plugin.cpp)
add_century_cartridge(aerospace_orbital_plugin aerospace_orbital plugins/aerospace_orbital_plugin.cpp)

enable_testing()

add_executable(test_cartridges_wave1 tests/test_cartridges_wave1.cpp)
add_dependencies(test_cartridges_wave1
    core_trust_formal_plugin energy_nuclear_plugin aerospace_orbital_plugin)
target_include_directories(test_cartridges_wave1 PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${SENTINEL_SDK_INCLUDE_DIR}
)
target_compile_definitions(test_cartridges_wave1 PRIVATE
    CARTRIDGE_CTF_PATH="$<TARGET_FILE:core_trust_formal_plugin>"
    CARTRIDGE_ENG_PATH="$<TARGET_FILE:energy_nuclear_plugin>"
    CARTRIDGE_AERO_PATH="$<TARGET_FILE:aerospace_orbital_plugin>"
)
target_link_libraries(test_cartridges_wave1 PRIVATE ${CMAKE_DL_LIBS})
add_test(NAME TestCartridgesWave1 COMMAND test_cartridges_wave1)