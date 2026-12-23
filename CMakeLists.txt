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

function(add_century_cartridge TARGET_NAME FAMILY_DIR SOURCE_FILE PILLAR_JSON_ARRAY)
    add_library(${TARGET_NAME} SHARED ${SOURCE_FILE})
    target_include_directories(${TARGET_NAME} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${SENTINEL_SDK_INCLUDE_DIR}
    )
    target_link_libraries(${TARGET_NAME} PRIVATE SentinelCenturyPillars::sentinel_century_pillars)
    set_target_properties(${TARGET_NAME} PROPERTIES PREFIX "" OUTPUT_NAME "${TARGET_NAME}")

    set(_manifest_path "${CMAKE_CURRENT_BINARY_DIR}/manifests/${FAMILY_DIR}/manifest.json")
    file(WRITE "${_manifest_path}"
"{\n  \"cartridge_id\": \"org.aryorithm.cartridge.${FAMILY_DIR}\",\n  \"version\": \"1.0.0\",\n  \"maturity\": \"L2\",\n  \"plugin_file\": \"${TARGET_NAME}.so\",\n  \"pillar_ids\": ${PILLAR_JSON_ARRAY},\n  \"sdk_dependency\": \"SentinelCenturyPillars >= 1.0.0\",\n  \"plugin_abi\": \"ARYOSDK1 (1.0.0)\",\n  \"wire_magic\": \"0x54524143\",\n  \"sla_target_ns\": 120,\n  \"hot_path_heap_alloc_bytes\": 0\n}\n")

    install(TARGETS ${TARGET_NAME}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}/sentinel-cartridges/${FAMILY_DIR}
    )
    install(FILES "${_manifest_path}"
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/sentinel-cartridges/${FAMILY_DIR}
    )
endfunction()

# Wave 1 (40 Pillars)
add_century_cartridge(core_trust_formal_plugin core_trust_formal plugins/core_trust_formal_plugin.cpp
    "[\"P06\",\"P07\",\"P09\",\"P11\",\"P15\",\"P16\",\"P50\",\"P100\"]")
add_century_cartridge(energy_nuclear_plugin    energy_nuclear    plugins/energy_nuclear_plugin.cpp
    "[\"P23\",\"P37\",\"P52\",\"P53\",\"P60\",\"P67\",\"P74\",\"P75\",\"P76\",\"P77\",\"P78\"]")
add_century_cartridge(aerospace_orbital_plugin aerospace_orbital plugins/aerospace_orbital_plugin.cpp
    "[\"P13\",\"P19\",\"P20\",\"P24\",\"P28\",\"P30\",\"P32\",\"P35\",\"P40\",\"P44\",\"P49\",\"P54\",\"P56\",\"P59\",\"P62\",\"P63\",\"P79\",\"P80\",\"P81\",\"P82\",\"P83\"]")

# Wave 2 (53 Pillars)
add_century_cartridge(robotics_transit_plugin  robotics_transit  plugins/robotics_transit_plugin.cpp
    "[\"P25\",\"P38\",\"P46\",\"P47\",\"P58\",\"P65\",\"P84\",\"P85\",\"P86\",\"P87\",\"P88\",\"P89\"]")
add_century_cartridge(telecom_quantum_plugin   telecom_quantum   plugins/telecom_quantum_plugin.cpp
    "[\"P05\",\"P08\",\"P10\",\"P12\",\"P22\",\"P27\",\"P39\",\"P42\",\"P43\",\"P51\",\"P57\",\"P61\",\"P66\",\"P68\",\"P69\",\"P70\",\"P71\",\"P72\",\"P73\",\"P97\",\"P99\"]")
add_century_cartridge(bio_water_fab_plugin     bio_water_fab     plugins/bio_water_fab_plugin.cpp
    "[\"P14\",\"P17\",\"P18\",\"P21\",\"P26\",\"P29\",\"P33\",\"P34\",\"P36\",\"P48\",\"P55\",\"P64\",\"P90\",\"P91\",\"P92\",\"P93\",\"P94\",\"P95\",\"P96\",\"P98\"]")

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

add_executable(test_cartridges_wave2 tests/test_cartridges_wave2.cpp)
add_dependencies(test_cartridges_wave2
    robotics_transit_plugin telecom_quantum_plugin bio_water_fab_plugin)
target_include_directories(test_cartridges_wave2 PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${SENTINEL_SDK_INCLUDE_DIR}
)
target_compile_definitions(test_cartridges_wave2 PRIVATE
    CARTRIDGE_ROB_PATH="$<TARGET_FILE:robotics_transit_plugin>"
    CARTRIDGE_QNT_PATH="$<TARGET_FILE:telecom_quantum_plugin>"
    CARTRIDGE_BIO_PATH="$<TARGET_FILE:bio_water_fab_plugin>"
)
target_link_libraries(test_cartridges_wave2 PRIVATE ${CMAKE_DL_LIBS})
add_test(NAME TestCartridgesWave2 COMMAND test_cartridges_wave2)