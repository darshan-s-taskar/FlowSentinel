cmake_minimum_required(VERSION 3.16)

project(DPIEngine
    VERSION 0.1.0
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(dpi_core
    src/types.cpp
    src/pcap_reader.cpp
    src/pcap_writer.cpp
    src/packet_parser.cpp
    src/sni_extractor.cpp
    src/rule_manager.cpp
    src/load_balancer.cpp
    src/fast_path.cpp
    src/dpi_engine.cpp
)

target_include_directories(dpi_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

if(MSVC)
    target_compile_options(dpi_core PRIVATE /W4)
else()
    target_compile_options(dpi_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(dpi_simple src/main_working.cpp)
target_link_libraries(dpi_simple PRIVATE dpi_core)

add_executable(dpi_engine src/dpi_mt.cpp)
target_link_libraries(dpi_engine PRIVATE dpi_core)

option(DPI_BUILD_TESTS "Build scaffold smoke tests" ON)

if(DPI_BUILD_TESTS)
    enable_testing()

    add_executable(dpi_tests tests/scaffold_smoke.cpp)
    target_link_libraries(dpi_tests PRIVATE dpi_core)

    add_test(NAME scaffold_smoke COMMAND dpi_tests)
endif()
