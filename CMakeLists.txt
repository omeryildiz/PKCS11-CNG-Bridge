cmake_minimum_required(VERSION 3.23)
project(PKCS11CNGBridge VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_path(PKCS11_INCLUDE_DIR pkcs11.h PATH_SUFFIXES softhsm p11-kit-1/p11-kit REQUIRED)

option(PKCS11_CNG_BUILD_TESTS "Build unit tests" ON)

add_library(pkcs11_bridge STATIC
    src/crypto/algorithm_registry.cpp
    src/pkcs11/backend.cpp
    src/pkcs11/error_mapper.cpp
    src/pkcs11/module_loader.cpp
)
target_include_directories(pkcs11_bridge PUBLIC include "${PKCS11_INCLUDE_DIR}")
target_compile_features(pkcs11_bridge PUBLIC cxx_std_17)
if(UNIX AND NOT APPLE)
  target_link_libraries(pkcs11_bridge PRIVATE dl)
endif()

if(MSVC)
  target_compile_options(pkcs11_bridge PRIVATE /W4 /permissive- /EHsc /GS /sdl)
else()
  target_compile_options(pkcs11_bridge PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
endif()

if(WIN32)
  target_compile_definitions(pkcs11_bridge PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
endif()

if(PKCS11_CNG_BUILD_TESTS)
  enable_testing()
  add_executable(pkcs11_bridge_tests tests/unit/algorithm_registry_tests.cpp)
  target_link_libraries(pkcs11_bridge_tests PRIVATE pkcs11_bridge)
  add_test(NAME pkcs11_bridge_tests COMMAND pkcs11_bridge_tests)
endif()


add_executable(bridge-cli tools/bridge_cli.cpp)
target_link_libraries(bridge-cli PRIVATE pkcs11_bridge)
if(PKCS11_CNG_BUILD_TESTS)
  add_executable(backend_tests tests/unit/backend_tests.cpp)
  target_link_libraries(backend_tests PRIVATE pkcs11_bridge)
  add_test(NAME backend_tests COMMAND backend_tests)
endif()

option(PKCS11_CNG_SOFTHSM_TESTS "Run isolated SoftHSM integration tests" OFF)
if(PKCS11_CNG_BUILD_TESTS AND PKCS11_CNG_SOFTHSM_TESTS)
  find_package(Python3 REQUIRED COMPONENTS Interpreter)
  find_program(SOFTHSM_UTIL softhsm2-util REQUIRED)
  find_program(PKCS11_TOOL pkcs11-tool REQUIRED)
  find_program(OPENSSL_TOOL openssl REQUIRED)
  find_library(SOFTHSM_MODULE NAMES softhsm2 PATH_SUFFIXES softhsm REQUIRED)
  add_test(NAME softhsm_signing COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/softhsm.py"
    $<TARGET_FILE:bridge-cli> "${SOFTHSM_MODULE}" "${SOFTHSM_UTIL}" "${PKCS11_TOOL}" "${OPENSSL_TOOL}")
  set_tests_properties(softhsm_signing PROPERTIES TIMEOUT 180)
endif()
