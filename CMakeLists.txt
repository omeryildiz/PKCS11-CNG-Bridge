cmake_minimum_required(VERSION 3.23)
project(PKCS11CNGBridge VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(PKCS11_CNG_BUILD_TESTS "Build unit tests" ON)

add_library(pkcs11_bridge STATIC
    src/crypto/algorithm_registry.cpp
    src/pkcs11/error_mapper.cpp
    src/pkcs11/module_loader.cpp
)
target_include_directories(pkcs11_bridge PUBLIC include)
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

