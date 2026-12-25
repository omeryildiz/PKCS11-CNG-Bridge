cmake_minimum_required(VERSION 3.25)
project(PKCS11CNGBridge VERSION 0.2.0 LANGUAGES CXX)

if(MSVC)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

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
  target_compile_definitions(pkcs11_bridge PUBLIC NOMINMAX WIN32_LEAN_AND_MEAN)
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
  # Test-only PKCS#11 module that rejects over-long CKM_ECDSA input, so the
  # bridge's own digest truncation is observable (SoftHSM truncates silently).
  add_library(strict_ecdsa_shim SHARED tests/strict_ecdsa_shim.cpp)
  set_target_properties(strict_ecdsa_shim PROPERTIES PREFIX "" OUTPUT_NAME strict-ecdsa-shim)
  target_include_directories(strict_ecdsa_shim PRIVATE include "${PKCS11_INCLUDE_DIR}")
  if(MSVC)
    target_compile_definitions(strict_ecdsa_shim PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
    target_compile_options(strict_ecdsa_shim PRIVATE /W4 /permissive- /EHsc)
  else()
    target_compile_options(strict_ecdsa_shim PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
    if(UNIX AND NOT APPLE)
      target_link_libraries(strict_ecdsa_shim PRIVATE dl)
    endif()
  endif()
endif()

option(PKCS11_CNG_SOFTHSM_TESTS "Run isolated SoftHSM integration tests" OFF)
if(PKCS11_CNG_BUILD_TESTS AND PKCS11_CNG_SOFTHSM_TESTS)
  find_package(Python3 REQUIRED COMPONENTS Interpreter)
  find_package(Threads REQUIRED)
  add_executable(session_tests tests/integration/session_tests.cpp)
  target_link_libraries(session_tests PRIVATE pkcs11_bridge Threads::Threads)
  find_program(SOFTHSM_UTIL softhsm2-util REQUIRED)
  find_program(PKCS11_TOOL pkcs11-tool REQUIRED)
  find_program(OPENSSL_TOOL openssl REQUIRED)
  find_library(SOFTHSM_MODULE NAMES softhsm2 PATH_SUFFIXES softhsm REQUIRED)
  add_test(NAME softhsm_signing COMMAND "${Python3_EXECUTABLE}"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/softhsm.py"
    $<TARGET_FILE:bridge-cli> "${SOFTHSM_MODULE}" "${SOFTHSM_UTIL}" "${PKCS11_TOOL}" "${OPENSSL_TOOL}" $<TARGET_FILE:session_tests>
    $<TARGET_FILE:strict_ecdsa_shim>)
  set_tests_properties(softhsm_signing PROPERTIES TIMEOUT 180)
endif()

option(PKCS11_CNG_BUILD_KSP "Build Windows KSP using official SDK/CPDK headers" ${WIN32})
if(PKCS11_CNG_BUILD_KSP)
  if(NOT WIN32 OR NOT MSVC)
    message(FATAL_ERROR "KSP requires Windows, MSVC and official Windows SDK/CPDK headers")
  endif()
  if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "This installer/KSP currently targets x64 Windows")
  endif()
  find_path(CPDK_INCLUDE_DIR ncrypt_provider.h REQUIRED)
  if(NOT EXISTS "${CPDK_INCLUDE_DIR}/bcrypt_provider.h")
    message(FATAL_ERROR "CPDK_INCLUDE_DIR must also contain official bcrypt_provider.h")
  endif()
  add_library(PKCS11KSP SHARED src/windows/ksp.cpp src/windows/ksp.def)
  target_include_directories(PKCS11KSP PRIVATE "${CPDK_INCLUDE_DIR}")
  target_compile_definitions(PKCS11KSP PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
  target_compile_options(PKCS11KSP PRIVATE /W4 /permissive- /EHsc /GS /sdl)
  target_link_options(PKCS11KSP PRIVATE /DYNAMICBASE /NXCOMPAT)
  target_link_libraries(PKCS11KSP PRIVATE pkcs11_bridge bcrypt ncrypt advapi32 credui crypt32)
  add_executable(bridge-register src/windows/register.cpp)
  target_include_directories(bridge-register PRIVATE "${CPDK_INCLUDE_DIR}")
  target_compile_definitions(bridge-register PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
  add_executable(bridge-certificate src/windows/certificate.cpp)
  target_compile_definitions(bridge-certificate PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
  target_link_libraries(bridge-certificate PRIVATE bcrypt ncrypt crypt32)
  add_executable(bridge-cng-test tests/windows/cng_smoke.cpp)
  target_include_directories(bridge-cng-test PRIVATE src/windows)
  target_compile_definitions(bridge-cng-test PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
  target_link_libraries(bridge-cng-test PRIVATE bcrypt ncrypt)
  # Örnek uygulama: köprüyü yalnızca CNG üzerinden kullanan pencereli demo. PKCS#11
  # başlıklarına ve pkcs11_bridge kütüphanesine bilerek bağlanmaz. Token gerektirdiği
  # için CTest'e eklenmez, elle çalıştırılır (examples/cng-demo/README.md).
  add_executable(bridge-demo WIN32 examples/cng-demo/cng_demo.cpp)
  target_compile_definitions(bridge-demo PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
  target_compile_options(bridge-demo PRIVATE /W4 /permissive- /EHsc /utf-8)
  target_link_libraries(bridge-demo PRIVATE ncrypt bcrypt comctl32 comdlg32)
  # Mechanism acceptance matrix: needs an installed provider and a provisioned token,
  # so it is run manually (docs/windows-testing.md), not by CTest.
  add_executable(bridge-mechanism-tests tests/windows/mechanism_tests.cpp)
  target_include_directories(bridge-mechanism-tests PRIVATE src/windows)
  target_compile_definitions(bridge-mechanism-tests PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
  target_compile_options(bridge-mechanism-tests PRIVATE /W4 /permissive- /EHsc /utf-8)
  target_link_libraries(bridge-mechanism-tests PRIVATE pkcs11_bridge bcrypt ncrypt advapi32)
  # Thread güvenliği testleri: köprü test-gate-shim.dll ile kurulmuş olmalı, bu yüzden
  # CTest'e eklenmez, elle çalıştırılır (docs/windows-testing.md).
  add_library(test_gate_shim SHARED tests/windows/gate_shim.cpp)
  set_target_properties(test_gate_shim PROPERTIES PREFIX "" OUTPUT_NAME test-gate-shim)
  target_include_directories(test_gate_shim PRIVATE include "${PKCS11_INCLUDE_DIR}")
  target_compile_definitions(test_gate_shim PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
  target_compile_options(test_gate_shim PRIVATE /W4 /permissive- /EHsc /utf-8)
  add_executable(bridge-concurrency-tests tests/windows/concurrency_tests.cpp)
  target_include_directories(bridge-concurrency-tests PRIVATE src/windows "${CPDK_INCLUDE_DIR}")
  target_compile_definitions(bridge-concurrency-tests PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
  target_compile_options(bridge-concurrency-tests PRIVATE /W4 /permissive- /EHsc /utf-8)
  target_link_libraries(bridge-concurrency-tests PRIVATE bcrypt user32)
  if(PKCS11_CNG_BUILD_TESTS)
    add_test(NAME bridge_register_exports COMMAND bridge-register --check)
    add_executable(ksp_abi_tests tests/windows/abi_tests.cpp)
    target_include_directories(ksp_abi_tests PRIVATE src/windows "${CPDK_INCLUDE_DIR}")
    target_compile_definitions(ksp_abi_tests PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
    add_test(NAME ksp_abi_tests COMMAND ksp_abi_tests $<TARGET_FILE:PKCS11KSP>)
  endif()
endif()
