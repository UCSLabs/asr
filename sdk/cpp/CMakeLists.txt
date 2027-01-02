# SPDX-FileCopyrightText: 2026 UCS Labs Limited
# SPDX-License-Identifier: MIT

# ASR for C++: the target asr::asr, with asr.hpp, asr.h and the library.
#
#   add_subdirectory(<repository>/sdk/cpp asr)
#   target_link_libraries(app PRIVATE asr::asr)
#
# By default it builds libasr_ffi.a from this checkout with cargo, in release mode and from the lock file. To
# use one that you built, set ASR_LIBRARY to its path. Linux x86-64 only: the C ABI is built and
# tested there.
# A product's binary is then checked as any other: cmake/AsrArtefactCheck.cmake.
cmake_minimum_required(VERSION 3.20)
project(asr_cpp LANGUAGES CXX)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
  message(FATAL_ERROR "ASR's C++ kit is for Linux x86-64 only today, not "
    "${CMAKE_SYSTEM_NAME} ${CMAKE_SYSTEM_PROCESSOR} (docs/cpp-and-go.md)")
endif()

set(ASR_LIBRARY "" CACHE FILEPATH "libasr_ffi.a, if it is not to be built here")
option(ASR_GUARDED_MEMORY "Build guard pages and memfd_secret in, for a policy that requires them" OFF)
get_filename_component(asr_root "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)

add_library(asr_ffi STATIC IMPORTED GLOBAL)
if(ASR_LIBRARY)
  if(NOT EXISTS "${ASR_LIBRARY}")
    message(FATAL_ERROR "ASR_LIBRARY names no file: ${ASR_LIBRARY}")
  endif()
  set(asr_archive "${ASR_LIBRARY}")
else()
  find_program(ASR_CARGO cargo REQUIRED)
  set(asr_target_dir "${CMAKE_CURRENT_BINARY_DIR}/cargo")
  set(asr_archive "${asr_target_dir}/release/libasr_ffi.a")
  set(asr_features "")
  if(ASR_GUARDED_MEMORY)
    set(asr_features --features guarded-memory)
  endif()
  # Always asked: cargo knows what changed.
  add_custom_target(asr_ffi_build
    COMMAND "${CMAKE_COMMAND}" -E env "CARGO_TARGET_DIR=${asr_target_dir}"
            "${ASR_CARGO}" build --release --locked -p asr-ffi ${asr_features}
    WORKING_DIRECTORY "${asr_root}"
    BYPRODUCTS "${asr_archive}"
    COMMENT "Building ASR's library"
    VERBATIM)
  add_dependencies(asr_ffi asr_ffi_build)
endif()
set_target_properties(asr_ffi PROPERTIES IMPORTED_LOCATION "${asr_archive}")

find_package(Threads REQUIRED)
add_library(asr INTERFACE)
add_library(asr::asr ALIAS asr)
target_compile_features(asr INTERFACE cxx_std_20)
target_include_directories(asr INTERFACE
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
  "${asr_root}/crates/asr-ffi/include")
target_link_libraries(asr INTERFACE asr_ffi Threads::Threads ${CMAKE_DL_LIBS} m)

# The kit's own tests, when it is the project that is configured. crates/asr-ffi/tests/c/run.sh sdk runs them.
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  add_executable(sdk_test tests/sdk_test.cpp)
  # A program and a library of its own, as a product may build them: each has its own copy of asr.hpp.
  add_library(modules_test_library SHARED tests/modules_test_library.cpp)
  add_executable(modules_test tests/modules_test.cpp)
  target_link_libraries(modules_test PRIVATE modules_test_library)
  set_target_properties(modules_test_library modules_test PROPERTIES
    CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
  set(asr_tests sdk_test modules_test_library modules_test)
  foreach(test IN LISTS asr_tests)
    target_link_libraries(${test} PRIVATE asr::asr)
  endforeach()

  # The library again as a plug-in, over one libasr_ffi.so, with the option that docs/cpp-and-go.md gives.
  set(ASR_TEST_SHARED_LIBRARY "" CACHE FILEPATH "libasr_ffi.so, for modules_test_dlopen: not built without it")
  if(ASR_TEST_SHARED_LIBRARY)
    add_library(modules_test_plugin MODULE tests/modules_test_library.cpp)
    add_executable(modules_test_dlopen tests/modules_test.cpp tests/modules_test_loader.cpp)
    add_dependencies(modules_test_dlopen modules_test_plugin)
    target_compile_definitions(modules_test_dlopen PRIVATE
      "MODULES_TEST_PLUGIN=\"$<TARGET_FILE:modules_test_plugin>\"")
    target_link_options(modules_test_dlopen PRIVATE
      "LINKER:--export-dynamic-symbol=_ZN3asr6detail8closes_1E")
    set_target_properties(modules_test_plugin modules_test_dlopen PROPERTIES
      CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
    foreach(test IN ITEMS modules_test_plugin modules_test_dlopen)
      target_compile_features(${test} PRIVATE cxx_std_20)
      target_include_directories(${test} PRIVATE $<TARGET_PROPERTY:asr,INTERFACE_INCLUDE_DIRECTORIES>)
      target_link_libraries(${test} PRIVATE "${ASR_TEST_SHARED_LIBRARY}" Threads::Threads ${CMAKE_DL_LIBS})
      list(APPEND asr_tests ${test})
    endforeach()
  endif()

  foreach(test IN LISTS asr_tests)
    target_compile_options(${test} PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror
      -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
    target_link_options(${test} PRIVATE -fsanitize=address,undefined)
  endforeach()
endif()
