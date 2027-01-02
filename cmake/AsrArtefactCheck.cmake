# SPDX-FileCopyrightText: 2026 UCS Labs Limited
# SPDX-License-Identifier: MIT

# ASR artefact check for CMake builds (INV-016).
#
#   include(<repository>/cmake/AsrArtefactCheck.cmake)
#   asr_artefact_check(POLICY <profile> TARGETS <target>...)
#
# After each target is built, checks its file against the [build.artefact] list of the ASR
# profile profiles/<profile>.toml for the file's own format (ELF, PE or Mach-O), and
# fails the build when it does not meet it:
#   asr-policy artefact-requirements <profile> --out <requirements>     at configure time
#   asr-inspect --requirements <requirements> <file>                     after the target is built
# With POLICY "" it says NOT CHECKED, at configure time and in every build, never a silent pass.
#
# - POLICY is required: a profile name (example-server, example-client...), never a path, or "" for no
#   check. Leaving it out, giving it no value (POLICY TARGETS app) or giving it twice stops
#   configure, so a forgotten or overridden profile cannot turn into NOT CHECKED. Only a file
#   whose real path is in profiles/ is read.
#   Its signature is not verified (docs/known-limitations.md).
# - TARGETS are executables and shared or module libraries. A target is checked once: listed
#   twice, or checked by an earlier call, stops configure.
# - Call it from any directory: the module may be included in several, and the stamps go under
#   the calling directory's build folder.
# - The check is a target of its own, asr_artefact_check_<target>, in ALL, with a stamp file: a
#   binary that fails is checked again by every build until it passes. Building only <target>
#   (cmake --build --target <target>) does not run it; build all, or the check's target.
# - The tools: ASR_POLICY_TOOL and ASR_INSPECT (cache variables), else asr-policy and asr-inspect
#   in ASR_TOOLS_DIR or on PATH. Build them in this repository with
#     cargo build --release --locked -p ucslabs-asr-inspect -p ucslabs-asr-policy-tool
#   This build check trusts whatever tools it is given: check a
#   release again with tools you built yourself.
# - asr-inspect does not read a macOS universal (fat) binary, so a build for more than one
#   architecture (CMAKE_OSX_ARCHITECTURES) is refused at configure time.
#
# Needs CMake 3.20 or later (generator expressions in a custom command's OUTPUT, for
# multi-configuration generators such as Visual Studio and Xcode).
include_guard(GLOBAL)
if(CMAKE_VERSION VERSION_LESS 3.20)
  message(FATAL_ERROR "AsrArtefactCheck.cmake needs CMake 3.20 or later")
endif()

# The function keeps the policies in force where it is defined, whatever its caller sets; include()
# gives this file its own policy scope, so the caller's settings are untouched. CMP0174 (CMake
# 3.31) decides whether POLICY "" defines ARG_POLICY as empty (NEW) or leaves it unset (OLD, the
# only behaviour before 3.31). The function depends on neither, nor on how a version parses an
# empty value: it reads POLICY, its value and a missing value from its own arguments, and reads
# the value as "${ARG_POLICY}".
cmake_policy(VERSION 3.20)
if(POLICY CMP0174)
  cmake_policy(SET CMP0174 NEW)
endif()

function(asr_artefact_check)
  cmake_parse_arguments(PARSE_ARGV 0 ARG "" "POLICY" "TARGETS")
  if(ARG_UNPARSED_ARGUMENTS)
    message(FATAL_ERROR "asr_artefact_check: unexpected arguments: ${ARG_UNPARSED_ARGUMENTS}")
  endif()
  # POLICY exactly once, with a value. A keyword with nothing after it (POLICY TARGETS app, or a
  # trailing POLICY) is a mistake, never a request for no check; POLICY "" is that request. Read
  # from the arguments themselves (ARGV<n>, which keeps an empty one), not from
  # KEYWORDS_MISSING_VALUES, so no CMake version's parsing of "" can change the answer. POLICY
  # twice is refused: the last would win, and POLICY "" after a profile would turn the check off.
  set(policies 0)
  if(ARGC GREATER 0)
    math(EXPR last "${ARGC} - 1")
    foreach(i RANGE 0 ${last})
      if("${ARGV${i}}" STREQUAL "POLICY")
        math(EXPR policies "${policies} + 1")
        math(EXPR next "${i} + 1")
        if(next GREATER last)
          message(FATAL_ERROR "asr_artefact_check: POLICY needs a value (POLICY \"\" for no check)")
        endif()
        if("${ARGV${next}}" MATCHES "^(POLICY|TARGETS)$")
          message(FATAL_ERROR "asr_artefact_check: POLICY needs a value (POLICY \"\" for no check)")
        endif()
      endif()
    endforeach()
  endif()
  if(policies EQUAL 0)
    message(FATAL_ERROR "asr_artefact_check: POLICY is required: a profile name, or \"\" for no check")
  endif()
  if(policies GREATER 1)
    message(FATAL_ERROR "asr_artefact_check: POLICY is given more than once")
  endif()
  # TARGETS with nothing after it leaves ARG_TARGETS empty.
  if(NOT ARG_TARGETS)
    message(FATAL_ERROR "asr_artefact_check: no TARGETS")
  endif()
  set(seen "")
  foreach(target IN LISTS ARG_TARGETS)
    if(target IN_LIST seen)
      message(FATAL_ERROR "asr_artefact_check: ${target} is listed twice in TARGETS")
    endif()
    list(APPEND seen "${target}")
    if(NOT TARGET "${target}")
      message(FATAL_ERROR "asr_artefact_check: ${target} is not a target")
    endif()
    get_target_property(type "${target}" TYPE)
    if(NOT type MATCHES "^(EXECUTABLE|SHARED_LIBRARY|MODULE_LIBRARY)$")
      message(FATAL_ERROR "asr_artefact_check: ${target} is a ${type}; only executables and shared or module libraries are checked")
    endif()
    if(TARGET "asr_artefact_check_${target}")
      message(FATAL_ERROR "asr_artefact_check: ${target} is already checked")
    endif()
  endforeach()

  if("${ARG_POLICY}" STREQUAL "") # unset, before CMake 3.31, for POLICY ""
    message(STATUS "ASR artefact check: NOT CHECKED (no ASR policy) for ${ARG_TARGETS}")
    foreach(target IN LISTS ARG_TARGETS)
      add_custom_target("asr_artefact_check_${target}" ALL
        COMMAND "${CMAKE_COMMAND}" -E echo "ASR artefact check: NOT CHECKED (no ASR policy for ${target})"
        VERBATIM)
      add_dependencies("asr_artefact_check_${target}" "${target}")
    endforeach()
    return()
  endif()

  # A profile name, and a regular file whose real path is in profiles/: a symbolic link
  # on the way, to the file or to the folder, is refused.
  if(NOT ARG_POLICY MATCHES "^[a-z0-9][a-z0-9-]*$")
    message(FATAL_ERROR "asr_artefact_check: POLICY is the name of a profile in profiles/, such as example-server")
  endif()
  string(LENGTH "${ARG_POLICY}" policy_length)
  if(policy_length GREATER 64)
    message(FATAL_ERROR "asr_artefact_check: POLICY is too long")
  endif()
  # The module's own folder, from the function: a variable set when the file is included would be
  # lost in a directory that includes it after include_guard() has stopped the file.
  get_filename_component(asr_real "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/.." REALPATH)
  set(policy "${asr_real}/profiles/${ARG_POLICY}.toml")
  if(NOT EXISTS "${policy}" OR IS_DIRECTORY "${policy}" OR IS_SYMLINK "${policy}")
    message(FATAL_ERROR "asr_artefact_check: no profile profiles/${ARG_POLICY}.toml")
  endif()
  get_filename_component(policy_real "${policy}" REALPATH)
  if(NOT policy_real STREQUAL policy)
    message(FATAL_ERROR "asr_artefact_check: the profile's real path is outside profiles/")
  endif()
  # CMake has no test for a regular file. A pipe, socket or device has a size of 0 (file(SIZE) reads
  # it with stat, never opens it), and so has an empty file; a profile is never empty. Refused here,
  # before asr-policy could block reading a pipe.
  file(SIZE "${policy}" policy_size)
  if(NOT policy_size GREATER 0)
    message(FATAL_ERROR "asr_artefact_check: the profile is not a regular file, or is empty (profiles/${ARG_POLICY}.toml)")
  endif()

  list(LENGTH CMAKE_OSX_ARCHITECTURES architectures)
  if(architectures GREATER 1)
    message(FATAL_ERROR "asr_artefact_check: asr-inspect does not read universal (fat) binaries; build one architecture at a time (CMAKE_OSX_ARCHITECTURES is ${CMAKE_OSX_ARCHITECTURES})")
  endif()

  set(hint "build them in ASR's repository with: cargo build --release --locked -p ucslabs-asr-inspect -p ucslabs-asr-policy-tool, then set ASR_TOOLS_DIR to target/release")
  find_program(ASR_POLICY_TOOL NAMES asr-policy HINTS "${ASR_TOOLS_DIR}" DOC "ASR's asr-policy tool")
  find_program(ASR_INSPECT NAMES asr-inspect HINTS "${ASR_TOOLS_DIR}" DOC "ASR's asr-inspect tool")
  if(NOT ASR_POLICY_TOOL OR NOT ASR_INSPECT)
    message(FATAL_ERROR "asr_artefact_check: asr-policy or asr-inspect not found; ${hint}")
  endif()

  # The requirements, written again at every configure; CMake configures again when the profile
  # or the tool changes.
  set(requirements "${CMAKE_BINARY_DIR}/asr-artefact-check/${ARG_POLICY}.req")
  file(MAKE_DIRECTORY "${CMAKE_BINARY_DIR}/asr-artefact-check")
  file(REMOVE "${requirements}")
  execute_process(
    COMMAND "${ASR_POLICY_TOOL}" artefact-requirements "${policy}" --out "${requirements}"
    RESULT_VARIABLE result
    OUTPUT_VARIABLE output
    ERROR_VARIABLE output)
  if(NOT result EQUAL 0 OR NOT EXISTS "${requirements}")
    message(FATAL_ERROR "asr_artefact_check: asr-policy refused ${ARG_POLICY} (${result}):\n${output}")
  endif()
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${policy}" "${ASR_POLICY_TOOL}")
  message(STATUS "ASR artefact check: ${ARG_TARGETS} against ${ARG_POLICY}")

  # cmake -E touch does not create folders: the stamps' folder, under the calling directory.
  file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/asr-artefact-check")
  foreach(target IN LISTS ARG_TARGETS)
    set(stamp "${CMAKE_CURRENT_BINARY_DIR}/asr-artefact-check/${target}.$<CONFIG>.stamp")
    add_custom_command(
      OUTPUT "${stamp}"
      COMMAND "${CMAKE_COMMAND}" -E rm -f "${stamp}"
      COMMAND "${ASR_INSPECT}" --requirements "${requirements}" "$<TARGET_FILE:${target}>"
      COMMAND "${CMAKE_COMMAND}" -E touch "${stamp}"
      DEPENDS "${target}" "$<TARGET_FILE:${target}>" "${requirements}" "${ASR_INSPECT}"
      COMMENT "ASR artefact check: ${target} against ${ARG_POLICY}"
      VERBATIM)
    add_custom_target("asr_artefact_check_${target}" ALL DEPENDS "${stamp}")
  endforeach()
endfunction()
