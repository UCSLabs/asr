#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 UCS Labs Limited
# SPDX-License-Identifier: MIT

# Builds asr-ffi and runs the C side of its tests.
#
#   run.sh test          The C test program, linked to the static and to the shared library, and
#                        a check that the libraries export exactly the functions asr.h declares.
#   run.sh fuzz SECONDS  The C libFuzzer harness, linked to the static library, for SECONDS,
#                        seeded from fuzz/corpus/keyring_open and object_open. Needs clang.
#
#   run.sh sdk           The C++ and the Go kit (sdk/), over the static library:
#                        their builds and tests, C++ under AddressSanitizer and
#                        UndefinedBehaviorSanitizer, Go plain, with -race and with -asan; and a small
#                        product of each. The Go one is built by docs/cpp-and-go.md's recipe, and as a
#                        static PIE where there is a static C library; both are checked with asr-inspect.
#                        Needs cmake, a C++20 compiler and Go. The library is always the plain build:
#                        `test` is what runs it instrumented.
#
# SANITIZER=address builds the crate with AddressSanitizer on the nightly that cargo runs (CI's
# c-abi job sets it, with the pinned nightly). The C code is always built with
# -fsanitize=address, leak checking on. Unset, the crate is built as usual and only the C code
# is instrumented, which a machine without the nightly can run. `fuzz` always needs the nightly.
#
# Run from anywhere; it works in this repository. CC picks the C compiler (default cc, or clang with
# SANITIZER=address and for fuzz).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
crate="$(cd "${here}/../.." && pwd)"
workspace="$(cd "${crate}/../.." && pwd)"
cd "${workspace}"

mode="${1:-}"
case "${mode}" in
  test|sdk) ;;
  fuzz)
    seconds="${2:-}"
    [[ "${seconds}" =~ ^[0-9]{1,6}$ ]] || { echo "usage: run.sh fuzz SECONDS" >&2; exit 2; }
    ;;
  *) echo "usage: run.sh test | run.sh fuzz SECONDS | run.sh sdk" >&2; exit 2 ;;
esac

sanitize="${SANITIZER:-}"
case "${sanitize}" in
  ""|address) ;;
  *) echo "SANITIZER must be empty or 'address'" >&2; exit 2 ;;
esac

target_dir="$(cargo metadata --locked --format-version 1 --no-deps \
  | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')"
work="$(mktemp -d "${TMPDIR:-/tmp}/asr-ffi-c.XXXXXX")"
trap 'rm -rf "${work}"' EXIT

# The fixtures: a policy signed with a throwaway key made in memory (no seed is written: INV-021).
# A plain build, whatever RUSTFLAGS the caller has: only the libraries are instrumented.
env -u RUSTFLAGS cargo run --locked -q -p asr-ffi --example c_test_fixtures -- "${work}/fixtures"

triple=x86_64-unknown-linux-gnu
c_flags=(-std=c11 -O1 -g -Wall -Wextra -Werror -Wno-unused-function -I "${crate}/include")
libs=(-lpthread -ldl -lm)

# Build the libraries. With a sanitizer or for fuzzing: the nightly, an explicit --target (keeps
# RUSTFLAGS off build scripts) and -Zbuild-std.
build() {
  local profile_dir="$1"
  shift
  if [[ -n "${sanitize}" || "${mode}" == fuzz ]]; then
    cargo build --locked -Zbuild-std --target "${triple}" -p asr-ffi "$@"
    lib_dir="${target_dir}/${triple}/${profile_dir}"
  else
    cargo build --locked -p asr-ffi "$@"
    lib_dir="${target_dir}/${profile_dir}"
  fi
}

if [[ "${mode}" == fuzz ]]; then
  # Coverage for libFuzzer in the Rust code, as cargo-fuzz sets it.
  export RUSTFLAGS="-Zsanitizer=address -Cpasses=sancov-module \
    -Cllvm-args=-sanitizer-coverage-level=4 -Cllvm-args=-sanitizer-coverage-inline-8bit-counters \
    -Cllvm-args=-sanitizer-coverage-pc-table -Cllvm-args=-sanitizer-coverage-trace-compares \
    --cfg fuzzing -Cdebug-assertions -Coverflow-checks"
  build release --release
  cc="${CC:-clang}"
  "${cc}" "${c_flags[@]}" -fsanitize=fuzzer,address "${here}/asr_fuzz.c" \
    "${lib_dir}/libasr_ffi.a" "${libs[@]}" -o "${work}/asr_fuzz"
  mkdir -p "${work}/corpus"
  # The Rust targets' seeds, each tagged with the parser it was made for.
  for seed in "${workspace}"/fuzz/corpus/keyring_open/*; do
    [[ -f "${seed}" ]] && { printf '\x00'; cat "${seed}"; } > "${work}/corpus/k-$(basename "${seed}")"
  done
  for seed in "${workspace}"/fuzz/corpus/object_open/*; do
    [[ -f "${seed}" ]] && { printf '\x21'; cat "${seed}"; } > "${work}/corpus/o-$(basename "${seed}")"
  done
  export ASAN_OPTIONS="${ASAN_OPTIONS:+${ASAN_OPTIONS}:}detect_leaks=1:halt_on_error=1:abort_on_error=1"
  ASR_FUZZ_FIXTURES="${work}/fixtures" "${work}/asr_fuzz" -max_total_time="${seconds}" \
    -max_len=65536 -timeout=30 -rss_limit_mb=4096 -artifact_prefix="${work}/" "${work}/corpus" \
    || { echo "::error title=asr-ffi C fuzz::the harness failed; its input is in the log above"; \
         for f in "${work}"/crash-* "${work}"/leak-* "${work}"/timeout-* "${work}"/oom-*; do
           [[ -f "${f}" ]] && { echo "${f}:"; od -A x -t x1z "${f}" | head -40; }; done; exit 1; }
  exit 0
fi

if [[ "${mode}" == sdk ]]; then
  sanitize=""
  unset RUSTFLAGS
  build debug
  fixtures="${work}/fixtures"
  export ASAN_OPTIONS="${ASAN_OPTIONS:+${ASAN_OPTIONS}:}detect_leaks=1:halt_on_error=1:abort_on_error=1"

  echo "== The C++ kit"
  cmake -S "${workspace}/sdk/cpp" -B "${work}/cpp" -DCMAKE_BUILD_TYPE=Debug \
    -DASR_LIBRARY="${lib_dir}/libasr_ffi.a" -DASR_TEST_SHARED_LIBRARY="${lib_dir}/libasr_ffi.so"
  cmake --build "${work}/cpp"
  for program in sdk_test modules_test modules_test_dlopen; do
    mkdir -p "${work}/run-${program}"
    "${work}/cpp/${program}" "${fixtures}/policy.toml" "${fixtures}/policy.sig" "${fixtures}/anchor.bin" \
      "${work}/run-${program}"
  done

  echo "== The C++ kit in a product's build, with a library that it builds"
  mkdir -p "${work}/product"
  printf '%s\n' 'cmake_minimum_required(VERSION 3.20)' 'project(product LANGUAGES CXX)' \
    "add_subdirectory(\"${workspace}/sdk/cpp\" asr)" 'add_executable(product main.cpp)' \
    'target_link_libraries(product PRIVATE asr::asr)' > "${work}/product/CMakeLists.txt"
  printf '%s\n' '#include <asr.hpp>' \
    'int main() { return asr::error::name(ASR_OK) == "success" ? 0 : 1; }' > "${work}/product/main.cpp"
  cmake -S "${work}/product" -B "${work}/product-build"
  cmake --build "${work}/product-build"
  "${work}/product-build/product"

  echo "== The C++ kit refuses a processor that it is not tested on"
  if cmake -S "${workspace}/sdk/cpp" -B "${work}/cpp-arm" -DCMAKE_SYSTEM_NAME=Linux \
    -DCMAKE_SYSTEM_PROCESSOR=aarch64 -DASR_LIBRARY="${lib_dir}/libasr_ffi.a" > "${work}/cpp-arm.log" 2>&1 \
    || ! grep -qF "Linux x86-64 only" "${work}/cpp-arm.log"; then
    cat "${work}/cpp-arm.log"
    echo "::error title=The C++ kit::CMake did not refuse aarch64, or not for that"
    exit 1
  fi

  echo "== The Go kit"
  cd "${workspace}/sdk/go"
  unformatted="$(gofmt -l .)"
  [[ -z "${unformatted}" ]] || { echo "::error title=gofmt::${unformatted}"; exit 1; }
  export CGO_ENABLED=1 CGO_LDFLAGS="-L${lib_dir}" ASR_SDK_FIXTURES="${fixtures}"
  go vet ./...
  # AddressSanitizer's leak check would take what Go's collector had no time to free for a leak.
  for flag in "" -race -asan; do
    echo "go test ${flag}"
    ASAN_OPTIONS=halt_on_error=1:detect_leaks=0 go test -count=1 ${flag:+"${flag}"} ./...
  done

  echo "== The Go kit in a product's build, by the recipe of docs/cpp-and-go.md"
  kit=github.com/UCSLabs/asr/sdk/go
  mkdir -p "${work}/go-product"
  printf '%s\n' 'module example.com/product' "$(grep -E '^go ' go.mod)" "require ${kit} v0.0.0" \
    "replace ${kit} => ${workspace}/sdk/go" > "${work}/go-product/go.mod"
  printf '%s\n' 'package main' "import asr \"${kit}\"" 'func main() {' \
    '  s, err := asr.TakeSecret([]byte("hunter2"))' \
    '  if err != nil || s.Len() != 7 || asr.ErrHandleInvalid.Error() != "handle invalid" {' \
    '    panic("the kit does not work")' '  }' '  s.Close()' '}' > "${work}/go-product/main.go"
  cd "${work}/go-product"
  go build -trimpath -buildmode=pie \
    -ldflags="-linkmode=external '-extldflags=-Wl,-z,relro,-z,now'" -o product .
  ./product
  (cd "${workspace}" && cargo run --locked -q -p ucslabs-asr-inspect -- \
    --require pie,nx,wx-segments-absent,full-relro "${work}/go-product/product")
  # One static file. The kit has to work in it, and the check has to refuse it, as it does every static program: for these two properties and no other.
  if [[ -f "$("$(go env CC)" -print-file-name=libc.a)" ]]; then
    go build -trimpath -tags netgo,osusergo -buildmode=pie \
      -ldflags="-linkmode=external '-extldflags=-static-pie -Wl,-z,relro,-z,now'" -o product-static .
    ./product-static
    rc=0
    (cd "${workspace}" && cargo run --locked -q -p ucslabs-asr-inspect -- --require pie,nx,wx-segments-absent,full-relro \
      "${work}/go-product/product-static") > "${work}/static.log" || rc=$?
    refused="$(awk -F '\t' '$1 == "FAIL" { print $3, $4 }' "${work}/static.log")"
    why="required property could not be determined from this file"
    if [[ "${rc}" -ne 1 || "${refused}" != "nx ${why}"$'\n'"full-relro ${why}" ]]; then
      cat "${work}/static.log"
      echo "::error title=The Go kit::asr-inspect did not refuse the static PIE, or not for nx and full-relro alone"
      exit 1
    fi
    echo "the static PIE runs, and the check refuses it"
  elif [[ -n "${ASR_REQUIRE_STATIC_LIBC:-}" ]]; then
    echo "::error title=The Go kit::this machine has no static C library, so the static PIE was not run"
    exit 1
  else
    echo "SKIPPED: the static PIE, as this machine has no static C library"
  fi
  exit 0
fi

if [[ -n "${sanitize}" ]]; then
  export RUSTFLAGS="-Zsanitizer=address"
fi
build debug

# Every exported symbol that starts with asr_ is a function asr.h declares, and the other way
# round, in both libraries (the export names).
header_fns="$(grep -oE '^int32_t asr_[a-z_]+\(' "${crate}/include/asr.h" | sed -E 's/^int32_t //; s/\($//' | sort)"
static_fns="$(nm --defined-only -g "${lib_dir}/libasr_ffi.a" 2>/dev/null \
  | awk '$2 == "T" && $3 ~ /^asr_/ { print $3 }' | sort -u)"
shared_fns="$(nm --defined-only -D "${lib_dir}/libasr_ffi.so" \
  | awk '$2 == "T" && $3 ~ /^asr_/ { print $3 }' | sort -u)"
for lib_fns in "${static_fns}" "${shared_fns}"; do
  if [[ "${lib_fns}" != "${header_fns}" ]]; then
    echo "::error title=asr-ffi symbols::the libraries' asr_ symbols differ from asr.h"
    diff <(echo "${header_fns}") <(echo "${static_fns}") || true
    diff <(echo "${header_fns}") <(echo "${shared_fns}") || true
    exit 1
  fi
done
echo "asr.h declares, and both libraries export, $(wc -l <<<"${header_fns}") functions"

# With the crate instrumented, clang by default: its AddressSanitizer runtime is LLVM's, as the
# nightly's instrumentation is.
if [[ -n "${sanitize}" ]]; then cc="${CC:-clang}"; else cc="${CC:-cc}"; fi
san_flags=(-fsanitize=address -fno-omit-frame-pointer)
"${cc}" "${c_flags[@]}" "${san_flags[@]}" "${here}/asr_test.c" "${lib_dir}/libasr_ffi.a" \
  "${libs[@]}" -o "${work}/asr_test_static"
"${cc}" "${c_flags[@]}" "${san_flags[@]}" "${here}/asr_test.c" -L "${lib_dir}" -lasr_ffi \
  "-Wl,-rpath,${lib_dir}" "${libs[@]}" -o "${work}/asr_test_shared"

# Added to the caller's options (the c-abi job sets detect_stack_use_after_return=1), not
# in place of them.
export ASAN_OPTIONS="${ASAN_OPTIONS:+${ASAN_OPTIONS}:}detect_leaks=1:halt_on_error=1:abort_on_error=1:strict_string_checks=1"
fixtures="${work}/fixtures"
for kind in static shared; do
  mkdir -p "${work}/run-${kind}"
  echo "== the C test program, ${kind} library"
  "${work}/asr_test_${kind}" "${fixtures}/policy.toml" "${fixtures}/policy.sig" \
    "${fixtures}/anchor.bin" "${work}/run-${kind}"
done
