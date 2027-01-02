#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 UCS Labs Limited
# SPDX-License-Identifier: MIT

# Makes the installed files of two Releases of a product called `demo`, signed by OpenSSL through
# the release tooling itself (release-manifest.py of github.com/UCSLabs/release-verify), not by ASR. The tests check that ASR
# accepts what that tooling writes. `gen1` is under a first root, `gen2` under the root that took
# over from it.
#
# Every key is a throwaway: its seed is the repeated byte below, so it protects nothing. The tests
# derive the two Release signing keys from the same seeds, to sign more sets under these
# certificates.
#
# Needs OpenSSL 3.5 or later. Signatures are randomised, so each run writes other bytes.
# usage: RELEASE_MANIFEST=<release-manifest.py> bash crates/asr-release/tests/fixtures/make.sh
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tool="${RELEASE_MANIFEST:?the path of release-manifest.py}"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

seed() { # <byte in hex> <count>
  local out="" i
  for ((i = 0; i < $2; i++)); do out+="$1"; done
  printf '%s' "${out}"
}
key() { # <algorithm> <byte in hex> <seed length> <name>
  openssl genpkey -algorithm "$1" -pkeyopt "hexseed:$(seed "$2" "$3")" -out "${tmp}/$4.pem"
  openssl pkey -in "${tmp}/$4.pem" -pubout -out "${tmp}/$4.pub"
}

release() { # <generation> <root seed byte> <signing seed byte>
  local gen="$1" out="${here}/gen$1" set="${tmp}/set$1"
  mkdir -p "${set}" "${out}"
  key SLH-DSA-SHA2-256s "$2" 96 "root${gen}"
  key ML-DSA-87 "$3" 32 "sign${gen}"
  python3 -I "${tool}" cert --root-key "${tmp}/root${gen}.pem" \
    --signing-public "${tmp}/sign${gen}.pub" --serial "${gen}" --generation "${gen}" \
    --not-before 2026-12-01 --not-after 2027-12-31 --out "${tmp}/cert${gen}"

  # The set: a package, its SBOM and provenance, and the list of its programs.
  printf 'package %s\n' "${gen}" > "${set}/demo-${gen}.0.rpm"
  printf '{}\n' > "${set}/sbom-demo-${gen}.0.cdx.json"
  {
    printf 'format: ucslabs-release-binaries-v1\nproject: demo\n'
    printf 'binary: %s /usr/bin/demo\n' "$(sha384sum < "${here}/demo-${gen}" | cut -d' ' -f1)"
    printf 'binary: %s /usr/libexec/demo-worker\n' "$(sha384sum < "${here}/demo-worker" | cut -d' ' -f1)"
  } > "${set}/BINARIES-demo"
  (cd "${set}" && python3 -I - > "${tmp}/provenance" << 'PY'
import hashlib, json, os
names = sorted(os.listdir("."))
print(json.dumps({
    "_type": "https://in-toto.io/Statement/v1",
    "predicateType": "https://slsa.dev/provenance/v1",
    "subject": [{"name": n, "digest": {"sha384": hashlib.sha384(open(n, "rb").read()).hexdigest()}}
                for n in names],
    "predicate": {},
}))
PY
  )
  mv "${tmp}/provenance" "${set}/provenance-demo.intoto.json"
  python3 -I "${tool}" make "${set}" --project demo
  python3 -I "${tool}" sign "${set}" --project demo --key "${tmp}/sign${gen}.pem" \
    --cert "${tmp}/cert${gen}" --cert-sig "${tmp}/cert${gen}.sig" --at-date 2026-12-30

  # What an installer leaves on the host.
  {
    printf 'format: ucslabs-release-installed-root-v1\nroot-generation: %s\n' "${gen}"
    printf 'root-public-key: %s\n' "$(openssl pkey -pubin -in "${tmp}/root${gen}.pub" -outform DER | base64 -w0)"
    printf 'root-fingerprint: %s\n' "$(python3 -I "${tool}" fingerprint "${tmp}/root${gen}.pub" | cut -d" " -f2)"
  } > "${out}/release-root.txt"
  cp "${set}"/SHA384SUMS-demo* "${set}/BINARIES-demo" "${out}/"
}

printf 'the demo program, release 1\n' > "${here}/demo-1"
printf 'the demo program, release 2\n' > "${here}/demo-2"
printf 'the demo worker, the same in both\n' > "${here}/demo-worker"
release 1 a1 11
release 2 a2 12

# A certificate of the first Release signing key that ran out, for the warning it gives.
mkdir -p "${here}/ran-out"
python3 -I "${tool}" cert --root-key "${tmp}/root1.pem" --signing-public "${tmp}/sign1.pub" \
  --serial 3 --generation 1 --not-before 2025-01-01 --not-after 2025-12-31 \
  --out "${here}/ran-out/SHA384SUMS-demo.cert"
