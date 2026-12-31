# Policy schema v1

A policy is a TOML file that says what a product requires of ASR and of the host: build
hardening, runtime limits, cryptography settings, how to respond to failures, and which protection
profile it claims. `asr-policy` parses it strictly, verifies a detached SLH-DSA-SHA2-256s
signature over its exact bytes, and refuses to weaken a running policy. This document follows
`crates/asr-policy/src/parse.rs`, `model.rs`, `profile.rs`, `signing.rs` and `weaken.rs`. Two
example policies are in `profiles/`; they are tabled at the end. The mapping from a
policy to vault settings is in `architecture.md`.

Limits and conventions:

- Maximum file size 64 KiB (`MAX_POLICY_BYTES`). Must be UTF-8.
- The only schema version is 1 (`SCHEMA_VERSION`). Key names are kebab-case.
- Unknown keys, missing keys and wrongly typed keys are refused (`deny_unknown_fields`
  throughout). Duplicate keys are refused as invalid TOML. Duplicate entries in any list are
  refused.
- Every refusal carries a fixed context string and no policy text. The context does not say which
  key was wrong when a key is unknown, missing or mistyped; the message is the same for all three.
- `Policy::parse` checks no signature. Use `load` for anything that will be enforced.

## Error kinds

| Kind | When |
|---|---|
| `PolicyInvalid` | Malformed input: too large, not UTF-8, not TOML, bad or missing `schema`, unknown, missing or mistyped key, bad identifier or name, unknown enum value or capability, duplicates, zero limits, idle above max, Argon2id cost above a ceiling, `max-wraps-per-key` or `authentication-failure-limit` out of range |
| `PolicyViolation` | A well-formed policy that breaks a rule: see "Production and development" and the always-on rules below; also a production runtime given a development policy |
| `SignatureInvalid` | Signature file missing (production), malformed, unknown signer or does not verify |

## Keys

Types: "string" is TOML string; integers are TOML integers within the Rust type's range.

```toml
schema = 1                      # integer, must be 1

[policy]
id = "example-client"           # identifier
version = 1                     # integer >= 1
mode = "production"             # "production" | "development"

[product]
name = "example-client"         # identifier
trust-domain = "personal-secrets"
profile = "P0"                  # "P0" .. "P4"

[build]
require-compiler-hardening = true
require-release-signing = true
require-dependency-verification = true
generate-sbom = true

[build.artefact]
elf = ["pie", "nx", "wx-segments-absent", "full-relro"]
pe = ["pie", "nx", "high-entropy-aslr", "wx-segments-absent"]
macho = ["pie", "nx", "wx-segments-absent"]

[runtime]
require-capabilities = ["zeroize-on-drop", "memory-lock", "software-crypto"]
memory-lock = "required"        # "required" | "best-effort"
max-sensitive-bytes = 4194304
max-secret-buffers = 1024
session-idle-seconds = 300
session-max-seconds = 28800

[cryptography]
allowed-providers = ["software"]
prefer-hardware-provider = true
allow-raw-private-key-export = false
allow-implicit-downgrade = false
password-kdf = { memory-kib = 65536, iterations = 3, parallelism = 1 }
max-wraps-per-key = 1000000

[response]
verified-integrity-failure = "seal"   # "reject" | "seal" | "quarantine"
authentication-failure-limit = 5
preserve-encrypted-storage = true
preserve-audit-records = true

[deployment]                    # optional table
require = ["secure-boot", "disk-encryption", "dma-protection"]
prefer = ["tpm2"]               # optional
```

Every table and key above is required except `[deployment]` as a whole and `prefer` inside it.
If `[deployment]` is present, `require` is required (it may be empty).

### `schema`

Integer. Anything but 1, or missing, is `PolicyInvalid` ("unsupported or missing schema
version"). The schema is read first, with unknown keys allowed, so a future schema is reported as
unsupported and not as unknown keys.

### `[policy]`

| Key | Type | Rule |
|---|---|---|
| `id` | identifier | 1 to 64 bytes of `a-z`, `0-9`, `-`; not starting or ending with `-`. `PolicyInvalid` |
| `version` | integer (u64) | at least 1. `PolicyInvalid` if 0. Monotonic per id (checked by `accept_update`) |
| `mode` | string | `production` or `development`; anything else `PolicyInvalid` |

### `[product]`

| Key | Type | Rule |
|---|---|---|
| `name` | identifier | as above |
| `trust-domain` | string | `identity`, `infrastructure`, `communications`, `network-access`, `privileged-management`, `personal-secrets` |
| `profile` | string | `P0`, `P1`, `P2`, `P3`, `P4` |

### `[build]`

Four booleans and the artefact tables. The booleans are recorded for build pipelines; ASR itself
does not check them at run time.

| Key | Rule |
|---|---|
| `require-compiler-hardening`, `require-release-signing`, `require-dependency-verification`, `generate-sbom` | In production all four must be true, else `PolicyViolation` ("production policy needs every build requirement true") |
| `[build.artefact] elf`, `pe`, `macho` | Arrays of artefact property names. Unknown name or duplicate: `PolicyInvalid`. Empty arrays are allowed |

Artefact properties (the vocabulary of `asr-inspect --require`): `pie`, `nx`,
`wx-segments-absent`, `full-relro`, `stack-protector`, `high-entropy-aslr`, `control-flow-guard`,
`cet-shadow-stack`, `indirect-branch-tracking`, `no-rpath`, `debug-info-separated`,
`code-signature-blob-present`.

### `[runtime]`

| Key | Type | Rule |
|---|---|---|
| `require-capabilities` | array of strings | Names from the capability list (`platform-capabilities.md`). An unknown name or a duplicate is `PolicyInvalid` in every mode, "because a requirement that cannot be checked cannot be enforced". May be empty |
| `memory-lock` | string | `required` or `best-effort`. In production only `required`, else `PolicyViolation` |
| `max-sensitive-bytes` | u64 | greater than 0 |
| `max-secret-buffers` | u64 | greater than 0 |
| `session-idle-seconds` | u64 | greater than 0, and at most `session-max-seconds` |
| `session-max-seconds` | u64 | greater than 0 |

A zero value or idle above max is `PolicyInvalid`.

### `[cryptography]`

| Key | Type | Rule |
|---|---|---|
| `allowed-providers` | array of strings | Non-empty. Values: `software`, `tpm2`, `windows-cng`, `apple-secure-enclave`, `pkcs11`, `remote-kms`, `trusted-execution`. Unknown, duplicate or empty: `PolicyInvalid` |
| `prefer-hardware-provider` | bool | any |
| `allow-raw-private-key-export` | bool | In production must be false, else `PolicyViolation` (INV-003) |
| `allow-implicit-downgrade` | bool | Must be false in every mode, else `PolicyViolation` (INV-002) |
| `password-kdf` | table or inline table | `memory-kib`, `iterations`, `parallelism`, all `u32`. Below the floor (64 MiB, 3 passes, 1 lane) is `PolicyViolation`; above a ceiling (4 GiB, 64 passes, 16 lanes) is `PolicyInvalid`. A vault opens a stored keyring only if its memory, and its memory times passes, are within these values; lanes are not compared (`secret-lifecycle.md`) |
| `max-wraps-per-key` | u64 | 1 to 2^32. Else `PolicyInvalid` |

`allowed-providers` is recorded, not enforced by the runtime today: only the software provider
exists.

### `[response]`

| Key | Type | Rule |
|---|---|---|
| `verified-integrity-failure` | string | `reject`, `seal`, `quarantine`. Unknown is `PolicyInvalid` |
| `authentication-failure-limit` | u32 | 1 to 100, else `PolicyInvalid` |
| `preserve-encrypted-storage` | bool | must be true in every mode, else `PolicyViolation` (INV-010) |
| `preserve-audit-records` | bool | must be true in every mode, else `PolicyViolation` (INV-010) |

### `[deployment]`

`require` and `prefer` are arrays of: `secure-boot`, `disk-encryption`, `dma-protection`, `tpm2`,
`iommu`, `hardware-key-storage`, `attestation`. Unknown or duplicate is `PolicyInvalid`. They are
for deployment validation; the runtime does not check them.

## Production and development

| Rule | Production | Development |
|---|---|---|
| Signature at `load` | required | optional, but a present one must verify |
| File `mode` accepted by a production runtime | `production` only (else `PolicyViolation`) | either |
| All four `[build]` booleans | must be true | any |
| `memory-lock` | must be `required` | either |
| `allow-raw-private-key-export` | must be false | may be true |
| Unknown capability, `allow-implicit-downgrade = true`, `preserve-* = false`, KDF below floor, zero limits | refused | refused |

`mode` in the file and `RuntimeMode` of the loader are different things: the file says what the
policy is for, the loader says how the runtime that reads it is running.

## Signature file

A detached signature is a TOML file (at most 64 KiB, `MAX_SIGNATURE_FILE_BYTES`):

```toml
format = 4
algorithm = "slh-dsa-sha2-256s"
key = "<96 hex characters>"
signature = "<59584 hex characters>"
```

- A policy key is a root, so it is SLH-DSA-SHA2-256s.
- `key` is the SHA-384 fingerprint of the signer's 64-byte SLH-DSA-SHA2-256s public key.
- `signature` is the 29,792-byte SLH-DSA-SHA2-256s signature, hex. A file is about 60 KB.
- Earlier formats are refused on purpose, not read, since nothing was signed in them that anyone
  holds:
  - Format 3 had the same four lines, signed under a context with ASR's earlier name.
  - Format 2, algorithm `ml-dsa-87` (2592-byte key, 4627-byte signature), was retired
    (`a_format_2_ml_dsa_87_signature_file_is_refused_on_purpose`).
  - Format 1, algorithm `ml-dsa-65` (1952 and 3309 bytes), was retired
    (`a_format_1_ml_dsa_65_signature_file_is_refused_on_purpose`).
  - A format 4 file that names either algorithm is refused too, and so is an ML-DSA signature
    given as an SLH-DSA one.
- Unknown keys are refused. Hex is decoded in either case; odd length or non-hex is refused.
- The signature is over the exact bytes of the policy file, with the context string
  `ucslabs-asr/policy/v1` (`SignatureContext::POLICY`; FIPS 205 takes a context as FIPS 204
  does), so it does not verify for another purpose. Signing is hedged with OS randomness, and
  each signature is verified before it is written.
- Any refusal is `SignatureInvalid`: too large, not UTF-8, malformed, wrong format or algorithm,
  malformed fingerprint, signer not a trust anchor, bad hex, wrong length or failed verification.

`TrustAnchors` is a set of public keys keyed by fingerprint. The deployment supplies it; it is
never compiled into ASR (INV-001).

## `load`

```text
load(policy_bytes, signature: Option<&[u8]>, anchors, mode: RuntimeMode) -> VerifiedPolicy
```

1. Policy larger than 64 KiB: `PolicyInvalid`.
2. If a signature is given, verify it first, over the exact bytes, against the anchors. If it is
   absent and the mode is `Production`: `SignatureInvalid` (INV-008).
3. `Policy::parse`.
4. In `Production`, a policy whose `mode` is not `production` is `PolicyViolation`.

`RuntimeMode::Development` accepts unsigned files and either mode, but a signature that is present
must still verify. `VerifiedPolicy` can be built only by `load`. It records the signer
fingerprint, whether it is signed, and the runtime mode.

## `accept_update`

`current.accept_update(new)` takes a `VerifiedPolicy` already loaded and returns it if all hold,
else `PolicyViolation` naming the rule:

- same policy `id`;
- same product name and trust domain;
- `version` strictly greater (rollback refused, and so is a repeat);
- same `RuntimeMode`;
- if the current policy is signed, the new one is signed.

A signed update may weaken the policy: signing is the authorisation (INV-020). `accept_update` does
not check that the new policy has the same signer as the old one; any trust anchor qualifies. Across
restarts, `asr_storage::PolicyFloor` keeps the highest signed version recorded for a product, and
`asr_runtime::start` takes it, refuses an older policy and raises it ([storage.md](storage.md));
`start` cannot be called without it. A product that assembles its own start-up from
`asr_policy::load` without `start` keeps no floor. `start` records only the policy it starts: a
product that takes a signed update with `accept_update` while it runs records the update's version
with `PolicyFloor::record` before it uses it, or the next start accepts the version it replaced.

## `weakenings`

`old.weakenings(&new)` returns the policy-file path of every field in which `new` is weaker than
`old`. Empty means `new` is at least as strict everywhere. The rules in `weaken.rs`:

| Path | Weaker when |
|---|---|
| `policy.mode` | `production` becomes `development` |
| `product.profile` | the profile differs in either direction (profiles do not inherit) |
| `build.require-compiler-hardening`, `build.require-release-signing`, `build.require-dependency-verification`, `build.generate-sbom` | true becomes false |
| `build.artefact.elf`, `.pe`, `.macho` | the old set is not a subset of the new set (a property removed) |
| `runtime.require-capabilities` | the old set is not a subset of the new set |
| `runtime.memory-lock` | `required` becomes `best-effort` |
| `runtime.max-sensitive-bytes`, `runtime.max-secret-buffers`, `runtime.session-idle-seconds`, `runtime.session-max-seconds` | the new value is larger |
| `cryptography.allowed-providers` | the new set is not a subset of the old (a provider added) |
| `cryptography.prefer-hardware-provider` | true becomes false |
| `cryptography.allow-raw-private-key-export`, `cryptography.allow-implicit-downgrade` | false becomes true |
| `cryptography.password-kdf` | memory, iterations or parallelism is lower |
| `cryptography.max-wraps-per-key` | the new value is larger |
| `response.verified-integrity-failure` | strictness falls (reject 1 < seal 2 < quarantine 3) |
| `response.authentication-failure-limit` | the new value is larger |
| `response.preserve-encrypted-storage`, `response.preserve-audit-records` | true becomes false |
| `deployment.require`, `deployment.prefer` | the old set is not a subset of the new set |

Not compared: `policy.id`, `policy.version`, `product.name`, `product.trust-domain` (identity is
checked by `apply_local_override` and `accept_update`).

## `apply_local_override`

`current.apply_local_override(bytes)` takes a full policy file with no signature and returns the
parsed `Policy` only if it parses, has the same `id`, product and trust domain as the current
policy, and `current.policy().weakenings(&candidate)` is empty. The override's own `version` is
not compared. Otherwise `PolicyViolation` ("override is for a different policy, product or trust
domain" or "unsigned override weakens the policy (INV-020)"), or `PolicyInvalid` from parsing.
Because a profile change counts as a weakening, an override cannot change the profile. The result
is a plain `Policy`, not a `VerifiedPolicy`; it carries no signature and no runtime mode.

## Profiles P0 to P4

Profiles do not inherit: each has its own complete set (`ProtectionProfile::requirements`).
`Policy::required_capabilities()` is the profile's `all_of`, plus `require-capabilities`, plus
`memory-lock` when `memory-lock = "required"`. `check_capabilities(report)` checks all of those
(first missing one is named, in enum declaration order), then the profile's `any_of`.

| Profile | Name | `all_of` | `any_of` (at least one) | Satisfiable today |
|---|---|---|---|---|
| P0 | software-hardened | `zeroize-on-drop`, `software-crypto` | none | yes, if the policy's other requirements are met on the host |
| P1 | hardware-backed, device-bound | `zeroize-on-drop`, `software-crypto` | `tpm2`, `windows-cng`, `apple-secure-enclave` | on Linux, by a program that asks for its host's TPM (`StartOptions::tpm`), if the TPM qualifies. One real TPM has been tried ([tpm.md](tpm.md)). Otherwise the error names `tpm2` |
| P2 | independently authorised, online | `zeroize-on-drop`, `software-crypto` | `remote-kms`, `isolated-service` | on Linux, by a product with a vault process that answers when it starts (`isolated-service`). Without one the error names `remote-kms` |
| P3 | hardware-isolated execution | `trusted-execution`, `attestation` | none | no: `trusted-execution` is not implemented, and `attestation` is checked after `start` ([attestation.md](attestation.md)) |
| P4 | evaluated tamper-resistant hardware | `pkcs11` | none | no. Even if `pkcs11` were available, the check returns `NotImplemented` naming `attestation`, because evaluation of the hardware cannot be probed |

P3 and P4 are not satisfiable today and fail with `NotImplemented` or `CapabilityUnavailable`. A
policy that names them parses; it fails at `check_capabilities`.

## The example policies

`profiles/example-server.toml` and `profiles/example-client.toml` show what a server's and a client's
policy look like. No product uses them. To write your own, copy one, give it your product's name and
trust domain, and decide every value for your product.

Both are `mode = "production"`, version 1, profile P0, `policy.id` equal to
the product name, `allowed-providers = ["software"]`, `prefer-hardware-provider = true`, no raw
export, no implicit downgrade, KDF 65536 KiB, 3 passes, 1 lane, `max-wraps-per-key` 1 000 000,
`authentication-failure-limit` 5, `session-max-seconds` 28 800, `deployment.prefer = ["tpm2"]`,
all `[build]` booleans true, and the same artefact lists (ELF: `pie`, `nx`, `wx-segments-absent`,
`full-relro`; PE: `pie`, `nx`, `high-entropy-aslr`, `wx-segments-absent`; Mach-O: `pie`, `nx`,
`wx-segments-absent`). `control-flow-guard` and `cet-shadow-stack` are deliberately absent (the
files say the builds do not enable them yet).

| File | Product | Trust domain | Integrity response | Idle (s) | Sensitive bytes / buffers | Capabilities required beyond P0 | `deployment.require` |
|---|---|---|---|---|---|---|---|
| `example-client.toml` | example-client | personal-secrets | seal | 300 | 4 MiB / 1024 | `memory-lock` | secure-boot, disk-encryption, dma-protection |
| `example-server.toml` | example-server | communications | quarantine | 900 | 16 MiB / 4096 | `memory-lock`, `core-dump-suppression` | same three |

Each file lists `zeroize-on-drop` and `software-crypto` in `require-capabilities` as well, and
`memory-lock = "required"` adds `memory-lock` through `required_capabilities()`.

Consequences:

- A server policy like this one cannot start on Windows in a product written in Rust, because
  `core-dump-suppression` is unavailable there (`platform-capabilities.md`). The test
  `a_server_profile_needs_core_dump_suppression` in `asr-runtime` checks exactly this. Through the
  C ABI (`asr-ffi`) the capability can be available on Windows.
- A product may also require `debugger-protection`, `process-memory-lock` or `secret-memory` in its own
  policy. None of them is available on Windows or macOS, and `secret-memory` needs `asr-memory`'s `guarded-memory`
  feature. Neither example requires them.
- `deployment.require` entries, including `hardware-key-storage`, are not checked by the runtime.
- Each file's header says: sign offline with `asr-policy sign`, never edit without bumping
  `version`.
