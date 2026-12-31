# ASR architecture

ASR (Application Security Runtime) is a Rust workspace of seventeen crates. They form
layers: a base of types and the state machine, a crate of keyless primitives (SHA-384 and
randomness) that `asr-crypto` builds on, two primitive crates beside each other (secret
memory and cryptography), a crate that seals the frames of a channel over secret memory (`asr-seal`), the check of a running program against its signed Release (`asr-release`), a product's vault in a process of its own (`asr-vault-protocol` for the product, `asr-vault-service` for the process), a root key in the host's TPM (`asr-tpm`), the proof to a verifier of ours of how a host started (`asr-attest`), two crates above those that are independent of each other (policy and
secrets), a layer of storage, start-up code and tools, and on top the C ABI for products in C,
C++ and Go (`asr-ffi`; see `c-abi.md`). The dependency rules are enforced by
`crate-boundaries.toml`. This document says what
each crate owns, which edges are allowed, and how a signed policy becomes a vault's settings.

Status: pre-1.0 (`asr_core::ABI_VERSION` is 0.3; every minor may break). Nothing here has
had an independent review.

## Crates and layers

| Layer | Crate | Owns |
|---|---|---|
| 0 | `asr-core` | `ErrorKind` and `Error`, `Capability` and `CapabilityReport`, the lifecycle state machine, `StoreAnchor` (what a store needs from outside itself), `SecurityScope`, `TrustDomain`, `Identifier`, telemetry, `ABI_VERSION` |
| 1 | `asr-primitives` | SHA-384 and OS randomness, with no code that uses a key, and a self-test of the two |
| 1 | `asr-memory` | `SensitiveMemory`, `SecretBuf`, the page-lock registry, guarded and `memfd_secret` buffers (`guarded.rs`, Linux only, behind its `guarded-memory` feature), process hardening, the memory capability probe, the host's free memory (`host`, Linux only) |
| 1 | `asr-crypto` | AES-256-GCM-SIV, SHA-384, HMAC and HKDF-SHA-384, Argon2id (also as OPAQUE's key-stretching function, `KeyStretch`), ML-DSA-87, ML-DSA-87 for JOSE (`jose`, RFC 9964, its own key types), ML-DSA-87 for X.509 (`x509`, RFC 9881, its own key types, behind its `x509` feature), the check of a platform key store's ML-DSA-87 signatures (`platform_key`, verify only, behind its `platform-key` feature), a key sealed under a symmetric key (`key_wrap`, behind its `key-wrap` feature), SLH-DSA-SHA2-256s (behind its `slh-dsa` feature, for policy keys), the check of a root's SLH-DSA-SHA2-256s signature on a certificate (`x509_root`, verify only, same feature), ML-KEM-1024 and keys wrapped under it (`kem`, behind its `ml-kem` feature), `asr-primitives`' SHA-384 and randomness re-exported, the self-test and the crypto probe |
| 2 | `asr-seal` | Sealed frames for a channel between two processes: AES-256-GCM-SIV, one key for each direction, a counter as the nonce, and a self-test. No code that signs or derives keys |
| 2 | `asr-release` | The check that the running program is the one its signed Release lists, for `asr-runtime`, and the program `asr-release-check`, for a unit. Reads the Release's files and checks signatures; holds no key |
| 2 | `asr-tpm` | A root key sealed to the host's TPM 2.0 with symmetric keys only, a counter that refuses an old store and two that refuse an old seal, the two steps of a firmware update, and the probe of `tpm2`. Linux only |
| 3 | `asr-attest` | A host's quote of how it started, and a verifier's check of it, which gives out a part of the host's wrapping key. Two features, `host` (Linux only) and `verifier` |
| 1 | `asr-vault-protocol` | What goes over the socket between a product and its vault process, the product's side of it, and the probe of `isolated-service`. No code that uses a key |
| 2 | `asr-vault-service` | The vault process, as a library: the compiled-in policy, the roots, the key rows, the socket and its limits |
| 2 | `asr-policy` | Policy schema v1, profiles P0 to P4, detached signatures, trust anchors, `load`, `accept_update`, `weakenings`, `apply_local_override` |
| 2 | `asr-secrets` | `SecretClass`, the encrypted object format, the keyring format, `Vault`, `CounterStore` |
| 3 | `asr-storage` | `StoredVault` (a vault in a folder, its counters and state record), `PolicyFloor` ([storage.md](storage.md)) |
| 3 | `asr-runtime` | `start`, `StartOptions`, `ExpectedPolicy`, `memory_config`, `vault_config`: the wiring a product runs at start-up |
| 3 | `asr-policy-tool` | The `asr-policy` binary (validate, verify, sign, keygen, capabilities, check) |
| 3 | `asr-inspect` | The `asr-inspect` binary and library: hardening properties of ELF, PE and Mach-O files |
| 4 | `asr-ffi` | The C ABI (`include/asr.h`): a static and a shared library for products in C, C++ and Go, over `asr-runtime`, the vault and storage ([c-abi.md](c-abi.md)) |

`asr-inspect` is placed in layer 3 for the diagram only. It depends on `asr-core` and the `object`
crate and nothing else, and no other crate may reach it.

Outside the workspace: `fuzz/` (the `asr-fuzz` crate, fourteen cargo-fuzz targets), `profiles/`
(policy files: [policy-schema.md](policy-schema.md)), `deny.toml`, `crate-boundaries.toml`, `rust-toolchain.toml` (Rust 1.100.1).

### What each crate owns

- **`asr-core`** has no dependencies at all (`crates/asr-core/Cargo.toml`). Errors carry a kind, a
  fixed `&'static str` and optionally a capability, never runtime data. `ErrorKind` codes (1 to 14)
  are stable. `Capability` has 18 variants. The state machine is described in `state-machine.md`.
  `TrustDomain` has six values with one-byte binary codes. `EventSink` is the trait the consumer
  implements to receive `SecurityEvent`s; ASR depends on no logging crate.
- **`asr-memory`** depends on `asr-core`, `zeroize`, `subtle`, `region`, on unix `rustix`, and
  on Linux `libc` with its `guarded-memory` feature (for `memfd_secret`).
  `SecretBuf` is fixed size, zeroised on drop, page-locked with `region::lock`, counted against
  byte and buffer limits, and never `Clone`. Page locks go through a process-wide registry
  (`locks.rs`) because `mlock` and `VirtualLock` do not nest. `process.rs` sets `RLIMIT_CORE` and
  `PR_SET_DUMPABLE`, reads them back, waits for any debugger's attach under way and checks `TracerPid` of every thread for `debugger-protection`, sets
  `PR_SET_NO_NEW_PRIVS` and checks it on every thread for `no-new-privileges`, and can call
  `mlockall`. It can also set the core limit alone, which it never reports as suppression. On Windows it suppresses core dumps only through a step `asr-ffi` gives it
  (`HardenOptions::windows_core_dumps`). See `platform-capabilities.md`.
  `guarded.rs` holds its only unsafe code (`UNSAFE-0001`): buffers between guard pages
  and, on a kernel that has it, from `memfd_secret`, when a policy requires them.
- **`asr-primitives`** depends on `asr-core`, `sha2` and `getrandom`. It is for a crate that may not
  link signing code but needs a digest or a random value. No product names it yet.
- **`asr-crypto`** depends on `asr-core`, `asr-primitives`, the RustCrypto crates, `getrandom`, `zeroize` and
  `subtle`. It exposes algorithms with fixed-size keys and detached tags. It holds no key storage
  and parses only the encodings its algorithms define: the JWS signing-input form (it does not decode the JOSE header), the outer DER SEQUENCE of a signed X.509 body (it does not decode the content), and the wrapped keys ASRW and ASRK. It does not depend on `asr-memory`: callers pass `&[u8; 32]`
  borrowed from a `SecretBuf`.
- **`asr-seal`** depends on `asr-core`, `asr-memory` and `aes-gcm-siv` (with `aes` and `polyval`, named for their
  `zeroize` features). It is for a crate that may not link signing code but must seal what it sends to another process. No crate here takes it.
- **`asr-tpm`** depends on `asr-core`, `asr-memory` and, on Linux, `asr-crypto` and `zeroize`. It speaks to `/dev/tpmrm0` in plain bytes, with no TPM library. A store meets it only through `asr_core::StoreAnchor`, so neither is linked into the other. See [tpm.md](tpm.md).
- **`asr-attest`** depends on `asr-core`, `asr-memory` and `asr-crypto`, and with its feature `host` on `asr-tpm`. A test holds the verifier's side to no TPM code. See [attestation.md](attestation.md).
- **`asr-vault-protocol`** depends on `asr-core` and, on Linux, `rustix` with its `net` feature and `zeroize`. A process that takes it can ask
  a vault for results and has nothing to sign with itself. See [vault-process.md](vault-process.md).
- **`asr-vault-service`** depends on `asr-core`, `asr-memory`, `asr-crypto`, `asr-vault-protocol`, `zeroize` and, on Linux,
  `rustix`. It is for the program of a product's vault process, and no crate here takes it.
- **`asr-policy`** depends on `asr-core`, `asr-crypto`, `serde` and `toml`. It parses outside
  input (policy and signature files). It never reaches `asr-memory` or `asr-secrets`, so a policy
  parser bug is not a key bug. See `policy-schema.md`.
- **`asr-secrets`** depends on `asr-core`, `asr-memory`, `asr-crypto` and `zeroize`. It owns the
  two stored formats and the `Vault`. It takes its settings as a plain `VaultConfig` and does not
  parse policies or binaries. It defines `CounterStore`, the trait through which a vault keeps its
  counters across restarts, but writes no file. See `secret-lifecycle.md`.
- **`asr-storage`** depends on `asr-core`, `asr-memory`, `asr-crypto` and `asr-secrets`, and on
  the standard library for files and locks. It adds no third-party crate. It owns the state record
  and policy floor formats, the folder layout and the order of writes. See `storage.md`.
- **`asr-runtime`** depends on `asr-core`, `asr-memory`, `asr-crypto`, `asr-policy`,
  `asr-secrets`, `asr-release`, `asr-vault-protocol` (for its probe) and `asr-storage` (for the policy floor, which `start` applies). It adds no
  third-party crate. It is the only crate that sees both a verified policy and a vault type, and
  it owns the mapping between them.
- **`asr-policy-tool`** depends on `asr-core`, `asr-crypto`, `asr-policy` and `asr-memory`. It
  holds a signing seed in a `SecretBuf` while it signs.
- **`asr-inspect`** depends on `asr-core` and `object`. It parses untrusted binaries and holds no
  secret or crypto code.
- **`asr-ffi`** depends on `asr-core`, `asr-memory`, `asr-policy`, `asr-runtime`, `asr-secrets`
  and `asr-storage`, and on Windows `windows-sys` (core-dump suppression). It
  is built as a static and a shared library, never as an rlib: no Rust crate links it. Its unsafe
  code is in `src/abi.rs` only (`UNSAFE-0002`, and `UNSAFE-0003` for Windows); `ops.rs` and
  `table.rs` hold none. See `c-abi.md`.

## Allowed dependencies

`crate-boundaries.toml` (version 1, targets `x86_64-unknown-linux-gnu` and
`x86_64-pc-windows-msvc`) lists, for each crate, the workspace crates it must not reach, directly
or through any chain. Anything not listed is allowed. It also restricts who may depend on
`asr-runtime` directly: `asr-ffi` alone, and nothing depends on `asr-ffi`.

| From | Must not reach |
|---|---|
| `asr-core` | `asr-memory`, `asr-primitives`, `asr-crypto`, `asr-policy`, `asr-secrets`, `asr-storage`, `asr-inspect`, `asr-policy-tool`, `asr-release`, `asr-runtime`, `asr-seal`, `asr-ffi`, `asr-tpm`, `asr-vault-protocol`, `asr-vault-service`, `asr-attest` |
| `asr-memory` | `asr-primitives`, `asr-crypto`, `asr-policy`, `asr-secrets`, `asr-storage`, `asr-inspect`, `asr-policy-tool`, `asr-release`, `asr-runtime`, `asr-seal`, `asr-ffi`, `asr-tpm`, `asr-vault-protocol`, `asr-vault-service`, `asr-attest` |
| `asr-primitives` | `asr-memory`, `asr-crypto`, `asr-policy`, `asr-secrets`, `asr-storage`, `asr-inspect`, `asr-policy-tool`, `asr-release`, `asr-runtime`, `asr-seal`, `asr-ffi`, `asr-tpm`, `asr-vault-protocol`, `asr-vault-service`, and the third-party crates that use a key (`ml-dsa`, `slh-dsa`, `ml-kem`, `aes-gcm-siv`, `aes`, `hmac`, `hkdf`, `argon2`), `asr-attest` |
| `asr-crypto` | `asr-memory`, `asr-policy`, `asr-secrets`, `asr-storage`, `asr-inspect`, `asr-policy-tool`, `asr-release`, `asr-runtime`, `asr-seal`, `asr-ffi`, `asr-tpm`, `asr-vault-protocol`, `asr-vault-service`, `asr-attest` |
| `asr-seal` | every other crate here but `asr-core` and `asr-memory`, and the third-party crates that sign, agree on a key, derive one or hash (`ml-dsa`, `slh-dsa`, `ml-kem`, `signature`, `hmac`, `hkdf`, `argon2`, `sha2`) |
| `asr-policy` | `asr-memory`, `asr-secrets`, `asr-storage`, `asr-inspect`, `asr-policy-tool`, `asr-release`, `asr-runtime`, `asr-seal`, `asr-ffi`, `asr-tpm`, `asr-vault-protocol`, `asr-vault-service`, `asr-attest` |
| `asr-secrets` | `asr-policy`, `asr-storage`, `asr-inspect`, `asr-policy-tool`, `asr-release`, `asr-runtime`, `asr-seal`, `asr-ffi`, `asr-tpm`, `asr-vault-protocol`, `asr-vault-service`, `asr-attest` |
| `asr-storage` | `asr-policy`, `asr-inspect`, `asr-policy-tool`, `asr-release`, `asr-runtime`, `asr-seal`, `asr-ffi`, `asr-tpm`, `asr-vault-protocol`, `asr-vault-service`, `asr-attest` |
| `asr-inspect` | `asr-memory`, `asr-primitives`, `asr-crypto`, `asr-policy`, `asr-secrets`, `asr-storage`, `asr-policy-tool`, `asr-release`, `asr-runtime`, `asr-seal`, `asr-ffi`, `asr-tpm`, `asr-vault-protocol`, `asr-vault-service`, `asr-attest` |
| `asr-policy-tool` | `asr-secrets`, `asr-storage`, `asr-inspect`, `asr-release`, `asr-runtime`, `asr-seal`, `asr-ffi`, `asr-tpm`, `asr-vault-protocol`, `asr-vault-service`, `asr-attest` |
| `asr-release` | `asr-memory`, `asr-policy`, `asr-secrets`, `asr-storage`, `asr-inspect`, `asr-policy-tool`, `asr-runtime`, `asr-seal`, `asr-ffi`, `asr-tpm`, `asr-vault-protocol`, `asr-vault-service`, `asr-attest` |
| `asr-tpm` | `asr-policy`, `asr-secrets`, `asr-storage`, `asr-inspect`, `asr-policy-tool`, `asr-release`, `asr-runtime`, `asr-seal`, `asr-ffi`, `asr-vault-protocol`, `asr-vault-service`, `asr-attest` |
| `asr-attest` | `asr-policy`, `asr-secrets`, `asr-storage`, `asr-inspect`, `asr-policy-tool`, `asr-release`, `asr-runtime`, `asr-seal`, `asr-ffi`, `asr-vault-protocol`, `asr-vault-service` |
| `asr-vault-protocol` | every other crate here but `asr-core`, and the third-party crates that use a key or hash (`ml-dsa`, `slh-dsa`, `ml-kem`, `aes-gcm-siv`, `aes`, `hmac`, `hkdf`, `argon2`, `sha2`) |
| `asr-vault-service` | `asr-policy`, `asr-secrets`, `asr-storage`, `asr-inspect`, `asr-policy-tool`, `asr-release`, `asr-runtime`, `asr-seal`, `asr-ffi`, `asr-attest` |
| `asr-runtime` | `asr-inspect`, `asr-policy-tool`, `asr-seal`, `asr-ffi`, `asr-vault-service`, `asr-attest` |
| `asr-ffi` | `asr-inspect`, `asr-policy-tool`, `asr-seal`, `asr-vault-service`, `asr-attest` |

Three crates also have a list of who may depend on them directly: `asr-runtime` (only `asr-ffi`),
`asr-primitives` (only `asr-crypto`) and `asr-release` (only `asr-runtime`).

Each rule has a written reason in the file. The ones worth remembering:

- `asr-crypto` and `asr-memory` are siblings. Neither may reach the other.
- `asr-policy` may reach `asr-crypto` (it verifies signatures) but never `asr-memory` or
  `asr-secrets`.
- `asr-secrets` may not reach `asr-policy`: the product maps policy to `VaultConfig`, so no
  parser is linked into the code that holds keys.
- `asr-runtime` may not reach the binary parser or the signing tool, because it is the crate a
  product links.
- `asr-storage` sits above `asr-secrets` and may not reach `asr-policy` or `asr-inspect`: it
  parses only its own records. Nothing below it may reach it.
- `asr-ffi` holds keys too, so it may not reach the binary parser or the signing tool. Only it
  may depend on `asr-runtime` directly, and no crate may reach it: a product in Rust uses the
  crates directly.

The direct edges that exist today (from each `Cargo.toml`):

```text
asr-core         -> (none)
asr-memory       -> asr-core
asr-primitives   -> asr-core
asr-crypto       -> asr-core, asr-primitives
asr-seal         -> asr-core, asr-memory
asr-policy       -> asr-core, asr-crypto
asr-secrets      -> asr-core, asr-memory, asr-crypto
asr-storage      -> asr-core, asr-memory, asr-crypto, asr-secrets
asr-inspect      -> asr-core
asr-release      -> asr-core, asr-crypto
asr-policy-tool  -> asr-core, asr-crypto, asr-policy, asr-memory
asr-tpm          -> asr-core, asr-memory, asr-crypto
asr-attest       -> asr-core, asr-memory, asr-crypto, asr-tpm (feature `host`)
asr-vault-protocol -> asr-core
asr-vault-service -> asr-core, asr-memory, asr-crypto, asr-vault-protocol
asr-runtime      -> asr-core, asr-memory, asr-crypto, asr-policy, asr-release, asr-secrets, asr-storage, asr-tpm, asr-vault-protocol
asr-ffi          -> asr-core, asr-memory, asr-policy, asr-secrets, asr-storage, asr-runtime
```

```mermaid
graph BT
  core[asr-core]
  mem[asr-memory] --> core
  pri[asr-primitives] --> core
  cry[asr-crypto] --> core
  cry --> pri
  sea[asr-seal] --> core
  sea --> mem
  pol[asr-policy] --> core
  pol --> cry
  sec[asr-secrets] --> core
  sec --> mem
  sec --> cry
  sto[asr-storage] --> sec
  sto --> mem
  sto --> cry
  sto --> core
  insp[asr-inspect] --> core
  rel[asr-release] --> cry
  rel --> core
  tpm[asr-tpm] --> cry
  tpm --> mem
  tpm --> core
  att[asr-attest] -->|host| tpm
  att --> cry
  att --> mem
  att --> core
  vpr[asr-vault-protocol] --> core
  vse[asr-vault-service] --> vpr
  vse --> cry
  vse --> mem
  vse --> core
  tool[asr-policy-tool] --> pol
  tool --> cry
  tool --> mem
  tool --> core
  rt[asr-runtime] --> pol
  rt --> rel
  rt --> tpm
  rt --> vpr
  rt --> sec
  rt --> sto
  rt --> mem
  rt --> cry
  rt --> core
  ffi[asr-ffi] --> rt
  ffi --> sto
  ffi --> sec
  ffi --> pol
  ffi --> mem
  ffi --> core
```

UCS Labs checks these edges on every change to ASR.

## Data flow: a signed policy to a vault

```text
policy.toml + policy.toml.sig                    trust anchors (public keys, from the deployment)
        |                                                   |
        v                                                   v
 asr_policy::load(bytes, Some(sig), anchors, RuntimeMode)   (signature checked first, over the
        |                                                    exact bytes, then the policy parsed)
        v
 VerifiedPolicy --- policy() ---> &Policy
        |
        |  asr_runtime::start(...)                      (all of this is inside start)
        |   0. asr_memory::process::harden(options)      core dumps, debuggers, optional mlockall
        |   1. the floor is for `expected`               product and policy id, before any load
        |   2. load                                      verify, parse, refuse dev-mode in production
        |   3. ExpectedPolicy::check                     product, domain, id
        |   4. PolicyFloor::min_version                  refuse a version below the stored floor;
        |                                                PolicyAccepted only after this
        |   5. SensitiveMemory::new(memory_config)       limits and lock rule from [runtime]
        |   6. asr_memory::probe + asr_crypto::probe     what this host really provides
        |   7. SoftwareCrypto, then Policy::check_capabilities(report)
        |                                                fail closed, names the first missing one
        |   8. PolicyFloor::record (signed policies)     raise the floor, refusing a version
        |                                                another process moved past
        v
 Started { policy, capability report, memory }
        |
        |  Started::vault_config(vault_name)             asr_runtime::vault_config(&Policy, id)
        v
 VaultConfig  --->  Vault::create(config, memory, sink, passphrase)
                    Vault::open(config, memory, sink, stored_keyring)
```

Points to note:

- **The vault takes plain values.** `asr_secrets::VaultConfig` is a struct of an `SecurityScope`,
  identifiers, `Argon2idParams`, a wrap limit, a failure limit, two `Duration`s and an
  `IntegrityResponse`. `asr-secrets` cannot see a `Policy`.
- **`asr-runtime` owns the mapping.** `asr_runtime::vault_config` copies the policy's trust
  domain and product into the scope, the policy id into each object header, `password-kdf`,
  `max-wraps-per-key`, `authentication-failure-limit`, the two session timeouts (as seconds) and
  `verified-integrity-failure` (`reject`, `seal`, `quarantine` map to the same-named
  `IntegrityResponse`). `asr_runtime::memory_config` maps `max-sensitive-bytes`,
  `max-secret-buffers` (both `u64` to `usize`, `ResourceLimit` if they do not fit) and
  `memory-lock` to a `MemoryConfig`. No other crate has such a helper (`asr-ffi` calls
  `asr-runtime`'s), and a product that does not link `asr-runtime` must write the mapping itself.
- **The signature does not say which product a policy is for.** The signature context is the same
  for every product, and one set of anchors may sign every profile. Step 3 compares the verified
  policy with the `ExpectedPolicy` the product fixes in its code and refuses a mismatch
  (`PolicyViolation`), so a validly signed policy for another product cannot take this one's place.
  Step 4 refuses a policy whose version is below the product's stored policy floor, the highest
  signed version recorded for it, so a restored old policy fails.
- **Order matters.** `start` hardens first, because until then other processes of the same user may
  open this one's memory, and what they opened stays open. What to harden comes from the product's
  options, not from the policy, so nothing has to be read before it, and a `start` that then fails
  leaves the process hardened. The `SensitiveMemory` comes only once the policy has verified and is
  bound to the product, and before the memory probe, which needs it. The capability check follows,
  and raising the policy floor is last. The product opens the floor before `start`, and that can
  wait for another process, so it calls `harden` itself before that.
- **Start-up is recorded.** `start` takes an `EventSink` and records `PolicyAccepted` or
  `PolicyRefused`, then `CapabilityUnavailable` for each required capability the host lacks, then
  `OperationRefused` if it stops. Events carry kinds and fixed strings only. `start` itself
  requires `SoftwareCrypto` for every policy, because P3 and P4 do not list it and every vault
  uses software crypto.
- **A product still chooses `HardenOptions`.** A policy that requires `core-dump-suppression`
  fails the capability check if the product did not ask `start` to apply it.
- **Vault name and passphrase are not in the policy.** The product supplies the vault
  `Identifier`, the stored keyring bytes and the passphrase.
- **`start` applies the policy floor itself.** `VerifiedPolicy::accept_update` compares versions of
  two policies the process holds. Across restarts the product keeps an `asr_storage::PolicyFloor`
  (created once at install, opened at each start) and passes it to `start`, which refuses a floor
  for another product or policy (`InvalidArgument`), refuses a policy below the floor before
  accepting it, and, once every other check has passed, calls `record` with a signed policy's
  version: `record` re-reads the floor under its lock, refuses a version below it, including one
  another process has moved past, and raises it ([storage.md](storage.md)). A product that starts
  through `start` never handles the version, so it cannot pass 0; one that assembles
  its own start-up from `asr_policy::load`, `memory_config` and `vault_config` keeps no floor at all
  ([known-limitations.md](known-limitations.md)). A policy this host cannot run never raises the
  floor, so the host can go back to the policy it ran before. An unsigned policy, which only a
  development runtime accepts, is held to the floor but never raises it. A policy the product takes
  later, while it runs, with `accept_update` is not recorded by `start`: for a signed one, the
  product calls `PolicyFloor::record` with its version before it uses it, or the next start accepts
  the version it replaced. The floor never goes down: to go back to an earlier policy's settings
  once a newer one has started, sign them again under a newer version.

`crates/asr-runtime/tests/reference_product.rs` is the reference consumer. It runs a shipped
profile from `profiles/` through a freshly signed policy, `start`, `vault_config`, `Vault::create`,
`unlock`, `encrypt`, `open_object` and `with_plaintext`, and checks that a tampered object seals
the vault where the profile says `seal`. It signs with a throwaway key generated in the test; a
real deployment signs offline.

## The binaries

- **`asr-policy`** (crate `asr-policy-tool`, `crates/asr-policy-tool/src/main.rs`). Commands:
  `validate`, `verify`, `sign`, `keygen`, `capabilities`, `check`, `artefact-requirements`.
  Arguments are parsed by hand.
  Exit codes: 0 success, 1 a check failed, 2 usage or I/O error. It reads the signing seed into a
  `SecretBuf` (best-effort lock).
- **`asr-inspect`** (crate `asr-inspect`, `crates/asr-inspect/src/main.rs`). Reads each file (at
  most 1 GiB, regular files only), prints one line per property, and with `--require` fails a
  requirement that is false, not applicable or not inspectable. With `--requirements` it takes
  the list for each file's own format from a requirements file, which `asr-policy
  artefact-requirements` writes from a policy: a small text format is all the two tools share,
  since neither crate may reach the other (`crate-boundaries.toml`). Exit codes: 0, 1 a
  requirement failed, 2 usage, read or parse error.

## The fuzz crate

`fuzz/` is a separate Cargo workspace (`[workspace]` in its manifest) with its own `Cargo.lock`, so
the root `cargo test` and `cargo deny` never see it. It depends on every ASR crate except
`asr-runtime`, `asr-vault-service`, `asr-policy-tool` and `asr-ffi`, and on `libfuzzer-sys`. Targets:

The checks are in the crate's library (`fuzz/src/lib.rs`), so `cargo test --lib` replays the
committed seeds without a fuzzing engine.

| Target | Input | Property checked |
|---|---|---|
| `policy_parse` | any bytes to `Policy::parse` | no panic; an accepted policy has no weakening against itself; parsing twice gives equal results |
| `policy_signature` | policy bytes and a signature file, loaded as given and again with the `key` line naming the anchor, so a well-formed input reaches SLH-DSA verification | `load` always refuses (production and development), because the fuzzer has no trust-anchor key |
| `object_open` | any bytes as an object | no panic from `peek_header` and `Vault::open_object` |
| `keyring_open` | any bytes as a stored keyring | no panic from `Vault::open` |
| `artefact_inspect` | any bytes as a binary | no panic from `inspect` and `check` |
| `artefact_requirements` | any bytes as a requirements file | no panic from `Requirements::parse`; an accepted file lists a format, and no list is empty or repeats a property |
| `storage_records` | any bytes as a state record, with an anchor and without, and as a policy floor | no panic from `StateRecord::parse`, `parse_for` or `FloorRecord::parse`; an accepted record encodes back to exactly its bytes |
| `jose_verify` | a signing input and a signature, against a JOSE key from a fixed seed | no panic from `JoseVerifyingKey::verify`; it accepts only input of the form of a JWS Signing Input, read a second way in the target; `JoseSigningKey::sign` refuses exactly the input not of the form, and what it signs verifies |
| `x509_verify` | a DER body and a signature, against a certificate key from a fixed seed | no panic from `X509VerifyingKey::verify`; it accepts only one whole DER SEQUENCE of the form, read a second way in the target; `X509SigningKey::sign` refuses exactly the input not of the form, and what it signs verifies |
| `kem_unwrap` | associated data and a wrapped key, against an ML-KEM-1024 key from a fixed seed; the same bytes as an encapsulation key | no panic from `kem::unwrap_into`, `unwrapped_len` or `MlKem1024EncapsulationKey::from_bytes`; `unwrapped_len` accepts exactly the inputs of the right header and length, read a second way in the target; a failed unwrap leaves its output zeroed; an encapsulation key that decodes encodes back to the same bytes |
| `key_unwrap` | associated data and a wrapped key, against a fixed symmetric wrapping key | no panic from `key_wrap::unwrap_into`; `unwrapped_len` refuses exactly the inputs not of the form, read a second way in the target; on any error the output is zero |
| `frame_open` | which of four good frames arrives, with which byte changed; or a frame of any bytes | a frame opens exactly if it is the next one, unchanged; the first that does not open leaves zeros, and nothing opens or is sealed after it |
| `release_files` | any bytes as each text file of an installed Release | no panic; a list that is accepted is written again to exactly its bytes |
| `vault_frames` | any bytes as a request's header, a reply's, a key row and a list of users | no panic; what is accepted encodes back to exactly its bytes, and no length is above its bound |
| `attest_messages` | any bytes as a verifier's question, a host's evidence, a TPM's statement and the kernel's list of programs | no panic; a question and evidence that are accepted are written again to exactly their bytes; a list that does not come to the quoted PCR is refused |
| `tpm_answers` | any bytes as a TPM's answer to each kind of command, and as the host's file | no panic; an answer holds no more than what came; a list of handles or properties has as many as it says; a host's file that is accepted is written again to exactly its bytes |

Seeds are committed in `fuzz/corpus/<target>/` for every target; crashes go to
`fuzz/artifacts/<target>/`, which git ignores. `asr-runtime` has no parser of its own and no
target. Nor has `asr-ffi` here: the parsers it reaches are the other crates', and
`crates/asr-ffi/tests/c/asr_fuzz.c` fuzzes the keyring and object parsers through the C ABI
([c-abi.md](c-abi.md)).

## Where things are not yet built

The following are stated by the code as not implemented: TOTP
and SSH operations (`crates/asr-secrets/src/lib.rs`), guarded allocation and secret memory
anywhere but Linux with the `guarded-memory` feature, and the six capabilities that nothing sets
(`windows-cng`, `apple-secure-enclave`, `pkcs11`, `remote-kms`, `attestation`,
`trusted-execution`; see `platform-capabilities.md`). See also
`known-limitations.md`.
