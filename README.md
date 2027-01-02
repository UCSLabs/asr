# ASR: the Application Security Runtime

ASR is a set of Rust libraries and tools from UCS Labs that help a program keep its secrets safe: in memory, on disk, and
when it starts.

> **Not ready for production.** ASR is young, and nobody independent has reviewed it. Please do not rely on it to protect
> anything important yet. Its version starts with 0: interfaces and file formats can still change.

## What it does

- **Protects secrets in memory.** Keys and passwords live in buffers that are locked in RAM and wiped after use. On Linux
  they can also sit between guard pages, or in memory that the kernel removes from its own map (`memfd_secret`).
- **Hardens the process.** It can turn off core dumps, refuse debuggers that have no special privileges, and stop the process gaining new
  privileges. It reads each setting back to check that it worked.
- **Stores secrets encrypted.** A vault keeps each secret in its own encrypted file, with key rotation and recovery.
- **Ties a key to one machine.** On Linux, a root key can be sealed to the machine's TPM 2.0, so that a stolen disk or a copied backup does
  not open it. A counter in the TPM also shows when somebody puts back an older copy of the vault.
- **Keeps keys in a process of their own.** On Linux, a separate vault process can use the keys and give out only results.
- **Uses post-quantum cryptography.** ML-DSA-87, SLH-DSA and ML-KEM-1024, with AES-256-GCM-SIV, SHA-384 and Argon2id. No RSA and no
  elliptic curves. The algorithms come from existing Rust libraries: we do not write our own.
- **Checks a signed policy at start-up.** If the machine cannot provide something the policy requires, the program does not
  start.
- **Checks built binaries.** `asr-inspect` reads Linux, Windows and macOS binaries and reports their hardening. It finds a build that lost
  a protection.
- **Checks the running program.** On Linux, it can check that the program is the one its signed release lists.

ASR is written in Rust. It has a C interface, and C++ and Go kits for Linux on x86-64.

## What it does not do

- **It does not stop an administrator (root)** who controls the running machine.
- **It does not stop code running inside your process.** That code can read what your program can read.
- **Its TPM support is new and little tried.** It is tested on a software TPM, and an earlier version was run by hand on one real one. Not
  every TPM qualifies. [The TPM guide](docs/tpm.md) says what is needed.
- **It does not prove anything about a machine to outsiders.** The attestation library lets a machine show how it started to a verifier that
  you run yourself. It is tested on a software TPM only.
- **Its check of binaries does not make a stranger's program safe to run.** A file made to mislead can pass it.
- **There is no Secure Enclave, Windows key storage (CNG) or HSM support.**
- **Platforms differ.** Linux has the most protection. Some features do not exist on Windows or macOS.

The full list, with the risk that each gap leaves, is in [known limitations](docs/known-limitations.md). Read it before you use ASR.

Nothing in ASR depends on an attacker not knowing how it works. That is why it can be public.

## Use it in a Rust program

ASR's crates are on [crates.io](https://crates.io/search?q=ucslabs-asr), and every name there starts with `ucslabs-asr-`. Crates called `asr` or
`asr-core` are other people's. To take one:

```bash
cargo add ucslabs-asr-runtime
```

- **In code it has its short name:** `use asr_runtime::...`. This page uses the short names too.
- **Take every ASR crate at the same version.**
- **Keep overflow checks on** in your own release builds, as ASR's build does. Cargo does not take that setting from a library:

  ```toml
  [profile.release]
  overflow-checks = true
  ```

The C library, `asr-ffi`, is not on crates.io. Build it from this repository.

## Try it

You need [Rust](https://rustup.rs). `rust-toolchain.toml` names the exact version, and `rustup` installs it.

Run the tests:

```bash
cargo test --locked --workspace
```

See which of the basic protections work on your machine:

```bash
cargo run --locked -p ucslabs-asr-policy-tool -- capabilities
```

This build leaves the optional ones out, such as guard pages and the TPM, and shows them as `not-implemented`.
[Platform capabilities](docs/platform-capabilities.md) says how each one is turned on.

Check an example policy:

```bash
cargo run --locked -p ucslabs-asr-policy-tool -- validate profiles/example-server.toml
```

## What is in this repository

| Folder | What |
|---|---|
| [`crates/`](crates/) | The Rust libraries and the tools: [what each crate provides](#what-each-crate-provides) |
| [`docs/`](docs/README.md) | The design, the threat model, the limits and the guides |
| [`profiles/`](profiles/) | Two example policies, for a server and for a client |
| [`sdk/`](sdk/) | The [C++ and Go kits](docs/cpp-and-go.md) |
| [`cmake/`](cmake/) | A check of built binaries for CMake projects |
| [`fuzz/`](fuzz/) | Fuzz tests for the code that reads outside data |

## What each crate provides

"Opt-in" means a build feature that is off by default. How the crates depend on each other is in
[the architecture](docs/architecture.md).

### Foundations

**`asr-core`: shared types, with no dependencies**

- One error type with 14 kinds and stable codes. Errors never carry runtime data.
- 18 named security capabilities. Each is reported as available, unavailable (with a reason) or not
  implemented.
- A check that fails if a required capability is missing.
- The state machine: sealed, operational, quarantined and so on. It tracks running operations, and
  old handles stop working when it leaves the operational state.
- 6 trust domains, validated names, and a product scope that every key is bound to.
- Security events that hold nothing sensitive, sent to a sink that the product supplies.
- An interface for anchoring a store to something outside it, such as a counter in a TPM.
- Runtime and ABI version checks.

**`asr-primitives`: nothing that uses a key**

- SHA-384, in one call or in pieces.
- Random bytes from the operating system, with no fallback.
- A self-test of both.

### Memory and cryptography

**`asr-memory`**

- Secret buffers of a fixed size, wiped on drop and compared in constant time. They cannot be cloned or
  printed by accident.
- Page locking, either required or best effort.
- Limits on the total secret bytes and the number of buffers, with usage figures.
- Opt-in (`guarded-memory`), Linux only: buffers between guard pages, or in `memfd_secret` pages.
- Process hardening:
  - core dumps off, or only the core-file limit set;
  - debuggers kept out (Linux only);
  - no new privileges (Linux only);
  - all of the process's memory locked (Linux only).
- Probes that show which memory protections really work.
- The host's free memory, so that a large allocation can be refused early (Linux only).

**`asr-crypto`**

- AES-256-GCM-SIV encryption, in place or into another buffer.
- SHA-384, HMAC-SHA-384 and constant-time comparison.
- HKDF-SHA-384, with unambiguous labels.
- Argon2id for passwords, with a lowest and a highest cost and a free-memory check. It also works as
  OPAQUE's key-stretching step.
- ML-DSA-87 signatures, each tied to a stated purpose.
- ML-DSA-87 signatures for JOSE tokens, with a key type of their own.
- Key fingerprints, stable algorithm ids and a known-answer self-test.
- Opt-in features:

| Feature | Adds |
|---|---|
| `slh-dsa` | SLH-DSA-SHA2-256s root signatures, and checking a root's signature on a certificate |
| `ml-kem` | ML-KEM-1024 key encapsulation, and wrapping a key to a public key |
| `x509` | ML-DSA-87 signing and checking of the bodies of certificates, revocation lists and requests |
| `key-wrap` | Wrapping a key under a symmetric key that the caller keeps |
| `platform-key` | Checking signatures made by a key in a platform's key store |

**`asr-seal`: an encrypted channel between two processes**

- AES-256-GCM-SIV frames, with a separate locked key for each direction.
- An authenticated header, and a body of up to 16 MiB.
- A frame that is repeated, dropped, reordered or changed does not open, and the first that does not
  open ends the channel.
- A hard limit on the frames of a channel, and a self-test.

### Secrets at rest

**`asr-secrets`: the vault**

- 12 classes of secret, which decide whether the plaintext may ever leave the vault.
- Encrypted objects, bound to their vault, product, trust domain, class and key version.
- Unlocking with a passphrase, and a recovery secret.
- A passphrase reset, a new recovery secret, or both together.
- Opaque handles. Plaintext is lent only for the length of one function call.
- ML-DSA-87 keys that are made and used inside the vault.
- Key rotation, re-wrapping and retirement, with a limit on the uses of each key.
- Idle and absolute session timeouts.
- A limit on failed attempts, and a choice of reject, seal or quarantine after tampering.
- **Not usable yet:** TOTP seeds, SSH keys and non-exportable encryption keys can be stored, but no
  operation uses them.

**`asr-storage`: the vault on disk**

- One vault in one folder, with atomic, ordered writes that survive a stop part-way.
- A lock, so that only one instance can open the folder.
- Failure counts, quarantine and key-use counts that survive a restart.
- Refusal of a keyring that was replaced or restored on its own.
- Re-wrapping of every object, and no retiring of a key that is still in use.
- Restoring from a backup, with the recovery secret.
- Optional anchoring, which refuses an older copy of the whole folder.
- The policy floor: the newest policy version accepted, so that an older one is refused.

**`asr-vault-protocol`: a product's side of a separate vault process (Linux only)**

- Requests to sign, seal, open, make a key, wrap a key again, and load or unload a key.
- A check of which user is at the other end of the socket.
- Timeouts, strict parsing of messages, and a probe that the vault is running.

**`asr-vault-service`: the vault process itself (Linux only)**

- It gives out results and wrapped keys, never a bare key.
- Rules compiled in for each caller, operation and kind of key: the longest message, a check of its form,
  and a rate limit.
- A socket for each caller, so that no caller keeps another from being answered.
- Limits on connections, loaded keys, request time and idle time.
- Keys held in `memfd_secret` memory only.
- A present and a previous root key, for rotation. Only a caller that does nothing else may move keys to
  the new one.
- A log of refusals, and counts for each caller.

### Policy and start-up

**`asr-policy`**

- Strict parsing of a versioned TOML policy.
- SLH-DSA-SHA2-256s signing, and checking against trusted keys.
- 5 protection profiles, P0 to P4, each with its own required capabilities.
- Settings for memory, sessions, password cost, the response to failures, build hardening and the host.
- Refusal of a rollback, and of a local override that weakens the policy.

**`asr-policy-tool`: the `asr-policy` command**

- `keygen`, `sign`, `verify` and `validate`.
- `capabilities` lists what this host provides, and `check` tests a policy against it.
- `artefact-requirements` writes the list that `asr-inspect` checks binaries against.

**`asr-runtime`**

- One `start` call. It hardens the process, verifies the policy, applies the policy floor, probes the host
  and checks what the policy requires.
- Optional checks at start-up of the signed Release, the vault process and the TPM.
- Memory and vault settings, taken from the verified policy.

**`asr-release` (Linux only)**

- Checks the running program, or a file that is about to run, against its signed Release.
- Verifies the whole chain: root key, certificate, list of programs and the program's digest.
- Warns when the signing certificate is out of date.
- `asr-release-check`, a command that does this for a systemd unit.

### Host trust

Both crates are tested on a software TPM. An earlier version of `asr-tpm` also passed three runs by hand on one real TPM, without a restart
or a real firmware update. The whole `asr-attest` exchange has been tested on a software TPM only.
[The TPM guide](docs/tpm.md#trying-it-on-a-real-tpm) says how to try another machine.

A TPM qualifies only if it has an AES-256 storage key and its SHA-384 PCRs are on. The firmware may have them off.

**`asr-tpm` (Linux only)**

- Root keys that open only on one host, and only with Secure Boot on under the same keys.
- A counter in the TPM that refuses an old copy of a store.
- Planned firmware updates, and retiring a seal. Retiring lists the TPM's other counters that look like ASR's.
- Signed quotes of how the host started.
- Symmetric cryptography only, with no weaker fallback.

**`asr-attest`**

- The host's side: proves how it started, and only then gets the part it needs to open its root key.
- The verifier's side: enrols and forgets hosts, and allows or refuses exact start-up values.
- An optional list of the programs that may run and those that must have run.
- Fresh questions, each good for one answer within 60 seconds.
- An exact reason for each refusal, and retries across several verifiers.

### Build checks and other languages

**`asr-inspect`: a library and a command**

- Reads ELF, PE and Mach-O files.
- Checks 12 properties:
  - memory layout: `pie`, `nx`, `wx-segments-absent`, `full-relro` and `high-entropy-aslr`;
  - control flow: `stack-protector`, `control-flow-guard`, `cet-shadow-stack` and
    `indirect-branch-tracking`;
  - packaging: `no-rpath`, `debug-info-separated` and `code-signature-blob-present`.
- Checks a file against a list you give it, or against a policy's list. A required property that it cannot
  determine fails.

**`asr-ffi`: the C interface**

- 28 functions for start-up, capabilities and the vault: storing, opening, signing, recovery and changes
  of credentials.
- Vaults in a folder, or objects that the caller stores itself.
- Objects are numbers, not pointers into ASR. Secrets are lent through a callback.
- Core-dump suppression on Windows, which no other crate provides.
- A C++ kit and a Go kit over it, in [`sdk/`](sdk/), for Linux x86-64.
- **Not offered:** key rotation, and the cryptography on its own.

## How this repository works

ASR is developed in a private UCS Labs repository, together with the software that uses it. This repository is the published copy. Each
update arrives here as one commit.

- **Issues are welcome here.**
- **Pull requests are welcome.** We review them here, apply them in our own repository with your name
  kept on the change, and publish the result. GitHub will then show your pull request as *closed*, not *merged*. That does not mean
  it was rejected.
- **Sign the [contributor agreement](CLA.md) once,** by commenting on your first pull request:
  `I have read the ASR CLA and I agree to it.` You keep the copyright in your work.

## Reporting a security problem

**Please do not open a public issue.** Use [private vulnerability reporting](https://github.com/UCSLabs/asr/security/advisories/new)
instead. The [security policy](SECURITY.md) says what to send and what to expect.

## Privacy

ASR sends us nothing. The [privacy policy](PRIVACY.md) covers the software and this repository.

## Licence

[MIT](LICENSE)
