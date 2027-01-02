# ucslabs-asr-memory: secret buffers and process hardening

Buffers for keys and passwords that are locked in RAM, wiped on drop and compared in constant time. It also turns off core dumps, keeps debuggers out and reads each setting back to check that it worked. Linux has the most protection.

Part of [ASR, the Application Security Runtime](https://github.com/UCSLabs/asr), from UCS Labs.

> **Not ready for production.** ASR is young, and nobody independent has reviewed it. Read its
> [known limitations](https://github.com/UCSLabs/asr/blob/main/docs/known-limitations.md) before you use it.

## Use it

```bash
cargo add ucslabs-asr-memory
```

In code it has its short name: `use asr_memory::...`.

Features: `guarded-memory` (Linux only) adds guard pages and `memfd_secret`. It builds the one module of this crate that has unsafe code. `test-hooks` is for ASR's own tests: never turn it on in a program.

Take every ASR crate at the same version. In your own `Cargo.toml`, keep overflow checks on in release builds, as ASR's own
build does. Cargo does not take that setting from a library:

```toml
[profile.release]
overflow-checks = true
```

ASR 0.5.0 is built and tested with Rust 1.100.1. It is not tested with an older one.

## Report a security problem

Please do not open a public issue. Use
[private vulnerability reporting](https://github.com/UCSLabs/asr/security/advisories/new).

## Licence

MIT
