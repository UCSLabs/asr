# ucslabs-asr-runtime: one call that starts a program safely

Hardens the process, checks its signed policy, finds out what the machine can do, and refuses to start if something that the policy requires is missing.

Part of [ASR, the Application Security Runtime](https://github.com/UCSLabs/asr), from UCS Labs.

> **Not ready for production.** ASR is young, and nobody independent has reviewed it. Read its
> [known limitations](https://github.com/UCSLabs/asr/blob/main/docs/known-limitations.md) before you use it.

## Use it

```bash
cargo add ucslabs-asr-runtime
```

In code it has its short name: `use asr_runtime::...`.

Features: `guarded-memory` (Linux only) builds the guard pages and secret memory that a policy may require.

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
