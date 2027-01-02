# ucslabs-asr-inspect: a check of a built program's hardening

Reads ELF, PE and Mach-O files and reports whether hardening such as PIE, NX and full RELRO is really in the file. A required property that it cannot determine fails. It is a library and the command `asr-inspect`.

Part of [ASR, the Application Security Runtime](https://github.com/UCSLabs/asr), from UCS Labs.

> **Not ready for production.** ASR is young, and nobody independent has reviewed it. Read its
> [known limitations](https://github.com/UCSLabs/asr/blob/main/docs/known-limitations.md) before you use it.

## Use it

```bash
cargo add ucslabs-asr-inspect
```

In code it has its short name: `use asr_inspect::...`.

For the command:

```bash
CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true cargo install --locked ucslabs-asr-inspect
```

The variable keeps overflow checks on, as in ASR's own build. `cargo install` does not take that setting from the package.

For the library, take every ASR crate at the same version. In your own `Cargo.toml`, keep overflow checks on in release builds, as ASR's own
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
