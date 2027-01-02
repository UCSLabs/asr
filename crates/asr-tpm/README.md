# ucslabs-asr-tpm: a root key sealed to one machine

On Linux, seals a root key to the machine's TPM 2.0 so that a stolen disk or a copied backup does not open it. A counter in the TPM refuses an older copy of a vault. It is tested on a software TPM. Not every real TPM qualifies.

Part of [ASR, the Application Security Runtime](https://github.com/UCSLabs/asr), from UCS Labs.

> **Not ready for production.** ASR is young, and nobody independent has reviewed it. Read its
> [known limitations](https://github.com/UCSLabs/asr/blob/main/docs/known-limitations.md) before you use it.

## Use it

```bash
cargo add ucslabs-asr-tpm
```

In code it has its short name: `use asr_tpm::...`.

Features: `test-hooks` is for ASR's own tests: never turn it on in a program.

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
