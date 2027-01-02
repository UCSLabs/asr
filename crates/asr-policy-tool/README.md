# ucslabs-asr-policy-tool: the `asr-policy` command

Checks, signs and verifies ASR security policies, makes the keys for them, and lists which protections a machine has.

Part of [ASR, the Application Security Runtime](https://github.com/UCSLabs/asr), from UCS Labs.

> **Not ready for production.** ASR is young, and nobody independent has reviewed it. Read its
> [known limitations](https://github.com/UCSLabs/asr/blob/main/docs/known-limitations.md) before you use it.

## Use it

```bash
CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true cargo install --locked ucslabs-asr-policy-tool
```

The variable keeps overflow checks on, as in ASR's own build. `cargo install` does not take that setting from the package.

ASR 0.5.0 is built and tested with Rust 1.100.1. It is not tested with an older one.

## Report a security problem

Please do not open a public issue. Use
[private vulnerability reporting](https://github.com/UCSLabs/asr/security/advisories/new).

## Licence

MIT
