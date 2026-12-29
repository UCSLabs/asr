# ASR: the Application Security Runtime

ASR is a set of Rust libraries and tools from UCS Labs that help a program keep its secrets safe: in memory, on disk, and
when it starts.

> **The code is not here yet.** We are preparing it for publication. This page says what ASR is and what to expect.

> **Not ready for production.** ASR is young, and nobody independent has reviewed it. Please do not rely on it to protect
> anything important yet.

## What it does

- **Protects secrets in memory.** Keys and passwords live in buffers that are locked in RAM and wiped after use. On Linux
  they can also sit between guard pages, or in memory that the kernel removes from its own map (`memfd_secret`).
- **Hardens the process.** It can turn off core dumps, refuse debuggers that have no special privileges, and stop the process gaining new
  privileges. It reads each setting back to check that it worked.
- **Stores secrets encrypted.** A vault keeps each secret in its own encrypted file, with key rotation and recovery.
- **Uses post-quantum cryptography.** ML-DSA-87, SLH-DSA and ML-KEM-1024, with AES-256-GCM-SIV, SHA-384 and Argon2id. No RSA and no
  elliptic curves. The algorithms come from existing Rust libraries: we do not write our own.
- **Checks a signed policy at start-up.** If the machine cannot provide something the policy requires, the program does not
  start.
- **Checks built binaries.** `asr-inspect` reads Linux, Windows and macOS binaries and reports their hardening.

ASR is written in Rust and has a C interface for other languages.

## What it does not do

- **It does not stop an administrator (root)** who controls the running machine.
- **It does not stop code running inside your process.** That code can read what your program can read.
- **It does not use hardware keys.** There is no TPM, Secure Enclave or HSM support, and no attestation.
- **Platforms differ.** Linux has the most protection. Some features do not exist on Windows or macOS.

Nothing in ASR depends on an attacker not knowing how it works. That is why it can be public.

## How this repository works

ASR is developed in a private UCS Labs repository, together with the software that uses it. This repository will be a published copy.

- **Issues are welcome here.**
- **Pull requests are welcome once the code is here.** We review them here, apply them in our own repository with your name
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
