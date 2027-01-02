# Security policy

## Reporting a vulnerability

**Please do not open a public issue or pull request.** Report it privately through GitHub:
[Report a vulnerability](https://github.com/UCSLabs/asr/security/advisories/new).

Tell us:

- what you found, and what an attacker could do with it;
- the version or commit, the operating system and its version;
- how to reproduce it.

Never send us real passwords, keys, tokens or personal data. Use made-up values.

**What to expect:** we aim to acknowledge a report within 3 working days. We will agree a fix and a disclosure date with you, and
credit you in the advisory unless you would rather not be named. We do not pay bounties.

## Supported versions

Fixes go into the latest version only. Each one has an advisory on
[this repository's list](https://github.com/UCSLabs/asr/security/advisories). If a version on crates.io had the fault, we also send an advisory to
[RustSec](https://rustsec.org), which `cargo audit` and `cargo deny` read. Version 0.4.0 was never on crates.io.

**ASR is not ready for production.** Nobody independent has reviewed it.

## What counts

Anything that breaks what ASR promises, for example:

- a secret that reaches a log, an error message, a core dump or swap when ASR says it cannot;
- a secret that is not wiped when its buffer is released;
- a forged, altered or older policy that is accepted;
- an altered vault or stored secret that opens without an error;
- a key sealed to one machine's TPM that opens on another machine;
- a protection reported as working when it is not;
- memory unsafety, or a crash caused by a policy, a vault file, a signature or a binary that ASR reads;
- a weakness in how ASR uses its cryptography.

## Known limits (not vulnerabilities)

- An administrator (root), or anyone who controls the operating system or hypervisor, can defeat ASR.
- Code running inside your process can read what your program can read.
- The cryptography libraries make brief copies of some keys in ordinary memory while they work.
- Someone who can replace all of a vault's files can put back an older copy of the whole vault, unless the vault is tied to the machine's
  TPM (Linux only).
- Some protections do not exist on Windows or macOS.
- `asr-inspect` finds a build that lost a protection. A file made to mislead can pass it.
- Attestation proves something only to the verifier that shares the key, never to anyone else.

The full list is in [known limitations](docs/known-limitations.md).

If you find a way to make one of these worse than it says here, please do report it.
