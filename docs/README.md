# ASR documentation

Start with [known-limitations.md](known-limitations.md): what ASR does not protect. ASR is young, nobody
independent has reviewed it, and it is not ready for production.

| Document | What it covers |
|---|---|
| [architecture.md](architecture.md) | Crates, layers, boundaries, data flow |
| [threat-model.md](threat-model.md) | Assets, trust boundaries, every threat with protection and residual risk |
| [crypto-design.md](crypto-design.md) | Algorithms, key separation, nonces, lifetimes, known answers |
| [secret-lifecycle.md](secret-lifecycle.md) | Secret classes, object and keyring formats, key hierarchy, handles, rotation, the plaintext contract |
| [storage.md](storage.md) | A vault in a folder, the state record, counters across restarts, the policy floor, what storage does not protect |
| [cpp-and-go.md](cpp-and-go.md) | The C++ and Go kits over the C ABI |
| [attestation.md](attestation.md) | A host proves to a verifier of ours how it started, before its root key opens |
| [tpm.md](tpm.md) | A root key in the host's TPM, the counter that refuses an old store, firmware updates, and what to do when the TPM is gone |
| [vault-process.md](vault-process.md) | A product's keys in a process of their own: what it gives out, how a product takes it, its roots, its limits |
| [state-machine.md](state-machine.md) | States, transitions, epochs, sealing, quarantine and recovery |
| [policy-schema.md](policy-schema.md) | Policy schema v1, signing, anti-rollback, weakening rules, profiles P0 to P4, the two example profiles |
| [platform-capabilities.md](platform-capabilities.md) | Every capability, how it is probed, per platform |
| [invariants.md](invariants.md) | INV-001 to INV-025: status and tests |
| [c-abi.md](c-abi.md) | The C ABI, `asr-ffi` and `asr.h`: its shape, ownership contract and tests |
| [benchmarks.md](benchmarks.md) | Nothing measured yet; what to measure |
| [known-limitations.md](known-limitations.md) | Every gap, its residual risk and what closes it |

Failure handling and recovery procedures are in [state-machine.md](state-machine.md) and
[secret-lifecycle.md](secret-lifecycle.md); the example profiles are described in
[policy-schema.md](policy-schema.md).
