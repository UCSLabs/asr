# Threat model

What ASR protects, from whom, where its trust boundaries are, and for each threat what ASR does today and what risk remains. "Today" means the P0 software
foundation in this folder; nothing here is hardware-backed, and nothing has had an independent
review.

The limit that frames everything below: **pure software cannot keep a secret that is in use
from an adversary who controls the machine it runs on.** Locking, zeroising and sealing shrink
how long and where secrets exist. They do not stop root, a hostile kernel or hypervisor, or
someone reading physical memory while the vault is unlocked.

## Assets

| Asset | Where it lives |
|---|---|
| Vault keys and the keyring key | Wrapped in the stored keyring; in locked memory while the vault is unlocked |
| Data keys | Wrapped in each object; in locked memory for one operation |
| Secret plaintext (passwords, tokens, seeds) | Encrypted objects at rest; locked memory behind a handle while open |
| Passphrase and recovery secret | Supplied by the user; derived keys exist only during unlock or recovery |
| Policy signing keys | Offline, never in ASR at run time (INV-021) |
| Policy and trust anchors | Signed policy file; anchors supplied by the deployment |

## Trust boundaries

1. **Process boundary.** Everything inside the product's process is trusted with what the vault
   hands it: a handle holder can use its secret. ASR does not protect secrets from the process
   it runs in. (A vault process moves this boundary for the keys in it: [vault-process.md](vault-process.md). No product has one yet.)
2. **Storage boundary.** Stored keyrings and objects are untrusted: anything read back is
   authenticated before use and refused if it fails.
3. **Policy boundary.** Policy files and signature files are untrusted until verified against a
   deployment-supplied anchor.
4. **Build boundary.** A binary counts as hardened only once `asr-inspect` has checked it. That finds a build that lost a
   protection, not one made to mislead ([known-limitations.md](known-limitations.md)). A release can run
   the check before signing (`asr-policy artefact-requirements`, then `asr-inspect --requirements`).
5. **Product and trust-domain boundary.** Each product and domain has its own key hierarchy; one
   product's compromise does not give another's keys (INV-014, INV-019).
6. **Wrapped keys and encapsulation keys** (`asr_crypto::kem`, the `ml-kem` feature). A key wrapped under ML-KEM-1024, and a recipient's encapsulation key, are untrusted
   input: a wrap is opened only if its header, lengths, context and associated data match and it
   authenticates, and an encapsulation key only if it passes FIPS 203's checks. A wrap shows its
   recipient that it was made for that key and purpose, not who made it.
7. **Operating system.** Trusted for memory isolation between processes, the RNG and page
   locking. Not trusted to keep secrets out of swap or dumps unless asked, which ASR does where
   it can.

## Two cases to keep apart

- **Powered-off theft, or a copied disk.** The adversary has the stored keyring and objects but
  not a running process. Protection: everything stored is encrypted under keys wrapped by an
  Argon2id passphrase key or a 256-bit recovery secret. Residual risk: a weak passphrase can be
  guessed offline at Argon2id cost (64 MiB, 3 passes at the floor). Full-disk encryption and
  Secure Boot are deployment requirements in the profiles, not checked by ASR.
- **A running, unlocked device or server.** The vault holds keys in memory. Protection: keys
  stay in locked, zeroised buffers; operation-only keys never leave the vault; sealing on idle
  or on demand drops them. Residual risk: anyone who can read the process's memory while it is
  unlocked gets the keys. This is the case pure software cannot close.

## Threats

| Threat | Protection today | Residual risk |
|---|---|---|
| Static executable inspection | No keys or anchors in binaries (INV-001); `asr-inspect` checks hardening (PIE, NX, RELRO and more) | Logic is visible; obfuscation is not a goal |
| Unauthorised process access (another process of the same user) | OS process isolation; on Linux `PR_SET_DUMPABLE` is cleared and read back, so from then on a same-user `ptrace` or open of `/proc/<pid>/mem` is refused, and with `debugger-protection` a debugger attached to any thread before start is caught (`TracerPid` of each thread) | Memory such a process opened before the program hardened itself stays open to it, unless the program is installed unreadable to its own user, and even then to its starter ([known-limitations.md](known-limitations.md)); a debugger that is attaching at start is waited for, but where the host gives no way to wait a slow one can be missed; root or `CAP_SYS_PTRACE` can still attach, after the check; a tracer in a parent PID namespace reads as none; on Windows a same-user process with debug rights can read memory; on macOS ASR adds nothing to what the OS and code signing give |
| Application compromise (code execution in the product) | Operation-only classes never release plaintext; sealed sessions refuse operations; handles die on seal | The attacker can use any live handle, including `Vault::sign` for any message, and read released plaintext. With the keys in a vault process (`asr-vault-service`; no product has one) the attacker finds no key, and gets only what the vault's rules allow, at their rate (INV-023) |
| Memory corruption | Safe Rust only, no unsafe code; fuzzing of every parser; strict, bounded decoders | Bugs in dependencies (which do contain unsafe code); guard pages are not built |
| Diagnostic disclosure | Redacting `Debug`; events carry no secrets; core dumps off on Linux (`RLIMIT_CORE` 0, `PR_SET_DUMPABLE` 0, read back, tested in a child process); on Windows, through the C ABI, Windows Error Reporting off and no heap in a report (read back) | A Windows product in Rust gets no suppression; a fail-fast crash on Windows is not known to be covered; the Windows code has not been run by CI; the macOS branch (`RLIMIT_CORE` 0) has never been compiled or tested, and macOS crash reports are not controlled |
| Persistent credential theft | Secrets at rest are encrypted; the passphrase is never stored | Offline guessing of weak passphrases |
| Storage cloning | Clones are encrypted under the same keys | A clone of an old state can be replayed (next row) |
| Storage modification | Every object and keyring byte is authenticated; tampering seals or quarantines as the policy says, never deletes. `StoredVault` opens each object by the id it is stored under, refuses a keyring that is not the one its state record names, and holds the folder's lock so a second instance cannot count on its own ([storage.md](storage.md)) | Denial of service: anyone who can write storage can trigger quarantine. The state record is checksummed, not authenticated: someone who can write it can lower the stored counters |
| Binary modification | `asr-inspect` checks hardening properties | A program checks at start that it is the one its signed Release lists (`asr-release`), on Linux. A program replaced on purpose leaves that check out: only `asr-release-check`, run by the unit first, stops it. No product takes it, and no Release that exists has the list yet. Root can replace the check, and it sees no shared library, kernel or change in memory |
| Configuration modification | Policies are SLH-DSA-SHA2-256s signed, so a break of ML-DSA does not reach them (a policy key is a root); production refuses unsigned or development-mode policies; `start` refuses a policy for another product, trust domain or policy id; local overrides may only tighten | Trust anchors are only as safe as the deployment that supplies them; the product, not the policy, must fix what it expects and that it runs in production mode |
| Replay and rollback | Policy updates need a strictly greater version; `PolicyFloor` keeps the highest accepted version across restarts. `StoredVault` refuses a keyring restored on its own | **Someone who can write the whole folder can restore all of it together**, state record included: an older keyring (with a key since retired), older objects, lower counters. A store with the host's TPM as its anchor refuses that, but for the count of failed unlocks ([tpm.md](tpm.md)); no product has one |
| Forged or altered wrapped keys | `kem::unwrap_into` checks the header and lengths, then AES-256-GCM-SIV authenticates the sealed key under a one-time key that HKDF-SHA-384 derives from the ML-KEM shared secret, bound to the header, the context, the recipient's encapsulation key and the ciphertext; any failure leaves the output zeroed. Encapsulation keys from outside get the FIPS 203 section 7.2 checks. Known answers (NIST ACVP, Wycheproof), a start-up self-test and the `kem_unwrap` fuzz target. `key_wrap::unwrap_into` does the same under a symmetric key | No sender authentication: anyone with the encapsulation key can wrap a key for it, so a product that needs to know the sender signs the wrap (ML-DSA-87). `ml-kem` is not independently reviewed. Not in any product yet |
| A frame between two processes read, changed, repeated, dropped, reordered or turned round | `asr-seal` seals each frame under its direction's key and its number, and the first that does not open ends the channel | The keys come from the process that made both ends. Whoever can read one of them has the keys |
| Supply-chain compromise | `cargo deny` (advisories, licences, bans, sources), `--locked` builds, one AEAD and few crypto crates, each reviewed | A compromised RustCrypto release would reach every product; dependency review is ours, not an audit |
| Administrator or root access | None effective while unlocked | Root reads process memory, swaps in a debugger, or replaces the binary. Out of reach of software |
| Hostile kernel | None | Total for in-use secrets |
| Hostile hypervisor | None | Total for in-use secrets; confidential computing (SEV-SNP, TDX) not built |
| Physical device theft (powered off) | Encryption at rest, Argon2id | Weak passphrases |
| Cold-boot memory acquisition | Page locking keeps secrets out of swap; sealing on idle shortens exposure | Keys in RAM of an unlocked vault can be recovered |
| DMA exposure | Profiles require DMA protection as a deployment requirement | Not checked by ASR |
| Firmware compromise | Secure Boot as a deployment requirement | Checked by a verifier of ours before the root key opens, where a host is enrolled (`asr-attest`, [attestation.md](attestation.md)); none is. A TPM records what firmware says of itself, so firmware that lies from its first instruction is not seen |
| Physical side-channel attacks | Constant-time comparisons for MACs and buffers; we rely on the crates for the primitives | Constant time is not tested; power and EM analysis out of scope |
| Physical fault attacks | Hedged ML-DSA and SLH-DSA signing; policy keys sign offline and rarely; each SLH-DSA signature is verified before it is returned, which catches some faults but not one in a lower layer | No fault countermeasures: a fault while a policy is signed can give a valid signature that lets an attacker forge (the grafting-tree attack, [crypto-design.md](crypto-design.md)); out of scope for software |
| Infrastructure compromise | Per-product, per-domain keys; no master key | A compromised host holds that host's unlocked vaults |
| Cascading compromise across products | No shared keys; crate boundaries keep parsers away from key code | A bug in ASR itself is a bug in every product that uses it: the reason for fuzzing it, and for the independent review it still needs |

## What would reduce the residual risk

In the order the plan puts them: products that keep their keys in a vault process
(INV-023); stores with the host's TPM as their anchor, once it was tried on the chips of the hosts we use (one so far, `tpm.md`); guard pages and `memfd_secret` (needs an
unsafe exception); Windows and macOS dump suppression; hardware providers (Secure
Enclave, CNG, PKCS#11) for non-exportable keys; attestation, once a verifier runs (`attestation.md`); and an
independent review.
