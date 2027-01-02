# Benchmarks

Nothing in ASR has been benchmarked. There are no benchmark harnesses and no performance targets
in the repository, and the only measured numbers are the few timings under [Measured](#measured).
**No other number may be quoted for ASR, in a document, a pull request or a decision record,
until it has been measured and the method recorded here.**

The only timing facts in the code are comments that something is slow when unoptimised (Argon2id
at the policy floor and ML-DSA "take seconds unoptimised", `Cargo.toml`). They are not
measurements, and no figure was recorded.

## What should be measured

Each item needs: the hardware (CPU model, memory, operating system), the build profile, the Rust
version, the number of runs, and the spread (not only the mean).

| Item | Why it matters | Notes for the measurement |
|---|---|---|
| Argon2id unlock at the floor (64 MiB, 3 passes, 1 lane) on each target device class | `Vault::unlock` runs it on every unlock, and an attacker's cost is set by the same parameters. The floor was chosen from RFC 9106, not from timing | Measure in release builds, on the slowest supported device, with and without other load. Peak memory also: the working memory is not locked or counted |
| AES-256-GCM-SIV throughput | Object seal and open, keyring body | Small messages (secrets of tens of bytes) and large (up to the 16 MiB object limit). With and without hardware AES (the crate selects it at run time) |
| SHA-384 and HMAC-SHA-384 throughput | Fingerprints, HKDF | Small inputs mostly |
| ML-DSA-87 key generation, sign and verify | `Vault::sign`, which rebuilds the key from the seed on every call, and JOSE | Include `from_seed` cost; signing is randomised, so give a distribution |
| SLH-DSA-SHA2-256s key generation, sign and verify | Policy signing (offline) and verification (at every start) | Include `from_seed` cost, which builds the top tree; signing is hedged, so give a distribution |
| `Vault::open_object` latency | Unwrap, decrypt into a locked buffer, handle insert | Include `mlock` cost per buffer and the effect of the page registry |
| `SecretBuf` allocation with locking | Every secret allocation locks pages | Cost per allocation; behaviour near `RLIMIT_MEMLOCK` or the working-set minimum |
| Lock contention | Operations take a shared lock; a seal waits for all in flight; the vault has a single `Mutex` around its keyring and slots | Many threads calling `open_object` and `with_plaintext`, with a seal arriving; time for the seal to complete |
| Time to seal under load | A transition waits for in-flight operations | Include a slow `with_plaintext` callback |
| State-record writes (`asr-storage`) | Each wrap and each unlock attempt is a flushed write; after a failed counter write, every call, reads included, retries one with the vault's lock held until one succeeds ([storage.md](storage.md)) | Per write on each target's storage, with and without a folder flush; then `with_plaintext` throughput while the store fails, and how long a failing write takes to fail |
| Policy parse and verify | Start-up cost | One run per shipped profile; the SLH-DSA verify dominates |
| `asr-inspect` on large binaries | Pipeline time | Up to the 1 GiB limit |
| Self-test time | `asr_crypto::probe` runs at every start | Includes an ML-DSA sign and verify and, with the `slh-dsa` feature, an SLH-DSA key generation and sixteen verifications (the six sigVer cases and the two X.509 signatures, their bit flips included) |

## Measured

Wall-clock timings, not benchmarks: no harness, few runs, no load control. Each says how it was
taken, so it can be repeated.

| What | Result | How |
|---|---|---|
| `asr_crypto::self_test()` | Without the `slh-dsa` feature 6.6, 7.9 and 5.3 ms; with it 25.9, 27.3 and 27.2 ms (2026-12-11) | The test `self_test_is_fast`, which prints the time: `cargo test --locked --release -p ucslabs-asr-crypto [--features slh-dsa] --lib self_test_is_fast -- --nocapture`, three runs each. AMD Ryzen 7 9800X3D, 64 GB, Windows 11, Rust 1.100.1. Earlier figures for the same test are in [crypto-design.md](crypto-design.md) |
| `asr_crypto::self_test()` with the `slh-dsa` feature and the two X.509 signatures | 33.9, 34.0, 33.5, 35.2 and 34.3 ms (2026-12-26) | `cargo test --locked --release -p ucslabs-asr-crypto --features slh-dsa --lib self_test_is_fast -- --nocapture`, five runs. AMD Ryzen 5 5600X, 32 GB, Linux 7.3.8, Rust 1.100.1, with other builds running (load about 30); runs at a load near 45 took 68 to 154 ms. Not comparable with the row above, taken on another machine |
| `asr-policy sign`, one policy, SLH-DSA-SHA2-256s | 623, 626 and 625 ms (2026-12-11), the signer's own known-answer checks included; the signature file was 59,747 bytes. `asr-policy verify` of it took 135 ms, process start and the self-test included | The release binary (`cargo build --locked --release -p ucslabs-asr-policy-tool`) on a client's profile of 2,439 bytes with a fresh key, timed from the shell (`date +%s%N` around each run), three runs. Same machine and Rust |
| `asr-release-check`, the whole check of one program: the self-test, two signatures and SHA-384 of the file | A program of 1 MiB 29 ms, 20 MiB 46 ms, 100 MiB 117 ms; the worst of each 30, 49 and 122 ms (2026-12-30). `--version`, which starts the program and checks nothing, 0.3 ms | The release binary, 30 runs each after the file was written (so from the page cache, not the disk), median, timed from Python around each process. AMD Ryzen 7 9800X3D, Linux 7.3.10, Rust 1.100.1, with other tests running beside it. In `asr_runtime::start` the self-test runs anyway, so the check adds less |
| One ML-DSA-87 signature through a vault process | 1.00 ms, and 0.86 ms in the caller's own process: 0.14 ms more, which is the socket, the peer's and the vault's checks and secret memory (2026-12-30) | `examples/caller.rs` of `asr-vault-service`, release build, mean of 200 each, against `examples/vault.rs` in an AlmaLinux 10 container. AMD Ryzen 7 9800X3D, Linux 7.3.10, Rust 1.100.1. Hedged signing repeats until it fits, so single times vary much |

## Not yet decided

- Whether benchmarks live in the workspace (a `benches` folder with a harness crate; any new
  crate needs a dependency review and `crate-boundaries.toml` rules) or outside it.
- Which hardware counts as the reference.
- Any pass or fail threshold. None exists.
