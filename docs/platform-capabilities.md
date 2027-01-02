# Platform capabilities

ASR reports what a host really provides, one status per capability. A capability is `Available`
only if code that implements it exercised it in this process. Everything ASR defines but does not
implement stays `NotImplemented`. This document lists all 18 `Capability` variants, how each is
probed, and what the code reports on Linux, Windows and macOS. The macOS column is
read from the code. The command's output was run on Windows and on Linux (the examples below). Policies name
capabilities in `runtime.require-capabilities` (`policy-schema.md`).

## Statuses

| Status | Meaning |
|---|---|
| `Available` | Probed in this process and working |
| `Unavailable(reason)` | Probed, or known for the platform, and not working. Reasons: `UnsupportedPlatform`, `PermissionDenied`, `ProbeFailed`, `NotConfigured`, `AwaitingDecision` |
| `NotImplemented` | ASR defines it and has no implementation |

`CapabilityReport::baseline()` starts every capability at `NotImplemented`. Providers overlay what
they probed. `CapabilityReport::require(list)` fails closed on the first capability in the list
that is not `Available`: `CapabilityUnavailable` if it is `Unavailable`, `NotImplemented` if not
implemented. An error names the capability. `Policy::check_capabilities` uses it
(`policy-schema.md`).

## Who sets what

| Function | Sets |
|---|---|
| `asr_memory::probe(&SensitiveMemory, &mut report)` | `zeroize-on-drop`, `memory-lock`, `guarded-allocation`, `secret-memory` |
| `asr_memory::process::harden(&mut report, HardenOptions)` | `core-dump-suppression` if `suppress_core_dumps`; `core-dump-suppression` as unavailable, with which half was applied, if `limit_core_files_only` alone; `debugger-protection` if `protect_from_debuggers`; `no-new-privileges` if `forbid_new_privileges`; `process-memory-lock` if `lock_all_memory`. A protection not requested is left as it was. A failure is recorded with the probe's own reason |
| `asr_crypto::probe(&mut report)` | `software-crypto` |
| `asr_release::probe(&mut report, Option<&Installed>)` | `release-integrity` |

`asr_runtime::start` calls `harden` first, and the three probes once the policy is accepted. A product that does not call `harden` with
a protection leaves it `NotImplemented`, and a policy that requires it then fails.

## Per capability

| Capability (policy name) | How it is set | Linux | Windows | macOS |
|---|---|---|---|---|
| `zeroize-on-drop` | `asr_memory::probe` fills a 64-byte scratch array, calls `zeroize`, reads it back as zero | Available | Available | Available |
| `memory-lock` | `asr_memory::probe` allocates one page from the given `SensitiveMemory` with locking required and checks `is_locked()`. Uses `region::lock` (`mlock` on unix, `VirtualLock` on Windows) through the page registry | Available, or Unavailable (`PermissionDenied` if the lock was refused, `ProbeFailed` for any other failure, such as the memory's byte limit) | same rule; `VirtualLock` is limited by the minimum working-set size | same rule as Linux; `mlock` counts against `RLIMIT_MEMLOCK` |
| `process-memory-lock` | `harden` with `lock_all_memory`: `mlockall(MCL_CURRENT or MCL_FUTURE)` through `rustix`, Linux and Android only | Available; Unavailable `PermissionDenied` on `EPERM` or `ENOMEM`; Unavailable `ProbeFailed` for other errors | Unavailable (`UnsupportedPlatform`) when requested | Unavailable (`UnsupportedPlatform`) when requested |
| `core-dump-suppression` | `harden` with `suppress_core_dumps`. Unix: `setrlimit(RLIMIT_CORE, 0, 0)` (soft and hard), read back with `getrlimit`. Linux and Android also `prctl(PR_SET_DUMPABLE, 0)`, read back with `PR_GET_DUMPABLE`. Windows: only the step `asr-ffi` gives (`HardenOptions::windows_core_dumps`): `SetErrorMode` with `SEM_NOGPFAULTERRORBOX` and `WerSetFlags` with `WER_FAULT_REPORTING_FLAG_NOHEAP`, set until they take (a failed attempt is tried again at the next `harden`), then both read back at every `harden`; if `WerGetFlags` fails, `NOHEAP` is set alone and the read-back decides | Available after every call succeeds and reads back; Unavailable `ProbeFailed` with the reason otherwise | Through `asr-ffi`: Available after every call succeeds and reads back, Unavailable `ProbeFailed` with the failing call otherwise; Available on Windows 11 x64, run by hand on 2026-12-19, not by CI. In a Rust product (no step): Unavailable (`UnsupportedPlatform`) | Available after `RLIMIT_CORE` is set to 0 and reads back. Nothing else is applied (the code sets only the rlimit on other unix systems). Not run |
| `debugger-protection` | `harden` with `protect_from_debuggers`. Linux and Android: `prctl(PR_SET_DUMPABLE, 0)`, read back, then a wait for any attach under way (an empty write to `/proc/thread-self/attr/current`; a pause of 20 ms where that cannot be written), then `TracerPid` must be exactly `0` in every thread's `/proc/self/task/<tid>/status` (read until two passes in a row show the same threads, as many as `Threads:` counts; at most 16 passes) | Available if the flag reads back and no thread has a tracer; Unavailable `ProbeFailed` with the reason otherwise (a debugger attached, `/proc` unreadable, `TracerPid` missing or malformed, threads that never settle) | Unavailable (`UnsupportedPlatform`) | Unavailable (`UnsupportedPlatform`) |
| `no-new-privileges` | `harden` with `forbid_new_privileges`. Linux and Android: `prctl(PR_SET_NO_NEW_PRIVS, 1)` on the calling thread, read back, then `NoNewPrivs` must be exactly `1` in every thread's `/proc/self/task/<tid>/status` | Available if `harden` runs before the process starts a thread, or every thread has the flag; Unavailable `ProbeFailed` with the reason otherwise | Unavailable (`UnsupportedPlatform`) when requested | Unavailable (`UnsupportedPlatform`) when requested |
| `guarded-allocation` | With `asr-memory`'s `guarded-memory` feature, `asr_memory::probe` maps a one-byte buffer between two `PROT_NONE` guard pages, writes it, reads it back and wipes it. Without the feature it is not built | Available with the feature; Unavailable (`ProbeFailed`) if the mapping fails; NotImplemented without the feature | NotImplemented: no CI leg tests the code there | NotImplemented, as Windows |
| `secret-memory` | With the feature, `asr_memory::probe` maps a one-byte buffer from `memfd_secret` between guard pages, the same way | Available on a kernel with secretmem on (5.14 or later, `secretmem.enable`); Unavailable (`UnsupportedPlatform`) on `ENOSYS`, (`PermissionDenied`) when `RLIMIT_MEMLOCK` refuses it a filter refuses `memfd_secret` or `/dev/zero`, or the kernel gives no pages (the limit or no free memory), (`ProbeFailed`) for no free descriptor, no memory for `memfd_secret` or its mapping, or no `/dev/zero`; NotImplemented without the feature | Unavailable (`UnsupportedPlatform`): Windows has no equivalent | Unavailable (`UnsupportedPlatform`): macOS has no equivalent |
| `software-crypto` | `asr_crypto::probe` runs `self_test()` | Available if the self-test passes, else Unavailable (`ProbeFailed`) | same | same |
| `release-integrity` | `asr_release::probe` hashes `/proc/self/exe` and looks for it, at the path the product names, in the list that its installed Release signs, up to the Release root key installed beside it | Available if the whole chain holds; Unavailable (`NotConfigured`) if the product names no Release, (`ProbeFailed`) with the reason otherwise | NotImplemented | NotImplemented |
| `isolated-service` | `asr_vault_protocol::probe` connects to the socket that the product names, asks the kernel which user is at the other end, and asks the vault whether it is there | Available if a process of the vault's user answered; Unavailable (`NotConfigured`) if the product names no vault, (`ProbeFailed`) with what failed otherwise. It says that the vault runs, not that the product uses it | NotImplemented | NotImplemented |
| `tpm2` | `asr_tpm::probe`, when the program asks for it (`StartOptions::tpm`): opens `/dev/tpmrm0`, makes an AES-256 storage key, reads PCR 7 of SHA-384, seals a random value under it and a secret, and opens it in an encrypted session | Available if all of that worked; Unavailable (`ProbeFailed`) with what failed otherwise. NotImplemented if the program did not ask. **Seen Available on a software TPM only** | Unavailable (`UnsupportedPlatform`) when asked | Unavailable (`UnsupportedPlatform`) when asked |
| `windows-cng`, `apple-secure-enclave`, `pkcs11`, `remote-kms`, `attestation`, `trusted-execution` | nothing sets them. `asr-attest` ([attestation.md](attestation.md)) runs after `start`, so `attestation` says so too | NotImplemented | NotImplemented | NotImplemented |

Notes:

- **Core-dump suppression on Windows is only through the C ABI.** Its calls are unsafe, and
  they are in `asr-ffi`'s `abi.rs` (`UNSAFE-0003`), which gives them to
  `harden` as a plain function. A product in Rust does not link `asr-ffi`, so there the code
  reports `Unavailable(UnsupportedPlatform)`, and a product whose policy requires the capability, as
  a server profile does, cannot start. The calls stop Windows Error Reporting, not a debugger or
  dump tool that opens the process ([known-limitations.md](known-limitations.md)).
- **The core-file limit alone is not suppression.** `limit_core_files_only` leaves the process
  dumpable, for one that must be. On a host whose `kernel.core_pattern` pipes dumps to a
  program, the kernel ignores the limit, so the capability stays unavailable.
- **What the `debugger-protection` check shows.** That other unprivileged processes may not attach
  or open the process's memory from now on, and that no debugger was attached when it ran, nor one
  whose attach the kernel had allowed before and not finished. The last needs a kernel with security
  modules, as every distribution's is, and a writable `/proc/thread-self/attr/current`;
  `waited_for_attaches_under_way` says whether ASR had them, and `asr_runtime::start` records an event if not. The write changes nothing. Under SELinux
  a confined program whose policy lacks `setcurrent` leaves a denial in the audit log each time, which does no harm. It does
  not show that nobody opened the memory before: such an open stays good, and only a program
  installed so that its own user cannot read it (mode 0711 or 0111, owner root) is closed from its
  start, and then not to its starter or on every host ([known-limitations.md](known-limitations.md)). `was_dumpable_before_hardening` tells the
  two apart. `asr_runtime::start` hardens before it reads the policy, and `asr_open` before it opens the floor, to
  keep that time short; a Rust product calls `harden` itself before it opens the floor. Root and
  `CAP_SYS_PTRACE` are not stopped, a later attach by them is not seen, and changing user or group
  IDs makes the process dumpable again. A tracer in a parent PID namespace reads as no tracer.
  Every thread is checked, since a tracer on one thread reads the whole process, and a tracer can
  be attached to the threads its thread starts, so harden before the program starts any. Shown to refuse a
  process run under `strace -f` by hand, on 2026-12-18 and 2026-12-19.
- **`guarded-allocation` and `secret-memory` are built by a feature, on Linux only.** Their code
  is `asr-memory`'s one unsafe module, `guarded.rs` (`UNSAFE-0001`), behind the
  `guarded-memory` feature, which is off by default. `asr-runtime`'s `guarded-memory` feature
  turns it on. Without it both capabilities are `NotImplemented`, with the reason "not built".
- **A policy gets the kind of buffer it requires, and nothing weaker**. A
  policy that requires `secret-memory` gets every buffer from `memfd_secret`; one that requires
  `guarded-allocation` gets every buffer between guard pages; any other gets heap buffers. There
  is no fallback: a buffer of the required kind that cannot be mapped is an error, and the
  allocation fails. The runtime refuses to start a policy whose required capability is not
  `Available`, and the refusal and its event say why, with the probe's own reason (for example,
  "memfd_secret is missing: the kernel is older than 5.14 or secretmem is off
  (secretmem.enable)").
- **What the guarded probes show.** That one mapping of each kind works now, with the guard pages
  in place. Each later buffer is mapped, checked and touched in full before it is returned, and
  fails closed.
- **Secret memory and `RLIMIT_MEMLOCK`.** Each secret buffer is checked against the limit before
  it is mapped, by two measures: what the process has locked (`VmLck`) and what ASR has mapped
  from `memfd_secret`. Linux 6.12 (AlmaLinux 10) counts secret pages in `VmLck` and refuses the
  mapping over the limit; Linux 7.3 counts them per user and outside `VmLck`, accepts the mapping,
  and refuses the pages: with a `SIGBUS` if the process touches them, with an error if the kernel
  writes them. So each new buffer is first filled by a `read` of `/dev/zero`, which a process must
  be able to open. See
  [known-limitations.md](known-limitations.md) for what the check cannot see.
- **What the `zeroize-on-drop` probe shows.** It shows that `zeroize` works on a scratch array in
  this build. It does not drop a `SecretBuf`. Per-buffer zeroisation is covered by unit tests.
- **What the `memory-lock` probe shows.** It locks one page now. It does not show that later
  locks will succeed. `LockRequirement::Required` makes each allocation fail closed if its lock
  fails. The probe uses the `SensitiveMemory` passed in, so a policy limit smaller than one page
  makes the probe report `ProbeFailed`. It ignores that memory's own lock policy.
- **What the `software-crypto` self-test covers.** A complete known answer for each primitive:
  SHA-384 ("abc"), HMAC-SHA-384 (RFC 4231 test case 1, with a flipped tag refused), HKDF-SHA-384
  (Wycheproof tcId 12), AES-256-GCM-SIV (the 26 vectors of RFC 8452 appendix C.2 and C.3, each
  opened again, with a flipped tag, a flipped ciphertext and other associated data refused),
  Argon2id (RFC 9106 section 5.3), ML-DSA-87 key generation and the six NIST ACVP verification
  cases (with one flipped bit refused in each good case), with the `slh-dsa` feature
  SLH-DSA-SHA2-256s key generation and six NIST ACVP verification cases (the same flips) and the two
  NIST ACVP signatures with an empty context that are checked as X.509 ones (the same flips), a sign
  and verify round trip, and two OS random reads that must differ. Every comparison is of the whole output
  ([crypto-design.md](crypto-design.md)).
- **Process-wide effects.** `harden` changes the whole process. A Rust product calls it
  first, before it starts a thread or waits for anything, and `start` then applies the same options
  again; `asr_open` does both for a C product. Never call it from library code or from the main test
  process. The `asr-policy capabilities` and `check` commands
  call it with `suppress_core_dumps`, `protect_from_debuggers` and `forbid_new_privileges` so the report is truthful; they do not request
  `lock_all_memory`, so `process-memory-lock` is always `not-implemented` in their output.
- **Linux limits.** `mlock` and `mlockall` count against `RLIMIT_MEMLOCK` and need `CAP_IPC_LOCK`
  beyond it. With `mlockall(MCL_FUTURE)` on, a later allocation can fail when the limit is hit.
  `PR_SET_DUMPABLE` 0 does not stop a process with `CAP_SYS_PTRACE`.
- **Other platforms** (BSD, Android, iOS) are not documented here beyond what the
  `cfg` attributes say: `process-memory-lock` and the dumpable flag are Linux and Android only.

## Example output: Windows

Command:

```text
cargo run --locked -p ucslabs-asr-policy-tool -- capabilities
```

Run on 2026-12-05 on Windows 11 Pro 10.0.26300 (x86_64, MSVC target), Rust 1.100.1, by a normal
user process. This is the output as recorded that day, not edited since, so it has no line for
`debugger-protection` or `no-new-privileges`, which came later (the note below says what they report):

```text
zeroize-on-drop: available
memory-lock: available
process-memory-lock: not-implemented
core-dump-suppression: unavailable (unsupported platform)
guarded-allocation: unavailable (awaiting decision)
secret-memory: unavailable (awaiting decision)
software-crypto: available
tpm2: not-implemented
windows-cng: not-implemented
apple-secure-enclave: not-implemented
pkcs11: not-implemented
remote-kms: not-implemented
attestation: not-implemented
trusted-execution: not-implemented
isolated-service: not-implemented
```

This output is from before guarded and secret memory were built, when the two unsafe-dependent
capabilities awaited a decision, and before `debugger-protection`, which the
command now lists after `core-dump-suppression`, as `unavailable (unsupported platform)` on
Windows, and `no-new-privileges` after that, the same. `asr-policy-tool` takes `asr-memory` without the `guarded-memory`
feature, so with that code it reports both `guarded-allocation` and `secret-memory` as not
implemented, on every platform, Linux included; the statuses in the table above with the feature
come from a product built with it. Otherwise it matches the table: the three probed capabilities that work are available;
core-dump suppression, debugger protection and no-new-privileges are unavailable on Windows; and the
rest are not implemented. `process-memory-lock` is `not-implemented` here because the command does not request
it.

On Linux (Fedora 45, kernel 7.3.9, x86-64), run on 2026-12-21 by a normal user process, the same
command says `available` for `zeroize-on-drop`, `memory-lock`, `core-dump-suppression`,
`debugger-protection`, `no-new-privileges` and `software-crypto`, and `not-implemented` for the other
11. Since 2026-12-30 it lists `release-integrity` too, as `not-implemented`: the command is not a product's program, so it has nothing to check. Output on macOS has not been collected.

## What a policy gets from this today

A P0 policy asking for `zeroize-on-drop`, `memory-lock` and `software-crypto` is satisfiable on
Windows and (by the code) on Linux and macOS. A policy that also asks for `core-dump-suppression`
is satisfiable on Linux and, by the code, macOS; on Windows only in a product that uses the C
ABI. One that asks for `debugger-protection` or `no-new-privileges` is satisfiable on Linux only. So is P2, by a product whose vault process
answers (`isolated-service`). Anything in P1, P3 and P4 is not satisfiable on any platform.
