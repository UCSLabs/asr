# C ABI

ASR's C ABI is the crate `asr-ffi` and its header, `crates/asr-ffi/include/asr.h`. It is
for products in C, C++ and Go; a product in Rust uses the crates directly. The header is the
contract, and every rule below is in it too.

**Not built yet:** any product using it. C++ and Go have kits over it
([cpp-and-go.md](cpp-and-go.md)). The Windows part (core-dump suppression) is
built, under `UNSAFE-0003`. CI has no Windows runner: its tests ran by hand on Windows 11 x64 on
2026-12-19, and passed.

**Harden flags** (`asr_open_args.harden`): `ASR_HARDEN_SUPPRESS_CORE_DUMPS` (Linux: `RLIMIT_CORE`
0 and `PR_SET_DUMPABLE` 0; Windows: no Windows Error Reporting for the process and no heap in a
report made anyway), `ASR_HARDEN_LOCK_ALL_MEMORY` (Linux: `mlockall`) and
`ASR_HARDEN_PROTECT_FROM_DEBUGGERS` (Linux: not dumpable and no tracer attached, once any attach under way has ended). On Linux they act from
`asr_open` on, before it opens the floor, and stay when it then fails: memory another process of the
same user opened before stays open. Installing the program unreadable to its own user (mode 0711 or
0111) closes that time to most of them, not all ([known-limitations.md](known-limitations.md)). Each sets its
capability, which `asr_capability` reads; any other bit is refused. The Windows status comes from
`abi.rs`'s own calls and read-back, never from a value the caller passes.

## Shape

- One crate, `asr-ffi`, built as a static library (`libasr_ffi.a`) and a shared one
  (`libasr_ffi.so`). Its unsafe code is in `src/abi.rs` only (`UNSAFE-0002`); `src/ops.rs` does
  the work on plain Rust values and `src/table.rs` keeps the objects, handles and output buffers,
  both with no unsafe code. It depends on `asr-core`, `asr-runtime`, `asr-secrets`, `asr-storage`,
  `asr-memory` and `asr-policy`. Its only third-party crate is `windows-sys`, on Windows only, for
  core-dump suppression.
- The header is written by hand. Tests hold it to the code: its functions are exactly those
  `abi.rs` exports, its numbers are the Rust codes (`src/lib.rs`), its structs have the Rust
  layouts (`abi.rs` and `tests/c/asr_test.c`), and both libraries export exactly its functions
  (`tests/c/run.sh`).
- `asr_open` takes the ABI version the caller was built with (`ASR_ABI_MAJOR`, `ASR_ABI_MINOR`,
  equal to `asr_core::ABI_VERSION`) and refuses another major, or before 1.0 another minor,
  before it reads anything else.
- Every function returns `int32_t`: `ASR_OK` or an `ASR_E_*` code, the stable `ErrorKind` code.
  `asr_error_name` gives its name. Outputs go through out-parameters, each set to its empty value
  first, so a failure never leaves one unset.
- A runtime opened through the C ABI is always in production mode: it needs a signed policy and
  a trust anchor, and no build of a C product can start without them.

## Ownership contract

| What | Owned by | Rule |
|---|---|---|
| `asr_runtime*`, `asr_vault*` | ASR | Opaque numbers ASR never dereferences, and the caller must not. Never reused by the copy of ASR that gave them. One that names no live object of the copy that is called, such as a closed or twice-closed one, is refused with `ASR_E_HANDLE_INVALID`. **Objects do not cross between copies of ASR.** A process has more than one when, say, a program and a plug-in it loads are each linked with the static library. Each counts from 1, so an object of one may name a live object of the other, and ASR cannot tell. Give each its own objects, or link both with `libasr_ffi.so` |
| `asr_handle` | ASR | A 64-bit number per vault, never 0. Refused after release, or after the vault's close |
| Input buffers (`asr_buf`) and strings (`asr_str`) | Caller | Borrowed for the call. A length of 0 is never read; a non-zero length needs a non-NULL pointer; each function has a length limit. Strings are UTF-8 with an explicit length |
| Output buffers (`asr_bytes`) | ASR | Objects, keyrings, signatures and public keys, never a secret. Each `asr_bytes` is `{ptr, len, id}`, where `id` is a number ASR keeps the buffer by, never 0 and never reused. ASR keeps each until `asr_bytes_free` gets the same `asr_bytes` back, then wipes it and sets it to `{NULL, 0, 0}`. One it did not give, or already freed, a stale copy included, is refused, even when a new buffer has its address |
| Plaintext and recovery secrets | ASR | Never written into caller memory: lent to the caller's `asr_secret_fn`, valid only during the call. A new recovery secret from `asr_vault_change_recovery_secret` or `asr_vault_reset_passphrase_and_recovery_secret` is lent before the change is committed: if the callback fails, nothing changes. `asr_vault_create` writes the vault first: if its callback fails, the vault is stored but not opened, and its recovery secret was seen by no one |
| Threads | Shared | Any function from any thread. A close takes effect when calls in progress return. A callback that calls ASR on the same thread is refused with `ASR_E_INVALID_STATE`. A callback must not wait for another thread's ASR call: the call it is inside holds its vault, and `asr_vault_lock` on the other thread waits for it, so both wait forever, which ASR cannot detect. On an unstored vault, calls are not serialised: a credential change or unlock that another call overtook (a reset, a recovery, a quarantine by failed unlocks) returns `ASR_E_INVALID_STATE` and changes nothing (but a keyring body it finds tampered with is still answered as the policy's `response.verified-integrity-failure` says, which may quarantine the vault under the call that overtook it), and a recovery secret it lent to its callback opens nothing |
| Processes | Caller | Open a vault after the last fork, in the process that uses it. In a child made by `fork` without `exec`, a stored vault opened before it refuses every call that takes a passphrase, reads a stored object or writes, with `ASR_E_INVALID_STATE`. An unstored one has no such check: never use it there |
| The event callback | Caller | `on_event` and `event_context` are kept, not borrowed: they must stay valid, and the context safe to use from any thread, until the runtime and every vault opened from it are closed. A vault keeps calling `on_event` after `asr_close` |
| Panics | ASR | Caught at the boundary (`catch_unwind`): the call returns `ASR_E_INVALID_STATE` and the object refuses every later call but its close |

## Two kinds of vault

- **Stored** (`asr_vault_create`, `asr_vault_open`): `asr-storage`'s `StoredVault`, in a folder.
  ASR keeps the keyring, the objects, the failure count and the wrap counters there, and refuses a
  keyring restored from an older copy. Use this one where you can.
- **Unstored** (`asr_vault_create_unstored`, `asr_vault_open_keyring`): `asr-secrets`' `Vault`.
  The caller keeps the keyring and the objects as bytes, and stores the keyring again after a call
  that changes it. The failure count and wrap counters last only as long as the vault object (see
  `known-limitations.md`). ASR gives the id of each object it makes, and opens one only under the id
  the caller expects (`asr_vault_open_object`'s `expected`): the caller keeps each id with what the
  object is for, where whoever can write its objects cannot change it. This is the path the C fuzz
  harness drives.

A call meant for the other kind is refused with `ASR_E_INVALID_ARGUMENT`.

## Signature contexts

ML-DSA-87 signatures in ASR always carry a context. The Rust API takes a `&'static [u8]`; a C
caller names its contexts once, in `asr_open_args.contexts` (at most 16, 1 to 255 bytes, none
starting with `ucslabs-asr/`), and `asr_vault_sign` takes an index into that list. ASR keeps
each distinct context for the life of the process, at most 64 per process.

## C++ and Go

Each has a kit over this header, which closes what is forgotten and keeps the rules above: [cpp-and-go.md](cpp-and-go.md).

## Tests

- Rust tests in `asr-ffi`: every site in `abi.rs` and every operation, with a real signed policy;
  Miri runs those that do not touch files or slow cryptography (CI's `miri` job).
- `tests/c/asr_test.c`, built by `tests/c/run.sh test` against both libraries: every function,
  every error path, a double close, a use after close, a double free, a foreign pointer to
  `asr_bytes_free` and a wrong ABI version, with every input in a heap block of exactly its
  length, under AddressSanitizer with leak checking.
- `tests/c/asr_fuzz.c`, run by `tests/c/run.sh fuzz SECONDS`: libFuzzer through the C ABI into the
  keyring and object parsers, seeded from `fuzz/corpus/keyring_open` and `object_open`.
- We run the Rust tests, the C test program and the C fuzz harness under
  AddressSanitizer on every change.
