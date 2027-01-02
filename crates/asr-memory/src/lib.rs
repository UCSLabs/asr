// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! ASR memory: owned secret buffers that are zeroised on drop, optionally locked in RAM, counted
//! against limits, plus process-wide dump suppression and an honest capability probe.
//!
//! # What it does
//!
//! - [`SensitiveMemory`] is a runtime with a byte limit, a buffer limit and a lock policy
//!   ([`MemoryConfig`], [`LockRequirement`]). It hands out [`SecretBuf`]s and keeps
//!   [`MemoryStats`].
//! - A [`SecretBuf`] has a fixed size (it never reallocates, so it leaves no stray copies),
//!   exposes its bytes only through [`SecretBuf::expose`] and [`SecretBuf::expose_mut`], compares
//!   in constant time, never implements `Clone`, `Display` or `Serialize`, and is zeroised, then
//!   unlocked, then uncounted when dropped.
//! - Locking uses `mlock` (unix) or `VirtualLock` (Windows) through a process-wide page registry,
//!   because those locks do not nest: two buffers can share a page, and the page stays locked
//!   until the last of them is dropped.
//! - With the `guarded-memory` feature, on Linux, a runtime can hand out guarded buffers, between
//!   two inaccessible guard pages, or secret-memory buffers, whose pages come from `memfd_secret`
//!   and are out of the kernel's direct map ([`BufferKind`]). This is the crate's one unsafe code,
//!   in `src/guarded.rs` only. Without the feature nothing unsafe is compiled.
//! - [`host::free_memory`] reports how much memory the host has free (Linux), so a caller can
//!   refuse a large allocation before overcommit gets the process killed while filling it.
//! - [`process`] suppresses core dumps and, where the platform has `mlockall`, locks the whole
//!   process. [`probe`] and [`process::harden`] record in a [`CapabilityReport`] only what they
//!   have just exercised.
//!
//! Apart from `src/guarded.rs`, with its feature, this crate contains no unsafe code. Everything
//! that is not built is reported as not implemented, not faked.
//!
//! # What it does not protect against
//!
//! - Zeroisation and page locking do not stop a privileged attacker, a debugger, a kernel driver
//!   or a hostile hypervisor from reading live memory. They shorten how long a secret exists and
//!   keep it out of swap and core dumps. That is all. Page locking does **not** keep a buffer
//!   out of a hibernation image: suspend to disk writes the whole of RAM, locked pages
//!   included (`docs/known-limitations.md`).
//! - Heap buffers have no guard pages and are not hidden from the kernel's direct map, so an
//!   out-of-bounds read elsewhere in the process can still reach them. A guarded buffer stops a
//!   linear overrun at its first byte past the end, not a read that jumps over the guard page.
//!   Secret memory keeps the pages out of the direct map only: the process, and any code in it,
//!   still reads them, and the kernel still copies from them into a system call.
//! - Zeroisation covers the buffer itself. Copies the consumer makes out of
//!   [`SecretBuf::expose`], registers, the stack and kernel buffers are the consumer's to avoid.
//! - On Windows, `VirtualLock` is limited by the process's minimum working set size. Under load
//!   or with many buffers, [`LockRequirement::Required`] can therefore fail. That is correct
//!   fail-closed behaviour, not a bug; use [`LockRequirement::BestEffort`] only with the failure
//!   counter being watched.
//! - On unix, `mlock` counts against `RLIMIT_MEMLOCK`. [`process::lock_all_memory`]
//!   (`mlockall(MCL_CURRENT | MCL_FUTURE)`, Linux only) needs `CAP_IPC_LOCK` or a high limit, and
//!   once on, every later allocation in the process can fail when the limit is reached.
//! - Core-dump suppression on Windows is unavailable here: only `asr-ffi` applies it there, through [`process::HardenOptions::windows_core_dumps`]. On Linux it
//!   sets `RLIMIT_CORE` to 0 and `PR_SET_DUMPABLE` to 0; a process with `CAP_SYS_PTRACE` can still
//!   read it, as it can past [`process::protect_from_debuggers`].

use asr_core::{Capability, CapabilityReport, CapabilityStatus, ErrorKind, UnavailableReason};
use zeroize::Zeroize;

#[cfg(all(feature = "guarded-memory", target_os = "linux"))]
mod guarded;
pub mod host;
mod locks;
mod memory;
pub mod process;

pub use memory::{
    BufferKind, LockRequirement, MemoryConfig, MemoryStats, SecretBuf, SensitiveMemory,
    secret_buffer_locks,
};

/// Overwrite `bytes` with zeros in a way the compiler keeps (`zeroize`). For a buffer that is not a
/// [`SecretBuf`] but should still not outlive its use, such as an output the C ABI (`asr-ffi`)
/// hands out and takes back.
pub fn wipe(bytes: &mut [u8]) {
    zeroize::Zeroize::zeroize(bytes);
}

/// Test-only controls, for the fail-closed tests of crates that use this one. Never
/// turned on outside tests.
#[cfg(all(feature = "test-hooks", target_os = "linux"))]
#[doc(hidden)]
pub mod test_hooks {
    pub use crate::guarded::hook::{SecretMemoryFault, fail_secret_memory};
}

/// The error for a buffer of `kind` where it is not built: see [`probe`].
#[cfg(not(all(feature = "guarded-memory", target_os = "linux")))]
pub(crate) fn unbuilt(kind: BufferKind) -> asr_core::Error {
    use asr_core::Error;
    let capability = match kind {
        BufferKind::SecretMemory => Capability::SecretMemory,
        _ => Capability::GuardedAllocation,
    };
    match unbuilt_status(capability) {
        (CapabilityStatus::Unavailable(_), context) => {
            Error::capability_unavailable(capability, context)
        }
        (_, context) => Error::not_implemented(capability, context),
    }
}

/// What [`probe`] records for a guarded or secret-memory capability where its code is not built.
#[cfg(not(all(feature = "guarded-memory", target_os = "linux")))]
fn unbuilt_status(capability: Capability) -> (CapabilityStatus, &'static str) {
    if !cfg!(feature = "guarded-memory") {
        return (
            CapabilityStatus::NotImplemented,
            "not built: asr-memory's guarded-memory feature is off",
        );
    }
    if capability == Capability::SecretMemory && cfg!(any(windows, target_os = "macos")) {
        return (
            CapabilityStatus::Unavailable(UnavailableReason::UnsupportedPlatform),
            "memfd_secret is Linux only",
        );
    }
    (
        CapabilityStatus::NotImplemented,
        "not built for this platform: no CI leg tests it here",
    )
}

/// Exercise the memory capabilities now and record the results in `report`.
///
/// - [`Capability::ZeroizeOnDrop`]: `Available` after a scratch buffer was filled and zeroised and
///   read back as zero.
/// - [`Capability::MemoryLock`]: `Available` only if a one-page buffer was allocated from `memory`
///   with locking required and really locked just now (the probe ignores `memory`'s own lock
///   policy but not its limits). Otherwise `Unavailable`.
/// - [`Capability::GuardedAllocation`]: `Available` only if a guarded buffer was made, written and
///   read back just now. Linux only, with the `guarded-memory` feature; elsewhere
///   `NotImplemented`.
/// - [`Capability::SecretMemory`]: the same for a secret-memory buffer, so it also needs
///   `memfd_secret`, room under `RLIMIT_MEMLOCK` and a `/dev/zero` that it can read. A failure is
///   `Unavailable`, with the reason recorded ([`CapabilityReport::reason`]): `UnsupportedPlatform`
///   for a kernel without it or with secretmem off, and on Windows and macOS; `PermissionDenied`
///   for the memory-lock limit, a filter that refuses either, or a kernel that gives no pages (for
///   the limit or for lack of free memory, which it does not tell apart); `ProbeFailed` otherwise.
///   Without the feature, and on other platforms, `NotImplemented`.
///
/// Neither probe takes from `memory`'s limits: each maps a one-byte buffer of its own and drops
/// it.
///
/// The process-wide capabilities are recorded by [`process::harden`], which applies them.
pub fn probe(memory: &SensitiveMemory, report: &mut CapabilityReport) {
    let mut scratch = [0xA5u8; 64];
    scratch.zeroize();
    let zeroised = scratch.iter().all(|b| *b == 0);
    report.set(
        Capability::ZeroizeOnDrop,
        if zeroised {
            CapabilityStatus::Available
        } else {
            CapabilityStatus::Unavailable(UnavailableReason::ProbeFailed)
        },
    );

    let page = region::page::size();
    let lock = match memory.alloc_with(page, LockRequirement::Required, BufferKind::Heap) {
        Ok(buf) if buf.is_locked() => CapabilityStatus::Available,
        Ok(_) => CapabilityStatus::Unavailable(UnavailableReason::ProbeFailed),
        Err(e) if e.kind() == ErrorKind::CapabilityUnavailable => {
            CapabilityStatus::Unavailable(UnavailableReason::PermissionDenied)
        }
        Err(_) => CapabilityStatus::Unavailable(UnavailableReason::ProbeFailed),
    };
    report.set(Capability::MemoryLock, lock);

    probe_mapped(report);
}

#[cfg(all(feature = "guarded-memory", target_os = "linux"))]
fn probe_mapped(report: &mut CapabilityReport) {
    for (capability, outcome) in [
        (Capability::GuardedAllocation, guarded::probe_guarded()),
        (Capability::SecretMemory, guarded::probe_secret()),
    ] {
        match outcome {
            Ok(()) => report.set(capability, CapabilityStatus::Available),
            Err(failure) => {
                report.set_with_reason(capability, failure.status(), failure.error.context());
            }
        }
    }
}

#[cfg(not(all(feature = "guarded-memory", target_os = "linux")))]
fn probe_mapped(report: &mut CapabilityReport) {
    for capability in [Capability::GuardedAllocation, Capability::SecretMemory] {
        let (status, reason) = unbuilt_status(capability);
        report.set_with_reason(capability, status, reason);
    }
}

/// Tests in this process that map secret memory, and the one test that must run while none does.
///
/// On Linux 7.3 secret pages count against `RLIMIT_MEMLOCK` per user, not per process (see
/// `guarded.rs`, `SecretCharge`), so the child process of the memory-lock limit test would be
/// pushed over its one-page limit by secret pages that other tests of this process hold at that
/// moment. Every test takes [`shared`](test_secret_pages::shared); that one takes
/// [`alone`](test_secret_pages::alone).
#[cfg(test)]
pub(crate) mod test_secret_pages {
    #[cfg(all(feature = "guarded-memory", target_os = "linux"))]
    use std::sync::RwLockWriteGuard;
    use std::sync::{PoisonError, RwLock, RwLockReadGuard};

    static LOCK: RwLock<()> = RwLock::new(());

    pub(crate) fn shared() -> RwLockReadGuard<'static, ()> {
        LOCK.read().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(all(feature = "guarded-memory", target_os = "linux"))]
    pub(crate) fn alone() -> RwLockWriteGuard<'static, ()> {
        LOCK.write().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Whether the tests run under AddressSanitizer or ThreadSanitizer: whoever runs them so sets
/// `SANITIZER` to `address` or `thread`, and a child process inherits it. `cfg(sanitize)` is
/// unstable, so it cannot be a `cfg_attr`. Both runtimes make `mlock` and `mlockall` stubs that
/// return 0 and lock nothing, so a test that reads `VmLck` asks this, and then whether `VmLck`
/// really did not move, before it leaves that check out. Gated as its callers are, so a test
/// build elsewhere has no dead code.
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
pub(crate) fn under_a_sanitizer() -> bool {
    matches!(
        std::env::var("SANITIZER").as_deref(),
        Ok("address" | "thread")
    )
}

/// Write a line to the log, for a test that did not run or not all of it, with the test's name. Not
/// `eprintln!`: the test harness keeps to itself what a passing test prints that way.
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
pub(crate) fn to_log(line: &str) {
    use std::io::Write as _;
    let test = std::thread::current();
    let test = test.name().unwrap_or("a test");
    let _written = writeln!(std::io::stderr().lock(), "{line} ({test})");
}

#[cfg(test)]
mod tests {
    #[test]
    fn wipe_leaves_every_byte_zero() {
        let _secret_pages = crate::test_secret_pages::shared();
        let mut bytes = [0xA5u8; 37];
        super::wipe(&mut bytes);
        assert_eq!(bytes, [0u8; 37]);
        super::wipe(&mut []);
    }

    use super::*;
    use crate::locks::hook::{Mode, set};

    #[test]
    #[cfg_attr(miri, ignore = "mlock, mmap and memfd_secret are system calls")]
    fn probe_records_real_results_and_never_not_implemented() {
        let _secret_pages = crate::test_secret_pages::shared();
        let memory = SensitiveMemory::new(MemoryConfig::strict(1 << 16, 4));
        let mut report = CapabilityReport::baseline();
        probe(&memory, &mut report);
        assert_eq!(
            report.status(Capability::ZeroizeOnDrop),
            CapabilityStatus::Available
        );
        assert!(matches!(
            report.status(Capability::MemoryLock),
            CapabilityStatus::Available | CapabilityStatus::Unavailable(_)
        ));
        #[cfg(all(feature = "guarded-memory", target_os = "linux"))]
        {
            assert_eq!(
                report.status(Capability::GuardedAllocation),
                CapabilityStatus::Available
            );
            match report.status(Capability::SecretMemory) {
                CapabilityStatus::Available => {
                    assert_eq!(report.reason(Capability::SecretMemory), None);
                }
                CapabilityStatus::Unavailable(_) => {
                    assert!(
                        std::env::var_os("ASR_REQUIRE_SECRET_MEMORY").is_none_or(|v| v != "1"),
                        "ASR_REQUIRE_SECRET_MEMORY=1: {:?}",
                        report.reason(Capability::SecretMemory)
                    );
                    assert!(report.reason(Capability::SecretMemory).is_some());
                }
                CapabilityStatus::NotImplemented => panic!("secret memory is built here"),
            }
        }
        #[cfg(not(all(feature = "guarded-memory", target_os = "linux")))]
        for c in [Capability::GuardedAllocation, Capability::SecretMemory] {
            assert!(!report.status(c).is_available());
            assert!(report.reason(c).is_some(), "{c:?} says why");
        }
        // The process-wide ones are not this function's to record.
        assert_eq!(
            report.status(Capability::ProcessMemoryLock),
            CapabilityStatus::NotImplemented
        );
        assert_eq!(
            report.status(Capability::CoreDumpSuppression),
            CapabilityStatus::NotImplemented
        );
        assert_eq!(memory.stats().live_buffers, 0);
        assert_eq!(memory.stats().locked_pages, 0);
    }

    /// CI sets `ASR_REQUIRE_SECRET_MEMORY=1` where ASR's tests must run the guarded and
    /// secret-memory code (ASR's own tests build with the feature on). A
    /// build without it there would test none of that code and pass.
    #[test]
    fn the_guarded_code_is_built_where_ci_requires_it() {
        let _secret_pages = crate::test_secret_pages::shared();
        if std::env::var_os("ASR_REQUIRE_SECRET_MEMORY").is_some_and(|v| v == "1") {
            let built = cfg!(all(feature = "guarded-memory", target_os = "linux"));
            assert!(
                built,
                "ASR_REQUIRE_SECRET_MEMORY=1 and asr-memory was built without guarded-memory"
            );
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "mmap and memfd_secret are system calls")]
    fn probe_reports_unavailable_when_the_lock_fails() {
        let _secret_pages = crate::test_secret_pages::shared();
        set(Mode::AlwaysFail);
        let memory = SensitiveMemory::new(MemoryConfig::strict(1 << 16, 4));
        let mut report = CapabilityReport::baseline();
        probe(&memory, &mut report);
        assert_eq!(
            report.status(Capability::MemoryLock),
            CapabilityStatus::Unavailable(UnavailableReason::PermissionDenied)
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "mmap and memfd_secret are system calls")]
    fn probe_ignores_a_best_effort_policy() {
        let _secret_pages = crate::test_secret_pages::shared();
        set(Mode::AlwaysFail);
        let memory = SensitiveMemory::new(MemoryConfig {
            max_sensitive_bytes: 1 << 16,
            max_buffers: 4,
            lock: LockRequirement::BestEffort,
            buffers: BufferKind::Heap,
        });
        let mut report = CapabilityReport::baseline();
        probe(&memory, &mut report);
        assert!(!report.status(Capability::MemoryLock).is_available());
    }

    #[test]
    #[cfg_attr(miri, ignore = "mmap and memfd_secret are system calls")]
    fn probe_under_a_tiny_limit_is_unavailable_not_available() {
        let _secret_pages = crate::test_secret_pages::shared();
        set(Mode::Fake);
        let memory = SensitiveMemory::new(MemoryConfig::strict(1, 4));
        let mut report = CapabilityReport::baseline();
        probe(&memory, &mut report);
        assert_eq!(
            report.status(Capability::MemoryLock),
            CapabilityStatus::Unavailable(UnavailableReason::ProbeFailed)
        );
    }
}
