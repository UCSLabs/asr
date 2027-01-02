// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Secret buffers, the runtime that accounts for them, and its limits.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use asr_core::{Error, ErrorKind, Result};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::locks;

/// Where a [`SensitiveMemory`]'s buffers live. A runtime hands out buffers of one kind only, and an
/// allocation that cannot get one fails: it never falls back to a weaker kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BufferKind {
    /// Ordinary heap memory: zeroised, locked as [`LockRequirement`] says, counted.
    Heap,
    /// Between two inaccessible guard pages, so a read or write past either end faults
    /// ([`asr_core::Capability::GuardedAllocation`]). Locked as [`LockRequirement`] says. Linux
    /// only, with the `guarded-memory` feature; anywhere else an allocation fails as not
    /// implemented.
    Guarded,
    /// In pages from `memfd_secret`, out of the kernel's direct map, between the same guard
    /// pages ([`asr_core::Capability::SecretMemory`]). The kernel locks these pages itself, so they
    /// are always locked, whatever [`LockRequirement`] says, and they count against
    /// `RLIMIT_MEMLOCK`. Linux 5.14 and later with secretmem on, and the `guarded-memory` feature.
    ///
    /// The pages are shared, never copied: a child made by `fork` without `exec` maps the same
    /// pages, and a buffer it drops zeroises the parent's bytes. Never fork without `exec` while
    /// holding one (`docs/known-limitations.md`).
    SecretMemory,
}

/// How much of `RLIMIT_MEMLOCK` one [`BufferKind::SecretMemory`] buffer of `len` bytes takes: its data
/// pages and both guard pages, so three pages for a key. For whoever sizes that limit, or checks it
/// before it hands out buffers. `usize::MAX` if no address space could hold it.
#[must_use]
pub fn secret_buffer_locks(len: usize) -> usize {
    let page = region::page::size();
    len.max(1)
        .checked_next_multiple_of(page)
        .and_then(|data| data.checked_add(page))
        .and_then(|total| total.checked_add(page))
        .unwrap_or(usize::MAX)
}

/// Whether a failure to lock a buffer's pages is an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockRequirement {
    /// Locking must work. If it does not, the allocation fails with
    /// [`ErrorKind::CapabilityUnavailable`] naming [`Capability::MemoryLock`], and nothing stays
    /// allocated or counted.
    ///
    /// [`Capability::MemoryLock`]: asr_core::Capability::MemoryLock
    Required,
    /// Try to lock. If it fails, the buffer is returned with [`SecretBuf::is_locked`] false and
    /// the failure is counted in [`MemoryStats::lock_failures`]. The caller can always see it.
    BestEffort,
}

/// The limits, lock policy and buffer kind of one [`SensitiveMemory`]. There is deliberately no
/// `Default`: the caller must choose the limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryConfig {
    /// The most bytes that live secret buffers may hold together.
    pub max_sensitive_bytes: usize,
    /// The most live secret buffers.
    pub max_buffers: usize,
    /// What to do when pages cannot be locked.
    pub lock: LockRequirement,
    /// Where the buffers live. The limits count a buffer's length, whatever its kind; a guarded or
    /// secret-memory buffer also takes whole pages and two guard pages of address space.
    pub buffers: BufferKind,
}

impl MemoryConfig {
    /// Limits with [`LockRequirement::Required`] and heap buffers.
    #[must_use]
    pub const fn strict(max_sensitive_bytes: usize, max_buffers: usize) -> Self {
        Self {
            max_sensitive_bytes,
            max_buffers,
            lock: LockRequirement::Required,
            buffers: BufferKind::Heap,
        }
    }
}

/// A snapshot of one runtime's accounting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryStats {
    /// Secret buffers alive now.
    pub live_buffers: usize,
    /// Bytes held by them.
    pub live_bytes: usize,
    /// Page locks held now by this runtime's buffers. A page shared by two buffers counts twice,
    /// once per holder; the registry still holds one operating-system lock for it. A
    /// secret-memory buffer counts its data pages, which the kernel keeps locked.
    pub locked_pages: usize,
    /// Allocations, up to now, for which locking the pages failed (whether or not the allocation
    /// then failed too).
    pub lock_failures: u64,
}

#[derive(Default)]
struct Counters {
    live_buffers: usize,
    live_bytes: usize,
    locked_pages: usize,
    lock_failures: u64,
}

struct Inner {
    config: MemoryConfig,
    counters: Mutex<Counters>,
}

impl Inner {
    /// The counters, even if another thread panicked while holding them: the values are plain
    /// integers that are never left half-updated.
    fn counters(&self) -> MutexGuard<'_, Counters> {
        self.counters.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A runtime for secret buffers: limits, lock policy and accounting. Cloning is cheap and gives a
/// handle to the same runtime.
#[derive(Clone)]
pub struct SensitiveMemory {
    inner: Arc<Inner>,
}

impl fmt::Debug for SensitiveMemory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SensitiveMemory")
            .field("config", &self.inner.config)
            .finish_non_exhaustive()
    }
}

impl SensitiveMemory {
    /// A runtime with these limits.
    #[must_use]
    pub fn new(config: MemoryConfig) -> Self {
        Self {
            inner: Arc::new(Inner {
                config,
                counters: Mutex::new(Counters::default()),
            }),
        }
    }

    /// The configuration this runtime was made with.
    #[must_use]
    pub fn config(&self) -> MemoryConfig {
        self.inner.config
    }

    /// The accounting now.
    #[must_use]
    pub fn stats(&self) -> MemoryStats {
        let c = self.inner.counters();
        MemoryStats {
            live_buffers: c.live_buffers,
            live_bytes: c.live_bytes,
            locked_pages: c.locked_pages,
            lock_failures: c.lock_failures,
        }
    }

    /// A zero-filled secret buffer of `len` bytes, of the configuration's [`BufferKind`], locked
    /// as the configuration requires.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::ResourceLimit`] if the byte or buffer limit would be exceeded (checked before
    /// anything is allocated). [`ErrorKind::CapabilityUnavailable`] naming
    /// [`Capability::MemoryLock`] if locking is [`LockRequirement::Required`] and failed.
    /// [`ErrorKind::Platform`] if the allocation itself failed. For a guarded or secret-memory
    /// buffer: [`ErrorKind::NotImplemented`] naming its capability where it is not built,
    /// [`ErrorKind::CapabilityUnavailable`] naming [`Capability::SecretMemory`] when
    /// `memfd_secret` or `/dev/zero` is missing or refused, `RLIMIT_MEMLOCK` has no room, or the
    /// kernel gives no pages, with the reason as its context. A failed allocation leaves nothing counted.
    ///
    /// [`Capability::MemoryLock`]: asr_core::Capability::MemoryLock
    /// [`Capability::SecretMemory`]: asr_core::Capability::SecretMemory
    pub fn alloc(&self, len: usize) -> Result<SecretBuf> {
        let config = self.inner.config;
        self.alloc_with(len, config.lock, config.buffers)
    }

    /// A secret buffer holding a copy of `src`; `src` is zeroised afterwards. If the allocation
    /// fails, `src` is left as it was.
    ///
    /// # Errors
    ///
    /// As [`SensitiveMemory::alloc`].
    pub fn alloc_from(&self, src: &mut [u8]) -> Result<SecretBuf> {
        let mut buf = self.alloc(src.len())?;
        buf.expose_mut().copy_from_slice(src);
        src.zeroize();
        Ok(buf)
    }

    pub(crate) fn alloc_with(
        &self,
        len: usize,
        lock: LockRequirement,
        kind: BufferKind,
    ) -> Result<SecretBuf> {
        self.reserve(len)?;
        let storage = match storage(len, kind) {
            Ok(storage) => storage,
            Err(error) => {
                self.release(len, 0);
                return Err(error);
            }
        };
        // From here the buffer's `Drop` gives the reservation back on every path.
        let mut buf = SecretBuf {
            storage,
            locked_pages: 0,
            registered: false,
            memory: self.clone(),
        };

        if kind == BufferKind::SecretMemory && len > 0 {
            // The kernel keeps secret pages locked; no page lock of ours is taken or needed.
            let pages = len.div_ceil(region::page::size());
            buf.locked_pages = pages;
            self.inner.counters().locked_pages += pages;
        } else if len > 0 {
            match locks::acquire(buf.expose().as_ptr(), len) {
                Ok((pages, registered)) => {
                    buf.locked_pages = pages;
                    buf.registered = registered;
                    self.inner.counters().locked_pages += pages;
                }
                Err(error) => {
                    let mut c = self.inner.counters();
                    c.lock_failures = c.lock_failures.saturating_add(1);
                    drop(c);
                    if lock == LockRequirement::Required {
                        return Err(error);
                    }
                }
            }
        }
        Ok(buf)
    }

    fn reserve(&self, len: usize) -> Result<()> {
        let limits = self.inner.config;
        let mut c = self.inner.counters();
        let bytes = c
            .live_bytes
            .checked_add(len)
            .filter(|b| *b <= limits.max_sensitive_bytes)
            .ok_or(Error::new(
                ErrorKind::ResourceLimit,
                "sensitive memory byte limit reached",
            ))?;
        let buffers = c
            .live_buffers
            .checked_add(1)
            .filter(|n| *n <= limits.max_buffers)
            .ok_or(Error::new(
                ErrorKind::ResourceLimit,
                "sensitive buffer count limit reached",
            ))?;
        c.live_bytes = bytes;
        c.live_buffers = buffers;
        Ok(())
    }

    fn release(&self, len: usize, pages: usize) {
        let mut c = self.inner.counters();
        c.live_bytes = c.live_bytes.saturating_sub(len);
        c.live_buffers = c.live_buffers.saturating_sub(1);
        c.locked_pages = c.locked_pages.saturating_sub(pages);
    }
}

/// The memory of `len` zero bytes of `kind`. A length of 0 maps nothing, whatever the kind, once
/// the kind is known to be built here.
fn storage(len: usize, kind: BufferKind) -> Result<Storage> {
    match kind {
        BufferKind::Heap => heap(len),
        BufferKind::Guarded | BufferKind::SecretMemory => mapped(len, kind),
    }
}

fn heap(len: usize) -> Result<Storage> {
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(len).is_err() {
        return Err(Error::new(ErrorKind::Platform, "allocation failed"));
    }
    bytes.resize(len, 0);
    Ok(Storage::Heap(bytes.into_boxed_slice()))
}

#[cfg(all(feature = "guarded-memory", target_os = "linux"))]
fn mapped(len: usize, kind: BufferKind) -> Result<Storage> {
    if len == 0 {
        return heap(0);
    }
    let mapping = if kind == BufferKind::SecretMemory {
        crate::guarded::Mapping::secret(len)
    } else {
        crate::guarded::Mapping::guarded(len)
    };
    mapping
        .map(Storage::Mapped)
        .map_err(|failure| failure.error)
}

#[cfg(not(all(feature = "guarded-memory", target_os = "linux")))]
fn mapped(_len: usize, kind: BufferKind) -> Result<Storage> {
    Err(crate::unbuilt(kind))
}

/// Where a [`SecretBuf`]'s bytes are.
enum Storage {
    Heap(Box<[u8]>),
    /// A guarded or secret-memory mapping (`guarded.rs`).
    #[cfg(all(feature = "guarded-memory", target_os = "linux"))]
    Mapped(crate::guarded::Mapping),
}

impl Storage {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Heap(bytes) => bytes,
            #[cfg(all(feature = "guarded-memory", target_os = "linux"))]
            Self::Mapped(mapping) => mapping.bytes(),
        }
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        match self {
            Self::Heap(bytes) => bytes,
            #[cfg(all(feature = "guarded-memory", target_os = "linux"))]
            Self::Mapped(mapping) => mapping.bytes_mut(),
        }
    }
}

/// An owned buffer of secret bytes.
///
/// It has a fixed size and never reallocates, so it leaves no stray copies behind. It is zeroised
/// when dropped, then its page locks are released, then a guarded or secret-memory buffer's
/// mapping is removed, then it leaves the accounting. It is not `Clone`, `Display` or
/// `Serialize`; its `Debug` shows only the length and lock state.
pub struct SecretBuf {
    storage: Storage,
    locked_pages: usize,
    /// Whether this buffer holds a reference in the page-lock registry. False when it was
    /// allocated after `mlockall`, which already locked its pages.
    registered: bool,
    memory: SensitiveMemory,
}

impl SecretBuf {
    /// The length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.storage.bytes().len()
    }

    /// Whether the buffer has no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.storage.bytes().is_empty()
    }

    /// Whether this buffer's pages are locked in RAM. Truthful: true if the buffer holds its own page lock,
    /// the whole process is locked by `mlockall` (then it takes no lock of its own), or it is a
    /// secret-memory buffer, whose pages the kernel keeps locked.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.locked_pages > 0
    }

    /// The secret bytes. Keep the borrow short and never copy them into an unmanaged buffer.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.storage.bytes()
    }

    /// The secret bytes, writable.
    #[must_use]
    pub fn expose_mut(&mut self) -> &mut [u8] {
        self.storage.bytes_mut()
    }

    /// Whether the buffer equals `other`, in time that does not depend on where they differ.
    /// Different lengths are unequal (and the length is not secret).
    #[must_use]
    pub fn ct_eq(&self, other: &[u8]) -> bool {
        let bytes = self.expose();
        bytes.len() == other.len() && bool::from(bytes.ct_eq(other))
    }

    /// Overwrite every byte with zero now. The buffer stays allocated and locked.
    pub fn wipe(&mut self) {
        self.expose_mut().zeroize();
    }

    /// An explicit, counted copy in `memory` (which may be another runtime), so every copy of a
    /// secret is visible to the limits and the stats.
    ///
    /// # Errors
    ///
    /// As [`SensitiveMemory::alloc`].
    pub fn try_clone_into(&self, memory: &SensitiveMemory) -> Result<Self> {
        let mut copy = memory.alloc(self.len())?;
        copy.expose_mut().copy_from_slice(self.expose());
        Ok(copy)
    }
}

impl fmt::Debug for SecretBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBuf")
            .field("len", &self.len())
            .field("locked", &self.is_locked())
            .finish()
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        let len = self.len();
        self.expose_mut().zeroize();
        if self.registered {
            locks::release(self.expose().as_ptr(), len);
        }
        // Unmapped (a guarded or secret-memory buffer) or freed before it leaves the accounting. An empty boxed slice allocates nothing.
        drop(core::mem::replace(
            &mut self.storage,
            Storage::Heap(Box::default()),
        ));
        self.memory.release(len, self.locked_pages);
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use asr_core::Capability;

    use super::*;
    use crate::locks::hook::{Mode, set};

    /// Every kind of buffer built and usable here: heap always; guarded with the feature on Linux;
    /// secret memory too where the host has it, or a failure under `ASR_REQUIRE_SECRET_MEMORY=1`.
    /// Under Miri, heap only: the others need system calls Miri does not run.
    fn kinds() -> Vec<BufferKind> {
        let mut kinds = lock_kinds();
        if cfg!(all(
            feature = "guarded-memory",
            target_os = "linux",
            not(miri)
        )) {
            let probe = SensitiveMemory::new(MemoryConfig {
                buffers: BufferKind::SecretMemory,
                ..MemoryConfig::strict(1, 1)
            });
            match probe.alloc(1) {
                Ok(_) => kinds.push(BufferKind::SecretMemory),
                Err(error) => {
                    assert!(
                        std::env::var_os("ASR_REQUIRE_SECRET_MEMORY").is_none_or(|v| v != "1"),
                        "ASR_REQUIRE_SECRET_MEMORY=1 and secret memory is unavailable: {error}"
                    );
                    #[cfg(target_os = "linux")]
                    crate::to_log("SKIPPED, in whole or in part: secret memory unavailable here");
                }
            }
        }
        kinds
    }

    /// The kinds whose pages this crate locks itself, so the lock hook applies: secret pages are
    /// locked by the kernel.
    fn lock_kinds() -> Vec<BufferKind> {
        let mut kinds = vec![BufferKind::Heap];
        if cfg!(all(
            feature = "guarded-memory",
            target_os = "linux",
            not(miri)
        )) {
            kinds.push(BufferKind::Guarded);
        }
        kinds
    }

    fn config(lock: LockRequirement, buffers: BufferKind) -> MemoryConfig {
        MemoryConfig {
            max_sensitive_bytes: 1 << 16,
            max_buffers: 64,
            lock,
            buffers,
        }
    }

    fn strict(bytes: usize, count: usize, buffers: BufferKind) -> MemoryConfig {
        MemoryConfig {
            buffers,
            ..MemoryConfig::strict(bytes, count)
        }
    }

    #[test]
    fn debug_reveals_nothing_of_the_contents() {
        let _secret_pages = crate::test_secret_pages::shared();
        for kind in kinds() {
            set(Mode::Fake);
            let memory = SensitiveMemory::new(config(LockRequirement::Required, kind));
            let mut buf = memory.alloc(16).unwrap();
            buf.expose_mut().fill(0xC7);
            let shown = format!("{buf:?}");
            assert_eq!(shown, "SecretBuf { len: 16, locked: true }", "{kind:?}");
            for needle in ["199", "c7", "C7", "0xc7"] {
                assert!(!shown.contains(needle), "{kind:?} {needle}");
            }
            assert!(!format!("{buf:#?}").contains("199"));
            assert!(!format!("{memory:?}").contains("199"));
        }
    }

    #[test]
    fn new_buffers_are_zero_filled_and_wipe_zeroises() {
        let _secret_pages = crate::test_secret_pages::shared();
        for kind in kinds() {
            set(Mode::Fake);
            let memory = SensitiveMemory::new(config(LockRequirement::Required, kind));
            let mut buf = memory.alloc(32).unwrap();
            assert_eq!(buf.len(), 32);
            assert!(!buf.is_empty());
            assert!(buf.expose().iter().all(|b| *b == 0), "{kind:?}");
            buf.expose_mut().fill(0xAB);
            assert!(buf.expose().iter().all(|b| *b == 0xAB), "{kind:?}");
            buf.wipe();
            assert!(buf.expose().iter().all(|b| *b == 0), "{kind:?}");
            assert!(buf.is_locked(), "{kind:?}: wipe keeps the buffer locked");
        }
    }

    #[test]
    fn alloc_from_copies_then_zeroises_the_source() {
        let _secret_pages = crate::test_secret_pages::shared();
        for kind in kinds() {
            set(Mode::Fake);
            let memory = SensitiveMemory::new(config(LockRequirement::Required, kind));
            let mut src = [1u8, 2, 3, 4, 5];
            let buf = memory.alloc_from(&mut src).unwrap();
            assert_eq!(buf.expose(), &[1, 2, 3, 4, 5], "{kind:?}");
            assert_eq!(src, [0u8; 5]);
        }
    }

    #[test]
    fn a_failed_alloc_from_leaves_the_source_alone() {
        let _secret_pages = crate::test_secret_pages::shared();
        for kind in kinds() {
            set(Mode::Fake);
            let memory = SensitiveMemory::new(strict(4, 4, kind));
            let mut src = [9u8; 8];
            assert_eq!(
                memory.alloc_from(&mut src).unwrap_err().kind(),
                ErrorKind::ResourceLimit
            );
            assert_eq!(src, [9u8; 8], "{kind:?}");
        }
    }

    #[test]
    fn ct_eq_compares_content_and_rejects_length_mismatch() {
        let _secret_pages = crate::test_secret_pages::shared();
        for kind in kinds() {
            set(Mode::Fake);
            let memory = SensitiveMemory::new(config(LockRequirement::Required, kind));
            let mut src = *b"abcdef";
            let buf = memory.alloc_from(&mut src).unwrap();
            assert!(buf.ct_eq(b"abcdef"), "{kind:?}");
            assert!(!buf.ct_eq(b"abcdeg"));
            assert!(!buf.ct_eq(b"abcde"));
            assert!(!buf.ct_eq(b"abcdefg"));
            assert!(!buf.ct_eq(b""));
            let empty = memory.alloc(0).unwrap();
            assert!(empty.ct_eq(b""));
        }
    }

    #[test]
    fn zero_length_buffers_lock_nothing() {
        let _secret_pages = crate::test_secret_pages::shared();
        for kind in kinds() {
            set(Mode::AlwaysFail);
            let memory = SensitiveMemory::new(strict(16, 4, kind));
            let buf = memory.alloc(0).unwrap();
            assert!(buf.is_empty());
            assert!(!buf.is_locked(), "{kind:?}");
            assert_eq!(memory.stats().lock_failures, 0);
            assert_eq!(memory.stats().locked_pages, 0);
            assert_eq!(memory.stats().live_buffers, 1);
        }
    }

    #[test]
    fn byte_and_count_limits_are_enforced_and_released_on_drop() {
        let _secret_pages = crate::test_secret_pages::shared();
        for kind in kinds() {
            set(Mode::Fake);
            let memory = SensitiveMemory::new(strict(100, 3, kind));
            let a = memory.alloc(60).unwrap();
            let err = memory.alloc(41).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ResourceLimit, "{kind:?}");
            let b = memory.alloc(40).unwrap();
            assert_eq!(memory.stats().live_bytes, 100);
            assert_eq!(
                memory.alloc(1).unwrap_err().kind(),
                ErrorKind::ResourceLimit
            );
            drop(a);
            let c = memory.alloc(0).unwrap();
            let d = memory.alloc(10).unwrap();
            assert_eq!(memory.stats().live_buffers, 3);
            assert_eq!(
                memory.alloc(0).unwrap_err().kind(),
                ErrorKind::ResourceLimit
            );
            assert_eq!(
                memory.alloc(usize::MAX).unwrap_err().kind(),
                ErrorKind::ResourceLimit
            );
            drop((b, c, d));
            assert_eq!(memory.stats(), MemoryStats::default(), "{kind:?}");
        }
    }

    #[test]
    fn required_fails_closed_without_leaving_anything_counted() {
        let _secret_pages = crate::test_secret_pages::shared();
        for kind in lock_kinds() {
            set(Mode::AlwaysFail);
            let memory = SensitiveMemory::new(strict(1024, 4, kind));
            let err = memory.alloc(64).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::CapabilityUnavailable, "{kind:?}");
            assert_eq!(err.capability(), Some(Capability::MemoryLock));
            let stats = memory.stats();
            assert_eq!(
                (stats.live_buffers, stats.live_bytes, stats.locked_pages),
                (0, 0, 0)
            );
            assert_eq!(stats.lock_failures, 1);
            // The reservation really was given back: the limits still allow the full amount.
            set(Mode::Fake);
            drop(memory.alloc(1024).unwrap());
        }
    }

    #[test]
    fn best_effort_returns_an_unlocked_buffer_and_counts_the_failure() {
        let _secret_pages = crate::test_secret_pages::shared();
        for kind in lock_kinds() {
            set(Mode::AlwaysFail);
            let memory = SensitiveMemory::new(config(LockRequirement::BestEffort, kind));
            let buf = memory.alloc(64).unwrap();
            assert!(!buf.is_locked(), "{kind:?}");
            assert_eq!(format!("{buf:?}"), "SecretBuf { len: 64, locked: false }");
            let stats = memory.stats();
            assert_eq!(stats.lock_failures, 1);
            assert_eq!(stats.live_buffers, 1);
            assert_eq!(stats.locked_pages, 0);
            drop(buf);
            assert_eq!(memory.stats().live_buffers, 0);
            assert_eq!(
                memory.stats().lock_failures,
                1,
                "the failure record is kept"
            );
        }
    }

    #[test]
    fn many_small_buffers_share_pages_and_all_locks_are_released() {
        let _secret_pages = crate::test_secret_pages::shared();
        for kind in lock_kinds() {
            set(Mode::Fake);
            let memory = SensitiveMemory::new(strict(1 << 16, 128, kind));
            let bufs: Vec<SecretBuf> = (0..64).map(|_| memory.alloc(16).unwrap()).collect();
            assert!(bufs.iter().all(SecretBuf::is_locked));
            assert!(memory.stats().locked_pages >= 64);
            for b in bufs {
                let ptr = b.expose().as_ptr();
                let page = region::page::floor(ptr);
                assert!(
                    locks::refs(page) >= 1,
                    "{kind:?}: a live buffer's page is locked"
                );
                drop(b);
            }
            assert_eq!(
                memory.stats(),
                MemoryStats {
                    lock_failures: 0,
                    ..MemoryStats::default()
                }
            );
        }
    }

    #[test]
    fn a_multi_page_buffer_that_fails_part_way_is_not_counted() {
        let _secret_pages = crate::test_secret_pages::shared();
        for kind in lock_kinds() {
            let size = region::page::size();
            set(Mode::FailAfter(1));
            let memory = SensitiveMemory::new(strict(size * 8, 4, kind));
            let err = memory.alloc(size * 3).unwrap_err();
            assert_eq!(err.capability(), Some(Capability::MemoryLock), "{kind:?}");
            let stats = memory.stats();
            assert_eq!(
                (stats.live_buffers, stats.live_bytes, stats.locked_pages),
                (0, 0, 0)
            );
        }
    }

    #[test]
    fn try_clone_into_is_counted_in_the_target_runtime() {
        let _secret_pages = crate::test_secret_pages::shared();
        for kind in kinds() {
            set(Mode::Fake);
            let a = SensitiveMemory::new(strict(64, 2, kind));
            let b = SensitiveMemory::new(strict(8, 2, kind));
            let mut src = [7u8; 16];
            let buf = a.alloc_from(&mut src).unwrap();
            assert_eq!(
                buf.try_clone_into(&b).unwrap_err().kind(),
                ErrorKind::ResourceLimit
            );
            let copy = buf.try_clone_into(&a).unwrap();
            assert!(copy.ct_eq(buf.expose()), "{kind:?}");
            assert_eq!(a.stats().live_buffers, 2);
            assert_eq!(a.stats().live_bytes, 32);
        }
    }

    #[test]
    fn concurrent_alloc_and_drop_leave_the_stats_at_zero() {
        let _secret_pages = crate::test_secret_pages::shared();
        for kind in kinds() {
            let memory = SensitiveMemory::new(strict(1 << 20, 4096, kind));
            let workers: Vec<_> = (0..8)
                .map(|t| {
                    let memory = memory.clone();
                    thread::spawn(move || {
                        set(Mode::Fake);
                        // Fewer rounds under Miri, which interprets every byte of every fill.
                        let rounds = if cfg!(miri) { 4 } else { 200 };
                        for i in 0..rounds {
                            let len = 1 + (i * 37 + t) % 9000;
                            let mut buf = memory.alloc(len).unwrap();
                            buf.expose_mut().fill(0x5A);
                            let copy = buf.try_clone_into(&memory).unwrap();
                            assert!(copy.ct_eq(buf.expose()));
                        }
                    })
                })
                .collect();
            for w in workers {
                w.join().unwrap();
            }
            assert_eq!(memory.stats(), MemoryStats::default(), "{kind:?}");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "mlock is a system call")]
    fn concurrent_real_locks_balance_out() {
        let _secret_pages = crate::test_secret_pages::shared();
        for kind in kinds() {
            let memory = SensitiveMemory::new(MemoryConfig {
                max_sensitive_bytes: 1 << 20,
                max_buffers: 4096,
                lock: LockRequirement::BestEffort,
                buffers: kind,
            });
            let workers: Vec<_> = (0..4)
                .map(|_| {
                    let memory = memory.clone();
                    thread::spawn(move || {
                        for i in 0..50usize {
                            let buf = memory.alloc(1 + i * 31).unwrap();
                            drop(buf);
                        }
                    })
                })
                .collect();
            for w in workers {
                w.join().unwrap();
            }
            let stats = memory.stats();
            assert_eq!(
                (stats.live_buffers, stats.live_bytes, stats.locked_pages),
                (0, 0, 0),
                "{kind:?}"
            );
        }
    }

    // Secret memory: locked by the kernel, so the page-lock hook does not apply.

    #[test]
    fn a_secret_buffer_is_locked_whatever_the_lock_hook_says() {
        let _secret_pages = crate::test_secret_pages::shared();
        if !kinds().contains(&BufferKind::SecretMemory) {
            return;
        }
        set(Mode::AlwaysFail);
        let memory = SensitiveMemory::new(strict(1 << 16, 4, BufferKind::SecretMemory));
        let page = region::page::size();
        let buf = memory.alloc(page + 1).unwrap();
        assert!(buf.is_locked());
        assert_eq!(memory.stats().locked_pages, 2);
        assert_eq!(memory.stats().lock_failures, 0);
        // It took no page lock of its own.
        assert_eq!(locks::refs(region::page::floor(buf.expose().as_ptr())), 0);
        drop(buf);
        assert_eq!(
            memory.stats(),
            MemoryStats::default(),
            "nothing left counted"
        );
    }

    // Fail closed: a runtime of one kind never hands out another.

    #[cfg(all(feature = "guarded-memory", target_os = "linux"))]
    #[test]
    #[cfg_attr(miri, ignore = "memfd_secret is a system call")]
    fn a_secret_memory_runtime_never_falls_back() {
        let _secret_pages = crate::test_secret_pages::shared();
        use crate::guarded::hook::{SecretMemoryFault, fail_secret_memory};

        set(Mode::Fake);
        let memory = SensitiveMemory::new(strict(1 << 16, 4, BufferKind::SecretMemory));
        for fault in [
            SecretMemoryFault::NoSystemCall,
            SecretMemoryFault::NotPermitted,
            SecretMemoryFault::NoDescriptor,
            SecretMemoryFault::NoMemory,
        ] {
            fail_secret_memory(Some(fault));
            let err = memory.alloc(32).unwrap_err();
            assert_eq!(
                err.capability(),
                Some(Capability::SecretMemory),
                "{fault:?}"
            );
            assert_eq!(err.kind(), ErrorKind::CapabilityUnavailable);
            assert_eq!(
                memory.stats(),
                MemoryStats::default(),
                "{fault:?}: nothing left counted"
            );
        }
        fail_secret_memory(None);
    }

    #[cfg(not(all(feature = "guarded-memory", target_os = "linux")))]
    #[test]
    fn an_unbuilt_kind_fails_and_leaves_nothing_counted() {
        let _secret_pages = crate::test_secret_pages::shared();
        for (kind, capability) in [
            (BufferKind::Guarded, Capability::GuardedAllocation),
            (BufferKind::SecretMemory, Capability::SecretMemory),
        ] {
            let memory = SensitiveMemory::new(strict(1 << 16, 4, kind));
            let err = memory.alloc(32).unwrap_err();
            assert_eq!(err.capability(), Some(capability));
            assert!(matches!(
                err.kind(),
                ErrorKind::NotImplemented | ErrorKind::CapabilityUnavailable
            ));
            assert_eq!(memory.stats(), MemoryStats::default());
        }
    }
}
