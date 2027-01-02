// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The process-wide page-lock registry.
//!
//! `mlock` and `VirtualLock` do not nest: two buffers can share a page, and unlocking the page for
//! one buffer would unlock it under the other. The registry therefore keeps one operating-system
//! lock per page and a count of the buffers that need it. The page is locked when its count goes
//! from 0 to 1 and unlocked (by dropping the [`region::LockGuard`]) when it goes from 1 to 0,
//! unless the whole process is locked by then: the entry, and its guard, are then kept for the
//! life of the process, so the page is never unlocked.
//!
//! The registry is shared by every [`crate::SensitiveMemory`] in the process, because the page
//! belongs to the process, not to one runtime.
//!
//! A poisoned registry fails closed for new locks and still releases on drop, so a panic in
//! another thread cannot leave pages locked forever or lock pages it cannot account for.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry as MapEntry;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};

use asr_core::{Capability, Error, ErrorKind, Result};

/// A held operating-system lock on one page.
enum Held {
    Real {
        _guard: region::LockGuard,
    },
    #[cfg(test)]
    Fake,
}

struct Entry {
    refs: usize,
    _held: Held,
}

type Registry = BTreeMap<usize, Entry>;

static REGISTRY: LazyLock<Mutex<Registry>> = LazyLock::new(|| Mutex::new(BTreeMap::new()));

/// Set once `mlockall(MCL_CURRENT | MCL_FUTURE)` has succeeded. It is only ever set, never
/// cleared: `mlockall` is not undone by this crate (`munlockall` is never called).
///
/// While it is set, every page of the process is already locked, and `munlock` on one page
/// would clear the lock for the whole page, including unrelated heap data that shares it. So
/// after it is set, no page is ever unlocked and a new buffer takes no lock of its own.
static PROCESS_LOCKED: AtomicBool = AtomicBool::new(false);

/// The page-lock registry, held: while it lives, no page is locked or unlocked through this file,
/// and `mlockall` is not called. Taken by `guarded`'s secret-memory allocation, from its check of
/// the memory-lock limit until its pages are mapped and written, so that a lock taken here cannot
/// use the room that check found.
#[cfg(all(feature = "guarded-memory", target_os = "linux"))]
pub(crate) struct RegistryHeld {
    _registry: std::sync::MutexGuard<'static, Registry>,
}

/// Hold the page-lock registry until the result is dropped. `None` when it is poisoned.
#[cfg(all(feature = "guarded-memory", target_os = "linux"))]
pub(crate) fn hold_registry() -> Option<RegistryHeld> {
    REGISTRY.lock().ok().map(|registry| RegistryHeld {
        _registry: registry,
    })
}

/// Whether the whole process is locked by `mlockall`.
pub(crate) fn process_locked() -> bool {
    PROCESS_LOCKED.load(Ordering::SeqCst)
}

#[cfg(test)]
/// Record that `mlockall` succeeded, without calling it. Tests only. Taken under the registry lock, so it is ordered against
/// every `acquire` and `release`. Works on a poisoned registry (it only sets a flag).
pub(crate) fn set_process_locked() {
    let _registry = REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    PROCESS_LOCKED.store(true, Ordering::SeqCst);
}

/// Run `lock_whole_process` (the `mlockall` call) with the registry lock held, and record the
/// process as locked if it succeeded. Holding the lock across both closes a window: a buffer
/// dropped between the call and the flag would `munlock` a page that `mlockall` had just locked,
/// because `release` would still see the flag clear. `acquire` and `release` wait for this
/// function, so each sees either the state before the call or the state after the flag. Works on
/// a poisoned registry (it only sets a flag).
#[cfg(any(test, target_os = "linux", target_os = "android"))]
pub(crate) fn lock_process<E>(
    lock_whole_process: impl FnOnce() -> core::result::Result<(), E>,
) -> core::result::Result<(), E> {
    let _registry = REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    lock_whole_process()?;
    PROCESS_LOCKED.store(true, Ordering::SeqCst);
    Ok(())
}

/// How many page locks were deliberately not released because the process is locked. Tests only.
#[cfg(test)]
static KEPT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// How many page locks were kept instead of released. Tests only.
#[cfg(test)]
pub(crate) fn kept() -> usize {
    KEPT.load(Ordering::SeqCst)
}

fn lock_real(page: *const u8) -> Result<Held> {
    region::lock(page, region::page::size())
        .map(|guard| Held::Real { _guard: guard })
        .map_err(|_| {
            Error::capability_unavailable(
                Capability::MemoryLock,
                "the operating system refused to lock a page",
            )
        })
}

#[cfg(not(test))]
fn lock_page(page: *const u8) -> Result<Held> {
    lock_real(page)
}

#[cfg(test)]
fn lock_page(page: *const u8, action: hook::Action) -> Result<Held> {
    match action {
        hook::Action::Real => lock_real(page),
        hook::Action::Fake => Ok(Held::Fake),
        hook::Action::Fail => Err(Error::capability_unavailable(
            Capability::MemoryLock,
            "the operating system refused to lock a page",
        )),
    }
}

/// The start address of every page that `[ptr, ptr + len)` touches, in order; none for
/// `len == 0`. The addresses are computed as they are walked, with no allocation, so the walk
/// for a range cannot fail once it has been made: [`release`] always reaches every page that
/// [`acquire`] took for the same range.
fn pages(ptr: *const u8, len: usize) -> Result<impl ExactSizeIterator<Item = *const u8> + Clone> {
    let size = region::page::size();
    let first = region::page::floor(ptr);
    let count = if len == 0 {
        0
    } else {
        let last = region::page::floor(ptr.wrapping_add(len.saturating_sub(1)));
        let span = last.addr().checked_sub(first.addr()).ok_or(Error::new(
            ErrorKind::InvalidArgument,
            "buffer range wraps the address space",
        ))?;
        (span / size).checked_add(1).ok_or(Error::new(
            ErrorKind::InvalidArgument,
            "buffer spans too many pages",
        ))?
    };
    // `k * size <= span` for every `k` below `count`, so this cannot overflow.
    Ok((0..count).map(move |k| first.wrapping_add(k.saturating_mul(size))))
}

/// How many pages `[ptr, ptr + len)` touches. Tests only.
#[cfg(test)]
pub(crate) fn page_count(ptr: *const u8, len: usize) -> Result<usize> {
    pages(ptr, len).map(|p| p.len())
}

fn take(registry: &mut Registry, page: *const u8) -> Result<()> {
    // In tests the hook is consulted once per page, whether or not another holder already has
    // the page. The registry is process-wide and tests run in parallel, so whether a page is
    // already held depends on what other tests are doing; counting every page keeps a forced
    // failure deterministic.
    #[cfg(test)]
    let action = hook::next();
    #[cfg(test)]
    if matches!(action, hook::Action::Fail) {
        return Err(Error::capability_unavailable(
            Capability::MemoryLock,
            "the operating system refused to lock a page",
        ));
    }
    match registry.entry(page.addr()) {
        MapEntry::Occupied(mut occupied) => {
            let entry = occupied.get_mut();
            entry.refs = entry.refs.checked_add(1).ok_or(Error::new(
                ErrorKind::ResourceLimit,
                "page lock count overflow",
            ))?;
            Ok(())
        }
        MapEntry::Vacant(vacant) => {
            #[cfg(test)]
            let held = lock_page(page, action)?;
            #[cfg(not(test))]
            let held = lock_page(page)?;
            vacant.insert(Entry {
                refs: 1,
                _held: held,
            });
            Ok(())
        }
    }
}

fn give(registry: &mut Registry, page: *const u8) {
    if let MapEntry::Occupied(mut occupied) = registry.entry(page.addr()) {
        let entry = occupied.get_mut();
        if entry.refs == 0 {
            // Already given up by its last holder and kept (below): nothing more to release.
            return;
        }
        entry.refs = entry.refs.saturating_sub(1);
        if entry.refs > 0 {
            return;
        }
        if PROCESS_LOCKED.load(Ordering::SeqCst) {
            // Never `munlock` once the whole process is locked: it would clear the lock of the
            // whole page, including data that is not ours. The entry stays, with no holder, so
            // its guard is never dropped. Only pages registered before `mlockall` can be kept
            // (no page is registered after it), so the registry stays bounded by those.
            #[cfg(test)]
            KEPT.fetch_add(1, Ordering::SeqCst);
        } else {
            // Dropping the entry drops the guard, which unlocks the page.
            occupied.remove();
        }
    }
}

/// Lock every page of `[ptr, ptr + len)` for one more holder. All or nothing: if page `k` cannot
/// be locked, pages `0..k` are released again and the error is returned. Returns the number of
/// pages covered and whether this call registered holders in the registry. When the whole process
/// is locked by `mlockall` nothing is taken (the pages are already locked, and a later `munlock`
/// would undo that), so the second value is false and the caller must not call [`release`].
pub(crate) fn acquire(ptr: *const u8, len: usize) -> Result<(usize, bool)> {
    let list = pages(ptr, len)?;
    let count = list.len();
    let mut registry = REGISTRY.lock().map_err(|_| {
        Error::capability_unavailable(Capability::MemoryLock, "page-lock registry is poisoned")
    })?;
    if process_locked() {
        return Ok((count, false));
    }
    for (k, page) in list.clone().enumerate() {
        if let Err(error) = take(&mut registry, page) {
            for done in list.take(k) {
                give(&mut registry, done);
            }
            return Err(error);
        }
    }
    Ok((count, true))
}

/// Release one holder of every page of `[ptr, ptr + len)`. Works on a poisoned registry. The page
/// walk allocates nothing, so a range that [`acquire`] took is always released in full; a range
/// it would refuse (one that wraps the address space) was never taken.
pub(crate) fn release(ptr: *const u8, len: usize) {
    let Ok(list) = pages(ptr, len) else {
        return;
    };
    let mut registry = REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for page in list {
        give(&mut registry, page);
    }
}

/// How many holders the page starting at `page` has. Tests only.
#[cfg(test)]
pub(crate) fn refs(page: *const u8) -> usize {
    let registry = REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    registry.get(&page.addr()).map_or(0, |e| e.refs)
}

/// Test-only control of how a page lock behaves, per thread, so tests can run in parallel.
#[cfg(test)]
pub(crate) mod hook {
    use std::cell::Cell;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Mode {
        /// Really lock the page (the default).
        Real,
        /// Pretend the lock worked, without touching the operating system.
        Fake,
        /// Every lock fails.
        AlwaysFail,
        /// The next `n` locks pretend to work, the one after fails, later ones pretend to work.
        FailAfter(usize),
    }

    pub(crate) enum Action {
        Real,
        Fake,
        Fail,
    }

    thread_local! {
        static MODE: Cell<Mode> = const { Cell::new(Mode::Real) };
    }

    pub(crate) fn set(mode: Mode) {
        MODE.with(|m| m.set(mode));
    }

    pub(crate) fn next() -> Action {
        MODE.with(|m| match m.get() {
            Mode::Real => Action::Real,
            Mode::Fake => Action::Fake,
            Mode::AlwaysFail => Action::Fail,
            Mode::FailAfter(0) => {
                m.set(Mode::Fake);
                Action::Fail
            }
            Mode::FailAfter(n) => {
                m.set(Mode::FailAfter(n.saturating_sub(1)));
                Action::Fake
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::hook::{Mode, set};
    use super::*;

    #[test]
    fn two_holders_of_one_page_keep_it_locked_until_both_release() {
        set(Mode::Fake);
        let size = region::page::size();
        let backing = vec![0u8; size * 3];
        let page = region::page::ceil(backing.as_ptr());
        let second = page.wrapping_add(16);

        assert_eq!(acquire(page, 16).unwrap(), (1, true));
        assert_eq!(acquire(second, 16).unwrap(), (1, true));
        assert_eq!(refs(page), 2);

        release(page, 16);
        assert_eq!(
            refs(page),
            1,
            "the page must stay locked for the other holder"
        );
        release(second, 16);
        assert_eq!(refs(page), 0);
    }

    #[test]
    fn release_of_an_unknown_page_is_harmless() {
        set(Mode::Fake);
        let size = region::page::size();
        let backing = vec![0u8; size * 2];
        let page = region::page::ceil(backing.as_ptr());
        release(page, 8);
        assert_eq!(refs(page), 0);
    }

    #[test]
    fn a_failure_part_way_rolls_back_the_pages_already_taken() {
        let size = region::page::size();
        let backing = vec![0u8; size * 4];
        let page = region::page::ceil(backing.as_ptr());
        let len = size * 3;
        for fail_at in 0..3 {
            set(Mode::FailAfter(fail_at));
            let err = acquire(page, len).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::CapabilityUnavailable);
            assert_eq!(err.capability(), Some(Capability::MemoryLock));
            for k in 0..3 {
                assert_eq!(
                    refs(page.wrapping_add(k * size)),
                    0,
                    "fail_at {fail_at}, page {k}"
                );
            }
        }
    }

    #[test]
    fn rollback_keeps_pages_that_another_holder_still_needs() {
        let size = region::page::size();
        let backing = vec![0u8; size * 4];
        let page = region::page::ceil(backing.as_ptr());

        set(Mode::Fake);
        assert_eq!(acquire(page, 8).unwrap(), (1, true));
        // The span covers page 0 (already held) and pages 1 and 2; page 2 fails.
        set(Mode::FailAfter(1));
        assert!(acquire(page, size * 2 + 8).is_err());
        assert_eq!(
            refs(page),
            1,
            "the other holder's lock survives the rollback"
        );
        assert_eq!(refs(page.wrapping_add(size)), 0);
        release(page, 8);
        assert_eq!(refs(page), 0);
    }

    #[test]
    fn page_count_covers_straddling_ranges() {
        let size = region::page::size();
        let backing = vec![0u8; size * 3];
        let page = region::page::ceil(backing.as_ptr());
        assert_eq!(page_count(page, 0).unwrap(), 0);
        assert_eq!(page_count(page, 1).unwrap(), 1);
        assert_eq!(page_count(page, size).unwrap(), 1);
        assert_eq!(page_count(page, size + 1).unwrap(), 2);
        assert_eq!(page_count(page.wrapping_add(size - 1), 2).unwrap(), 2);
    }
}

#[cfg(test)]
mod lock_process_tests {
    use std::sync::TryLockError;
    use std::time::{Duration, Instant};

    use super::*;

    /// Only the failing path runs here: a success would set the process-wide flag for every
    /// other test in this process (the success path is covered in a child process, see
    /// `process::tests`).
    ///
    /// The registry is shared by every test in this binary, and they run in parallel, so another
    /// test may hold it for a moment at any point here. Inside the call that cannot matter: while
    /// `lock_process` holds it no other thread can, so `try_lock` fails only because of it. After
    /// the call another test may have just taken it, so the release is checked by waiting for the
    /// lock to come free, which a guard `lock_process` kept would never do.
    #[test]
    fn the_registry_is_locked_while_the_call_runs_and_a_failure_sets_no_flag() {
        let mut held = false;
        let result = lock_process(|| {
            held = REGISTRY.try_lock().is_err();
            Err::<(), u8>(7)
        });
        assert_eq!(result, Err(7));
        assert!(held, "the registry lock must be held across the call");
        assert!(!process_locked(), "a failed call must not set the flag");
        assert!(
            comes_free(Duration::from_secs(10)),
            "the lock is released after"
        );
    }

    /// Whether the registry can be taken within `limit`. Other tests hold it only for a few
    /// map operations. A poisoned lock counts as free: it was taken, and a panic elsewhere is not
    /// this test's to report.
    fn comes_free(limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        loop {
            match REGISTRY.try_lock() {
                Ok(_) | Err(TryLockError::Poisoned(_)) => return true,
                Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::yield_now();
                }
                Err(TryLockError::WouldBlock) => return false,
            }
        }
    }
}
