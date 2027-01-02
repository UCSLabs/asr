// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! What the C ABI hands out, kept here by number. No unsafe code.
//!
//! - **Objects** (`asr_runtime*`, `asr_vault*`) are keys into [`RUNTIMES`] and [`VAULTS`]: a
//!   number from [`next_id`], which starts at 1 and is never reused, cast to a pointer by `abi.rs`.
//!   Nothing ever reads memory through one. A value that names no live object of this copy of ASR,
//!   such as a closed one, finds nothing and is refused with `HandleInvalid`. Every copy in a process
//!   counts from 1, so a value from another copy, or a made-up one, can name a live object here: the
//!   header forbids passing one, and nothing here can tell.
//! - **Secret handles** (`asr_handle`) are numbers from the same counter, kept per vault, each
//!   mapped to the vault's own [`SecretHandle`].
//! - **Output buffers** (`asr_bytes`) stay in [`BYTES`], keyed by a number from [`next_id`] that
//!   the caller gets with them, until [`free_bytes`] takes them back by that number, checks the
//!   address and length too, wipes them and drops them. The number is never reused, so a stale
//!   copy of a freed pair finds nothing, even once the allocator gives its address to a new
//!   buffer. ASR never rebuilds an allocation from a pointer the caller gives it.
//! - **Callbacks** run with [`CallbackGuard`] set on their thread, and every entry point refuses a
//!   call while it is set ([`enter`]): a callback that calls ASR gets a failure, never a deadlock.
//! - **A caught panic** marks the object it was called on as failed ([`Object::fail`]); every later
//!   call on it is refused but its close.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use asr_core::{Error, ErrorKind, Result};
use asr_runtime::Started;
use asr_secrets::{SecretHandle, SignatureContext, Vault};
use asr_storage::StoredVault;

/// The next object or handle number. Starts at 1, so no object is null, and is never reused.
static NEXT: AtomicU64 = AtomicU64::new(1);

/// A new number, never given before by this copy of ASR.
///
/// # Errors
///
/// [`ErrorKind::ResourceLimit`] once every `u64` has been given (never, in practice: the counter
/// is never reset, so a number is refused rather than reused).
pub(crate) fn next_id() -> Result<u64> {
    NEXT.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_add(1))
        .map_err(|_| Error::new(ErrorKind::ResourceLimit, "no object numbers left"))
}

/// Lock a table. A table poisoned by a panic is refused, never read: fail closed.
fn lock<T>(table: &Mutex<T>) -> Result<MutexGuard<'_, T>> {
    table
        .lock()
        .map_err(|_| Error::new(ErrorKind::InvalidState, "asr-ffi table poisoned"))
}

/// What every object has: whether a panic was caught in a call on it.
#[derive(Debug, Default)]
pub(crate) struct Health {
    failed: AtomicBool,
}

/// An object in a table, which a caught panic can mark failed.
pub(crate) trait Object {
    fn health(&self) -> &Health;

    /// Refuse a call on an object a panic was caught on.
    fn usable(&self) -> Result<()> {
        if self.health().failed.load(Ordering::SeqCst) {
            Err(Error::new(
                ErrorKind::InvalidState,
                "a call on this object panicked; only its close is accepted",
            ))
        } else {
            Ok(())
        }
    }

    /// Mark it failed: a panic was caught in a call on it.
    fn fail(&self) {
        self.health().failed.store(true, Ordering::SeqCst);
    }
}

/// A started runtime: `asr_open`'s object.
pub(crate) struct Runtime {
    pub(crate) started: Started,
    /// The signature contexts the product gave at start, in its order: `asr_vault_sign` names one
    /// by its index.
    pub(crate) contexts: Arc<[SignatureContext]>,
    /// Where the runtime's vaults send their events.
    pub(crate) events: Arc<dyn asr_core::EventSink>,
    health: Health,
}

impl Runtime {
    pub(crate) fn new(
        started: Started,
        contexts: Arc<[SignatureContext]>,
        events: Arc<dyn asr_core::EventSink>,
    ) -> Self {
        Self {
            started,
            contexts,
            events,
            health: Health::default(),
        }
    }
}

impl Object for Runtime {
    fn health(&self) -> &Health {
        &self.health
    }
}

/// A vault: in a folder ([`StoredVault`]) or in memory, its keyring and objects given to the
/// caller as bytes ([`Vault`]).
pub(crate) enum Store {
    Stored(StoredVault),
    Unstored(Vault),
}

/// A vault: `asr_vault_create`'s and `asr_vault_open`'s object, and the unstored ones'.
pub(crate) struct VaultObject {
    pub(crate) store: Store,
    pub(crate) contexts: Arc<[SignatureContext]>,
    handles: Mutex<BTreeMap<u64, SecretHandle>>,
    health: Health,
}

impl Object for VaultObject {
    fn health(&self) -> &Health {
        &self.health
    }
}

impl VaultObject {
    pub(crate) fn new(store: Store, contexts: Arc<[SignatureContext]>) -> Self {
        Self {
            store,
            contexts,
            handles: Mutex::new(BTreeMap::new()),
            health: Health::default(),
        }
    }

    /// Give out a number for a vault handle. Numbers whose handles the vault no longer holds (the
    /// session they were opened in has ended) are forgotten first, so the table holds at most one
    /// more number than the vault holds secrets.
    ///
    /// # Errors
    ///
    /// As [`next_id`]; [`ErrorKind::InvalidState`] if the handle table is poisoned.
    pub(crate) fn add_handle(&self, handle: SecretHandle) -> Result<u64> {
        let id = next_id()?;
        let mut handles = lock(&self.handles)?;
        handles.retain(|_, kept| self.holds(*kept));
        handles.insert(id, handle);
        Ok(id)
    }

    /// Whether the vault still holds `handle`'s secret. Not an operation: no idle timer restarts.
    fn holds(&self, handle: SecretHandle) -> bool {
        match &self.store {
            Store::Stored(vault) => vault.holds(handle),
            Store::Unstored(vault) => vault.holds(handle),
        }
    }

    /// How many numbers the table holds. Tests only.
    #[cfg(test)]
    pub(crate) fn numbers(&self) -> usize {
        lock(&self.handles).map_or(0, |handles| handles.len())
    }

    /// The vault handle behind a number this vault gave.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::HandleInvalid`] for any other number: another vault's, a released one, or
    /// one never given.
    pub(crate) fn handle(&self, id: u64) -> Result<SecretHandle> {
        lock(&self.handles)?
            .get(&id)
            .copied()
            .ok_or_else(|| Error::new(ErrorKind::HandleInvalid, "no such handle in this vault"))
    }

    /// Take a number back: after a release, the number is refused.
    ///
    /// # Errors
    ///
    /// As [`Self::handle`].
    pub(crate) fn remove_handle(&self, id: u64) -> Result<SecretHandle> {
        lock(&self.handles)?
            .remove(&id)
            .ok_or_else(|| Error::new(ErrorKind::HandleInvalid, "no such handle in this vault"))
    }
}

static RUNTIMES: Mutex<BTreeMap<u64, Arc<Runtime>>> = Mutex::new(BTreeMap::new());
static VAULTS: Mutex<BTreeMap<u64, Arc<VaultObject>>> = Mutex::new(BTreeMap::new());

/// Keep a runtime; its number is its `asr_runtime*`.
///
/// # Errors
///
/// As [`next_id`]; [`ErrorKind::InvalidState`] if the table is poisoned.
pub(crate) fn add_runtime(runtime: Runtime) -> Result<u64> {
    let id = next_id()?;
    lock(&RUNTIMES)?.insert(id, Arc::new(runtime));
    Ok(id)
}

/// Keep a vault; its number is its `asr_vault*`.
///
/// # Errors
///
/// As [`add_runtime`].
pub(crate) fn add_vault(vault: VaultObject) -> Result<u64> {
    let id = next_id()?;
    lock(&VAULTS)?.insert(id, Arc::new(vault));
    Ok(id)
}

/// The runtime with this number. The call holds a reference, so a close on another thread takes
/// effect when this call returns.
///
/// # Errors
///
/// [`ErrorKind::HandleInvalid`] for a number that is not a live runtime.
pub(crate) fn runtime(id: u64) -> Result<Arc<Runtime>> {
    lock(&RUNTIMES)?
        .get(&id)
        .cloned()
        .ok_or_else(|| Error::new(ErrorKind::HandleInvalid, "not a live asr_runtime"))
}

/// The vault with this number, as [`runtime`].
///
/// # Errors
///
/// [`ErrorKind::HandleInvalid`] for a number that is not a live vault.
pub(crate) fn vault(id: u64) -> Result<Arc<VaultObject>> {
    lock(&VAULTS)?
        .get(&id)
        .cloned()
        .ok_or_else(|| Error::new(ErrorKind::HandleInvalid, "not a live asr_vault"))
}

/// Close a runtime: take it out of the table. Its vaults keep what they need and stay usable.
///
/// # Errors
///
/// [`ErrorKind::HandleInvalid`] if it is not a live runtime (a double close).
pub(crate) fn close_runtime(id: u64) -> Result<()> {
    // Taken out under the lock, dropped after it is released (as in `close_vault`).
    let removed = lock(&RUNTIMES)?.remove(&id);
    removed
        .map(drop)
        .ok_or_else(|| Error::new(ErrorKind::HandleInvalid, "not a live asr_runtime"))
}

/// Close a vault: take it out of the table. It is dropped, and its secrets wiped, when the last
/// call in progress on it returns.
///
/// # Errors
///
/// [`ErrorKind::HandleInvalid`] if it is not a live vault (a double close).
pub(crate) fn close_vault(id: u64) -> Result<()> {
    // Taken out under the lock, and dropped after it is released: the teardown wipes secrets,
    // may write the counters to disk and record an event (which reaches the caller's callback),
    // and no other vault call on any thread should wait for that, or find `VAULTS` poisoned if it
    // panics.
    let removed = lock(&VAULTS)?.remove(&id);
    removed
        .map(drop)
        .ok_or_else(|| Error::new(ErrorKind::HandleInvalid, "not a live asr_vault"))
}

/// Output buffers given to the caller, by the number given with each. Never secret: objects,
/// keyrings, signatures and public keys. Not by address: the allocator
/// reuses a freed buffer's address, and a stale copy of the pair would then name a live buffer of
/// another holder.
static BYTES: Mutex<BTreeMap<u64, Box<[u8]>>> = Mutex::new(BTreeMap::new());

/// Keep an output buffer until the caller frees it. Returns its number and length. An empty
/// output is `(0, 0)` and is not kept.
///
/// # Errors
///
/// As [`next_id`]; [`ErrorKind::InvalidState`] if the table is poisoned.
pub(crate) fn give_bytes(bytes: Vec<u8>) -> Result<(u64, usize)> {
    if bytes.is_empty() {
        return Ok((0, 0));
    }
    let bytes = bytes.into_boxed_slice();
    let len = bytes.len();
    let id = next_id()?;
    lock(&BYTES)?.insert(id, bytes);
    Ok((id, len))
}

/// The bytes of a buffer ASR still holds, for its number and length: `abi.rs` uses it to hand the
/// caller the pointer with the allocation's provenance.
///
/// # Errors
///
/// [`ErrorKind::HandleInvalid`] if no buffer has that number and length.
pub(crate) fn with_bytes<R>(id: u64, len: usize, f: impl FnOnce(&[u8]) -> R) -> Result<R> {
    let table = lock(&BYTES)?;
    match table.get(&id) {
        Some(bytes) if bytes.len() == len => Ok(f(bytes)),
        _ => Err(Error::new(
            ErrorKind::HandleInvalid,
            "not an asr_bytes ASR gave",
        )),
    }
}

/// Take a buffer back by its number, address and length, all three as ASR gave them; wipe it and
/// drop it. `(0, 0, 0)` is the empty buffer and does nothing.
///
/// # Errors
///
/// [`ErrorKind::HandleInvalid`] for anything else that is not a buffer ASR holds: a double free (a
/// stale copy included, whatever the allocator has put at its address since), a foreign pointer,
/// a wrong length or a wrong number. The buffer is then kept, not freed.
pub(crate) fn free_bytes(address: usize, len: usize, id: u64) -> Result<()> {
    if address == 0 && len == 0 && id == 0 {
        return Ok(());
    }
    let mut table = lock(&BYTES)?;
    match table.get(&id) {
        Some(bytes) if bytes.as_ptr().addr() == address && bytes.len() == len => {}
        _ => {
            return Err(Error::new(
                ErrorKind::HandleInvalid,
                "not an asr_bytes ASR gave, or freed already",
            ));
        }
    }
    if let Some(mut bytes) = table.remove(&id) {
        asr_memory::wipe(&mut bytes);
    }
    Ok(())
}

/// The signature contexts given so far, process-wide. [`SignatureContext::new`] takes only a
/// `'static` context, so that no runtime input chooses what a signature is for; through the C ABI
/// a product gives its contexts once, at `asr_open`, and each distinct one is kept here for the
/// life of the process. Bounded, so no caller can make the process keep more.
static CONTEXTS: Mutex<Vec<&'static [u8]>> = Mutex::new(Vec::new());

/// The most distinct signature contexts a process keeps, valid or not.
pub(crate) const MAX_CONTEXTS: usize = 64;

/// A product's signature context, kept for the life of the process.
///
/// # Errors
///
/// [`ErrorKind::ResourceLimit`] if [`MAX_CONTEXTS`] distinct contexts are kept already;
/// [`ErrorKind::InvalidArgument`] if [`SignatureContext::new`] refuses it (empty, over 255 bytes,
/// or ASR's reserved `ucslabs-asr/` prefix).
pub(crate) fn context(bytes: &[u8]) -> Result<SignatureContext> {
    let kept: &'static [u8] = {
        let mut table = lock(&CONTEXTS)?;
        if let Some(found) = table.iter().find(|c| **c == bytes) {
            found
        } else {
            if table.len() >= MAX_CONTEXTS {
                return Err(Error::new(
                    ErrorKind::ResourceLimit,
                    "too many distinct signature contexts in this process",
                ));
            }
            // Kept for the life of the process, and counted, whether valid or not: a refused
            // one cannot be given again to make the process keep more.
            let leaked: &'static [u8] = Box::leak(bytes.to_vec().into_boxed_slice());
            table.push(leaked);
            leaked
        }
    };
    SignatureContext::new(kept)
}

thread_local! {
    /// Set while a caller's callback runs on this thread.
    static IN_CALLBACK: Cell<bool> = const { Cell::new(false) };
}

/// Refuse an entry into ASR from inside a callback on the same thread.
///
/// # Errors
///
/// [`ErrorKind::InvalidState`] while a callback runs on this thread.
pub(crate) fn enter() -> Result<()> {
    if IN_CALLBACK.with(Cell::get) {
        Err(Error::new(
            ErrorKind::InvalidState,
            "ASR was called from inside an ASR callback",
        ))
    } else {
        Ok(())
    }
}

/// Set while a callback runs; cleared when dropped, a panic included.
pub(crate) struct CallbackGuard {
    was: bool,
}

impl CallbackGuard {
    pub(crate) fn new() -> Self {
        Self {
            was: IN_CALLBACK.with(|c| c.replace(true)),
        }
    }
}

impl Drop for CallbackGuard {
    fn drop(&mut self) {
        IN_CALLBACK.with(|c| c.set(self.was));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_start_above_zero_and_are_never_given_twice() -> Result<()> {
        let (a, b) = (next_id()?, next_id()?);
        assert!(a >= 1 && b > a);
        Ok(())
    }

    #[test]
    fn a_closed_or_forged_object_is_refused() {
        for id in [0, u64::MAX, 0xDEAD_BEEF] {
            assert_eq!(
                runtime(id).err().map(|e| e.kind()),
                Some(ErrorKind::HandleInvalid)
            );
            assert_eq!(
                vault(id).err().map(|e| e.kind()),
                Some(ErrorKind::HandleInvalid)
            );
            assert_eq!(
                close_runtime(id).err().map(|e| e.kind()),
                Some(ErrorKind::HandleInvalid)
            );
            assert_eq!(
                close_vault(id).err().map(|e| e.kind()),
                Some(ErrorKind::HandleInvalid)
            );
        }
    }

    fn address(id: u64, len: usize) -> Result<usize> {
        with_bytes(id, len, |b| b.as_ptr().addr())
    }

    #[test]
    fn bytes_are_freed_once_by_their_own_number_address_and_length() -> Result<()> {
        let (id, len) = give_bytes(vec![1, 2, 3])?;
        assert_eq!(with_bytes(id, len, <[u8]>::to_vec)?, vec![1, 2, 3]);
        let at = address(id, len)?;
        // A wrong length, number or pointer, or a pointer into the buffer, is refused and frees
        // nothing.
        for (a, l, n) in [
            (at, 2, id),
            (at, 4, id),
            (at + 1, 3, id),
            (at, 3, id + 1),
            (at, 3, 0),
            (0, 3, id),
            (0, 0, id),
            (1, 0, 0),
        ] {
            assert_eq!(
                free_bytes(a, l, n).err().map(|e| e.kind()),
                Some(ErrorKind::HandleInvalid)
            );
        }
        free_bytes(at, len, id)?;
        assert_eq!(
            free_bytes(at, len, id).err().map(|e| e.kind()),
            Some(ErrorKind::HandleInvalid)
        );
        assert_eq!(give_bytes(Vec::new())?, (0, 0));
        free_bytes(0, 0, 0)
    }

    #[test]
    fn a_stale_pair_frees_nothing_when_its_address_is_reused() -> Result<()> {
        // Free a buffer, then make new ones of the same length until the allocator gives one the
        // freed address (it usually does at once). The stale pair must not free that one.
        let (old, len) = give_bytes(vec![7; 4627])?;
        let at = address(old, len)?;
        free_bytes(at, len, old)?;
        let mut kept = Vec::new();
        let reused = loop {
            let (id, _) = give_bytes(vec![8; 4627])?;
            if address(id, len)? == at {
                break Some(id);
            }
            kept.push(id);
            if kept.len() == 64 {
                break None;
            }
        };
        assert_eq!(
            free_bytes(at, len, old).err().map(|e| e.kind()),
            Some(ErrorKind::HandleInvalid),
            "the stale pair is refused"
        );
        if let Some(id) = reused {
            assert_eq!(
                with_bytes(id, len, |b| b[0])?,
                8,
                "and the live buffer is untouched"
            );
            kept.push(id);
        }
        for id in kept {
            free_bytes(address(id, len)?, len, id)?;
        }
        Ok(())
    }

    #[test]
    fn contexts_are_kept_once_and_checked() -> Result<()> {
        let a = context(b"example/ffi-table/v1")?;
        let b = context(b"example/ffi-table/v1")?;
        assert_eq!(a, b);
        for bad in [&b""[..], b"ucslabs-asr/policy/v1", &[b'x'; 256][..]] {
            assert_eq!(
                context(bad).err().map(|e| e.kind()),
                Some(ErrorKind::InvalidArgument)
            );
        }
        Ok(())
    }

    #[test]
    fn a_callback_shuts_the_door_on_its_own_thread_only() -> Result<()> {
        enter()?;
        {
            let _guard = CallbackGuard::new();
            assert_eq!(
                enter().err().map(|e| e.kind()),
                Some(ErrorKind::InvalidState)
            );
            {
                let _inner = CallbackGuard::new();
            }
            // An inner guard restores what it found, not "open".
            assert!(enter().is_err());
            std::thread::scope(|s| {
                s.spawn(|| assert!(enter().is_ok()));
            });
        }
        enter()
    }
}
