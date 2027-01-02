// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! One vault in one folder.
//!
//! ```text
//! <folder>/
//!   lock                 held exclusively while the vault is open
//!   keyring              the stored keyring (asr-secrets format)
//!   state                the state record (crate::state)
//!   objects/<id>.asro    one encrypted object per file, named by its 16-byte id in hex
//! ```
//!
//! Every file is replaced whole ([`crate::fs::replace`]). ASR never deletes a stored file; the
//! temporary file of a write of its own that was stopped before its rename is not one, and is
//! removed ([`remove_unfinished`]).

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use asr_core::{
    Error, ErrorKind, EventKind, EventSink, Identifier, Result, SecurityEvent, SecurityScope,
    State, StoreAnchor,
};
use asr_crypto::hash::sha384;
use asr_crypto::sign::{MlDsa87VerifyingKey, SignatureContext};
use asr_memory::{SecretBuf, SensitiveMemory};
use asr_secrets::object::MAX_PLAINTEXT_LEN;
use asr_secrets::{
    CounterStore, OBJECT_ID_LEN, ObjectHeader, SecretClass, SecretHandle, Vault, VaultConfig,
    VaultCounters, peek_header,
};

use crate::fs;
use crate::state::{self, StateRecord};

/// An object's identifier: the 16 random bytes in its header.
pub type ObjectId = [u8; OBJECT_ID_LEN];

const LOCK: &str = "lock";
const KEYRING: &str = "keyring";
const STATE: &str = "state";
const OBJECTS: &str = "objects";
const OBJECT_SUFFIX: &str = ".asro";

/// The largest stored keyring that can exist (a little under 10 KiB), rounded up.
const MAX_KEYRING_LEN: usize = 16 * 1024;
/// The largest stored object: the fixed fields (125 bytes), three identifiers of at most 64
/// bytes, and the largest plaintext.
const MAX_OBJECT_LEN: usize = 125 + 3 * asr_core::scope::MAX_IDENTIFIER_LEN + MAX_PLAINTEXT_LEN;

fn hex(id: &ObjectId) -> String {
    use std::fmt::Write as _;
    id.iter().fold(String::with_capacity(32), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The id in an object file name (`<32 lowercase hex digits>.asro`), or `None`.
fn parse_name(name: &str) -> Option<ObjectId> {
    let digits = name.strip_suffix(OBJECT_SUFFIX)?.as_bytes();
    if digits.len() != 2 * OBJECT_ID_LEN {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut id = [0; OBJECT_ID_LEN];
    let (pairs, _) = digits.as_chunks::<2>();
    for (out, [high, low]) in id.iter_mut().zip(pairs) {
        *out = (nibble(*high)? << 4) | nibble(*low)?;
    }
    Some(id)
}

fn object_name(id: &ObjectId) -> String {
    format!("{}{OBJECT_SUFFIX}", hex(id))
}

/// Remove what stopped writes left in the vault folder `dir`: a temporary keyring still opens with
/// the passphrase and recovery secret it was made for, whatever has been changed since. Call it
/// with the folder's lock held.
fn remove_unfinished(dir: &Path) -> Result<()> {
    let top = fs::remove_unfinished(dir, |name| name == KEYRING || name == STATE);
    // Both folders are always tried.
    fs::remove_unfinished(&dir.join(OBJECTS), |name| parse_name(name).is_some()).and(top)
}

/// The anchor's next number.
fn next(number: u64) -> Result<u64> {
    number
        .checked_add(1)
        .ok_or(Error::new(ErrorKind::ResourceLimit, "the anchor's number"))
}

/// The record and where it is written. The vault writes its counters through this, so it is
/// shared between the vault and [`StoredVault`].
struct Shared {
    dir: PathBuf,
    /// The lock file this vault holds. While `dir` has another one, `dir` is another folder.
    lock: fs::FileId,
    record: Mutex<StateRecord>,
    /// What authenticates the record and holds its number, if this store has such a thing.
    anchor: Option<Arc<dyn StoreAnchor>>,
    /// The last write of the record succeeded, so the file holds the record in memory. Changed
    /// only with the record's lock held.
    on_disk: AtomicBool,
    /// The process that opened the vault. A child made by `fork` gets a copy of everything here,
    /// the folder's lock included, but its counts and its record go their own way from then on:
    /// it may not use the copy.
    owner: u32,
}

/// The id of this process, never cached, so it differs in a child made by `fork`.
fn this_process() -> u32 {
    #[cfg(test)]
    if let Some(id) = OTHER_PROCESS.get() {
        return id;
    }
    std::process::id()
}

#[cfg(test)]
thread_local! {
    /// Tests set this to stand for a call from another process on this thread.
    static OTHER_PROCESS: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
    /// Tests set this to make writes of the state record on this thread fail: `Some(n)` lets `n`
    /// more writes through, then fails every one.
    static FAIL_STATE_WRITES: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

impl Shared {
    /// Refuse a call from any process but the one that opened the vault. Checked before a lock is
    /// taken: another thread may have held it when the process was copied.
    fn owned(&self) -> Result<()> {
        if this_process() == self.owner {
            Ok(())
        } else {
            Err(Error::new(
                ErrorKind::InvalidState,
                "the vault was opened by another process",
            ))
        }
    }

    /// Refuse a folder that is not the one this vault holds the lock of: its own was renamed, and
    /// another store may be in its place. A file written there would damage that store.
    ///
    /// It is looked at just before a file is used, so a rename between the two is not seen.
    fn in_place(&self) -> Result<()> {
        if self.lock.is_at(&self.dir.join(LOCK)) {
            Ok(())
        } else {
            Err(Error::new(
                ErrorKind::InvalidState,
                "the vault folder was replaced",
            ))
        }
    }

    fn record(&self) -> MutexGuard<'_, StateRecord> {
        // Every change to the record is a whole field, so a panic cannot leave it half-written.
        self.record.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Write `record`. Call it with the record's lock held, so writes reach the file in order.
    fn write(&self, record: &StateRecord) -> Result<()> {
        self.owned()?;
        #[cfg(test)]
        match FAIL_STATE_WRITES.get() {
            Some(0) => {
                self.on_disk.store(false, Ordering::Relaxed);
                return Err(Error::new(ErrorKind::Platform, "test: state write fails"));
            }
            Some(n) => FAIL_STATE_WRITES.set(Some(n.saturating_sub(1))),
            None => {}
        }
        let written = self
            .in_place()
            .and_then(|()| record.encode_for(self.anchor.as_deref()))
            .and_then(|bytes| fs::replace(&self.dir, STATE, &bytes));
        self.on_disk.store(written.is_ok(), Ordering::Relaxed);
        written
    }
}

impl CounterStore for Shared {
    fn persist(&self, counters: &VaultCounters) -> Result<()> {
        self.owned()?;
        let mut record = self.record();
        if record.counters == *counters && self.on_disk.load(Ordering::Relaxed) {
            // Already stored: nothing to write, so nothing that can fail.
            return Ok(());
        }
        // The record in memory takes the new counters even if the write fails: the next write
        // of the record carries them, and they only ever err high.
        record.counters = counters.clone();
        self.write(&record)
    }
}

/// What the storage side of a [`StoredVault`] remembers between calls.
#[derive(Default)]
struct Io {
    /// A keyring write failed, so the stored keyring may be the old or the new one, or the anchor did
    /// not go up after one. A reopen settles either; until then no keyring or object is written.
    failed: bool,
}

/// A vault kept in a folder: its keyring, its counters and its objects. Built by
/// [`StoredVault::create`] or [`StoredVault::open`], which hold the folder's lock until it is
/// dropped, so no other `StoredVault` (in this process or another) can open the same folder
/// meanwhile and count failures or wraps of its own.
///
/// It owns the [`Vault`] and offers its operations, writing what each one changes before
/// returning: the keyring after `unlock` (a cost upgrade), `reset_passphrase`,
/// `reset_passphrase_and_recovery_secret`, `change_recovery_secret`, `rotate_key` and
/// `retire_key`; the keyring before any object (so no object is ever stored under a key the
/// stored keyring lacks); and the counters as the vault changes them.
pub struct StoredVault {
    shared: Arc<Shared>,
    vault: Vault,
    io: Mutex<Io>,
    /// Dropped last: the lock outlives the vault.
    _lock: fs::Lock,
}

/// The context of the event of a restore that left the anchor of the backup's store as it was.
const ANCHOR_LEFT: &str = "restored without the anchor that the backup's store had";

/// What the caller of [`StoredVault::restore`] says of the store's anchor. It is the caller's word, and
/// neither case is tried when the other fails.
#[derive(Clone)]
pub enum RestoreAnchor {
    /// The store is to have none. A backup of a store that had one is accepted too, as its anchor may be gone
    /// and the new host may have none. **Nothing is ended on that anchor then:** the store that this one
    /// replaces still opens with it. So end the anchor (for a TPM, `HostSeal::retire`), or name it here. That is
    /// recorded as an [`EventKind::OperationRefused`] event ("restored without the anchor that the backup's store
    /// had").
    None,
    /// The one that the backup's store had: its record must be authentic under it. A backup from before
    /// [`StoredVault::anchor_existing`] has no such record, and is restored with a new anchor.
    Same(Arc<dyn StoreAnchor>),
    /// A new one, which has served no store: after the loss of the old one, or after it was ended.
    New(Arc<dyn StoreAnchor>),
}

/// What [`StoredVault::create`] returns.
pub struct NewStoredVault {
    /// The vault, `SEALED`, with its keyring and state written.
    pub vault: StoredVault,
    /// The recovery secret. Show it to the user once; never store it beside the vault.
    pub recovery_secret: SecretBuf,
}

impl fmt::Debug for StoredVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredVault")
            .field("vault", &self.vault)
            .field("generation", &self.generation())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for NewStoredVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewStoredVault")
            .field("vault", &self.vault)
            .finish_non_exhaustive()
    }
}

impl StoredVault {
    /// Create a vault in `dir`, which may exist but must hold no vault: no keyring, no state
    /// record, and nothing in `objects/` (such as another vault's objects). Creates the folder
    /// (owner only on Unix), writes the keyring and then the state record, and returns the vault
    /// `SEALED` with its recovery secret.
    ///
    /// The state record is the commit: once it is stored, creation succeeds, so the recovery
    /// secret of a stored vault is never thrown away. If only the folder flush after it fails
    /// (Unix), the record is read back, creation still succeeds and the failure is recorded as an
    /// [`EventKind::OperationRefused`] event ("vault folder not flushed").
    ///
    /// If the process stops, or a write fails, before the state record is stored, the folder
    /// holds at most a keyring with no state record: `open` refuses it, and so does `create`. The
    /// recovery secret was never returned, so the vault was never usable; remove the folder by
    /// hand and create it again.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidState`] if the folder already holds a keyring, a state record or any
    /// file in `objects/`, or is open elsewhere; [`ErrorKind::Platform`] if it cannot be read or
    /// written; anything [`Vault::create`] returns.
    pub fn create(
        dir: &Path,
        config: VaultConfig,
        memory: SensitiveMemory,
        sink: Arc<dyn EventSink>,
        passphrase: &[u8],
    ) -> Result<NewStoredVault> {
        Self::create_for(dir, config, memory, sink, passphrase, None)
    }

    /// As [`Self::create`], for a store whose record `anchor` authenticates and counts, so
    /// that [`Self::open_anchored`] refuses an older copy of the whole folder.
    ///
    /// **An anchor serves one store,** so one that was ever raised is refused: a second store would lock
    /// the first one out for good. To replace a store, make a new anchor. **Two cases are not
    /// seen.** A store whose anchor could not be raised at the end of its creation (below): until that
    /// store is opened again, the anchor still looks new. So open it with [`Self::open_anchored`] before
    /// another store is made with that anchor, even if the first is not wanted any more. And two calls at
    /// the same time, in two folders, this one or [`Self::anchor_existing`]: both see a new anchor and both
    /// succeed, and the first store that commits locks the other out. Make one store at a time. Nor is a
    /// [`Self::restore`] with this anchor seen that stopped before the anchor moved: complete that first.
    ///
    /// If the anchor cannot be raised after the record was stored, creation still succeeds, as the
    /// recovery secret would be lost otherwise. That is recorded as an
    /// [`EventKind::OperationRefused`] event ("the anchor was not raised"), and **the vault does nothing
    /// that writes a keyring or an object, nor unlocks, until it is opened again**, which raises the
    /// anchor.
    ///
    /// # Errors
    ///
    /// As [`Self::create`]; [`ErrorKind::InvalidState`] if the anchor is not new; the anchor's own.
    pub fn create_anchored(
        dir: &Path,
        config: VaultConfig,
        memory: SensitiveMemory,
        sink: Arc<dyn EventSink>,
        passphrase: &[u8],
        anchor: Arc<dyn StoreAnchor>,
    ) -> Result<NewStoredVault> {
        Self::create_for(dir, config, memory, sink, passphrase, Some(anchor))
    }

    /// An anchor serves one store.
    fn require_new(anchor: &dyn StoreAnchor) -> Result<()> {
        if anchor.unused()? {
            return Ok(());
        }
        Err(Error::new(
            ErrorKind::InvalidState,
            "the anchor served a store already",
        ))
    }

    fn create_for(
        dir: &Path,
        config: VaultConfig,
        memory: SensitiveMemory,
        sink: Arc<dyn EventSink>,
        passphrase: &[u8],
        anchor: Option<Arc<dyn StoreAnchor>>,
    ) -> Result<NewStoredVault> {
        let before = match anchor.as_deref() {
            None => None,
            Some(anchor) => {
                Self::require_new(anchor)?;
                Some(anchor.number()?)
            }
        };
        fs::create_dir(dir)?;
        let lock = fs::lock(&dir.join(LOCK), "the vault folder is open elsewhere")?;
        if fs::exists(&dir.join(KEYRING))
            || fs::exists(&dir.join(STATE))
            || !fs::is_empty_or_missing(&dir.join(OBJECTS))?
        {
            return Err(Error::new(
                ErrorKind::InvalidState,
                "a vault is already stored here",
            ));
        }
        fs::create_dir(&dir.join(OBJECTS))?;
        remove_unfinished(dir)?;
        let scope = config.scope.clone();
        let name = config.vault.clone();
        let events = Arc::clone(&sink);
        let new = Vault::create(config, memory, sink, passphrase)?;
        let keyring = new.vault.stored_keyring();
        let record = StateRecord {
            scope,
            vault: name,
            generation: 1,
            number: before.map(next).transpose()?,
            keyring: sha384(&keyring),
            pending: None,
            counters: VaultCounters::default(),
        };
        fs::replace(dir, KEYRING, &keyring)?;
        let state_bytes = record.encode_for(anchor.as_deref())?;
        if let Err(error) = fs::replace(dir, STATE, &state_bytes) {
            // A failed folder flush comes after the rename (`fs::replace`): the record may be
            // stored anyway, and then this vault is reachable and only its recovery secret can
            // ever reset it. Read back; fail only if the record is not there.
            let stored = fs::read(&dir.join(STATE), state::MAX_LEN).ok().flatten();
            if stored.as_deref() != Some(state_bytes.as_slice()) {
                return Err(error);
            }
            events.record(&SecurityEvent {
                kind: EventKind::OperationRefused,
                capability: None,
                error: Some(error.kind()),
                context: "vault folder not flushed",
            });
        }
        // The vault is stored, so it is given out whatever becomes of the anchor: `open` would take this
        // record and raise the anchor itself.
        let mut failed = false;
        if let (Some(anchor), Some(before)) = (&anchor, before)
            && let Err(error) = anchor.raise(before)
        {
            failed = true;
            events.record(&SecurityEvent {
                kind: EventKind::OperationRefused,
                capability: None,
                error: Some(error.kind()),
                context: "the anchor was not raised",
            });
        }
        // Nothing after this point can fail: the counters attached below are the ones just
        // stored, so attaching writes nothing, and a new vault is `SEALED` with no failures.
        // It must stay so: an error here would throw away the recovery secret of a stored vault.
        let io = Io { failed };
        Ok(NewStoredVault {
            vault: Self::assemble(dir, record, new.vault, lock, anchor, io)?,
            recovery_secret: new.recovery_secret,
        })
    }

    /// Open the vault stored in `dir`. Returns it `SEALED`, or `QUARANTINED` if its stored
    /// counters say so or have reached the policy's failure limit.
    ///
    /// The stored keyring must be the one the state record names. If it is the one a write was
    /// under way for, the process stopped after writing it, and the record is brought up to date.
    /// Any other keyring, or none, is refused: a keyring restored from a backup, copied from
    /// elsewhere or damaged. That check cannot catch the whole folder restored together, record
    /// and all: only a counter kept outside the folder can ([`Self::open_anchored`]). A store that has
    /// one is refused here.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidState`] if the folder holds no state record, or is open elsewhere;
    /// [`ErrorKind::IntegrityFailure`] if the state record belongs to another vault, product or
    /// trust domain, the stored keyring is not the one it names, or either file is larger than
    /// any this code writes (each also recorded as an [`EventKind::IntegrityFailure`] event);
    /// [`ErrorKind::UnsupportedFormat`] or [`ErrorKind::IntegrityFailure`] for a damaged state
    /// record; [`ErrorKind::Platform`] if a file cannot be read or written; anything
    /// [`Vault::open`] returns.
    pub fn open(
        dir: &Path,
        config: VaultConfig,
        memory: SensitiveMemory,
        sink: Arc<dyn EventSink>,
    ) -> Result<Self> {
        Self::open_for(dir, config, memory, sink, None)
    }

    /// Open a store that has an anchor. As [`Self::open`], and its record must be authentic and have
    /// the anchor's number. One higher means that a commit stopped before the anchor was raised: it is
    /// raised now. Any other record is refused, an older copy of the whole folder with it.
    ///
    /// **The count of failed unlocks can still be put back:** the anchor moves only when the keyring
    /// changes.
    ///
    /// # Errors
    ///
    /// As [`Self::open`]; [`ErrorKind::IntegrityFailure`] for a record that is not authentic or has
    /// another number, each also recorded as an event;
    /// [`ErrorKind::UnsupportedFormat`] for the record of a store with no anchor
    /// ([`Self::anchor_existing`]); the anchor's own.
    pub fn open_anchored(
        dir: &Path,
        config: VaultConfig,
        memory: SensitiveMemory,
        sink: Arc<dyn EventSink>,
        anchor: Arc<dyn StoreAnchor>,
    ) -> Result<Self> {
        Self::open_for(dir, config, memory, sink, Some(anchor))
    }

    /// Take the folder's lock and read its record and keyring, which must belong together and to this
    /// vault. The record comes back as it is to be stored: a write that a stop left half way is
    /// settled in it, but nothing is written yet. The `bool` says whether it changed.
    fn load(
        dir: &Path,
        scope: &SecurityScope,
        name: &Identifier,
        sink: &dyn EventSink,
        anchor: Option<&dyn StoreAnchor>,
    ) -> Result<(fs::Lock, StateRecord, Vec<u8>, bool)> {
        if !dir.is_dir() {
            return Err(Error::new(ErrorKind::InvalidState, "no vault stored here"));
        }
        let lock = fs::lock(&dir.join(LOCK), "the vault folder is open elsewhere")?;
        // Nothing this code writes is over the limits: a larger file was put there.
        let oversized = |error: Error| {
            if error.kind() == ErrorKind::ResourceLimit {
                Self::refuse(sink, "stored file too large")
            } else {
                error
            }
        };
        let state_bytes = fs::read(&dir.join(STATE), state::MAX_LEN)
            .map_err(oversized)?
            .ok_or(Error::new(ErrorKind::InvalidState, "no vault stored here"))?;
        let mut record = StateRecord::parse_for(&state_bytes, anchor).map_err(|error| {
            // The tag needs a key that is not in the folder, so this is no plain damage of a checksum.
            if anchor.is_some() && error.kind() == ErrorKind::IntegrityFailure {
                Self::refuse(sink, "state record is not authentic")
            } else {
                error
            }
        })?;
        if record.scope != *scope || record.vault != *name {
            return Err(Self::refuse(sink, "state record belongs to another vault"));
        }
        let out_of_step = "stored keyring does not match its state record";
        let Some(keyring) = fs::read(&dir.join(KEYRING), MAX_KEYRING_LEN).map_err(oversized)?
        else {
            return Err(Self::refuse(sink, out_of_step));
        };
        let digest = sha384(&keyring);
        let mut changed = record.pending.is_some();
        if let (Some(anchor), Some(number)) = (anchor, record.number) {
            let now = anchor.number()?;
            if number == next(now)? && !changed && digest == record.keyring {
                // Stopped between the record and the anchor.
                anchor.raise(now)?;
            } else if number != now {
                return Err(Self::refuse(sink, "the store is an older copy"));
            }
        }
        if digest == record.keyring {
            // With one pending, the write that was under way never replaced the keyring.
            record.pending = None;
        } else if Some(digest) == record.pending {
            // The new keyring was written; the record that commits it was not.
            record.keyring = digest;
            record.pending = None;
            record.generation = record
                .generation
                .checked_add(1)
                .ok_or(Error::new(ErrorKind::ResourceLimit, "generation"))?;
            record.number = record.number.map(next).transpose()?;
            changed = true;
        } else {
            return Err(Self::refuse(sink, out_of_step));
        }
        Ok((lock, record, keyring, changed))
    }

    /// Store the record, and raise the anchor to its number if it is not there yet.
    fn settle(dir: &Path, record: &StateRecord, anchor: Option<&dyn StoreAnchor>) -> Result<()> {
        fs::replace(dir, STATE, &record.encode_for(anchor)?)?;
        if let (Some(anchor), Some(number)) = (anchor, record.number) {
            let now = anchor.number()?;
            if now != number {
                anchor.raise(now)?;
            }
        }
        Ok(())
    }

    /// Have a store that was made without an anchor take one, once: `anchor` must never have been
    /// raised, so an old record put back later cannot be passed off as such a store.
    ///
    /// **It believes what is in the folder now.** It is for a person who sets the host up, and never a
    /// step of a product's start.
    ///
    /// **After a stop or an error, call [`Self::open_anchored`]:** if the record was moved already, that
    /// completes it, and this call would refuse the record as one of a store with an anchor. If
    /// `open_anchored` says that the record is of a store with no anchor, call this again.
    /// **Do not put the files from before the call back.** The record that it stored has the number that a second
    /// call gives too, so a copy of it would open beside that one, until the store's next change of its keyring.
    ///
    /// # Errors
    ///
    /// As [`Self::open`]; [`ErrorKind::InvalidState`] if the anchor is not new; the anchor's own.
    pub fn anchor_existing(
        dir: &Path,
        scope: &SecurityScope,
        vault: &Identifier,
        sink: &dyn EventSink,
        anchor: &dyn StoreAnchor,
    ) -> Result<()> {
        Self::require_new(anchor)?;
        let (_lock, mut record, ..) = Self::load(dir, scope, vault, sink, None)?;
        record.number = Some(next(anchor.number()?)?);
        Self::settle(dir, &record, Some(anchor))
    }

    /// Bring a vault back from a backup of its folder, which a person put in place at `dir`. It needs
    /// the recovery secret. With an anchor, it ends every other store of that anchor: the one that this
    /// one replaces never opens again, wherever its folder is and wherever a commit of it stopped. For
    /// that the anchor goes up by two.
    ///
    /// **The caller says which anchor it means** ([`RestoreAnchor`]), and this checks it before it changes
    /// anything. Another store's anchor would go up in the place of the right one: that store would be locked
    /// out, and the replaced one would still open. So an anchor of which nobody said which one it is
    /// ([`StoreAnchor::named`]) is refused.
    ///
    /// **Close the store that this one replaces first,** and never use it again: one that is still open
    /// can be read and unlocked until it is closed, but it can commit nothing more. Do not open its folder
    /// while this call runs.
    ///
    /// **With a new anchor** (a host made anew), the old anchor knows nothing of this call, and a store that
    /// is still with it opens there. End that anchor too: for a TPM, `HostSeal::retire` on the old host.
    ///
    /// The stored record is read for its counters. With the same anchor it must be authentic. With a new one
    /// it is not believed: the anchor that made its tag may be gone with the host. The keyring is proved by
    /// the recovery secret, and gets a new keyring key under `new_passphrase`.
    ///
    /// **After a stop at any step, call this again, on the folder as that call left it.** If it says then that
    /// a new anchor "served a store already", the anchor has begun to move, and the record in the folder is
    /// of that anchor: call it with [`RestoreAnchor::Same`]. What the first call wrote does not open after that.
    /// With the backup put in the folder again, neither is accepted once the anchor has moved. Then make a new
    /// anchor (for a TPM, retire the host and set it up again) and begin again.
    ///
    /// **Make or restore no other store with that anchor before this one is complete,** also if this one is not
    /// wanted any more. Nothing shows that another store took it meanwhile, and a call with
    /// [`RestoreAnchor::Same`] would then lock that store out. If one did, this restore needs a new anchor.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidState`] if the folder has no keyring or no record, or is open elsewhere, if nobody
    /// said which anchor it is, or if one that is to be new is not, or has the number 0;
    /// [`ErrorKind::IntegrityFailure`] if either belongs to another vault, or if the record is not of the
    /// anchor that is to be the same; [`ErrorKind::UnsupportedFormat`] if that record is of a store with no
    /// anchor; as [`Self::open`] and [`Vault::reset_passphrase`]; the anchor's own.
    pub fn restore(
        dir: &Path,
        config: VaultConfig,
        memory: SensitiveMemory,
        sink: Arc<dyn EventSink>,
        recovery_secret: &[u8],
        new_passphrase: &[u8],
        anchor: RestoreAnchor,
    ) -> Result<Self> {
        let missing = Error::new(ErrorKind::InvalidState, "no backup of a vault here");
        if !dir.is_dir() {
            return Err(missing);
        }
        let lock = fs::lock(&dir.join(LOCK), "the vault folder is open elsewhere")?;
        let state = fs::read(&dir.join(STATE), state::MAX_LEN)?.ok_or(missing)?;
        let keyring = fs::read(&dir.join(KEYRING), MAX_KEYRING_LEN)?.ok_or(missing)?;
        if let RestoreAnchor::Same(anchor) | RestoreAnchor::New(anchor) = &anchor
            && !anchor.named()
        {
            return Err(Error::new(
                ErrorKind::InvalidState,
                "nobody said which anchor this is: a restore would raise whichever is there",
            ));
        }
        // One check is never tried in the place of the other: which one it is, is what the caller knows.
        let (mut record, anchor, new) = match anchor {
            RestoreAnchor::None => (StateRecord::read_backup(&state)?, None, false),
            RestoreAnchor::Same(anchor) => {
                let record = StateRecord::parse_for(&state, Some(anchor.as_ref()));
                let record = record.map_err(|error| match error.kind() {
                    ErrorKind::IntegrityFailure => {
                        Self::refuse(sink.as_ref(), "the backup is not of this anchor")
                    }
                    _ => error,
                })?;
                (record, Some(anchor), false)
            }
            RestoreAnchor::New(anchor) => {
                Self::require_new(anchor.as_ref())?;
                (StateRecord::read_backup(&state)?, Some(anchor), true)
            }
        };
        if record.scope != config.scope || record.vault != config.vault {
            return Err(Self::refuse(
                sink.as_ref(),
                "state record belongs to another vault",
            ));
        }
        let anchor_left = anchor.is_none() && record.number.is_some();
        let events = Arc::clone(&sink);
        // Two numbers, not one. A commit of the replaced store that stopped before the anchor went up
        // has the next number in its record already, and a store that is still open can write one so.
        // The first number is given to neither, and the second is this store's alone.
        let before = anchor.as_ref().map(|anchor| anchor.number()).transpose()?;
        let between = before.map(next).transpose()?;
        let own = between.map(next).transpose()?;
        // What a record gets that a new anchor is to know and never to open.
        let passed = if new {
            let passed = before.and_then(|before| before.checked_sub(1));
            Some(passed.ok_or(Error::new(
                ErrorKind::InvalidState,
                "the anchor has no number before its own",
            ))?)
        } else {
            None
        };
        let vault = Vault::open(config, memory, sink, &keyring)?;
        vault.reset_passphrase(recovery_secret, new_passphrase)?;
        fs::create_dir(&dir.join(OBJECTS))?;
        remove_unfinished(dir)?;
        // The new keyring goes first. A record that named the backup's would let it in without the
        // recovery secret, for as long as the anchor has not moved.
        let keyring = vault.stored_keyring();
        fs::replace(dir, KEYRING, &keyring)?;
        record.keyring = sha384(&keyring);
        record.pending = None;
        record.generation = record
            .generation
            .checked_add(1)
            .ok_or(Error::new(ErrorKind::ResourceLimit, "generation"))?;
        // The recovery secret was right: what was counted against this vault is over. The wraps stay.
        record.counters.failures = 0;
        record.counters.quarantined = false;
        // The anchor moves first, and the record with this store's number comes after. So a call that stops
        // leaves no record that the next call's numbers would open. Until then the record in the folder is what
        // a retry is checked by. It is the backup's own, or, with a new anchor, one that it knows too: a
        // new anchor is not new any more once it has moved, and the retry names it as the same.
        if passed.is_some() {
            record.number = passed;
            fs::replace(dir, STATE, &record.encode_for(anchor.as_deref())?)?;
        }
        record.number = own;
        let record_bytes = record.encode_for(anchor.as_deref())?;
        if let (Some(anchor), Some(before)) = (&anchor, before) {
            anchor.raise(before)?;
        }
        fs::replace(dir, STATE, &record_bytes)?;
        if let (Some(anchor), Some(between)) = (&anchor, between) {
            // From the number before this store's own, so it fails if another store took that one.
            anchor.raise(between)?;
        }
        if anchor_left {
            events.record(&SecurityEvent::new(
                EventKind::OperationRefused,
                ANCHOR_LEFT,
            ));
        }
        Self::assemble(dir, record, vault, lock, anchor, Io::default())
    }

    fn open_for(
        dir: &Path,
        config: VaultConfig,
        memory: SensitiveMemory,
        sink: Arc<dyn EventSink>,
        anchor: Option<Arc<dyn StoreAnchor>>,
    ) -> Result<Self> {
        let (lock, record, keyring, changed) = Self::load(
            dir,
            &config.scope,
            &config.vault,
            sink.as_ref(),
            anchor.as_deref(),
        )?;
        if changed {
            Self::settle(dir, &record, anchor.as_deref())?;
        }
        let events = Arc::clone(&sink);
        let vault = Vault::open(config, memory, sink, &keyring)?;
        fs::create_dir(&dir.join(OBJECTS))?;
        if let Err(error) = remove_unfinished(dir) {
            // Refusing to open would not remove the file either. The calls that take a credential
            // or a key away try again, and refuse (`io_to_revoke`).
            events.record(&SecurityEvent {
                kind: EventKind::OperationRefused,
                capability: None,
                error: Some(error.kind()),
                context: "unfinished write not removed",
            });
        }
        Self::assemble(dir, record, vault, lock, anchor, Io::default())
    }

    fn refuse(sink: &dyn EventSink, context: &'static str) -> Error {
        let error = Error::new(ErrorKind::IntegrityFailure, context);
        let mut event = SecurityEvent::new(EventKind::IntegrityFailure, context);
        event.error = Some(error.kind());
        sink.record(&event);
        error
    }

    fn assemble(
        dir: &Path,
        record: StateRecord,
        vault: Vault,
        lock: fs::Lock,
        anchor: Option<Arc<dyn StoreAnchor>>,
        io: Io,
    ) -> Result<Self> {
        let counters = record.counters.clone();
        // `create` and `open` have just read or written this record.
        let shared = Arc::new(Shared {
            dir: dir.to_path_buf(),
            lock: lock.id,
            record: Mutex::new(record),
            anchor,
            on_disk: AtomicBool::new(true),
            owner: this_process(),
        });
        vault.attach_counter_store(Arc::clone(&shared) as Arc<dyn CounterStore>, &counters)?;
        Ok(Self {
            shared,
            vault,
            io: Mutex::new(io),
            _lock: lock,
        })
    }

    /// The storage lock, for the process that opened the vault only, and only while the vault's folder
    /// is where it was.
    fn io(&self) -> Result<MutexGuard<'_, Io>> {
        self.shared.owned()?;
        self.shared.in_place()?;
        Ok(self.io.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// The storage lock, for a call that takes a credential or a key away: first remove what
    /// stopped writes left, or a keyring among them would keep what the call takes away. If one
    /// cannot be removed the call fails here, before anything has changed.
    fn io_to_revoke(&self) -> Result<MutexGuard<'_, Io>> {
        let io = self.io()?;
        remove_unfinished(&self.shared.dir)?;
        Ok(io)
    }

    fn objects(&self) -> PathBuf {
        self.shared.dir.join(OBJECTS)
    }

    /// How many keyrings the state record has committed (1 at creation).
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.shared.record().generation
    }

    /// Write the vault's keyring if it changed: record it as pending, replace the keyring, then
    /// commit it in the record. A stop at any point leaves a folder that `open` accepts, with the
    /// old keyring or the new one.
    fn save_keyring(&self, io: &mut Io) -> Result<()> {
        if io.failed {
            return Err(Error::new(
                ErrorKind::InvalidState,
                "a commit was not finished: open the vault again",
            ));
        }
        // Read before the record's lock is taken: the vault takes its own lock, then the
        // record's, when it writes counters.
        let keyring = self.vault.stored_keyring();
        let digest = sha384(&keyring);
        let (generation, number) = {
            let mut record = self.shared.record();
            if record.keyring == digest {
                return Ok(());
            }
            // Checked before anything is written, so the generation always advances or nothing
            // changes (as in `open`).
            let generation = record
                .generation
                .checked_add(1)
                .ok_or(Error::new(ErrorKind::ResourceLimit, "generation"))?;
            let number = record.number.map(next).transpose()?;
            // Still the old number: a copy of this record is of no use once the anchor has moved.
            record.pending = Some(digest);
            self.shared.write(&record)?;
            (generation, number)
        };
        if let Err(error) = self
            .shared
            .in_place()
            .and_then(|()| fs::replace(&self.shared.dir, KEYRING, &keyring))
        {
            io.failed = true;
            return Err(error);
        }
        let mut record = self.shared.record();
        record.keyring = digest;
        record.pending = None;
        record.generation = generation;
        let before = std::mem::replace(&mut record.number, number);
        // If this write fails, the stored record still names the new keyring as pending, which
        // `open` accepts; the record in memory is already right for the next write.
        let written = self.shared.write(&record);
        let (Some(anchor), Some(before)) = (&self.shared.anchor, before) else {
            return written;
        };
        // One number, one keyring: no other commit until the anchor has moved. After an error the
        // vault must be opened again, which settles it.
        written
            .and_then(|()| anchor.raise(before))
            .inspect_err(|_| io.failed = true)
    }

    /// Write `bytes` as an object of this vault, after the keyring.
    fn put_object(&self, io: &mut Io, bytes: &[u8]) -> Result<ObjectId> {
        let header = peek_header(bytes)?;
        if !self.belongs(&header) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "object belongs to another vault",
            ));
        }
        self.save_keyring(io)?;
        self.shared.in_place()?;
        fs::replace(&self.objects(), &object_name(&header.object_id), bytes)?;
        Ok(header.object_id)
    }

    fn belongs(&self, header: &ObjectHeader) -> bool {
        let record = self.shared.record();
        header.domain == record.scope.domain()
            && &header.product == record.scope.product()
            && header.vault == record.vault
    }

    /// The stored bytes of object `id`.
    fn read_object(&self, id: &ObjectId) -> Result<Vec<u8>> {
        fs::read(&self.objects().join(object_name(id)), MAX_OBJECT_LEN)?
            .ok_or(Error::new(ErrorKind::InvalidArgument, "no such object"))
    }

    /// The ids of every stored object, in order. Files whose names are not object names (such
    /// as a temporary file left by a stopped write) are ignored.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidState`] if the vault's folder was replaced by another;
    /// [`ErrorKind::Platform`] if it cannot be read.
    pub fn object_ids(&self) -> Result<Vec<ObjectId>> {
        self.shared.in_place()?;
        let entries = std::fs::read_dir(self.objects())
            .map_err(|_| Error::new(ErrorKind::Platform, "read objects folder"))?;
        let mut ids = Vec::new();
        for entry in entries {
            let entry =
                entry.map_err(|_| Error::new(ErrorKind::Platform, "read objects folder"))?;
            if let Some(id) = entry.file_name().to_str().and_then(parse_name) {
                ids.push(id);
            }
        }
        ids.sort_unstable();
        Ok(ids)
    }

    /// The vault's state.
    #[must_use]
    pub fn state(&self) -> State {
        self.vault.state()
    }

    /// The vault's scope.
    #[must_use]
    pub fn scope(&self) -> SecurityScope {
        self.shared.record().scope.clone()
    }

    /// Unlock with the passphrase ([`Vault::unlock`]), then write the keyring if the unlock
    /// raised its cost. If that write fails, the vault is sealed again and the error returned.
    ///
    /// # Errors
    ///
    /// As [`Vault::unlock`]; a storage error, after which the vault is `SEALED`.
    pub fn unlock(&self, passphrase: &[u8]) -> Result<()> {
        let mut io = self.io()?;
        self.vault.unlock(passphrase)?;
        if let Err(error) = self.save_keyring(&mut io) {
            let _ = self.vault.lock();
            return Err(error);
        }
        // The stored keyring is now the vault's: drop counts left by a retirement whose prune was
        // never written.
        self.prune_wrap_counts();
        Ok(())
    }

    /// Drop the wrap counts of retired key versions, once the keyring without them is stored. A
    /// failure is recorded by the vault and only leaves the counts in place, for the next try.
    fn prune_wrap_counts(&self) {
        let _ = self.vault.prune_wrap_counts();
    }

    /// Set a new passphrase with the recovery secret ([`Vault::reset_passphrase`]), then write
    /// the keyring.
    ///
    /// # Errors
    ///
    /// As [`Vault::reset_passphrase`]; a storage error. The caller cannot tell from the error
    /// which passphrase now opens the stored keyring: if the keyring could not be replaced, the
    /// old one still does; if only the record that commits the new keyring could not be written,
    /// the new keyring is stored (the next `open` commits it) and only the new passphrase opens
    /// it. Try both, or reset again with the recovery secret.
    pub fn reset_passphrase(&self, recovery_secret: &[u8], new_passphrase: &[u8]) -> Result<()> {
        let mut io = self.io_to_revoke()?;
        self.vault
            .reset_passphrase(recovery_secret, new_passphrase)?;
        self.save_keyring(&mut io)
    }

    /// Set a new passphrase and a new recovery secret with the current recovery secret
    /// ([`Vault::reset_passphrase_and_recovery_secret`]), then write the keyring. The new secret
    /// is lent to `deliver` before anything changes; if `deliver` fails, nothing does.
    ///
    /// # Errors
    ///
    /// As [`Vault::reset_passphrase_and_recovery_secret`]; a storage error, after `deliver` has
    /// the new secret. The caller cannot tell from a storage error which keyring is stored: the
    /// old one, which the old passphrase and the old recovery secret open, or the new one, which
    /// the new passphrase and the new recovery secret open (the next `open` commits it). So keep
    /// the old recovery secret too until this returns `Ok`, and after a storage error try both.
    pub fn reset_passphrase_and_recovery_secret(
        &self,
        recovery_secret: &[u8],
        new_passphrase: &[u8],
        deliver: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let mut io = self.io_to_revoke()?;
        self.vault.reset_passphrase_and_recovery_secret(
            recovery_secret,
            new_passphrase,
            deliver,
        )?;
        self.save_keyring(&mut io)
    }

    /// Replace the recovery secret with the current passphrase, which is kept
    /// ([`Vault::change_recovery_secret`]), then write the keyring. The new secret is lent to
    /// `deliver` before anything changes; if `deliver` fails, nothing does.
    ///
    /// # Errors
    ///
    /// As [`Vault::change_recovery_secret`]; a storage error, after `deliver` has the new secret.
    /// The passphrase opens the stored keyring either way, but the caller cannot tell from a
    /// storage error which recovery secret does: the old one, if the old keyring is still stored,
    /// or the new one (the next `open` commits it). So keep the old recovery secret too until this
    /// returns `Ok`; after a storage error, change it again once storage works.
    pub fn change_recovery_secret(
        &self,
        passphrase: &[u8],
        deliver: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let mut io = self.io_to_revoke()?;
        self.vault.change_recovery_secret(passphrase, deliver)?;
        self.save_keyring(&mut io)
    }

    /// Leave quarantine with the recovery secret ([`Vault::recover`]).
    ///
    /// # Errors
    ///
    /// As [`Vault::recover`]; [`ErrorKind::InvalidState`] in a process other than the one that
    /// opened the vault.
    pub fn recover(&self, recovery_secret: &[u8]) -> Result<()> {
        self.shared.owned()?;
        self.vault.recover(recovery_secret)
    }

    /// Seal ([`Vault::lock`]).
    ///
    /// # Errors
    ///
    /// As [`Vault::lock`].
    pub fn lock(&self) -> Result<()> {
        self.vault.lock()
    }

    /// Quarantine ([`Vault::quarantine`]); the quarantine is written to the state record. If that
    /// write fails, the vault is quarantined all the same and the failure is recorded as an
    /// [`EventKind::OperationRefused`] event ("quarantine not stored"); the write is tried again
    /// by later calls (see [`Self::write_counters`]).
    ///
    /// # Errors
    ///
    /// As [`Vault::quarantine`].
    pub fn quarantine(&self, context: &'static str) -> Result<()> {
        self.vault.quarantine(context)
    }

    /// Shut the vault down ([`Vault::shutdown`]), writing the state record once more if its last
    /// write failed. The folder stays locked until this value is dropped.
    ///
    /// # Errors
    ///
    /// As [`Vault::shutdown`]. An error from writing the record means the vault is shut down
    /// but the stored record may lack a quarantine, which the next `open` would not see: call
    /// [`Self::write_counters`] until it succeeds before dropping this value or stopping the
    /// process.
    pub fn shutdown(&self) -> Result<()> {
        self.vault.shutdown()
    }

    /// Whether the state record holds the vault's counters, a quarantine included
    /// ([`Vault::counters_stored`]): false while the last write of them failed.
    #[must_use]
    pub fn counters_stored(&self) -> bool {
        self.vault.counters_stored()
    }

    /// Write the vault's counters to the state record again if their last write failed
    /// ([`Vault::write_counters`]). Every call that changes the vault's state or starts an
    /// operation tries this first, and so does dropping this value, but only this returns the
    /// error. Until it succeeds, a quarantine whose write failed is not stored, and the next
    /// `open` would lift it.
    ///
    /// # Errors
    ///
    /// The storage error if the record still cannot be written.
    pub fn write_counters(&self) -> Result<()> {
        self.vault.write_counters()
    }

    /// Seal if the session has run out ([`Vault::enforce_expiry`]).
    ///
    /// # Errors
    ///
    /// As [`Vault::enforce_expiry`].
    pub fn enforce_expiry(&self) -> Result<bool> {
        self.vault.enforce_expiry()
    }

    /// Encrypt a secret and store it as a new object, after the keyring. Returns its id.
    ///
    /// # Errors
    ///
    /// As [`Vault::encrypt`]; a storage error (the wrap still counts). Usually no object was
    /// stored then; but if the error came from flushing the folder after the rename (Unix), the
    /// object was written and stays in the folder, under an id the caller was not given:
    /// [`Self::object_ids`] lists it.
    pub fn encrypt(&self, class: SecretClass, plaintext: &[u8]) -> Result<ObjectId> {
        let mut io = self.io()?;
        let bytes = self.vault.encrypt(class, plaintext)?;
        self.put_object(&mut io, &bytes)
    }

    /// Generate a non-exportable ML-DSA-87 signing key and store it. Returns its id and public
    /// key.
    ///
    /// # Errors
    ///
    /// As [`Vault::generate_signing_key`]; a storage error, which may leave the key stored under
    /// an id the caller was not given, as for [`Self::encrypt`].
    pub fn generate_signing_key(&self) -> Result<(ObjectId, MlDsa87VerifyingKey)> {
        let mut io = self.io()?;
        let (bytes, public) = self.vault.generate_signing_key()?;
        let id = self.put_object(&mut io, &bytes)?;
        Ok((id, public))
    }

    /// Decrypt object `id` into the vault. The object must be stored under its own id and be of
    /// `class`: a file copied over another's name fails as an integrity failure, answered as the
    /// policy says.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if there is no such object; as [`Vault::open_object`].
    pub fn open_object(&self, id: &ObjectId, class: SecretClass) -> Result<SecretHandle> {
        // Under the storage lock, so `rewrap_all` and `retire_key` cannot move and retire the
        // key version of bytes already read: a valid object never fails to open for that.
        let _io = self.io()?;
        let bytes = self.read_object(id)?;
        self.vault.open_object(&bytes, class, Some(*id))
    }

    /// Plaintext access ([`Vault::with_plaintext`], and its contract).
    ///
    /// # Errors
    ///
    /// As [`Vault::with_plaintext`].
    pub fn with_plaintext<R>(&self, handle: SecretHandle, f: impl FnOnce(&[u8]) -> R) -> Result<R> {
        self.vault.with_plaintext(handle, f)
    }

    /// The class and id behind a handle ([`Vault::describe`]).
    ///
    /// # Errors
    ///
    /// As [`Vault::describe`].
    pub fn describe(&self, handle: SecretHandle) -> Result<(SecretClass, ObjectId)> {
        self.vault.describe(handle)
    }

    /// Drop a decrypted secret now ([`Vault::release`]).
    ///
    /// # Errors
    ///
    /// As [`Vault::release`].
    pub fn release(&self, handle: SecretHandle) -> Result<()> {
        self.vault.release(handle)
    }

    /// Sign with a non-exportable key ([`Vault::sign`]).
    ///
    /// # Errors
    ///
    /// As [`Vault::sign`].
    pub fn sign(
        &self,
        handle: SecretHandle,
        message: &[u8],
        context: SignatureContext,
    ) -> Result<Vec<u8>> {
        self.vault.sign(handle, message, context)
    }

    /// How many decrypted secrets the vault holds ([`Vault::live_handles`]).
    #[must_use]
    pub fn live_handles(&self) -> usize {
        self.vault.live_handles()
    }

    /// Whether `handle` still names a secret this vault holds ([`Vault::holds`]).
    #[must_use]
    pub fn holds(&self, handle: SecretHandle) -> bool {
        self.vault.holds(handle)
    }

    /// The current vault-key version ([`Vault::current_key_version`]).
    ///
    /// # Errors
    ///
    /// As [`Vault::current_key_version`].
    pub fn current_key_version(&self) -> Result<u32> {
        self.vault.current_key_version()
    }

    /// Add a vault-key version and make it current ([`Vault::rotate_key`]), then write the
    /// keyring. Returns the new version.
    ///
    /// # Errors
    ///
    /// As [`Vault::rotate_key`]; a storage error, after which the new version is current in
    /// memory and is written before the next object.
    pub fn rotate_key(&self) -> Result<u32> {
        let mut io = self.io()?;
        let version = self.vault.rotate_key()?;
        self.save_keyring(&mut io)?;
        Ok(version)
    }

    /// Move every stored object that is not under the current vault-key version to it
    /// ([`Vault::rewrap`]), writing each one back. Returns how many were moved. An interrupted
    /// run is safe to repeat: each object is under its old version or its new one.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::IntegrityFailure`] for an object stored under another object's id, answered
    /// as the policy says ([`Vault::report_integrity_failure`]); as [`Vault::rewrap`]; a storage
    /// error. Objects moved before the error stay moved.
    pub fn rewrap_all(&self) -> Result<usize> {
        let mut io = self.io()?;
        let current = self.vault.current_key_version()?;
        let mut moved = 0usize;
        for id in self.object_ids()? {
            let bytes = self.read_object(&id)?;
            let header = self.stored_header(&id, &bytes)?;
            if header.key_version == current {
                continue;
            }
            let rewrapped = self.vault.rewrap(&bytes)?;
            self.put_object(&mut io, &rewrapped)?;
            moved = moved.saturating_add(1);
        }
        Ok(moved)
    }

    /// Retire a vault-key version ([`Vault::retire_key`]) once no stored object uses it, then
    /// write the keyring, and only then drop the version's wrap count. Every object is read
    /// first; while any is still under `version`, or any cannot be read, nothing is retired.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] for the current version; [`ErrorKind::InvalidState`] while a
    /// stored object uses `version` (move them with [`Self::rewrap_all`]); for an object that
    /// cannot be read, that read's own error: [`ErrorKind::UnsupportedFormat`] for a malformed
    /// one, [`ErrorKind::IntegrityFailure`] for one stored under another object's id (answered
    /// as the policy says), [`ErrorKind::ResourceLimit`] for one too large,
    /// [`ErrorKind::Platform`] for one the system cannot read; a storage error; as
    /// [`Vault::retire_key`].
    pub fn retire_key(&self, version: u32) -> Result<()> {
        let mut io = self.io_to_revoke()?;
        if self.vault.current_key_version()? == version {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "the current key version cannot be retired",
            ));
        }
        for id in self.object_ids()? {
            let bytes = self.read_object(&id)?;
            if self.stored_header(&id, &bytes)?.key_version == version {
                return Err(Error::new(
                    ErrorKind::InvalidState,
                    "a stored object still uses this key version",
                ));
            }
        }
        self.vault.retire_key(version)?;
        self.save_keyring(&mut io)?;
        self.prune_wrap_counts();
        Ok(())
    }

    /// The header of the object stored as `id`. An object stored under another object's id is an
    /// integrity failure, answered as the policy says.
    fn stored_header(&self, id: &ObjectId, bytes: &[u8]) -> Result<ObjectHeader> {
        let header = peek_header(bytes)?;
        if header.object_id != *id {
            return Err(self
                .vault
                .report_integrity_failure("object stored under another id"));
        }
        Ok(header)
    }
}

impl Drop for StoredVault {
    /// One last try at counters whose write failed, before the folder's lock is released. Its
    /// error cannot be returned from here: call [`StoredVault::write_counters`] first to see it.
    fn drop(&mut self) {
        let _ = self.vault.write_counters();
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use asr_core::{Identifier, MemorySink, TrustDomain};
    use asr_crypto::kdf::Argon2idParams;
    use asr_memory::{LockRequirement, MemoryConfig};
    use asr_secrets::IntegrityResponse;

    use super::*;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    const PASSPHRASE: &[u8] = b"correct horse battery staple";

    /// A folder of its own under the target's temporary folder, removed when dropped.
    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> asr_core::Result<Self> {
            let tag = u64::from_be_bytes(asr_crypto::random::array()?);
            Ok(Self(
                std::env::temp_dir().join(format!("asr-storage-{name}-{tag:016x}")),
            ))
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Makes state writes on this thread fail while it lives, then puts back what was set
    /// before (so one can live inside another).
    struct FailStateWrites {
        previous: Option<u32>,
    }

    impl FailStateWrites {
        /// Every write fails.
        fn new() -> Self {
            Self::after(0)
        }

        /// `n` writes succeed, then every one fails.
        fn after(n: u32) -> Self {
            Self {
                previous: FAIL_STATE_WRITES.replace(Some(n)),
            }
        }
    }

    impl Drop for FailStateWrites {
        fn drop(&mut self) {
            FAIL_STATE_WRITES.set(self.previous);
        }
    }

    fn create(dir: &Path) -> asr_core::Result<NewStoredVault> {
        StoredVault::create(dir, config()?, memory(), sink(), PASSPHRASE)
    }

    fn open(dir: &Path) -> asr_core::Result<StoredVault> {
        StoredVault::open(dir, config()?, memory(), sink())
    }

    fn memory() -> SensitiveMemory {
        SensitiveMemory::new(MemoryConfig {
            max_sensitive_bytes: 1 << 20,
            max_buffers: 512,
            lock: LockRequirement::BestEffort,
            buffers: asr_memory::BufferKind::Heap,
        })
    }

    fn sink() -> Arc<dyn EventSink> {
        Arc::new(MemorySink::new(64))
    }

    fn config() -> asr_core::Result<VaultConfig> {
        Ok(VaultConfig {
            scope: SecurityScope::new(
                TrustDomain::PersonalSecrets,
                Identifier::new("password-manager")?,
            ),
            vault: Identifier::new("personal")?,
            policy: Identifier::new("test-policy")?,
            kdf: Argon2idParams::FLOOR,
            max_wraps_per_key: 1_000,
            auth_failure_limit: 3,
            idle_timeout: Duration::from_secs(3_600),
            max_session: Duration::from_secs(3_600),
            on_integrity_failure: IntegrityResponse::Reject,
        })
    }

    #[test]
    fn the_write_hook_puts_back_what_it_found() {
        {
            let _outer = FailStateWrites::after(5);
            {
                let _inner = FailStateWrites::new();
                assert_eq!(FAIL_STATE_WRITES.get(), Some(0));
            }
            assert_eq!(FAIL_STATE_WRITES.get(), Some(5));
        }
        assert_eq!(FAIL_STATE_WRITES.get(), None);
    }

    #[test]
    fn create_writes_nothing_after_its_state_record() -> TestResult {
        let folder = Folder::new("create-commit")?;
        // `create` writes its record itself; every write after it goes through `Shared`, and
        // fails here. Creation must not need one, or a stored vault's recovery secret could be
        // lost to a failed write.
        let new = {
            let _fail = FailStateWrites::new();
            create(&folder.0)?
        };
        assert!(!new.recovery_secret.expose().is_empty());
        drop(new);
        let v = open(&folder.0)?;
        v.unlock(PASSPHRASE)?;
        Ok(())
    }

    #[test]
    fn an_object_write_first_writes_a_keyring_left_unwritten() -> TestResult {
        let folder = Folder::new("object-order")?;
        let new = create(&folder.0)?;
        let v = &new.vault;
        v.unlock(PASSPHRASE)?;
        // The rotation's first write (the pending record) fails: version 2 is current in memory
        // only, and the stored keyring lacks it.
        {
            let _fail = FailStateWrites::new();
            assert!(v.rotate_key().is_err());
        }
        assert_eq!(v.generation(), 1);
        // An object under version 2 must not reach the folder before a keyring that holds it.
        let id = v.encrypt(SecretClass::RecoverablePassword, b"under version 2")?;
        assert_eq!(v.generation(), 2);
        drop(new);
        let v = open(&folder.0)?;
        v.unlock(PASSPHRASE)?;
        assert_eq!(v.current_key_version()?, 2);
        let handle = v.open_object(&id, SecretClass::RecoverablePassword)?;
        assert_eq!(
            v.with_plaintext(handle, <[u8]>::to_vec)?,
            b"under version 2"
        );
        Ok(())
    }

    /// Makes calls on this thread look like another process's while it lives.
    struct InAnotherProcess;

    impl InAnotherProcess {
        fn new() -> Self {
            OTHER_PROCESS.set(Some(std::process::id().wrapping_add(1)));
            Self
        }
    }

    impl Drop for InAnotherProcess {
        fn drop(&mut self) {
            OTHER_PROCESS.set(None);
        }
    }

    /// A copy of an open vault in another process (a child made by `fork`) does nothing
    /// that reads the credential, counts, or writes, and leaves the folder as it was. The C test
    /// program does the same with a real `fork`.
    #[test]
    fn an_open_vault_works_only_in_the_process_that_opened_it() -> TestResult {
        let folder = Folder::new("another-process")?;
        let new = create(&folder.0)?;
        let v = &new.vault;
        let recovery = new.recovery_secret.expose();
        v.unlock(PASSPHRASE)?;
        let id = v.encrypt(SecretClass::RecoverablePassword, b"kept")?;
        v.lock()?;
        let files = || -> std::io::Result<_> {
            Ok((
                std::fs::read(folder.0.join(STATE))?,
                std::fs::read(folder.0.join(KEYRING))?,
                std::fs::read_dir(folder.0.join(OBJECTS))?.count(),
            ))
        };
        let before = files()?;
        {
            let _child = InAnotherProcess::new();
            let refused = |r: asr_core::Result<()>, what: &str| {
                assert_eq!(
                    r.map_err(|e| (e.kind(), e.context())).err(),
                    Some((
                        ErrorKind::InvalidState,
                        "the vault was opened by another process"
                    )),
                    "{what}"
                );
            };
            for _ in 0..5 {
                refused(v.unlock(b"a guess"), "unlock, wrong");
            }
            refused(v.unlock(PASSPHRASE), "unlock");
            refused(v.recover(recovery), "recover");
            refused(v.reset_passphrase(recovery, b"new"), "reset");
            refused(
                v.reset_passphrase_and_recovery_secret(recovery, b"new", |_| Ok(())),
                "reset both",
            );
            refused(
                v.change_recovery_secret(PASSPHRASE, |_| Ok(())),
                "change recovery",
            );
            refused(
                v.encrypt(SecretClass::RecoverablePassword, b"x").map(drop),
                "encrypt",
            );
            refused(v.generate_signing_key().map(drop), "generate");
            refused(
                v.open_object(&id, SecretClass::RecoverablePassword)
                    .map(drop),
                "open object",
            );
            refused(v.rotate_key().map(drop), "rotate");
            refused(v.rewrap_all().map(drop), "rewrap");
            refused(v.retire_key(1), "retire");
        }
        assert_eq!(files()?, before);
        // The process that opened it is not affected: no guess of the other's was counted.
        assert_eq!(v.state(), State::Sealed);
        v.unlock(PASSPHRASE)?;
        Ok(())
    }

    /// Whether the state record on disk says quarantined.
    fn stored_quarantine(dir: &Path) -> std::result::Result<bool, Box<dyn std::error::Error>> {
        Ok(StateRecord::parse(&std::fs::read(dir.join(STATE))?)?
            .counters
            .quarantined)
    }

    /// Quarantine `v` while every state write fails, and check the record on disk missed it.
    fn quarantine_unstored(v: &StoredVault, dir: &Path) -> TestResult {
        let _fail = FailStateWrites::new();
        v.quarantine("test")?;
        assert_eq!(v.state(), State::Quarantined);
        assert!(!v.counters_stored());
        assert!(!stored_quarantine(dir)?, "the write failed");
        Ok(())
    }

    #[test]
    fn a_quarantine_whose_write_failed_is_stored_by_the_next_call() -> TestResult {
        let folder = Folder::new("quarantine-next-call")?;
        let new = create(&folder.0)?;
        let v = &new.vault;
        v.unlock(PASSPHRASE)?;
        quarantine_unstored(v, &folder.0)?;
        // Refused, as every operation is while quarantined, but it writes the record first.
        assert_eq!(
            v.encrypt(SecretClass::RecoverablePassword, b"refused")
                .map_err(|e| e.kind())
                .err(),
            Some(ErrorKind::InvalidState)
        );
        assert!(v.counters_stored());
        assert!(stored_quarantine(&folder.0)?);
        drop(new);
        assert_eq!(open(&folder.0)?.state(), State::Quarantined);
        Ok(())
    }

    #[test]
    fn shutdown_stores_a_quarantine_whose_write_failed_or_says_it_could_not() -> TestResult {
        let folder = Folder::new("quarantine-shutdown")?;
        let new = create(&folder.0)?;
        let v = &new.vault;
        quarantine_unstored(v, &folder.0)?;
        {
            let _fail = FailStateWrites::new();
            // Shut down all the same, but the error says the record lacks the quarantine.
            assert_eq!(
                v.shutdown().map_err(|e| e.kind()).err(),
                Some(ErrorKind::Platform)
            );
            assert_eq!(v.state(), State::Shutdown);
            assert!(!v.counters_stored());
        }
        // The product retries before it stops; once the write goes through, it holds.
        v.write_counters()?;
        assert!(v.counters_stored());
        assert!(stored_quarantine(&folder.0)?);
        drop(new);
        assert_eq!(open(&folder.0)?.state(), State::Quarantined);

        // And a shutdown whose own write succeeds stores it with no error.
        let folder = Folder::new("quarantine-shutdown-ok")?;
        let new = create(&folder.0)?;
        quarantine_unstored(&new.vault, &folder.0)?;
        new.vault.shutdown()?;
        assert!(stored_quarantine(&folder.0)?);
        drop(new);
        assert_eq!(open(&folder.0)?.state(), State::Quarantined);
        Ok(())
    }

    #[test]
    fn dropping_the_vault_stores_a_quarantine_whose_write_failed() -> TestResult {
        let folder = Folder::new("quarantine-drop")?;
        let new = create(&folder.0)?;
        quarantine_unstored(&new.vault, &folder.0)?;
        drop(new);
        assert_eq!(open(&folder.0)?.state(), State::Quarantined);
        Ok(())
    }

    /// The gap left: a store that fails until the vault is gone loses the quarantine. This pins
    /// what `storage.md` and `known-limitations.md` say, so a change to it is seen.
    #[test]
    fn a_quarantine_never_stored_is_lifted_by_a_restart() -> TestResult {
        let folder = Folder::new("quarantine-never")?;
        let new = create(&folder.0)?;
        quarantine_unstored(&new.vault, &folder.0)?;
        {
            let _fail = FailStateWrites::new();
            assert!(new.vault.write_counters().is_err());
            drop(new);
        }
        assert_eq!(open(&folder.0)?.state(), State::Sealed);
        Ok(())
    }

    #[test]
    fn a_failed_commit_write_is_committed_by_the_next_record_write() -> TestResult {
        let folder = Folder::new("commit-write")?;
        let state = |dir: &Path| -> std::result::Result<StateRecord, Box<dyn std::error::Error>> {
            Ok(StateRecord::parse(&std::fs::read(dir.join(STATE))?)?)
        };
        let new = create(&folder.0)?;
        let v = &new.vault;
        v.unlock(PASSPHRASE)?;
        // The pending record is written and the keyring replaced; only the commit write fails.
        {
            let _fail = FailStateWrites::after(1);
            assert!(v.rotate_key().is_err());
        }
        let stored = state(&folder.0)?;
        assert!(stored.pending.is_some(), "on disk: still pending");
        assert_eq!(stored.generation, 1);
        // Writes go ahead, and the next write of the record (here the wrap count) commits it.
        let id = v.encrypt(SecretClass::RecoverablePassword, b"after the commit")?;
        let stored = state(&folder.0)?;
        assert_eq!(stored.pending, None);
        assert_eq!(stored.generation, 2);
        drop(new);
        let v = open(&folder.0)?;
        assert_eq!(v.generation(), 2);
        v.unlock(PASSPHRASE)?;
        assert_eq!(v.current_key_version()?, 2);
        let handle = v.open_object(&id, SecretClass::RecoverablePassword)?;
        assert_eq!(
            v.with_plaintext(handle, <[u8]>::to_vec)?,
            b"after the commit"
        );
        Ok(())
    }

    #[test]
    fn object_names_round_trip_and_nothing_else_parses() {
        let id: ObjectId = [
            0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xff, 0x10, 0x20, 0x30, 0x40,
            0x50, 0x60,
        ];
        let name = object_name(&id);
        assert_eq!(name, "000123456789abcdefff102030405060.asro");
        assert_eq!(parse_name(&name), Some(id));
        for bad in [
            "",
            ".asro",
            "000123456789abcdefff102030405060",
            "000123456789ABCDEFFF102030405060.asro",
            "000123456789abcdefff10203040506.asro",
            "000123456789abcdefff1020304050600.asro",
            "000123456789abcdefff10203040506g.asro",
            ".000123456789abcdefff102030405060.asro.1234.tmp",
            "000123456789abcdefff102030405060.asro.tmp",
        ] {
            assert_eq!(parse_name(bad), None, "{bad}");
        }
    }

    /// An anchor in memory. `stuck` makes it refuse to go up, as if the host had stopped there;
    /// `moves_left` does so after that many moves.
    struct FakeAnchor {
        key: u8,
        first: u64,
        number: std::sync::atomic::AtomicU64,
        stuck: AtomicBool,
        moves_left: std::sync::atomic::AtomicU64,
        /// Nobody said which anchor it is.
        unnamed: AtomicBool,
        /// A folder to rename when the anchor is next raised, and its new name.
        renames: Mutex<Option<(PathBuf, PathBuf)>>,
    }

    impl FakeAnchor {
        fn new(key: u8, number: u64) -> Arc<Self> {
            Arc::new(Self {
                key,
                first: number,
                number: number.into(),
                stuck: false.into(),
                moves_left: u64::MAX.into(),
                unnamed: false.into(),
                renames: Mutex::new(None),
            })
        }
    }

    impl StoreAnchor for FakeAnchor {
        fn tag(&self, record: &[u8]) -> asr_core::Result<[u8; 48]> {
            Ok(sha384(&[&[self.key][..], record].concat()))
        }
        fn verify(&self, record: &[u8], tag: &[u8; 48]) -> asr_core::Result<()> {
            if self.tag(record)? == *tag {
                Ok(())
            } else {
                Err(Error::new(ErrorKind::IntegrityFailure, "tag"))
            }
        }
        fn number(&self) -> asr_core::Result<u64> {
            Ok(self.number.load(Ordering::Relaxed))
        }
        fn unused(&self) -> asr_core::Result<bool> {
            Ok(self.number()? == self.first)
        }
        fn named(&self) -> bool {
            !self.unnamed.load(Ordering::Relaxed)
        }
        fn raise(&self, from: u64) -> asr_core::Result<()> {
            if let Some((from, to)) = self.renames.lock().unwrap().take() {
                std::fs::rename(from, to).unwrap();
            }
            if self.stuck.load(Ordering::Relaxed) || self.number()? != from {
                return Err(Error::new(ErrorKind::InvalidState, "raise"));
            }
            let left = self.moves_left.load(Ordering::Relaxed);
            if left == 0 {
                return Err(Error::new(ErrorKind::Platform, "test: the anchor stops"));
            }
            self.moves_left.store(left - 1, Ordering::Relaxed);
            self.number.store(from + 1, Ordering::Relaxed);
            Ok(())
        }
    }

    fn open_with(dir: &Path, anchor: &Arc<FakeAnchor>) -> asr_core::Result<StoredVault> {
        StoredVault::open_anchored(dir, config()?, memory(), sink(), anchor.clone())
    }

    fn create_with(dir: &Path, anchor: &Arc<FakeAnchor>) -> asr_core::Result<NewStoredVault> {
        StoredVault::create_anchored(dir, config()?, memory(), sink(), PASSPHRASE, anchor.clone())
    }

    fn files(dir: &Path) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
        Ok((
            std::fs::read(dir.join(STATE))?,
            std::fs::read(dir.join(KEYRING))?,
        ))
    }

    fn put(dir: &Path, (state, keyring): &(Vec<u8>, Vec<u8>)) -> std::io::Result<()> {
        std::fs::write(dir.join(STATE), state)?;
        std::fs::write(dir.join(KEYRING), keyring)
    }

    fn kind<T>(r: asr_core::Result<T>) -> Option<ErrorKind> {
        r.err().map(|e| e.kind())
    }

    #[test]
    fn an_older_copy_of_an_anchored_store_is_refused() -> TestResult {
        let folder = Folder::new("anchored-old")?;
        let anchor = FakeAnchor::new(1, 40);
        let new = create_with(&folder.0, &anchor)?;
        assert_eq!(anchor.number()?, 41);
        new.vault.unlock(PASSPHRASE)?;
        let old = files(&folder.0)?;
        new.vault.rotate_key()?;
        assert_eq!(anchor.number()?, 42);
        drop(new);
        let present = files(&folder.0)?;
        // Counting a failure does not move it, and the count can be put back.
        let v = open_with(&folder.0, &anchor)?;
        assert!(v.unlock(b"wrong").is_err());
        assert_eq!(anchor.number()?, 42);
        drop(v);
        put(&folder.0, &present)?;
        drop(open_with(&folder.0, &anchor)?);
        // One bit of a record is a refusal that monitoring hears of.
        let mut changed = present.clone();
        changed.0[20] ^= 1;
        put(&folder.0, &changed)?;
        let events = Arc::new(MemorySink::new(8));
        let opened = StoredVault::open_anchored(
            &folder.0,
            config()?,
            memory(),
            events.clone(),
            anchor.clone(),
        );
        assert_eq!(kind(opened), Some(ErrorKind::IntegrityFailure));
        assert!(events.events().iter().any(|event| {
            event.kind == EventKind::IntegrityFailure
                && event.context == "state record is not authentic"
        }));

        put(&folder.0, &old)?;
        assert_eq!(
            kind(open_with(&folder.0, &anchor)),
            Some(ErrorKind::IntegrityFailure)
        );
        // The old keyring under the present record, edited to name it.
        let mut edited = StateRecord::parse_for(&present.0, Some(anchor.as_ref()))?;
        edited.keyring = sha384(&old.1);
        let foreign = edited.encode_for(Some(FakeAnchor::new(2, 0).as_ref()))?;
        put(&folder.0, &(foreign, old.1.clone()))?;
        assert_eq!(
            kind(open_with(&folder.0, &anchor)),
            Some(ErrorKind::IntegrityFailure)
        );
        edited.number = None;
        put(&folder.0, &(edited.encode()?, old.1.clone()))?;
        assert_eq!(
            kind(open_with(&folder.0, &anchor)),
            Some(ErrorKind::UnsupportedFormat)
        );
        // Without its anchor the store does not open either.
        put(&folder.0, &present)?;
        assert_eq!(kind(open(&folder.0)), Some(ErrorKind::UnsupportedFormat));
        drop(open_with(&folder.0, &anchor)?);
        Ok(())
    }

    /// The recovery secret of a store that opens is never thrown away.
    #[test]
    fn an_anchor_that_does_not_go_up_leaves_a_store_with_its_recovery_secret() -> TestResult {
        let folder = Folder::new("anchored-create")?;
        let anchor = FakeAnchor::new(1, 7);
        anchor.stuck.store(true, Ordering::Relaxed);
        let events = Arc::new(MemorySink::new(8));
        let new = StoredVault::create_anchored(
            &folder.0,
            config()?,
            memory(),
            events.clone(),
            PASSPHRASE,
            anchor.clone(),
        )?;
        assert!(events.events().iter().any(|event| {
            event.kind == EventKind::OperationRefused
                && event.context == "the anchor was not raised"
        }));
        // Nothing is done on it before it was opened again, even when the anchor goes again.
        anchor.stuck.store(false, Ordering::Relaxed);
        assert_eq!(
            kind(new.vault.unlock(PASSPHRASE)),
            Some(ErrorKind::InvalidState)
        );
        assert_eq!(anchor.number()?, 7);
        let recovery = new.recovery_secret.expose().to_vec();
        drop(new);
        let v = open_with(&folder.0, &anchor)?;
        assert_eq!(anchor.number()?, 8);
        v.reset_passphrase(&recovery, b"a new passphrase")?;
        v.unlock(b"a new passphrase")?;
        Ok(())
    }

    #[test]
    fn a_second_store_does_not_take_the_first_ones_anchor() -> TestResult {
        let (first, second) = (Folder::new("anchored-1")?, Folder::new("anchored-2")?);
        let anchor = FakeAnchor::new(1, 7);
        drop(create_with(&first.0, &anchor)?);
        assert_eq!(
            kind(create_with(&second.0, &anchor)),
            Some(ErrorKind::InvalidState)
        );
        assert!(!second.0.join(STATE).exists());
        drop(open_with(&first.0, &anchor)?);
        Ok(())
    }

    #[test]
    fn a_stop_at_each_step_of_a_commit_opens_again_with_one_keyring() -> TestResult {
        // Stops: before the pending record, before the committing record, before the anchor.
        for step in 0..3u32 {
            let folder = Folder::new("anchored-stop")?;
            let anchor = FakeAnchor::new(1, 7);
            let new = create_with(&folder.0, &anchor)?;
            new.vault.unlock(PASSPHRASE)?;
            let old = files(&folder.0)?;
            {
                let _fail = FailStateWrites::after(step);
                anchor.stuck.store(true, Ordering::Relaxed);
                assert!(new.vault.rotate_key().is_err(), "step {step}");
            }
            // No other commit begins until the vault was opened again.
            if step > 0 {
                assert!(new.vault.rotate_key().is_err());
            }
            let stopped = files(&folder.0)?;
            anchor.stuck.store(false, Ordering::Relaxed);
            drop(new);
            put(&folder.0, &stopped)?;
            let v = open_with(&folder.0, &anchor)?;
            v.unlock(PASSPHRASE)?;
            let committed = step > 0;
            assert_eq!(v.current_key_version()?, 1 + u32::from(committed));
            assert_eq!(anchor.number()?, 8 + u64::from(committed));
            if !committed {
                v.rotate_key()?;
            }
            drop(v);
            // Whatever was on the disk while the write was under way, the old keyring stays out.
            for state in [&old.0, &stopped.0] {
                put(&folder.0, &(state.clone(), old.1.clone()))?;
                assert_eq!(
                    kind(open_with(&folder.0, &anchor)),
                    Some(ErrorKind::IntegrityFailure),
                    "step {step}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn a_store_takes_an_anchor_once_and_goes_on_with_it() -> TestResult {
        let folder = Folder::new("anchored-move")?;
        let new = create(&folder.0)?;
        new.vault.unlock(PASSPHRASE)?;
        drop(new);
        let before = files(&folder.0)?;
        let anchor = FakeAnchor::new(3, 5);
        assert_eq!(
            kind(open_with(&folder.0, &anchor)),
            Some(ErrorKind::UnsupportedFormat)
        );
        let (scope, name) = (config()?.scope, config()?.vault);
        let take = || {
            StoredVault::anchor_existing(&folder.0, &scope, &name, sink().as_ref(), anchor.as_ref())
        };
        // Stopped before the anchor: opening completes it.
        anchor.stuck.store(true, Ordering::Relaxed);
        assert!(take().is_err());
        anchor.stuck.store(false, Ordering::Relaxed);
        assert_eq!(kind(take()), Some(ErrorKind::UnsupportedFormat));
        drop(open_with(&folder.0, &anchor)?);
        assert_eq!(anchor.number()?, 6);
        drop(open_with(&folder.0, &anchor)?);
        // The old record put back is refused at the start, and the move does not take it again.
        put(&folder.0, &before)?;
        assert_eq!(
            kind(open_with(&folder.0, &anchor)),
            Some(ErrorKind::UnsupportedFormat)
        );
        assert_eq!(kind(take()), Some(ErrorKind::InvalidState));
        Ok(())
    }

    #[test]
    fn a_backup_comes_back_with_the_recovery_secret_alone() -> TestResult {
        let folder = Folder::new("anchored-restore")?;
        let anchor = FakeAnchor::new(1, 1);
        let new = create_with(&folder.0, &anchor)?;
        new.vault.unlock(PASSPHRASE)?;
        let id = new
            .vault
            .encrypt(SecretClass::RecoverablePassword, b"kept")?;
        let backup = files(&folder.0)?;
        new.vault.rotate_key()?;
        let recovery = new.recovery_secret.expose().to_vec();
        drop(new);
        let present = files(&folder.0)?;

        // On this host, and on another one whose anchor cannot check the backup's tag.
        for (anchor, same) in [(anchor, true), (FakeAnchor::new(9, 300), false)] {
            put(&folder.0, &backup)?;
            let restore = |secret: &[u8]| {
                StoredVault::restore(
                    &folder.0,
                    config()?,
                    memory(),
                    sink(),
                    secret,
                    b"a new passphrase",
                    if same {
                        RestoreAnchor::Same(anchor.clone())
                    } else {
                        RestoreAnchor::New(anchor.clone())
                    },
                )
            };
            let number = anchor.number()?;
            assert_eq!(
                kind(restore(b"not the secret")),
                Some(ErrorKind::AuthenticationFailed)
            );
            assert_eq!(files(&folder.0)?, backup);
            // Stopped before the anchor moved.
            anchor.stuck.store(true, Ordering::Relaxed);
            assert!(restore(&recovery).is_err());
            anchor.stuck.store(false, Ordering::Relaxed);
            drop(restore(&recovery)?);
            assert_eq!(anchor.number()?, number + 2);
            let v = open_with(&folder.0, &anchor)?;
            assert!(v.unlock(PASSPHRASE).is_err());
            v.unlock(b"a new passphrase")?;
            let handle = v.open_object(&id, SecretClass::RecoverablePassword)?;
            assert_eq!(v.with_plaintext(handle, <[u8]>::to_vec)?, b"kept");
            drop(v);
            for old in [&backup, &present] {
                put(&folder.0, old)?;
                assert_eq!(
                    kind(open_with(&folder.0, &anchor)),
                    Some(ErrorKind::IntegrityFailure)
                );
            }
        }
        Ok(())
    }

    const RESTORED: &[u8] = b"the restored store's passphrase";

    fn restore_with(
        dir: &Path,
        recovery: &[u8],
        anchor: &Arc<FakeAnchor>,
    ) -> asr_core::Result<StoredVault> {
        restore_as(dir, recovery, RestoreAnchor::Same(anchor.clone()))
    }

    fn restore_as(
        dir: &Path,
        recovery: &[u8],
        anchor: RestoreAnchor,
    ) -> asr_core::Result<StoredVault> {
        StoredVault::restore(dir, config()?, memory(), sink(), recovery, RESTORED, anchor)
    }

    /// A restore that is told of no anchor ends nothing on the one that the backup's store had. It says so, as
    /// the store that it replaces still opens.
    #[test]
    fn a_restore_without_the_anchor_of_the_backup_is_recorded() -> TestResult {
        struct Kept(Mutex<Vec<SecurityEvent>>);
        impl EventSink for Kept {
            fn record(&self, event: &SecurityEvent) {
                self.0.lock().unwrap().push(*event);
            }
        }
        for anchored in [true, false] {
            let old = Folder::new("restore-unanchored-old")?;
            let anchor = FakeAnchor::new(1, 7);
            let new = if anchored {
                create_with(&old.0, &anchor)?
            } else {
                create(&old.0)?
            };
            let recovery = new.recovery_secret.expose().to_vec();
            drop(new);
            let place = copy_of(&old.0, "restore-unanchored")?;
            let before = anchor.number()?;
            let kept = Arc::new(Kept(Mutex::default()));
            let restored = StoredVault::restore(
                &place.0,
                config()?,
                memory(),
                kept.clone(),
                &recovery,
                RESTORED,
                RestoreAnchor::None,
            )?;
            drop(restored);
            let said = kept.0.lock().unwrap();
            let said = said.iter().filter(|event| {
                event.kind == EventKind::OperationRefused && event.context == ANCHOR_LEFT
            });
            assert_eq!(said.count(), usize::from(anchored));
            // The restored store has no anchor, and the other one goes on with its own.
            open(&place.0)?.unlock(RESTORED)?;
            assert_eq!(anchor.number()?, before);
            if anchored {
                open_with(&old.0, &anchor)?.unlock(PASSPHRASE)?;
            }
        }
        Ok(())
    }

    /// A folder with a copy of `from`'s record and keyring, and no objects.
    fn copy_of(from: &Path, name: &str) -> std::result::Result<Folder, Box<dyn std::error::Error>> {
        let to = Folder::new(name)?;
        std::fs::create_dir_all(&to.0)?;
        put(&to.0, &files(from)?)?;
        Ok(to)
    }

    /// A commit of the replaced store that stopped before the anchor moved has a number of
    /// its own, whichever step it stopped at.
    #[test]
    fn a_commit_that_stopped_before_a_restore_never_opens_after_it() -> TestResult {
        for step in 0..3u32 {
            let old = Folder::new("restore-stopped")?;
            let anchor = FakeAnchor::new(1, 7);
            let new = create_with(&old.0, &anchor)?;
            new.vault.unlock(PASSPHRASE)?;
            let backup = copy_of(&old.0, "restore-stopped-backup")?;
            {
                let _fail = FailStateWrites::after(step);
                anchor.stuck.store(true, Ordering::Relaxed);
                assert!(new.vault.rotate_key().is_err());
            }
            anchor.stuck.store(false, Ordering::Relaxed);
            let recovery = new.recovery_secret.expose().to_vec();
            drop(new);

            let restored = restore_with(&backup.0, &recovery, &anchor)?;
            assert_eq!(
                kind(open_with(&old.0, &anchor)),
                Some(ErrorKind::IntegrityFailure),
                "step {step}"
            );
            restored.unlock(RESTORED)?;
            restored.rotate_key()?;
            drop(restored);
            assert_eq!(
                kind(open_with(&old.0, &anchor)),
                Some(ErrorKind::IntegrityFailure),
                "step {step}"
            );
            drop(open_with(&backup.0, &anchor)?);
        }
        Ok(())
    }

    /// The replaced store was not closed. It can commit nothing after the restore, and what it
    /// writes when it tries does not open, now or after the restored store's next commit.
    #[test]
    fn a_store_left_open_during_a_restore_commits_nothing_more() -> TestResult {
        let old = Folder::new("restore-open")?;
        let anchor = FakeAnchor::new(1, 7);
        let new = create_with(&old.0, &anchor)?;
        new.vault.unlock(PASSPHRASE)?;
        let backup = copy_of(&old.0, "restore-open-backup")?;
        let recovery = new.recovery_secret.expose().to_vec();

        let restored = restore_with(&backup.0, &recovery, &anchor)?;
        assert!(new.vault.rotate_key().is_err());
        assert!(new.vault.rotate_key().is_err());
        drop(new);
        let refused = Some(ErrorKind::IntegrityFailure);
        assert_eq!(kind(open_with(&old.0, &anchor)), refused);
        restored.unlock(RESTORED)?;
        restored.rotate_key()?;
        assert_eq!(kind(open_with(&old.0, &anchor)), refused);
        drop(restored);
        drop(open_with(&backup.0, &anchor)?);
        Ok(())
    }

    /// The ways a restore can stop: the anchor's first move, the record, the anchor's second move. None
    /// lets the replaced store in once the first move is made, unless a commit of it had stopped too. Calling
    /// it again completes the restore, and that ends such a store as well.
    #[test]
    fn a_restore_that_stopped_at_any_step_is_completed_by_calling_it_again() -> TestResult {
        for allowed in 0..2u64 {
            let old = Folder::new("restore-steps")?;
            let anchor = FakeAnchor::new(1, 7);
            let new = create_with(&old.0, &anchor)?;
            let backup = copy_of(&old.0, "restore-steps-backup")?;
            let recovery = new.recovery_secret.expose().to_vec();
            drop(new);
            let before = anchor.number()?;
            anchor.moves_left.store(allowed, Ordering::Relaxed);
            assert!(restore_with(&backup.0, &recovery, &anchor).is_err());
            assert_eq!(anchor.number()?, before + allowed);
            anchor.moves_left.store(u64::MAX, Ordering::Relaxed);
            if allowed > 0 {
                assert_eq!(
                    kind(open_with(&old.0, &anchor)),
                    Some(ErrorKind::IntegrityFailure)
                );
            }
            drop(restore_with(&backup.0, &recovery, &anchor)?);
            assert_eq!(
                kind(open_with(&old.0, &anchor)),
                Some(ErrorKind::IntegrityFailure)
            );
            open_with(&backup.0, &anchor)?.unlock(RESTORED)?;
        }
        Ok(())
    }

    /// GHSA-49m7-f3mc-79hf.
    /// Whichever case the caller names, an anchor that serves another store stays where it is, and so does
    /// the folder.
    #[test]
    fn a_restore_checks_the_anchor_before_it_changes_anything() -> TestResult {
        let old = Folder::new("restore-which")?;
        let anchor = FakeAnchor::new(1, 7);
        let new = create_with(&old.0, &anchor)?;
        let recovery = new.recovery_secret.expose().to_vec();
        drop(new);
        let other = Folder::new("restore-which-other")?;
        let others = FakeAnchor::new(2, 40);
        drop(create_with(&other.0, &others)?);
        let unused = FakeAnchor::new(3, 90);
        let before = files(&old.0)?;

        let refused = [
            (
                RestoreAnchor::Same(others.clone()),
                ErrorKind::IntegrityFailure,
            ),
            (
                RestoreAnchor::Same(unused.clone()),
                ErrorKind::IntegrityFailure,
            ),
            (RestoreAnchor::New(others.clone()), ErrorKind::InvalidState),
            (RestoreAnchor::New(anchor.clone()), ErrorKind::InvalidState),
        ];
        for (named, error) in refused {
            let restored = restore_as(&old.0, &recovery, named);
            assert_eq!(kind(restored), Some(error));
            assert_eq!(files(&old.0)?, before);
        }
        assert_eq!(
            [anchor.number()?, others.number()?, unused.number()?],
            [8, 41, 90]
        );
        drop(open_with(&other.0, &others)?);

        // The right ones, and nobody said that they are.
        for named in [
            RestoreAnchor::Same(anchor.clone()),
            RestoreAnchor::New(unused.clone()),
        ] {
            for a in [&anchor, &unused] {
                a.unnamed.store(true, Ordering::Relaxed);
            }
            assert_eq!(
                kind(restore_as(&old.0, &recovery, named)),
                Some(ErrorKind::InvalidState)
            );
            assert_eq!(files(&old.0)?, before);
            assert_eq!([anchor.number()?, unused.number()?], [8, 90]);
            for a in [&anchor, &unused] {
                a.unnamed.store(false, Ordering::Relaxed);
            }
        }

        // A backup from before the store had an anchor is of no anchor.
        let plain = Folder::new("restore-which-plain")?;
        let new = create(&plain.0)?;
        let recovery = new.recovery_secret.expose().to_vec();
        drop(new);
        let same = restore_as(&plain.0, &recovery, RestoreAnchor::Same(others));
        assert_eq!(kind(same), Some(ErrorKind::UnsupportedFormat));
        drop(restore_as(
            &plain.0,
            &recovery,
            RestoreAnchor::New(unused.clone()),
        )?);
        open_with(&plain.0, &unused)?.unlock(RESTORED)?;
        Ok(())
    }

    /// With a new anchor, the ways to stop are before its first move, and between that and the second. However
    /// it is completed, what the first try wrote does not open afterwards, and neither does the backup.
    #[test]
    fn a_restore_with_a_new_anchor_that_stopped_can_be_completed() -> TestResult {
        for (allowed, moved) in [(0, false), (0, true), (1, false)] {
            let place = Folder::new("restore-new-steps")?;
            let new = create_with(&place.0, &FakeAnchor::new(1, 7))?;
            let recovery = new.recovery_secret.expose().to_vec();
            drop(new);
            let backup = files(&place.0)?;
            let anchor = FakeAnchor::new(2, 20);
            anchor.moves_left.store(allowed, Ordering::Relaxed);
            let restore = |named| restore_as(&place.0, &recovery, named);
            assert!(restore(RestoreAnchor::New(anchor.clone())).is_err());
            assert_eq!(anchor.number()?, 20 + allowed);
            // A record of the new anchor goes first: a move with none would leave an anchor that is not new,
            // and nothing for it to open or to go on from.
            let first = files(&place.0)?;
            assert_ne!(first.0, backup.0);
            anchor.moves_left.store(u64::MAX, Ordering::Relaxed);
            if allowed > 0 {
                // The anchor is not new now. With the backup in the folder again, nothing is completed.
                assert_eq!(
                    kind(restore(RestoreAnchor::New(anchor.clone()))),
                    Some(ErrorKind::InvalidState)
                );
                put(&place.0, &backup)?;
                assert_eq!(
                    kind(restore(RestoreAnchor::Same(anchor.clone()))),
                    Some(ErrorKind::IntegrityFailure)
                );
                put(&place.0, &first)?;
                drop(restore(RestoreAnchor::Same(anchor.clone()))?);
            } else {
                assert!(open_with(&place.0, &anchor).is_err());
                if moved {
                    // It stopped after the first move, and before the record that comes next.
                    anchor.raise(20)?;
                    assert!(open_with(&place.0, &anchor).is_err());
                    drop(restore(RestoreAnchor::Same(anchor.clone()))?);
                } else {
                    drop(restore(RestoreAnchor::New(anchor.clone()))?);
                }
            }
            open_with(&place.0, &anchor)?.unlock(RESTORED)?;
            for earlier in [&backup, &first] {
                put(&place.0, earlier)?;
                assert!(open_with(&place.0, &anchor).is_err(), "{allowed}");
            }
        }
        Ok(())
    }

    /// Someone puts back what the folder had at any moment of a restore with a new anchor that was called more
    /// than once, and after an abandoned one: only the last store opens.
    #[test]
    fn a_restore_called_again_ends_what_the_first_call_wrote() -> TestResult {
        let old = Folder::new("restore-again-old")?;
        let new = create_with(&old.0, &FakeAnchor::new(1, 7))?;
        let recovery = new.recovery_secret.expose().to_vec();
        drop(new);
        for another_store in [false, true] {
            let place = copy_of(&old.0, "restore-again")?;
            let anchor = FakeAnchor::new(2, 20);
            anchor.moves_left.store(0, Ordering::Relaxed);
            let restore = || restore_as(&place.0, &recovery, RestoreAnchor::New(anchor.clone()));
            let mut left = Vec::new();
            for _ in 0..3 {
                assert!(restore().is_err());
                left.push(files(&place.0)?);
            }
            anchor.moves_left.store(u64::MAX, Ordering::Relaxed);
            let other = Folder::new("restore-again-other")?;
            let (last, passphrase) = if another_store {
                drop(create_with(&other.0, &anchor)?);
                (&other.0, PASSPHRASE)
            } else {
                drop(restore()?);
                (&place.0, RESTORED)
            };
            let present = files(last)?;
            for earlier in &left {
                put(&place.0, earlier)?;
                assert!(open_with(&place.0, &anchor).is_err(), "{another_store}");
            }
            put(last, &present)?;
            open_with(last, &anchor)?.unlock(passphrase)?;
        }
        Ok(())
    }

    /// An anchor with no number before its own is refused before anything changes.
    #[test]
    fn a_restore_with_a_new_anchor_at_zero_changes_nothing() -> TestResult {
        let place = Folder::new("restore-zero")?;
        let new = create_with(&place.0, &FakeAnchor::new(1, 7))?;
        let recovery = new.recovery_secret.expose().to_vec();
        drop(new);
        let before = files(&place.0)?;
        let anchor = FakeAnchor::new(2, 0);
        let restored = restore_as(&place.0, &recovery, RestoreAnchor::New(anchor.clone()));
        assert_eq!(kind(restored), Some(ErrorKind::InvalidState));
        assert_eq!(files(&place.0)?, before);
        assert_eq!(anchor.number()?, 0);
        Ok(())
    }

    /// Once the vault is stored, its recovery secret is given out, also if the folder was renamed
    /// meanwhile and if the anchor did not move either.
    #[cfg(unix)]
    #[test]
    fn a_folder_renamed_as_a_vault_is_created_costs_no_recovery_secret() -> TestResult {
        for stuck in [false, true] {
            let place = Folder::new("create-renamed")?;
            let aside = Folder::new("create-renamed-aside")?;
            let anchor = FakeAnchor::new(1, 7);
            *anchor.renames.lock().unwrap() = Some((place.0.clone(), aside.0.clone()));
            anchor.stuck.store(stuck, Ordering::Relaxed);
            let new = create_with(&place.0, &anchor)?;
            assert_eq!(
                kind(new.vault.unlock(PASSPHRASE)),
                Some(ErrorKind::InvalidState)
            );
            let recovery = new.recovery_secret.expose().to_vec();
            drop(new);
            anchor.stuck.store(false, Ordering::Relaxed);
            let v = open_with(&aside.0, &anchor)?;
            v.reset_passphrase(&recovery, RESTORED)?;
            v.unlock(RESTORED)?;
        }
        Ok(())
    }

    /// A vault whose folder was renamed, with another in its place, writes nothing there.
    #[cfg(unix)]
    #[test]
    fn a_vault_whose_folder_was_replaced_writes_nothing_in_the_new_one() -> TestResult {
        for anchored in [true, false] {
            let place = Folder::new("replaced")?;
            let anchor = FakeAnchor::new(1, 7);
            let new = if anchored {
                create_with(&place.0, &anchor)?
            } else {
                create(&place.0)?
            };
            new.vault.unlock(PASSPHRASE)?;
            let id = new
                .vault
                .encrypt(SecretClass::RecoverablePassword, b"kept")?;
            let recovery = new.recovery_secret.expose().to_vec();
            let backup = copy_of(&place.0, "replaced-backup")?;
            let aside = Folder::new("replaced-aside")?;
            std::fs::rename(&place.0, &aside.0)?;
            std::fs::rename(&backup.0, &place.0)?;

            let restored = StoredVault::restore(
                &place.0,
                config()?,
                memory(),
                sink(),
                &recovery,
                RESTORED,
                if anchored {
                    RestoreAnchor::Same(anchor.clone())
                } else {
                    RestoreAnchor::None
                },
            )?;
            let listing = |dir: &Path| -> std::io::Result<_> {
                Ok((files(dir)?, std::fs::read_dir(dir.join(OBJECTS))?.count()))
            };
            let present = listing(&place.0)?;
            let unchanged = |what: &str| -> std::io::Result<()> {
                assert!(listing(&place.0)? == present, "{what} wrote there");
                Ok(())
            };
            let replaced = |r: asr_core::Result<()>, what: &str| {
                assert_eq!(
                    r.map_err(|e| (e.kind(), e.context())).err(),
                    Some((ErrorKind::InvalidState, "the vault folder was replaced")),
                    "{what}"
                );
            };
            let v = &new.vault;
            let late = v.rotate_key().map(drop);
            unchanged("rotate")?;
            replaced(late, "rotate");
            let late = v.encrypt(SecretClass::RecoverablePassword, b"late");
            unchanged("encrypt")?;
            replaced(late.map(drop), "encrypt");
            let late = v.open_object(&id, SecretClass::RecoverablePassword);
            replaced(late.map(drop), "open object");
            replaced(v.object_ids().map(drop), "object ids");
            replaced(v.reset_passphrase(&recovery, b"late"), "reset");
            replaced(v.unlock(b"a guess"), "unlock");
            // The counts of this vault do not go into the other's record either.
            v.quarantine("test")?;
            assert!(!v.counters_stored());
            drop(new);
            unchanged("quarantine and drop")?;
            drop(restored);
            if anchored {
                open_with(&place.0, &anchor)?.unlock(RESTORED)?;
            } else {
                open(&place.0)?.unlock(RESTORED)?;
            }
        }
        Ok(())
    }
}
