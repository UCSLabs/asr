// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! A vault: one product's secrets in one trust domain, behind the security state machine.
//!
//! - Created or opened `SEALED`. [`Vault::unlock`] derives the unlock key (Argon2id), opens the
//!   keyring and moves to `OPERATIONAL`; a wrong passphrase moves back to `SEALED` and counts a
//!   failure (an error that is not an authentication failure does not count). Reaching the policy's failure limit quarantines the vault: only the recovery
//!   secret opens it again ([`Vault::recover`]).
//! - Decrypted secrets stay inside the vault, in locked, zeroised buffers, behind opaque
//!   [`SecretHandle`]s. A handle is bound to this vault instance and to the epoch it was issued
//!   in, so sealing invalidates every handle for good (INV-009, INV-019).
//! - Sealing, expiry, quarantine and shutdown drop the keyring and every decrypted secret under
//!   the state machine's exclusive lock, after in-flight operations finish (INV-007).
//! - An object that fails authentication, or belongs to another vault, product or domain, is a
//!   verified integrity failure. The vault answers as its policy says (reject, seal or
//!   quarantine) and never deletes anything (INV-010).
//! - With a [`CounterStore`] attached ([`Vault::attach_counter_store`]), the failure count, the
//!   quarantine and the wrap counts outlive the process. A count that limits something is written
//!   before the thing it limits happens: an unlock attempt is counted before the credential is
//!   tried, and a wrap before the key is used. A quarantine is written as soon as it happens, and
//!   a reset after it happens. A failed write never leaves the stored count lower than the real one.
//!   A write that failed is tried again by the next call that changes the vault's state or starts
//!   an operation, and by [`Vault::write_counters`]; until one succeeds,
//!   [`Vault::counters_stored`] is false, and [`Vault::shutdown`] returns the store's error, so a
//!   quarantine the store missed is not lifted by a restart unless the store fails until the
//!   process stops.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use asr_core::{
    Epoch, Error, ErrorKind, EventKind, EventSink, Identifier, Lifecycle, OperationGuard, Result,
    SecurityEvent, SecurityScope, State, Transition,
};
use asr_crypto::kdf::Argon2idParams;
use asr_crypto::sign::{MlDsa87SigningKey, MlDsa87VerifyingKey, SignatureContext};
use asr_memory::{SecretBuf, SensitiveMemory};

use crate::class::SecretClass;
use crate::keyring::{self, Keyring};
use crate::object::{self, OBJECT_ID_LEN, ObjectHeader};

/// What the vault does on a verified integrity failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntegrityResponse {
    /// Refuse the operation only.
    Reject,
    /// Refuse it and seal the vault.
    Seal,
    /// Refuse it and quarantine the vault until an authorised recovery.
    Quarantine,
}

/// The most wraps one vault-key version may allow, 2^32. Each wrap uses a random 96-bit
/// AES-256-GCM-SIV nonce under that key, and `asr-crypto` relies on staying within 2^32 messages
/// per key (see the module documentation of its `aead` module, and RFC 8452 section 9) to keep the
/// chance of a repeated nonce negligible. A repeat under GCM-SIV would reveal only whether the same
/// data key was wrapped twice under the same associated data. Unlike GCM, its keystream starts
/// from the tag, which depends on the data key, so two different data keys wrapped under one nonce
/// do not share a keystream and their XOR does not leak (RFC 8452 section 9;
/// `a_repeated_nonce_reveals_only_that_the_message_repeated` in `asr-crypto`). So this is a bound
/// on exposure, not the only guard.
pub const MAX_WRAPS_PER_KEY: u64 = 1 << 32;

/// A vault's settings. Map them from the product's verified policy.
#[derive(Clone, Debug)]
pub struct VaultConfig {
    /// The product and trust domain every key and object is bound to.
    pub scope: SecurityScope,
    /// The vault's name, unique within the product.
    pub vault: Identifier,
    /// The policy in force, recorded in each object header.
    pub policy: Identifier,
    /// Argon2id cost for new keyrings.
    pub kdf: Argon2idParams,
    /// Wraps allowed under one vault-key version in this process before rotation is required.
    /// At least 1 and at most [`MAX_WRAPS_PER_KEY`]. `create` and `open` refuse 0 with
    /// [`ErrorKind::InvalidArgument`] (no `encrypt` could ever succeed) and a larger value with
    /// [`ErrorKind::PolicyViolation`] (beyond the random-nonce bound).
    pub max_wraps_per_key: u64,
    /// Consecutive failed unlocks before quarantine.
    pub auth_failure_limit: u32,
    /// Seal after this long without an operation.
    pub idle_timeout: Duration,
    /// Seal this long after unlock, whatever the activity.
    pub max_session: Duration,
    /// The answer to a verified integrity failure.
    pub on_integrity_failure: IntegrityResponse,
}

/// The counters a vault keeps across restarts through a [`CounterStore`]. Not secret.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultCounters {
    /// Failed attempts at the passphrase (and at the recovery secret from `SEALED`) since the
    /// last success, counting an attempt in progress as failed. An attempt whose credential
    /// opened its wrap but whose keyring body then failed authentication (verified tampering)
    /// counts too, and is answered as `on_integrity_failure` says as well.
    pub failures: u32,
    /// Whether the vault is quarantined.
    pub quarantined: bool,
    /// Wraps made under each vault-key version that the keyring still holds.
    pub wraps: BTreeMap<u32, u64>,
}

/// Where a vault writes its [`VaultCounters`], so that a restart or a second instance of the
/// same stored vault does not start from zero. `asr-storage` provides one.
///
/// The vault calls [`CounterStore::persist`] while it holds its own lock, so the writes reach the
/// store in the order the counts changed. An implementation must not call back into the vault.
///
/// **A failed write is retried.** After `persist` fails, the vault calls it again with the
/// counters it holds then: at the start of each later call that changes its state or starts an
/// operation, from [`Vault::write_counters`] and [`Vault::shutdown`] (and, in `asr-storage`, when a
/// `StoredVault` is dropped), until one succeeds. A store must accept the same counters again, and
/// counters lower than those of the write that failed: an unlock attempt whose count could not be
/// written is refused untried, and a reset lowers the failure count. Each retry is one more
/// write, made with the vault's lock held, so while the store keeps failing every operation, a
/// read included, waits for one ([`Vault::write_counters`]).
pub trait CounterStore: Send + Sync {
    /// Write `counters` durably, and return only once they are written. Each call holds every
    /// counter the vault keeps, not a change to the last ones.
    ///
    /// # Errors
    ///
    /// Any failure to write. The vault then refuses the operation the count was for (an unlock
    /// attempt, a wrap), or records the failure as an event when the count went down or the vault
    /// was quarantined. Either way it calls `persist` again later (above).
    fn persist(&self, counters: &VaultCounters) -> Result<()>;
}

/// An opaque reference to a decrypted secret held inside a vault. Not secret itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecretHandle {
    vault: u64,
    id: u64,
    epoch: Epoch,
}

struct Slot {
    class: SecretClass,
    object_id: [u8; OBJECT_ID_LEN],
    epoch: Epoch,
    buf: SecretBuf,
}

#[derive(Default)]
struct Inner {
    keyring: Option<Keyring>,
    /// The stored keyring. Written only through [`Inner::set_stored`].
    stored: Vec<u8>,
    /// Raised on every write of `stored`, on every quarantine, on every recovery from one, and
    /// whenever a call enters `AUTHENTICATING`. A call that reads the keyring, works on it without
    /// the lock and commits later (unlock, a credential change, recovery) commits only if it is
    /// unchanged: else the keyring or the vault's history moved under it, even if the state reads
    /// the same again. A call in `AUTHENTICATING` leaves it, whether it succeeded or failed, only
    /// if it is unchanged: else the `AUTHENTICATING` it would leave is another call's.
    generation: u64,
    handles: BTreeMap<u64, Arc<Slot>>,
    next_handle: u64,
    wraps: BTreeMap<u32, u64>,
    failures: u32,
    /// An unlock or reset attempt is in progress, and was counted as failed in the store.
    attempt: bool,
    /// The vault is quarantined; set and cleared with the transitions.
    quarantined: bool,
    unlocked_at: Option<Stamp>,
    last_used: Option<Stamp>,
}

/// A moment, read on two clocks. `Instant` is monotonic but does not count time the machine spent
/// suspended (Linux, macOS); the wall clock does, but can be set back. A session expires when
/// either clock says its limit has passed, and a wall clock that went backwards counts as zero.
#[derive(Clone, Copy, Debug)]
struct Stamp {
    mono: Instant,
    wall: SystemTime,
}

impl Stamp {
    /// How long ago `self` was, as `now` sees it: the larger of the two clocks' answers.
    fn elapsed(self, now: Self) -> Duration {
        let mono = now.mono.saturating_duration_since(self.mono);
        let wall = now.wall.duration_since(self.wall).unwrap_or(Duration::ZERO);
        mono.max(wall)
    }
}

impl Inner {
    fn set_stored(&mut self, bytes: Vec<u8>) {
        self.stored = bytes;
        self.generation = self.generation.wrapping_add(1);
    }

    /// Refuse a commit built from the keyring at `generation` if it has moved since, and say so
    /// in `stale`.
    fn still(&self, generation: u64, stale: &Cell<bool>) -> Result<()> {
        if self.generation == generation {
            Ok(())
        } else {
            stale.set(true);
            Err(Error::new(
                ErrorKind::InvalidState,
                "the keyring changed during the call",
            ))
        }
    }

    fn clear_session(&mut self) {
        // Dropping the keyring and the slots zeroises every key and secret they hold.
        self.keyring = None;
        self.handles.clear();
        self.unlocked_at = None;
        self.last_used = None;
    }

    /// The counters as a store should hold them now: an attempt in progress counts as failed.
    fn counters(&self) -> VaultCounters {
        VaultCounters {
            failures: self.failures.saturating_add(u32::from(self.attempt)),
            quarantined: self.quarantined,
            wraps: self.wraps.clone(),
        }
    }
}

/// While a credential change from `SEALED` lends a new recovery secret to the caller's
/// `deliver`, the vault is `AUTHENTICATING` with the attempt counted. If `deliver` unwinds, this
/// takes the vault back to `SEALED` and the attempt back out of the count, as a `deliver` error
/// does, so a caught panic leaves no vault stuck in `AUTHENTICATING`. Disarmed once `deliver`
/// returns.
struct Unjudged<'a> {
    vault: &'a Vault,
    context: &'static str,
    generation: u64,
    armed: bool,
}

impl Drop for Unjudged<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // Nothing here panics: the vault's lock recovers from poisoning, and a sink must not
        // panic (`EventSink`). The error goes nowhere: the panic carries on to the caller.
        let _ = self.vault.refuse_unjudged(
            Error::new(
                ErrorKind::InvalidState,
                "the new recovery secret's delivery panicked",
            ),
            self.context,
            self.generation,
        );
    }
}

/// Call `deliver` with `secret`, the first time only.
fn once(deliver: &mut Option<impl FnOnce(&[u8]) -> Result<()>>, secret: &[u8]) -> Result<()> {
    deliver.take().map_or(
        Err(Error::new(
            ErrorKind::InvalidState,
            "recovery secret given twice",
        )),
        |deliver| deliver(secret),
    )
}

/// A credential change: what proves it, and what it sets. Holds borrowed secrets, so it has no
/// `Debug`.
enum Change<'a> {
    /// [`Vault::reset_passphrase`].
    Passphrase {
        recovery_secret: &'a [u8],
        new_passphrase: &'a [u8],
    },
    /// [`Vault::reset_passphrase_and_recovery_secret`].
    Both {
        recovery_secret: &'a [u8],
        new_passphrase: &'a [u8],
    },
    /// [`Vault::change_recovery_secret`].
    Recovery { passphrase: &'a [u8] },
}

impl Change<'_> {
    const fn context(&self) -> &'static str {
        match self {
            Self::Passphrase { .. } => "reset passphrase",
            Self::Both { .. } => "reset passphrase and recovery secret",
            Self::Recovery { .. } => "change recovery secret",
        }
    }

    const fn proved_by_recovery(&self) -> bool {
        !matches!(self, Self::Recovery { .. })
    }

    const fn sets_passphrase(&self) -> bool {
        !matches!(self, Self::Recovery { .. })
    }

    const fn sets_recovery_secret(&self) -> bool {
        !matches!(self, Self::Passphrase { .. })
    }
}

/// One vault.
pub struct Vault {
    config: VaultConfig,
    instance: u64,
    memory: SensitiveMemory,
    lifecycle: Lifecycle,
    inner: Mutex<Inner>,
    /// Set once, by [`Vault::attach_counter_store`].
    counter_store: OnceLock<Arc<dyn CounterStore>>,
    /// The last write to the counter store failed, so the store may hold counters behind the
    /// vault's, a quarantine included. Set and cleared only by [`Vault::persist`], which runs with
    /// `inner` locked. [`Vault::counters_stored`] reads it under the lock; [`Vault::write_counters`]
    /// reads it once without the lock, to skip the lock when nothing is to be written, and again
    /// under the lock before it writes. A write that fails after the first read is left for the
    /// next call. The first write, in [`Vault::attach_counter_store`], calls the store directly,
    /// not through `persist`, and never sets this: if it fails, the store is not attached.
    counters_behind: AtomicBool,
    /// Added to every wall-clock reading; only [`Vault::advance_wall_clock_for_tests`] sets it.
    wall_skew_ms: AtomicU64,
}

impl core::fmt::Debug for Vault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Vault")
            .field("vault", &self.config.vault.as_str())
            .field("state", &self.lifecycle.state())
            .finish_non_exhaustive()
    }
}

/// What [`Vault::create`] returns.
pub struct NewVault {
    /// The vault, `SEALED`.
    pub vault: Vault,
    /// The recovery secret. Show it to the user once; never store it beside the keyring.
    pub recovery_secret: SecretBuf,
}

impl core::fmt::Debug for NewVault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NewVault")
            .field("vault", &self.vault)
            .finish_non_exhaustive()
    }
}

impl Vault {
    fn new(config: VaultConfig, memory: SensitiveMemory, sink: Arc<dyn EventSink>) -> Result<Self> {
        config.kdf.validate()?;
        if config.max_wraps_per_key == 0 {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "max_wraps_per_key must be at least 1",
            ));
        }
        if config.max_wraps_per_key > MAX_WRAPS_PER_KEY {
            return Err(Error::new(
                ErrorKind::PolicyViolation,
                "max_wraps_per_key above the random-nonce bound",
            ));
        }
        let instance = u64::from_be_bytes(asr_crypto::random::array()?);
        Ok(Self {
            config,
            instance,
            memory,
            lifecycle: Lifecycle::new(sink),
            inner: Mutex::new(Inner::default()),
            counter_store: OnceLock::new(),
            counters_behind: AtomicBool::new(false),
            wall_skew_ms: AtomicU64::new(0),
        })
    }

    fn now(&self) -> Stamp {
        let wall = SystemTime::now();
        let skew = Duration::from_millis(self.wall_skew_ms.load(Ordering::SeqCst));
        Stamp {
            mono: Instant::now(),
            wall: wall.checked_add(skew).unwrap_or(wall),
        }
    }

    /// Make the wall clock this vault reads run `by` ahead, as if the machine had been suspended
    /// for that long (the monotonic clock does not move). For tests only: it can only make
    /// sessions expire sooner, never later.
    #[doc(hidden)]
    pub fn advance_wall_clock_for_tests(&self, by: Duration) {
        let ms = u64::try_from(by.as_millis()).unwrap_or(u64::MAX);
        let _ = self
            .wall_skew_ms
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                Some(v.saturating_add(ms))
            });
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        // A panic while holding this lock cannot leave a half-written key: keys are replaced
        // whole. Recover the guard rather than lose the ability to seal.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The stored keyring and its generation, read together.
    fn snapshot(&self) -> (Vec<u8>, u64) {
        let inner = self.inner();
        (inner.stored.clone(), inner.generation)
    }

    /// A commit returned `error`. If it was refused because the keyring moved under the call
    /// (`stale`), record that; a refused transition the lifecycle has recorded already.
    fn refuse_stale(&self, error: Error, context: &'static str, stale: &Cell<bool>) -> Error {
        if stale.get() {
            self.record(EventKind::OperationRefused, Some(error.kind()), context);
        }
        error
    }

    fn initialise(&self, init: impl FnOnce(&mut Inner) -> Result<()>) -> Result<()> {
        self.lifecycle
            .apply(Transition::BeginInitialisation, "vault initialisation")?;
        let result = init(&mut self.inner());
        let next = if result.is_ok() {
            Transition::InitialisationSucceeded
        } else {
            Transition::InitialisationFailed
        };
        self.lifecycle
            .apply_with(next, "vault initialisation", || {
                self.inner().clear_session()
            })?;
        result
    }

    /// Create a new vault with a passphrase. Returns it `SEALED`, with the recovery secret.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if `max_wraps_per_key` is 0;
    /// [`ErrorKind::PolicyViolation`] if `max_wraps_per_key` is above [`MAX_WRAPS_PER_KEY`]. Other
    /// policy, memory or crypto errors; the vault is then shut down.
    pub fn create(
        config: VaultConfig,
        memory: SensitiveMemory,
        sink: Arc<dyn EventSink>,
        passphrase: &[u8],
    ) -> Result<NewVault> {
        let vault = Self::new(config, memory, sink)?;
        let mut recovery = None;
        vault.initialise(|inner| {
            let (_keyring, stored, secret) = Keyring::create(
                &vault.memory,
                &vault.config.scope,
                &vault.config.vault,
                vault.config.kdf,
                passphrase,
            )?;
            inner.set_stored(stored);
            recovery = Some(secret);
            Ok(())
        })?;
        let recovery_secret =
            recovery.ok_or(Error::new(ErrorKind::CryptoFailure, "vault creation"))?;
        Ok(NewVault {
            vault,
            recovery_secret,
        })
    }

    /// Open an existing vault from its stored keyring. Returns it `SEALED`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] for a malformed keyring; [`ErrorKind::IntegrityFailure`] if
    /// the keyring belongs to another vault, product or trust domain;
    /// [`ErrorKind::PolicyViolation`] if the keyring's memory, or its memory times passes, is
    /// above the policy's, or if `max_wraps_per_key` is above [`MAX_WRAPS_PER_KEY`];
    /// [`ErrorKind::InvalidArgument`] if `max_wraps_per_key` is 0.
    pub fn open(
        config: VaultConfig,
        memory: SensitiveMemory,
        sink: Arc<dyn EventSink>,
        stored: &[u8],
    ) -> Result<Self> {
        let vault = Self::new(config, memory, sink)?;
        vault.initialise(|inner| {
            let parsed = keyring::parse(stored)?;
            let h = &parsed.header;
            if h.domain != vault.config.scope.domain()
                || &h.product != vault.config.scope.product()
                || h.vault != vault.config.vault
            {
                return Err(Error::new(
                    ErrorKind::IntegrityFailure,
                    "keyring belongs to another vault",
                ));
            }
            // The cost is authenticated by the passphrase wrap, so it cannot be lowered unnoticed,
            // but it is read before anything is verified. The parser already refused a cost below
            // the floor or above the ceilings on every axis; refusing a cost above the policy's
            // memory, or its memory times passes, stops a stored keyring from making one unlock
            // allocate or run longer than the policy allows. A cheaper keyring is an older, weaker
            // one: it opens, and the next unlock upgrades it to the policy's exact cost.
            if !kdf_within(&parsed.header.kdf, &vault.config.kdf) {
                return Err(Error::new(
                    ErrorKind::PolicyViolation,
                    "keyring KDF memory or work above the policy",
                ));
            }
            inner.set_stored(stored.to_vec());
            Ok(())
        })?;
        Ok(vault)
    }

    /// The current state.
    #[must_use]
    pub fn state(&self) -> State {
        self.lifecycle.state()
    }

    /// The stored keyring, to persist. It changes on rotation.
    #[must_use]
    pub fn stored_keyring(&self) -> Vec<u8> {
        self.inner().stored.clone()
    }

    /// Keep this vault's counters in `store` from now on, starting from `stored`, the counters it
    /// last held for this vault. Call it once, right after [`Self::create`] or [`Self::open`] and
    /// before any other use.
    ///
    /// The counters are merged, never lowered: the larger failure count, the larger wrap count of
    /// each key version, and quarantined if either side is. The merged counters are written to
    /// `store` before it is attached. If they say quarantined, or the failure count has reached
    /// the policy's limit, the vault moves to `QUARANTINED` (only the recovery secret opens it).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidState`] unless `SEALED`, or if a store is already attached; the
    /// store's own error if the first write fails, and the store is then not attached. If the
    /// merged counters call for quarantine and the state machine refuses it (the state changed
    /// meanwhile), that error is returned with the store already attached and the merged
    /// counters, quarantine included, already written: the vault is quarantined on its next
    /// start.
    pub fn attach_counter_store(
        &self,
        store: Arc<dyn CounterStore>,
        stored: &VaultCounters,
    ) -> Result<()> {
        if self.state() != State::Sealed {
            return Err(Error::new(
                ErrorKind::InvalidState,
                "attach the counter store to a sealed vault",
            ));
        }
        if self.counter_store.get().is_some() {
            return Err(Error::new(
                ErrorKind::InvalidState,
                "a counter store is already attached",
            ));
        }
        let quarantine = {
            let mut inner = self.inner();
            let mut merged = inner.counters();
            merged.failures = merged.failures.max(stored.failures);
            for (version, count) in &stored.wraps {
                let used = merged.wraps.entry(*version).or_insert(0);
                *used = (*used).max(*count);
            }
            // A limit of 0 is reached by the first failure, as in `fail_authenticating`.
            merged.quarantined |=
                stored.quarantined || merged.failures >= self.config.auth_failure_limit.max(1);
            store.persist(&merged)?;
            self.counter_store.set(store).map_err(|_| {
                Error::new(
                    ErrorKind::InvalidState,
                    "a counter store is already attached",
                )
            })?;
            inner.failures = merged.failures;
            inner.wraps = merged.wraps;
            merged.quarantined
        };
        if quarantine {
            self.seal_with(Transition::VerifiedCriticalFailure, "stored quarantine")?;
        }
        Ok(())
    }

    /// Write `counters` to the attached store, if there is one, and note whether the store now
    /// holds them. Call it with `inner` locked, so writes reach the store in the order the counts
    /// changed and `counters_behind` follows the last of them.
    fn persist(&self, counters: &VaultCounters) -> Result<()> {
        let Some(store) = self.counter_store.get() else {
            return Ok(());
        };
        let written = store.persist(counters);
        self.counters_behind
            .store(written.is_err(), Ordering::SeqCst);
        written
    }

    /// Whether the counter store holds the vault's counters: true unless the last write to it
    /// failed and no later write has succeeded. Always true with no store attached.
    ///
    /// While it is false the store may lack a quarantine, and a restart would lift it. Call
    /// [`Self::write_counters`] until it succeeds before the process stops.
    #[must_use]
    pub fn counters_stored(&self) -> bool {
        let _inner = self.inner();
        !self.counters_behind.load(Ordering::SeqCst)
    }

    /// Write the counters again if the last write to the counter store failed: the failure count,
    /// the quarantine and the wrap counts as the vault holds them now. Works in every state,
    /// `SHUTDOWN` included. Nothing is written when the store already holds them.
    ///
    /// The vault also tries this itself at the start of each call that changes its state or
    /// starts an operation, but it gives up silently there; this returns the store's error.
    ///
    /// That has a cost while the store keeps failing: every such call, the reads among them
    /// ([`Self::with_plaintext`], [`Self::sign`], [`Self::describe`]), first makes one write to the
    /// store, with the vault's lock held, so calls wait for it one at a time. With
    /// `asr-storage`'s store that is a flushed write of the state record. Once a write succeeds,
    /// calls write nothing more than before.
    ///
    /// # Errors
    ///
    /// The store's error if the write fails again.
    pub fn write_counters(&self) -> Result<()> {
        // Most calls find nothing to write: skip the lock then. A write that fails after this
        // check is seen by the next call.
        if !self.counters_behind.load(Ordering::SeqCst) {
            return Ok(());
        }
        let inner = self.inner();
        if !self.counters_behind.load(Ordering::SeqCst) {
            return Ok(());
        }
        self.persist(&inner.counters())
    }

    /// [`Self::write_counters`] for the calls that try it on their way in: a failure was already
    /// recorded when the first write failed, so another is neither recorded nor returned.
    fn catch_up(&self) {
        let _ = self.write_counters();
    }

    /// Write the counters after a reset or a quarantine. A failure is recorded as an
    /// [`EventKind::OperationRefused`] event under `context` and is not returned: the stored
    /// counters are then higher than the real ones (a reset was not written) or the quarantine is
    /// not stored, which a restart would turn into quarantine again only if the failure limit
    /// was the cause. The next call that tries [`Self::write_counters`] writes them again.
    fn persist_now(&self, context: &'static str) {
        if self.counter_store.get().is_none() {
            return;
        }
        let inner = self.inner();
        if let Err(error) = self.persist(&inner.counters()) {
            drop(inner);
            self.record(EventKind::OperationRefused, Some(error.kind()), context);
        }
    }

    /// Enter `AUTHENTICATING` for one call. The commit raises the generation and reads it with
    /// the stored keyring, so that each later step of the call can tell whether `AUTHENTICATING`
    /// is still its own: a quarantine, a write of the keyring, a recovery or another call's entry
    /// raises it again.
    fn begin_authenticating(&self, context: &'static str) -> Result<(Vec<u8>, u64)> {
        let mut read = (Vec::new(), 0);
        self.lifecycle
            .apply_with(Transition::BeginUnlock, context, || {
                let mut inner = self.inner();
                inner.generation = inner.generation.wrapping_add(1);
                read = (inner.stored.clone(), inner.generation);
            })?;
        #[cfg(test)]
        tests::pause_entered();
        Ok(read)
    }

    /// Leave `AUTHENTICATING` by `transition`, for the call that entered it at `generation`,
    /// with `update` applied to the counters in the same commit. Refused, with nothing changed
    /// and an [`EventKind::OperationRefused`] event, if the call was overtaken: the
    /// `AUTHENTICATING` it would end, and the attempt it would clear, are then another call's.
    /// Entering `QUARANTINED` is written to the counter store as soon as the transition is done.
    fn leave_authenticating(
        &self,
        generation: u64,
        transition: Transition,
        context: &'static str,
        update: impl FnOnce(&mut Inner),
    ) -> Result<State> {
        let stale = Cell::new(false);
        let state = self
            .lifecycle
            .try_apply_with(transition, context, || {
                let mut inner = self.inner();
                inner.still(generation, &stale)?;
                update(&mut inner);
                inner.clear_session();
                if transition == Transition::VerifiedCriticalFailure {
                    inner.quarantined = true;
                    inner.generation = inner.generation.wrapping_add(1);
                }
                Ok(())
            })
            .map_err(|error| self.refuse_stale(error, context, &stale))?;
        if state == State::Quarantined {
            self.persist_now("quarantine not stored");
        }
        Ok(state)
    }

    /// Count an unlock or reset attempt as failed in the store before the credential is tried, so
    /// that stopping the process mid-attempt cannot hide a guess. Call it in `AUTHENTICATING`,
    /// entered at `generation`; [`ErrorKind::InvalidState`], with nothing counted, if that is no
    /// longer the call's.
    fn begin_attempt(&self, generation: u64) -> Result<()> {
        let mut inner = self.inner();
        inner.still(generation, &Cell::new(false))?;
        inner.attempt = true;
        let counters = inner.counters();
        if let Err(error) = self.persist(&counters) {
            inner.attempt = false;
            return Err(error);
        }
        Ok(())
    }

    /// The credential was right, but another thread moved the vault on (a quarantine, a
    /// shutdown) before the success could be applied. The attempt stops counting in memory; the
    /// store is not written. That transition has already stored its own counters, the attempt
    /// counted among them, and a write from here would lower them. The store errs high until the
    /// vault's next write (`recover` resets the count anyway).
    fn forget_attempt(&self) {
        self.inner().attempt = false;
    }

    /// [`Self::forget_attempt`] after a commit was refused, unless it was refused as `stale`: the
    /// call's own `AUTHENTICATING` was ended, and the attempt now pending is another call's, which
    /// must still count if the process stops before that call is judged.
    fn forget_stale_attempt(&self, stale: &Cell<bool>) {
        if !stale.get() {
            self.forget_attempt();
        }
    }

    /// Unlock or reset could not count the attempt: back to `SEALED` with nothing tried, and one
    /// [`EventKind::OperationRefused`] event. If the call was overtaken, the refused commit back
    /// to `SEALED` has recorded it already.
    fn refuse_attempt(&self, error: Error, context: &'static str, generation: u64) -> Error {
        match self.leave_authenticating(
            generation,
            Transition::AuthenticationFailed,
            "attempt not counted",
            |_| {},
        ) {
            Ok(_) => {
                self.record(EventKind::OperationRefused, Some(error.kind()), context);
                error
            }
            Err(e) => e,
        }
    }

    fn record(&self, kind: EventKind, error: Option<ErrorKind>, context: &'static str) {
        self.lifecycle.sink().record(&SecurityEvent {
            kind,
            capability: None,
            error,
            context,
        });
    }

    /// Apply a transition that drops the session. Entering `QUARANTINED` is written to the
    /// counter store as soon as the transition is done.
    fn seal_with(&self, transition: Transition, context: &'static str) -> Result<State> {
        let state = self.lifecycle.apply_with(transition, context, || {
            let mut inner = self.inner();
            inner.clear_session();
            if transition == Transition::VerifiedCriticalFailure {
                inner.quarantined = true;
                // A call begun before the quarantine must not commit after it.
                inner.generation = inner.generation.wrapping_add(1);
            }
        })?;
        if state == State::Quarantined {
            self.persist_now("quarantine not stored");
        }
        Ok(state)
    }

    /// Bring an opened keyring's passphrase cost up to the policy's, when it differs. Returns the
    /// new stored bytes if `rewrap` succeeded (the keyring has then adopted the new slots). A
    /// failed or impossible upgrade never fails the unlock: the keyring stays as it was, and the
    /// skip is recorded as an [`EventKind::OperationRefused`] event so an operator can see a vault
    /// left at a weaker cost than the policy's. `rewrap` is the re-wrap itself, passed in so a
    /// test can make it fail.
    fn upgrade_cost(
        &self,
        keyring: &mut Keyring,
        rewrap: impl FnOnce(&Keyring) -> Result<(keyring::Slots, Vec<u8>)>,
    ) -> Option<Vec<u8>> {
        if keyring.kdf() == self.config.kdf {
            return None;
        }
        match rewrap(keyring) {
            Ok((slots, bytes)) => {
                keyring.adopt(slots);
                Some(bytes)
            }
            Err(error) => {
                self.record(
                    EventKind::OperationRefused,
                    Some(error.kind()),
                    "passphrase cost upgrade skipped",
                );
                None
            }
        }
    }

    /// Unlock with the passphrase. If the keyring's passphrase cost is below the policy's, a
    /// successful unlock re-wraps the passphrase slot at the policy's cost; persist
    /// [`Self::stored_keyring`] afterwards (it is unchanged when nothing needed upgrading).
    /// When the cost differs from the policy's and the upgrade does not happen (the re-wrap
    /// failed), an [`EventKind::OperationRefused`] event ("passphrase cost upgrade skipped", with
    /// the error kind) is recorded and the unlock still succeeds.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::AuthenticationFailed`] for a wrong passphrase (the vault stays `SEALED`, or is
    /// quarantined, in the same transition, at the failure limit); [`ErrorKind::InvalidState`]
    /// unless `SEALED`. Any other error (a resource limit, a refused memory lock, a platform
    /// fault) leaves the vault `SEALED` and does not count as a failed attempt. With a counter
    /// store attached, the attempt is written to it before the passphrase is tried; if that write
    /// fails, the store's error is returned, the vault stays `SEALED` and the passphrase is not
    /// tried. [`ErrorKind::InvalidState`], with nothing installed or counted, if a quarantine or a
    /// write of the keyring (a credential change) came while the passphrase was tried, right or
    /// wrong: the keyring it opened is no longer the vault's, and the `AUTHENTICATING` it would
    /// leave may be another call's.
    pub fn unlock(&self, passphrase: &[u8]) -> Result<()> {
        self.catch_up();
        let (stored, generation) = self.begin_authenticating("unlock")?;
        if let Err(error) = self.begin_attempt(generation) {
            return Err(self.refuse_attempt(error, "unlock", generation));
        }
        let opened = keyring::parse(&stored)
            .and_then(|parsed| Keyring::open_with_passphrase(&self.memory, &parsed, passphrase));
        #[cfg(test)]
        tests::pause();
        match opened {
            Ok(mut keyring) => {
                let mut upgraded = self.upgrade_cost(&mut keyring, |k| {
                    k.with_new_cost(&self.memory, passphrase, self.config.kdf)
                });
                let mut slot = Some(keyring);
                // The keyring was opened without the lock: it is installed only if it is still the
                // vault's, so an unlock that a quarantine or a reset overtook cannot bring back the
                // keyring they replaced.
                let stale = Cell::new(false);
                let succeeded = self.lifecycle.try_apply_with(
                    Transition::AuthenticationSucceeded,
                    "unlock",
                    || {
                        let mut inner = self.inner();
                        inner.still(generation, &stale)?;
                        let now = self.now();
                        inner.keyring = slot.take();
                        if let Some(bytes) = upgraded.take() {
                            inner.set_stored(bytes);
                        }
                        inner.failures = 0;
                        inner.attempt = false;
                        inner.unlocked_at = Some(now);
                        inner.last_used = Some(now);
                        Ok(())
                    },
                );
                if let Err(error) = succeeded {
                    self.forget_stale_attempt(&stale);
                    return Err(self.refuse_stale(error, "unlock", &stale));
                }
                self.persist_now("failure count not reset");
                Ok(())
            }
            Err(error) => Err(self.fail_authenticating(error, "unlock", generation)),
        }
    }

    /// Leave `AUTHENTICATING` after `error`, and return the error to give the caller. Only an
    /// authentication failure counts toward quarantine; reaching the limit is one transition,
    /// `AUTHENTICATING` to `QUARANTINED`, so no other unlock can fit a guess in between.
    fn fail_authenticating(&self, error: Error, context: &'static str, generation: u64) -> Error {
        let kind = error.kind();
        if !matches!(
            kind,
            ErrorKind::AuthenticationFailed | ErrorKind::IntegrityFailure
        ) {
            // The credential was not judged: no memory lock, a resource limit, a platform or an
            // allocation fault.
            return self.refuse_unjudged(error, context, generation);
        }
        self.record(EventKind::AuthenticationFailed, Some(kind), context);
        // Read without the commit's lock: if another call moved the count, it also moved the
        // generation, and the commit below is refused.
        let failures = self.inner().failures.saturating_add(1);
        let transition = if kind == ErrorKind::AuthenticationFailed
            && failures >= self.config.auth_failure_limit
        {
            Transition::VerifiedCriticalFailure
        } else {
            Transition::AuthenticationFailed
        };
        let seal_context = if transition == Transition::VerifiedCriticalFailure {
            "unlock failure limit"
        } else {
            "unlock failed"
        };
        let left = self.leave_authenticating(generation, transition, seal_context, |inner| {
            // The store already counts this attempt (`begin_attempt`): the count in memory now
            // matches it, and nothing needs writing unless the vault is quarantined.
            inner.attempt = false;
            inner.failures = inner.failures.saturating_add(1);
        });
        if kind == ErrorKind::IntegrityFailure {
            // The credential opened its wrap but the keyring body failed authentication:
            // verified tampering, answered as the policy says, even by a call that was overtaken.
            let error = self.respond(error, "keyring body");
            return left.map_or_else(|e| e, |_| error);
        }
        match left {
            Ok(_) => error,
            Err(e) => e,
        }
    }

    /// Set a new passphrase with the recovery secret, for a user who forgot the passphrase, or
    /// whose passphrase leaked. Works from `SEALED` or `QUARANTINED` and leaves the vault `SEALED`
    /// (unlock it with the new passphrase). The keyring key is replaced by a new one, wrapped under
    /// the new passphrase at the policy's Argon2id cost and under the same recovery secret, and
    /// the keyring body is sealed again under it: an older stored keyring and its
    /// passphrase no longer open the new one.
    /// Every successful reset records an [`EventKind::PassphraseReset`] event, from either state.
    /// Persist [`Self::stored_keyring`] afterwards; until then the old passphrase still opens the
    /// stored copy. Objects are untouched. The failure count is reset.
    ///
    /// From `SEALED`, a wrong recovery secret counts as an authentication failure (and quarantines
    /// at the limit); from `QUARANTINED`, it is recorded and refused.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::AuthenticationFailed`] for a wrong recovery secret;
    /// [`ErrorKind::InvalidState`] unless `SEALED` or `QUARANTINED`, and, with nothing changed, if
    /// a quarantine or another write of the keyring (a credential change, a rotation) came while
    /// the new keyring was built: a change commits only onto the keyring it was built from, and an
    /// overtaken change's failure is neither counted nor applied.
    pub fn reset_passphrase(&self, recovery_secret: &[u8], new_passphrase: &[u8]) -> Result<()> {
        self.change_credentials(
            Change::Passphrase {
                recovery_secret,
                new_passphrase,
            },
            // A reset makes no new recovery secret, so nothing is delivered.
            &mut |_| Ok(()),
        )
    }

    /// Set a new passphrase and a new recovery secret with the current recovery secret. The new
    /// recovery secret is lent to `deliver`, once, before anything changes: it must keep the
    /// secret where the user can find it (and never beside the keyring), and must not call the
    /// vault. If `deliver` fails, nothing changes, the attempt is not counted, and its error is
    /// returned; if it panics, the same, and the panic carries on to the caller. Once it succeeds the old recovery secret no longer opens the vault. As
    /// [`Self::reset_passphrase`] in every other way (states, counting, a new keyring key), and
    /// it records an [`EventKind::RecoverySecretChanged`] event after the
    /// [`EventKind::PassphraseReset`].
    ///
    /// A new keyring key must be wrapped under both credentials, and the vault does not keep the
    /// passphrase, so the recovery secret alone cannot keep it: this call sets a new one.
    ///
    /// Persist [`Self::stored_keyring`] afterwards; until then the old credentials open the stored
    /// copy. Keep the old recovery secret until that is done.
    ///
    /// # Errors
    ///
    /// As [`Self::reset_passphrase`]; `deliver`'s error.
    pub fn reset_passphrase_and_recovery_secret(
        &self,
        recovery_secret: &[u8],
        new_passphrase: &[u8],
        deliver: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let mut deliver = Some(deliver);
        self.change_credentials(
            Change::Both {
                recovery_secret,
                new_passphrase,
            },
            &mut |secret| once(&mut deliver, secret),
        )
    }

    /// Replace the recovery secret, with the current passphrase, which is kept. The new recovery
    /// secret is lent to `deliver`, once, before anything changes, as
    /// [`Self::reset_passphrase_and_recovery_secret`] says. Once it succeeds the old recovery
    /// secret no longer opens the vault. Works from `SEALED` only, and leaves it `SEALED`: lock an
    /// unlocked vault first. The passphrase is tried as an unlock tries it, so a wrong one counts
    /// as an authentication failure (and quarantines at the limit), and a quarantined vault needs
    /// its recovery secret first. Like a reset it makes a new keyring key (wrapped under the
    /// passphrase at the policy's Argon2id cost) and resets the failure count. Records an
    /// [`EventKind::RecoverySecretChanged`] event. Persist [`Self::stored_keyring`] afterwards;
    /// until then the old recovery secret still opens the stored copy.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::AuthenticationFailed`] for a wrong passphrase; [`ErrorKind::InvalidState`]
    /// unless `SEALED`, and as [`Self::reset_passphrase`] says when the keyring moved meanwhile
    /// (the secret lent to `deliver` then opens nothing); `deliver`'s error.
    pub fn change_recovery_secret(
        &self,
        passphrase: &[u8],
        deliver: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let mut deliver = Some(deliver);
        self.change_credentials(Change::Recovery { passphrase }, &mut |secret| {
            once(&mut deliver, secret)
        })
    }

    /// A credential change: prove one credential, make a new keyring key, wrap it under the
    /// credentials the change leaves, and lend a new recovery secret, if the change makes one, to
    /// `deliver` before anything changes.
    fn change_credentials(
        &self,
        change: Change<'_>,
        deliver: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        self.catch_up();
        let context = change.context();
        let mut delivered = |secret: Option<SecretBuf>| match secret {
            Some(secret) => deliver(secret.expose()),
            None => Ok(()),
        };
        match self.state() {
            State::Quarantined if change.proved_by_recovery() => {
                let (stored, generation) = self.snapshot();
                let (new_stored, secret) = match self.prepare_change(&change, &stored) {
                    Ok(prepared) => prepared,
                    Err(error) => {
                        let kind = if error.kind() == ErrorKind::AuthenticationFailed {
                            EventKind::AuthenticationFailed
                        } else {
                            EventKind::OperationRefused
                        };
                        self.record(kind, Some(error.kind()), context);
                        return Err(error);
                    }
                };
                if let Err(error) = delivered(secret) {
                    self.record(EventKind::OperationRefused, Some(error.kind()), context);
                    return Err(error);
                }
                // Nothing holds the vault while the change is built and delivered: it commits only
                // onto the keyring it was built from, and only if no quarantine came in between.
                let stale = Cell::new(false);
                self.lifecycle
                    .try_apply_with(Transition::AuthorisedRecovery, context, || {
                        let mut inner = self.inner();
                        inner.still(generation, &stale)?;
                        inner.clear_session();
                        inner.set_stored(new_stored);
                        inner.failures = 0;
                        inner.attempt = false;
                        inner.quarantined = false;
                        Ok(())
                    })
                    .map_err(|error| self.refuse_stale(error, context, &stale))?;
                self.record_change(&change);
                Ok(())
            }
            State::Sealed => {
                let (stored, generation) = self.begin_authenticating(context)?;
                if let Err(error) = self.begin_attempt(generation) {
                    return Err(self.refuse_attempt(error, context, generation));
                }
                let (new_stored, secret) = match self.prepare_change(&change, &stored) {
                    Ok(prepared) => prepared,
                    Err(error) => return Err(self.fail_authenticating(error, context, generation)),
                };
                // The credential was right: a failed delivery is no failed attempt. `deliver` is
                // the caller's code, run in AUTHENTICATING with the attempt counted, so if it
                // unwinds the guard takes the vault back to SEALED, uncounted, as for an error.
                let mut unwinding = Unjudged {
                    vault: self,
                    context,
                    generation,
                    armed: true,
                };
                let delivery = delivered(secret);
                unwinding.armed = false;
                if let Err(error) = delivery {
                    return Err(self.refuse_unjudged(error, context, generation));
                }
                // AUTHENTICATING keeps other credential calls out, but a quarantine can end it and
                // another call enter it again: the commit checks the keyring it was built from.
                let stale = Cell::new(false);
                let changed = self.lifecycle.try_apply_with(
                    Transition::AuthenticationFailed,
                    context,
                    || {
                        let mut inner = self.inner();
                        inner.still(generation, &stale)?;
                        inner.set_stored(new_stored);
                        inner.failures = 0;
                        inner.attempt = false;
                        Ok(())
                    },
                );
                match changed {
                    Ok(_) => {
                        self.record_change(&change);
                        Ok(())
                    }
                    Err(error) => {
                        self.forget_stale_attempt(&stale);
                        Err(self.refuse_stale(error, context, &stale))
                    }
                }
            }
            State::Quarantined => Err(Error::new(
                ErrorKind::InvalidState,
                "a quarantined vault needs its recovery secret",
            )),
            _ => Err(Error::new(
                ErrorKind::InvalidState,
                "a credential change needs a sealed or quarantined vault",
            )),
        }
    }

    /// Leave `AUTHENTICATING` after `error`, which is not a judgement of the credential (a fault,
    /// or a credential change whose new recovery secret was not taken), and return it. That is no
    /// failed attempt, so it never counts: back to `SEALED`, say what happened, and take the
    /// attempt back out of the store.
    fn refuse_unjudged(&self, error: Error, context: &'static str, generation: u64) -> Error {
        self.record(EventKind::OperationRefused, Some(error.kind()), context);
        match self.leave_authenticating(
            generation,
            Transition::AuthenticationFailed,
            "unlock failed",
            |inner| inner.attempt = false,
        ) {
            Ok(_) => {
                // The attempt is out of the count in memory: take it out of the store too.
                self.persist_now("failure count not reset");
                error
            }
            Err(e) => e,
        }
    }

    /// Record a credential change (after the transition, so it follows the state change), and
    /// write the cleared counters.
    fn record_change(&self, change: &Change<'_>) {
        let context = change.context();
        if change.sets_passphrase() {
            self.record(EventKind::PassphraseReset, None, context);
        }
        if change.sets_recovery_secret() {
            self.record(EventKind::RecoverySecretChanged, None, context);
        }
        self.persist_now("failure count not reset");
    }

    /// Prove the change's credential by opening the keyring with it, and build the stored keyring
    /// for the credentials it leaves, under a new keyring key, from `stored`. Returns it, and the
    /// new recovery secret if the change makes one.
    fn prepare_change(
        &self,
        change: &Change<'_>,
        stored: &[u8],
    ) -> Result<(Vec<u8>, Option<SecretBuf>)> {
        let parsed = keyring::parse(stored)?;
        let (keyring, passphrase, kept_secret) = match *change {
            Change::Passphrase {
                recovery_secret,
                new_passphrase,
            }
            | Change::Both {
                recovery_secret,
                new_passphrase,
            } => (
                Keyring::open_with_recovery(&self.memory, &parsed, recovery_secret)?,
                new_passphrase,
                recovery_secret,
            ),
            Change::Recovery { passphrase } => (
                Keyring::open_with_passphrase(&self.memory, &parsed, passphrase)?,
                passphrase,
                &[][..],
            ),
        };
        let new_secret = if change.sets_recovery_secret() {
            let mut secret = self.memory.alloc(keyring::RECOVERY_SECRET_LEN)?;
            asr_crypto::random::fill(secret.expose_mut())?;
            Some(secret)
        } else {
            None
        };
        let secret = new_secret.as_ref().map_or(kept_secret, SecretBuf::expose);
        let bytes = keyring.rekeyed(&self.memory, passphrase, self.config.kdf, secret)?;
        Ok((bytes, new_secret))
    }

    /// Seal: drop every key and decrypted secret. Waits for operations in flight.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidState`] unless `OPERATIONAL`.
    pub fn lock(&self) -> Result<()> {
        self.catch_up();
        self.seal_with(Transition::Lock, "lock").map(drop)
    }

    /// Quarantine after a verified critical failure the caller detected (for example, a failed
    /// release-integrity check). Keys and secrets are dropped; stored data is kept.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidState`] from a state that cannot be quarantined.
    pub fn quarantine(&self, context: &'static str) -> Result<()> {
        self.catch_up();
        self.seal_with(Transition::VerifiedCriticalFailure, context)
            .map(drop)
    }

    /// Authorised recovery from quarantine: the recovery secret must open the keyring. On success
    /// the vault is `SEALED` (unlock it with the passphrase as usual) and the failure count is
    /// reset.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::AuthenticationFailed`] for a wrong secret; [`ErrorKind::InvalidState`] unless
    /// `QUARANTINED`, and, with the quarantine kept, if a write of the keyring or a new quarantine
    /// came while the secret was checked.
    pub fn recover(&self, recovery_secret: &[u8]) -> Result<()> {
        self.catch_up();
        if self.state() != State::Quarantined {
            return Err(Error::new(ErrorKind::InvalidState, "not quarantined"));
        }
        let (stored, generation) = self.snapshot();
        let parsed = keyring::parse(&stored)?;
        if let Err(error) = Keyring::open_with_recovery(&self.memory, &parsed, recovery_secret) {
            // Only a judged secret is an authentication failure; a memory or platform fault is
            // recorded as a refused operation.
            let kind = if error.kind() == ErrorKind::AuthenticationFailed {
                EventKind::AuthenticationFailed
            } else {
                EventKind::OperationRefused
            };
            self.record(kind, Some(error.kind()), "recovery");
            return Err(error);
        }
        #[cfg(test)]
        tests::pause();
        // The opened keyring is dropped here: recovery proves the credential, it does not unlock.
        // The secret was proved against a keyring read without the lock: lift the quarantine only
        // if that is still the vault's, and no new quarantine came since.
        let stale = Cell::new(false);
        self.lifecycle
            .try_apply_with(Transition::AuthorisedRecovery, "recovery", || {
                let mut inner = self.inner();
                inner.still(generation, &stale)?;
                inner.clear_session();
                inner.failures = 0;
                inner.attempt = false;
                inner.quarantined = false;
                // A call begun before the recovery must not commit after it.
                inner.generation = inner.generation.wrapping_add(1);
                Ok(())
            })
            .map_err(|error| self.refuse_stale(error, "recovery", &stale))?;
        self.persist_now("quarantine not cleared in store");
        Ok(())
    }

    /// Controlled shutdown. Terminal. If the last write to the counter store failed, the
    /// counters are written once more after the vault is shut down.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidState`] if already shut down. The store's error if the counters still
    /// cannot be written: the vault **is** `SHUTDOWN` then, but the store may lack a quarantine,
    /// which a restart would lift. Call [`Self::write_counters`] until it succeeds before the
    /// process stops, and do not start the vault again until it has.
    pub fn shutdown(&self) -> Result<()> {
        self.seal_with(Transition::Shutdown, "shutdown")?;
        self.write_counters()
    }

    /// Seal if the session has run out. Call it from a timer, or rely on each operation calling it.
    /// It first writes the counters again if the last write to the counter store failed, as
    /// [`Self::write_counters`] does, without returning that write's error.
    ///
    /// # Errors
    ///
    /// Only if sealing itself is refused.
    pub fn enforce_expiry(&self) -> Result<bool> {
        self.catch_up();
        let expired = {
            let inner = self.inner();
            let now = self.now();
            let idle = inner
                .last_used
                .is_some_and(|t| t.elapsed(now) >= self.config.idle_timeout);
            let max = inner
                .unlocked_at
                .is_some_and(|t| t.elapsed(now) >= self.config.max_session);
            idle || max
        };
        if expired && self.state() == State::Operational {
            return match self.seal_with(Transition::Expire, "session expired") {
                Ok(_) => Ok(true),
                // Sealed by someone else in the meantime: nothing left to expire.
                Err(_) if self.state() != State::Operational => Ok(false),
                Err(e) => Err(e),
            };
        }
        Ok(false)
    }

    /// Start an operation: expiry, then the state machine's guard.
    fn begin(&self, context: &'static str) -> Result<OperationGuard<'_>> {
        self.enforce_expiry()?;
        let guard = self.lifecycle.begin_operation(context)?;
        // Every granted operation is activity: it restarts the idle timer.
        self.inner().last_used = Some(self.now());
        Ok(guard)
    }

    /// Answer a verified integrity failure as configured. Call only with no operation guard held.
    fn respond(&self, error: Error, context: &'static str) -> Error {
        if error.kind() != ErrorKind::IntegrityFailure {
            return error;
        }
        self.record(EventKind::IntegrityFailure, Some(error.kind()), context);
        let transition = match self.config.on_integrity_failure {
            IntegrityResponse::Reject => None,
            IntegrityResponse::Seal => Some(Transition::Lock),
            IntegrityResponse::Quarantine => Some(Transition::VerifiedCriticalFailure),
        };
        if let Some(t) = transition {
            // If the state machine refuses (already sealed), the operation is refused anyway.
            let _ = self.seal_with(t, context);
        }
        error
    }

    fn header(&self, class: SecretClass, key_version: u32) -> Result<ObjectHeader> {
        Ok(ObjectHeader {
            class,
            domain: self.config.scope.domain(),
            product: self.config.scope.product().clone(),
            vault: self.config.vault.clone(),
            policy: self.config.policy.clone(),
            object_id: asr_crypto::random::array()?,
            key_version,
        })
    }

    /// Count one wrap under `version`, in memory and then in the counter store, before the key is
    /// used. If the store refuses, the wrap does not happen; the count in memory stays raised,
    /// which only errs towards rotating sooner.
    fn count_wrap(&self, inner: &mut Inner, version: u32) -> Result<()> {
        let used = inner.wraps.entry(version).or_insert(0);
        if *used >= self.config.max_wraps_per_key {
            return Err(Error::new(ErrorKind::ResourceLimit, "rotate the vault key"));
        }
        *used = used.saturating_add(1);
        self.persist(&inner.counters())
    }

    /// The current vault-key version: the one [`Self::encrypt`] and [`Self::rewrap`] wrap under.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidState`] unless `OPERATIONAL`.
    pub fn current_key_version(&self) -> Result<u32> {
        let _op = self.begin("current key version")?;
        self.inner()
            .keyring
            .as_ref()
            .map(Keyring::current)
            .ok_or(Error::new(ErrorKind::InvalidState, "no keyring"))
    }

    /// Encrypt a secret into a new object, under the current vault key and a fresh data key.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidState`] unless `OPERATIONAL`; [`ErrorKind::ResourceLimit`] when the
    /// key needs rotating or the secret is too large; [`ErrorKind::PolicyViolation`] for
    /// [`SecretClass::NonExportableSigningKey`], which only
    /// [`Self::generate_signing_key`] creates, and for [`SecretClass::NonExportableEncryptionKey`],
    /// which no vault operation creates yet.
    pub fn encrypt(&self, class: SecretClass, plaintext: &[u8]) -> Result<Vec<u8>> {
        if matches!(
            class,
            SecretClass::NonExportableSigningKey | SecretClass::NonExportableEncryptionKey
        ) {
            // A "non-exportable" key is one the vault made itself; a caller-chosen key is known
            // to the caller. Only `generate_signing_key` creates a signing key, and nothing
            // creates a key of the encryption class yet.
            return Err(Error::new(
                ErrorKind::PolicyViolation,
                "non-exportable keys are generated inside the vault",
            ));
        }
        self.encrypt_class(class, plaintext)
    }

    fn encrypt_class(&self, class: SecretClass, plaintext: &[u8]) -> Result<Vec<u8>> {
        let _op = self.begin("encrypt")?;
        let mut inner = self.inner();
        let version = inner
            .keyring
            .as_ref()
            .ok_or(Error::new(ErrorKind::InvalidState, "no keyring"))?
            .current();
        // Counted before use, so a failed seal still counts: conservative.
        self.count_wrap(&mut inner, version)?;
        let header = self.header(class, version)?;
        let mut dek = self.memory.alloc(32)?;
        asr_crypto::random::fill(dek.expose_mut())?;
        let keyring = inner
            .keyring
            .as_ref()
            .ok_or(Error::new(ErrorKind::InvalidState, "no keyring"))?;
        let kek = keyring
            .key(version)
            .ok_or(Error::new(ErrorKind::InvalidState, "no current key"))??;
        object::seal(&header, kek, as_key(&dek)?, plaintext)
    }

    /// Decrypt an object into the vault and return a handle to it. The object must belong to this
    /// vault, product and domain, and be of `expected_class` (and `expected_id`, if given).
    ///
    /// With `expected_id: None` any object of that class in this vault opens, so an attacker who
    /// can write to the store can substitute one object for another of the same class. A caller
    /// that keeps more than one object of a class must pass the id it expects (the id is in
    /// [`peek_header`](crate::peek_header) of the object when it was stored, and in
    /// [`Self::describe`]).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::IntegrityFailure`] for a tampered or substituted object (answered as the
    /// policy says); [`ErrorKind::UnsupportedFormat`] for a malformed one.
    pub fn open_object(
        &self,
        bytes: &[u8],
        expected_class: SecretClass,
        expected_id: Option<[u8; OBJECT_ID_LEN]>,
    ) -> Result<SecretHandle> {
        let result = self.open_object_inner(bytes, expected_class, expected_id);
        result.map_err(|e| self.respond(e, "open object"))
    }

    fn open_object_inner(
        &self,
        bytes: &[u8],
        expected_class: SecretClass,
        expected_id: Option<[u8; OBJECT_ID_LEN]>,
    ) -> Result<SecretHandle> {
        let op = self.begin("open object")?;
        let parsed = object::parse(bytes)?;
        let h = &parsed.header;
        if h.domain != self.config.scope.domain()
            || &h.product != self.config.scope.product()
            || h.vault != self.config.vault
            || h.class != expected_class
            || expected_id.is_some_and(|id| id != h.object_id)
        {
            return Err(Error::new(
                ErrorKind::IntegrityFailure,
                "object belongs elsewhere",
            ));
        }
        let mut inner = self.inner();
        let keyring = inner
            .keyring
            .as_ref()
            .ok_or(Error::new(ErrorKind::InvalidState, "no keyring"))?;
        let kek = keyring.key(h.key_version).ok_or(Error::new(
            ErrorKind::IntegrityFailure,
            "unknown key version",
        ))??;
        let mut dek = self.memory.alloc(32)?;
        parsed.unwrap_dek(kek, dek.expose_mut())?;
        let mut buf = self.memory.alloc(parsed.plaintext_len())?;
        parsed.decrypt(as_key(&dek)?, buf.expose_mut())?;
        drop(dek);
        let id = inner.next_handle;
        inner.next_handle = id
            .checked_add(1)
            .ok_or(Error::new(ErrorKind::ResourceLimit, "handles"))?;
        let epoch = op.epoch();
        inner.handles.insert(
            id,
            Arc::new(Slot {
                class: h.class,
                object_id: h.object_id,
                epoch,
                buf,
            }),
        );
        Ok(SecretHandle {
            vault: self.instance,
            id,
            epoch,
        })
    }

    fn with_slot<R>(
        &self,
        handle: SecretHandle,
        context: &'static str,
        f: impl FnOnce(&Slot) -> Result<R>,
    ) -> Result<R> {
        let op = self.begin(context)?;
        if handle.vault != self.instance {
            return Err(Error::new(
                ErrorKind::HandleInvalid,
                "handle from another vault",
            ));
        }
        op.check_epoch(handle.epoch)?;
        let slot = {
            let inner = self.inner();
            let slot = inner
                .handles
                .get(&handle.id)
                .ok_or(Error::new(ErrorKind::HandleInvalid, "unknown handle"))?;
            Arc::clone(slot)
        };
        if slot.epoch != handle.epoch {
            return Err(Error::new(
                ErrorKind::HandleInvalid,
                "handle from an earlier session",
            ));
        }
        // `f` runs without the vault's mutex but inside the operation guard: sealing waits for it,
        // and a concurrent release only drops the map's reference (the buffer is zeroised when
        // this one drops too).
        let result = f(&slot);
        drop(slot);
        drop(op);
        result
    }

    /// Explicitly authorised plaintext access. `f` sees the secret for the duration of the call
    /// only; it must not keep or copy it (the contract is in `docs/secret-lifecycle.md`). Refused
    /// for classes that never release plaintext (INV-003).
    ///
    /// `f` must not call this vault. It runs inside an operation, so a seal, lock, quarantine or
    /// shutdown from `f` waits for `f` itself and never returns, and a nested operation can
    /// deadlock against a transition that starts meanwhile. Other threads are not held up: the
    /// vault's own mutex is not held while `f` runs.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::PolicyViolation`] for an operation-only class; [`ErrorKind::HandleInvalid`] for
    /// a released, foreign or pre-seal handle.
    pub fn with_plaintext<R>(&self, handle: SecretHandle, f: impl FnOnce(&[u8]) -> R) -> Result<R> {
        self.with_slot(handle, "plaintext access", |slot| {
            if !slot.class.releases_plaintext() {
                return Err(Error::new(
                    ErrorKind::PolicyViolation,
                    "this class never releases plaintext",
                ));
            }
            Ok(f(slot.buf.expose()))
        })
    }

    /// The class and object id behind a handle.
    ///
    /// # Errors
    ///
    /// As [`Self::with_plaintext`], without the class restriction.
    pub fn describe(&self, handle: SecretHandle) -> Result<(SecretClass, [u8; OBJECT_ID_LEN])> {
        self.with_slot(handle, "describe", |slot| Ok((slot.class, slot.object_id)))
    }

    /// Drop a decrypted secret now (it is zeroised).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::HandleInvalid`] if the handle is not live.
    pub fn release(&self, handle: SecretHandle) -> Result<()> {
        let op = self.begin("release")?;
        if handle.vault != self.instance {
            return Err(Error::new(
                ErrorKind::HandleInvalid,
                "handle from another vault",
            ));
        }
        op.check_epoch(handle.epoch)?;
        self.inner()
            .handles
            .remove(&handle.id)
            .map(drop)
            .ok_or(Error::new(ErrorKind::HandleInvalid, "unknown handle"))
    }

    /// Generate a new non-exportable ML-DSA-87 signing key. Returns the encrypted object to store
    /// and the public key. The seed never leaves the vault.
    ///
    /// # Errors
    ///
    /// As [`Self::encrypt`].
    pub fn generate_signing_key(&self) -> Result<(Vec<u8>, MlDsa87VerifyingKey)> {
        let mut seed = self.memory.alloc(asr_crypto::sign::SEED_LEN)?;
        asr_crypto::random::fill(seed.expose_mut())?;
        let public = MlDsa87SigningKey::from_seed(as_key(&seed)?).verifying_key();
        let stored = self.encrypt_class(SecretClass::NonExportableSigningKey, seed.expose())?;
        Ok((stored, public))
    }

    /// Sign with a non-exportable key, by handle. The key is rebuilt from its seed for this call
    /// only.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::PolicyViolation`] if the handle is not a signing key.
    pub fn sign(
        &self,
        handle: SecretHandle,
        message: &[u8],
        context: SignatureContext,
    ) -> Result<Vec<u8>> {
        self.with_slot(handle, "sign", |slot| {
            if slot.class != SecretClass::NonExportableSigningKey {
                return Err(Error::new(ErrorKind::PolicyViolation, "not a signing key"));
            }
            MlDsa87SigningKey::from_seed(as_key(&slot.buf)?).sign(message, context)
        })
    }

    /// Add a new vault-key version and make it current. Returns the version; persist
    /// [`Self::stored_keyring`] afterwards. Existing objects stay readable until their old version is
    /// retired; move them with [`Self::rewrap`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidState`] unless `OPERATIONAL`.
    pub fn rotate_key(&self) -> Result<u32> {
        let _op = self.begin("rotate key")?;
        let mut inner = self.inner();
        let keyring = inner
            .keyring
            .as_mut()
            .ok_or(Error::new(ErrorKind::InvalidState, "no keyring"))?;
        // The keyring rolls itself back if it cannot encode the new state, so an error changes
        // neither the live key nor the stored form.
        let (version, stored) = keyring.rotate(&self.memory)?;
        inner.set_stored(stored);
        Ok(version)
    }

    /// Re-wrap an object's data key under the current vault key. The ciphertext is unchanged.
    /// Interrupted rotation is safe: an object is either still under its old version (readable
    /// while that version is kept) or under the new one.
    ///
    /// # Errors
    ///
    /// As [`Self::open_object`].
    pub fn rewrap(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let result = self.rewrap_inner(bytes);
        result.map_err(|e| self.respond(e, "rewrap"))
    }

    fn rewrap_inner(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let _op = self.begin("rewrap")?;
        let parsed = object::parse(bytes)?;
        let h = &parsed.header;
        if h.domain != self.config.scope.domain()
            || &h.product != self.config.scope.product()
            || h.vault != self.config.vault
        {
            return Err(Error::new(
                ErrorKind::IntegrityFailure,
                "object belongs elsewhere",
            ));
        }
        let mut inner = self.inner();
        let current = inner
            .keyring
            .as_ref()
            .ok_or(Error::new(ErrorKind::InvalidState, "no keyring"))?
            .current();
        self.count_wrap(&mut inner, current)?;
        let keyring = inner
            .keyring
            .as_ref()
            .ok_or(Error::new(ErrorKind::InvalidState, "no keyring"))?;
        let old = keyring.key(h.key_version).ok_or(Error::new(
            ErrorKind::IntegrityFailure,
            "unknown key version",
        ))??;
        let new = keyring
            .key(current)
            .ok_or(Error::new(ErrorKind::InvalidState, "no current key"))??;
        parsed.rewrap(&self.memory, old, new, current)
    }

    /// Retire an old vault-key version once every object has been re-wrapped. Persist
    /// [`Self::stored_keyring`] afterwards, then call [`Self::prune_wrap_counts`].
    ///
    /// The vault cannot know which stored objects still use `version`: it never sees the store.
    /// The caller must re-wrap (see [`Self::rewrap`]) and persist every object first, or those
    /// objects can no longer be opened.
    ///
    /// The version's wrap count is kept: until the keyring without it is durable, a restart loads
    /// a keyring that still holds it, and its count must still be there.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] for the current or an unknown version.
    pub fn retire_key(&self, version: u32) -> Result<()> {
        let _op = self.begin("retire key")?;
        let mut inner = self.inner();
        let keyring = inner
            .keyring
            .as_mut()
            .ok_or(Error::new(ErrorKind::InvalidState, "no keyring"))?;
        // As in `rotate_key`: an error changes nothing.
        let stored = keyring.retire(&self.memory, version)?;
        inner.set_stored(stored);
        Ok(())
    }

    /// Drop the wrap counts of key versions the keyring no longer holds, in memory and in the
    /// counter store. Call it only once [`Self::stored_keyring`] is durably written: before then a
    /// restart loads a keyring that may still hold those versions, and their counts must stay.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidState`] unless `OPERATIONAL`; the store's error if the write fails,
    /// also recorded as an [`EventKind::OperationRefused`] event. The counts are then kept, and
    /// the next call tries again.
    pub fn prune_wrap_counts(&self) -> Result<()> {
        let _op = self.begin("prune wrap counts")?;
        let mut inner = self.inner();
        let keyring = inner
            .keyring
            .as_ref()
            .ok_or(Error::new(ErrorKind::InvalidState, "no keyring"))?;
        let retired: Vec<u32> = inner
            .wraps
            .keys()
            .copied()
            .filter(|version| keyring.key(*version).is_none())
            .collect();
        if retired.is_empty() {
            return Ok(());
        }
        let mut pruned = inner.counters();
        for version in &retired {
            pruned.wraps.remove(version);
        }
        // Written first, so memory and store agree whether the write succeeds or not.
        if let Err(error) = self.persist(&pruned) {
            drop(inner);
            self.record(
                EventKind::OperationRefused,
                Some(error.kind()),
                "retired wrap counts not removed from store",
            );
            return Err(error);
        }
        inner.wraps = pruned.wraps;
        Ok(())
    }

    /// Answer an integrity failure the caller found in this vault's stored data (for example, an
    /// object file stored under another object's name) the way the vault answers its own: an
    /// [`EventKind::IntegrityFailure`] event, then reject, seal or quarantine as
    /// `on_integrity_failure` says. Returns the [`ErrorKind::IntegrityFailure`] error to give
    /// back. Call it with no operation of this vault in progress on this thread.
    pub fn report_integrity_failure(&self, context: &'static str) -> Error {
        self.respond(Error::new(ErrorKind::IntegrityFailure, context), context)
    }

    /// How many decrypted secrets the vault holds now.
    #[must_use]
    pub fn live_handles(&self) -> usize {
        self.inner().handles.len()
    }

    /// Whether `handle` still names a secret this vault holds: false once it is released, or the
    /// session it was opened in has ended (a lock, a quarantine, an expiry or a shutdown). Unlike
    /// every operation, it is not activity: it starts no operation, restarts no idle timer and
    /// records no event, so a binding can use it to forget its own stale numbers.
    #[must_use]
    pub fn holds(&self, handle: SecretHandle) -> bool {
        handle.vault == self.instance
            && self
                .inner()
                .handles
                .get(&handle.id)
                .is_some_and(|slot| slot.epoch == handle.epoch)
    }
}

fn as_key(buf: &SecretBuf) -> Result<&[u8; 32]> {
    buf.expose()
        .try_into()
        .map_err(|_| Error::new(ErrorKind::CryptoFailure, "key length"))
}

/// Whether one unlock of a keyring at `stored` costs no more than one at `policy`: no more
/// memory, and no more memory times passes.
///
/// The `argon2` crate is built without its `parallel` feature, so the lanes run one after another.
/// The peak memory is `memory_kib`, and the time is proportional to `memory_kib * iterations`;
/// parallelism changes neither, so it is not compared. The parser has already checked every axis
/// against the floor and the ceilings. Comparing the axes separately would lock a vault out when a
/// policy trades one for another (more memory, fewer passes), although its stored keyring costs no
/// more to unlock than the policy allows. The product is taken in `u64`, so it cannot overflow.
fn kdf_within(stored: &Argon2idParams, policy: &Argon2idParams) -> bool {
    stored.memory_kib <= policy.memory_kib
        && u64::from(stored.memory_kib) * u64::from(stored.iterations)
            <= u64::from(policy.memory_kib) * u64::from(policy.iterations)
}

#[cfg(test)]
mod tests {
    use asr_core::{MemorySink, TrustDomain};
    use asr_memory::{LockRequirement, MemoryConfig};

    use super::*;

    const PASSPHRASE: &[u8] = b"correct horse battery staple";

    fn memory() -> SensitiveMemory {
        SensitiveMemory::new(MemoryConfig {
            max_sensitive_bytes: 1 << 20,
            max_buffers: 512,
            lock: LockRequirement::BestEffort,
            buffers: asr_memory::BufferKind::Heap,
        })
    }

    fn config(kdf: Argon2idParams) -> Result<VaultConfig> {
        Ok(VaultConfig {
            scope: SecurityScope::new(
                TrustDomain::PersonalSecrets,
                Identifier::new("test-product")?,
            ),
            vault: Identifier::new("personal")?,
            policy: Identifier::new("test-policy")?,
            kdf,
            max_wraps_per_key: 1_000,
            auth_failure_limit: 3,
            idle_timeout: Duration::from_secs(3_600),
            max_session: Duration::from_secs(3_600),
            on_integrity_failure: IntegrityResponse::Reject,
        })
    }

    /// A vault whose policy asks for one more pass than its stored keyring has, with the
    /// keyring opened the way `unlock` opens it.
    fn dearer_vault()
    -> std::result::Result<(Vault, Keyring, Arc<MemorySink>), Box<dyn std::error::Error>> {
        let cheap = config(Argon2idParams::FLOOR)?;
        let stored = Vault::create(cheap, memory(), Arc::new(MemorySink::new(16)), PASSPHRASE)?
            .vault
            .stored_keyring();
        let mut dear = Argon2idParams::FLOOR;
        dear.iterations += 1;
        let sink = Arc::new(MemorySink::new(64));
        let vault = Vault::open(config(dear)?, memory(), sink.clone(), &stored)?;
        let parsed = keyring::parse(&stored)?;
        let keyring = Keyring::open_with_passphrase(&vault.memory, &parsed, PASSPHRASE)?;
        Ok((vault, keyring, sink))
    }

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn a_failed_cost_upgrade_changes_nothing_and_is_recorded() -> TestResult {
        let (vault, mut keyring, sink) = dearer_vault()?;
        let before = keyring.kdf();
        let upgraded = vault.upgrade_cost(&mut keyring, |_| {
            Err(Error::new(ErrorKind::ResourceLimit, "test"))
        });
        assert!(upgraded.is_none());
        assert_eq!(keyring.kdf(), before, "the slots were not adopted");
        assert!(sink.events().iter().any(|e| {
            e.kind == EventKind::OperationRefused
                && e.error == Some(ErrorKind::ResourceLimit)
                && e.context == "passphrase cost upgrade skipped"
        }));
        Ok(())
    }

    #[test]
    fn a_successful_cost_upgrade_is_adopted_and_returned() -> TestResult {
        let (vault, mut keyring, sink) = dearer_vault()?;
        let before = sink.events().len();
        let upgraded = vault.upgrade_cost(&mut keyring, |k| {
            k.with_new_cost(&vault.memory, PASSPHRASE, vault.config.kdf)
        });
        assert!(upgraded.is_some());
        assert_eq!(keyring.kdf(), vault.config.kdf);
        assert_eq!(sink.events().len(), before, "nothing was refused");
        // At the policy's cost already: nothing to do, and the closure is never called.
        let again = vault.upgrade_cost(&mut keyring, |_| {
            Err(Error::new(ErrorKind::CryptoFailure, "must not run"))
        });
        assert!(again.is_none());
        assert_eq!(sink.events().len(), before);
        Ok(())
    }

    // ---- Commits bound to the keyring they were built from -----------------------------------

    std::thread_local! {
        static PAUSE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Called by `unlock` and `recover` between reading the keyring and committing: runs, once,
    /// what [`pause_here`] set on this thread. Nothing else in these calls can be made to wait.
    pub(super) fn pause() {
        let pause = PAUSE.with(|p| p.borrow_mut().take());
        if let Some(pause) = pause {
            pause();
        }
    }

    fn pause_here(pause: impl FnOnce() + 'static) {
        PAUSE.with(|p| *p.borrow_mut() = Some(Box::new(pause)));
    }

    std::thread_local! {
        static PAUSE_ENTERED: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Called as soon as a call has entered `AUTHENTICATING`, before it counts its attempt: runs,
    /// once, what [`pause_on_entry`] set on this thread.
    pub(super) fn pause_entered() {
        let pause = PAUSE_ENTERED.with(|p| p.borrow_mut().take());
        if let Some(pause) = pause {
            pause();
        }
    }

    fn pause_on_entry(pause: impl FnOnce() + 'static) {
        PAUSE_ENTERED.with(|p| *p.borrow_mut() = Some(Box::new(pause)));
    }

    const P1: &[u8] = b"the owner's reset passphrase";
    const WRONG: &[u8] = b"a wrong guess";

    /// A point a call stops at, and the test's side of it: `reached` says it got there, `go`
    /// lets it go on.
    fn gate() -> (
        impl FnOnce() + Send + 'static,
        std::sync::mpsc::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (reached_tx, reached_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let wait = move || {
            let _ = reached_tx.send(());
            let _ = go_rx.recv();
        };
        (wait, reached_rx, go_tx)
    }

    fn create() -> std::result::Result<(Vault, Vec<u8>), Box<dyn std::error::Error>> {
        let new = Vault::create(
            config(Argon2idParams::FLOOR)?,
            memory(),
            Arc::new(MemorySink::new(256)),
            PASSPHRASE,
        )?;
        let secret = new.recovery_secret.expose().to_vec();
        Ok((new.vault, secret))
    }

    /// `passphrase` unlocks a fresh vault opened from `stored`.
    fn opens(stored: &[u8], passphrase: &[u8]) -> Result<bool> {
        let vault = Vault::open(
            config(Argon2idParams::FLOOR)?,
            memory(),
            Arc::new(MemorySink::new(16)),
            stored,
        )?;
        Ok(vault.unlock(passphrase).is_ok())
    }

    #[test]
    fn an_unlock_overtaken_by_a_quarantine_and_a_reset_fails() -> TestResult {
        let (vault, r0) = create()?;
        std::thread::scope(|s| -> TestResult {
            // Inside the scope: a failed assertion drops these and lets every held call go.
            let (wait, reached, go) = gate();
            let (owner_wait, owner_reached, owner_go) = gate();
            let stale = s.spawn(|| {
                pause_here(wait);
                vault.unlock(PASSPHRASE)
            });
            reached.recv()?;
            assert_eq!(vault.state(), State::Authenticating);
            vault.quarantine("test quarantine")?;
            vault.reset_passphrase(&r0, P1)?;
            // The owner's next call holds AUTHENTICATING when the stale unlock goes on.
            let owner = s.spawn(|| {
                vault.change_recovery_secret(P1, move |_| {
                    owner_wait();
                    Ok(())
                })
            });
            owner_reached.recv()?;
            go.send(())?;
            let stale = stale.join().map_err(|_| "panicked")?;
            assert_eq!(
                stale.err().map(|e| e.kind()),
                Some(ErrorKind::InvalidState),
                "the stale unlock committed"
            );
            assert_eq!(vault.state(), State::Authenticating);
            assert!(
                vault.inner().attempt,
                "the owner's attempt stopped counting"
            );
            owner_go.send(())?;
            owner.join().map_err(|_| "panicked")??;
            Ok(())
        })?;
        assert_eq!(vault.state(), State::Sealed);
        // The reset passphrase is the one that works, also after the next keyring write.
        vault.unlock(P1)?;
        vault.rotate_key()?;
        let stored = vault.stored_keyring();
        assert!(opens(&stored, P1)?);
        assert!(!opens(&stored, PASSPHRASE)?);
        Ok(())
    }

    #[test]
    fn a_sealed_change_cannot_commit_onto_a_wrong_guess() -> TestResult {
        let (vault, r0) = create()?;
        std::thread::scope(|s| -> TestResult {
            // Inside the scope: a failed assertion drops these and lets every held call go.
            let (wait, reached, go) = gate();
            let (guess_wait, guess_reached, guess_go) = gate();
            let stale = s.spawn(|| {
                vault.change_recovery_secret(PASSPHRASE, move |_| {
                    wait();
                    Ok(())
                })
            });
            reached.recv()?;
            vault.quarantine("test quarantine")?;
            vault.reset_passphrase(&r0, P1)?;
            // A wrong guess holds AUTHENTICATING when the stale change goes on.
            let guess = s.spawn(|| {
                pause_here(guess_wait);
                vault.unlock(WRONG)
            });
            guess_reached.recv()?;
            go.send(())?;
            let stale = stale.join().map_err(|_| "panicked")?;
            assert_eq!(
                stale.err().map(|e| e.kind()),
                Some(ErrorKind::InvalidState),
                "the stale change committed"
            );
            assert!(vault.inner().attempt, "the guess stopped counting");
            guess_go.send(())?;
            let guess = guess.join().map_err(|_| "panicked")?;
            assert_eq!(
                guess.err().map(|e| e.kind()),
                Some(ErrorKind::AuthenticationFailed)
            );
            Ok(())
        })?;
        let stored = vault.stored_keyring();
        assert!(opens(&stored, P1)?);
        assert!(!opens(&stored, PASSPHRASE)?);
        Ok(())
    }

    #[test]
    fn a_wrong_guess_overtaken_by_a_quarantine_and_a_reset_leaves_the_next_call_alone() -> TestResult
    {
        let (vault, r0) = create()?;
        std::thread::scope(|s| -> TestResult {
            // Inside the scope: a failed assertion drops these and lets every held call go.
            let (wait, reached, go) = gate();
            let (owner_wait, owner_reached, owner_go) = gate();
            let stale = s.spawn(|| {
                pause_here(wait);
                vault.unlock(WRONG)
            });
            reached.recv()?;
            vault.quarantine("test quarantine")?;
            vault.reset_passphrase(&r0, P1)?;
            // The owner's next call holds AUTHENTICATING, its attempt counted, when the stale
            // guess is judged wrong.
            let owner = s.spawn(|| {
                vault.change_recovery_secret(P1, move |_| {
                    owner_wait();
                    Ok(())
                })
            });
            owner_reached.recv()?;
            go.send(())?;
            let stale = stale.join().map_err(|_| "panicked")?;
            assert_eq!(stale.err().map(|e| e.kind()), Some(ErrorKind::InvalidState));
            assert_eq!(
                vault.state(),
                State::Authenticating,
                "the stale guess ended the owner's call"
            );
            assert!(
                vault.inner().attempt,
                "the owner's attempt stopped counting"
            );
            assert_eq!(vault.inner().failures, 0);
            owner_go.send(())?;
            owner.join().map_err(|_| "panicked")??;
            Ok(())
        })?;
        assert_eq!(vault.state(), State::Sealed);
        Ok(())
    }

    #[test]
    fn a_failed_delivery_overtaken_by_a_quarantine_and_a_reset_leaves_the_next_call_alone()
    -> TestResult {
        let (vault, r0) = create()?;
        std::thread::scope(|s| -> TestResult {
            // Inside the scope: a failed assertion drops these and lets every held call go.
            let (wait, reached, go) = gate();
            let (owner_wait, owner_reached, owner_go) = gate();
            let stale = s.spawn(|| {
                vault.change_recovery_secret(PASSPHRASE, move |_| {
                    wait();
                    Err(Error::new(ErrorKind::Platform, "delivery failed"))
                })
            });
            reached.recv()?;
            vault.quarantine("test quarantine")?;
            vault.reset_passphrase(&r0, P1)?;
            let owner = s.spawn(|| {
                pause_here(owner_wait);
                vault.unlock(P1)
            });
            owner_reached.recv()?;
            go.send(())?;
            let stale = stale.join().map_err(|_| "panicked")?;
            assert_eq!(stale.err().map(|e| e.kind()), Some(ErrorKind::InvalidState));
            assert_eq!(
                vault.state(),
                State::Authenticating,
                "the stale delivery ended the owner's unlock"
            );
            assert!(
                vault.inner().attempt,
                "the owner's attempt stopped counting"
            );
            owner_go.send(())?;
            owner.join().map_err(|_| "panicked")??;
            Ok(())
        })?;
        assert_eq!(vault.state(), State::Operational);
        Ok(())
    }

    #[test]
    fn an_unlock_overtaken_as_it_begins_fails() -> TestResult {
        let sink = Arc::new(MemorySink::new(256));
        let new = Vault::create(
            config(Argon2idParams::FLOOR)?,
            memory(),
            sink.clone(),
            PASSPHRASE,
        )?;
        let (vault, r0) = (new.vault, new.recovery_secret.expose().to_vec());
        let refused = || {
            sink.events()
                .iter()
                .filter(|e| e.kind == EventKind::OperationRefused)
                .count()
        };
        std::thread::scope(|s| -> TestResult {
            // Inside the scope: a failed assertion drops these and lets every held call go.
            let (wait, reached, go) = gate();
            let (owner_wait, owner_reached, owner_go) = gate();
            // Stopped as soon as it is AUTHENTICATING, before it counts its attempt.
            let stale = s.spawn(|| {
                pause_on_entry(wait);
                vault.unlock(PASSPHRASE)
            });
            reached.recv()?;
            vault.quarantine("test quarantine")?;
            vault.recover(&r0)?;
            let owner = s.spawn(|| {
                pause_here(owner_wait);
                vault.unlock(PASSPHRASE)
            });
            owner_reached.recv()?;
            go.send(())?;
            let stale = stale.join().map_err(|_| "panicked")?;
            assert_eq!(
                stale.err().map(|e| e.kind()),
                Some(ErrorKind::InvalidState),
                "an unlock begun before the quarantine committed after it"
            );
            assert_eq!(refused(), 1, "one refusal, one event");
            assert_eq!(vault.state(), State::Authenticating);
            assert!(
                vault.inner().attempt,
                "the owner's attempt stopped counting"
            );
            owner_go.send(())?;
            owner.join().map_err(|_| "panicked")??;
            Ok(())
        })?;
        assert_eq!(vault.state(), State::Operational);
        Ok(())
    }

    #[test]
    fn a_recovery_overtaken_by_a_revocation_fails() -> TestResult {
        let (vault, r0) = create()?;
        vault.quarantine("test quarantine")?;
        let mut rb = Vec::new();
        std::thread::scope(|s| -> TestResult {
            // Inside the scope: a failed assertion drops these and lets every held call go.
            let (wait, reached, go) = gate();
            let stale = s.spawn(|| {
                pause_here(wait);
                vault.recover(&r0)
            });
            reached.recv()?;
            // The owner replaces r0, and the vault is quarantined again.
            vault.reset_passphrase_and_recovery_secret(&r0, P1, |secret| {
                rb = secret.to_vec();
                Ok(())
            })?;
            vault.quarantine("test quarantine")?;
            go.send(())?;
            let stale = stale.join().map_err(|_| "panicked")?;
            assert_eq!(
                stale.err().map(|e| e.kind()),
                Some(ErrorKind::InvalidState),
                "the revoked secret lifted the quarantine"
            );
            Ok(())
        })?;
        assert_eq!(vault.state(), State::Quarantined);
        assert_eq!(
            vault.recover(&r0).err().map(|e| e.kind()),
            Some(ErrorKind::AuthenticationFailed)
        );
        vault.recover(&rb)?;
        vault.unlock(P1)?;
        Ok(())
    }
}
