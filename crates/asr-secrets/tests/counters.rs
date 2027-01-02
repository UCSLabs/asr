// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The counter store: what a vault writes, when, and what it does when a write fails.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use asr_core::{
    Error, ErrorKind, EventKind, Identifier, MemorySink, SecurityScope, State, TrustDomain,
};
use asr_crypto::kdf::Argon2idParams;
use asr_memory::{LockRequirement, MemoryConfig, SensitiveMemory};
use asr_secrets::{
    CounterStore, IntegrityResponse, NewVault, SecretClass, Vault, VaultConfig, VaultCounters,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PASSPHRASE: &[u8] = b"correct horse battery staple";
const WRONG: &[u8] = b"not the passphrase";
const PW: SecretClass = SecretClass::RecoverablePassword;

/// Keeps every write, and refuses them while `fail` is set.
#[derive(Default)]
struct Recorder {
    writes: Mutex<Vec<VaultCounters>>,
    fail: AtomicBool,
}

impl Recorder {
    fn last(&self) -> Option<VaultCounters> {
        self.writes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last()
            .cloned()
    }

    fn count(&self) -> usize {
        self.writes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    fn fail(&self, on: bool) {
        self.fail.store(on, Ordering::SeqCst);
    }
}

impl CounterStore for Recorder {
    fn persist(&self, counters: &VaultCounters) -> asr_core::Result<()> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(Error::new(ErrorKind::Platform, "test store refuses"));
        }
        self.writes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(counters.clone());
        Ok(())
    }
}

fn memory() -> SensitiveMemory {
    SensitiveMemory::new(MemoryConfig {
        max_sensitive_bytes: 1 << 20,
        max_buffers: 512,
        lock: LockRequirement::BestEffort,
        buffers: asr_memory::BufferKind::Heap,
    })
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
        max_wraps_per_key: 3,
        auth_failure_limit: 3,
        idle_timeout: Duration::from_secs(3_600),
        max_session: Duration::from_secs(3_600),
        on_integrity_failure: IntegrityResponse::Quarantine,
    })
}

/// A new vault, the recorder attached to it, and its event sink.
type Attached = (NewVault, Arc<Recorder>, Arc<MemorySink>);

/// A new vault with `stored` attached through a fresh recorder.
fn attached(stored: &VaultCounters) -> Result<Attached, Box<dyn std::error::Error>> {
    let sink = Arc::new(MemorySink::new(256));
    let new = Vault::create(config()?, memory(), sink.clone(), PASSPHRASE)?;
    let recorder = Arc::new(Recorder::default());
    new.vault.attach_counter_store(recorder.clone(), stored)?;
    Ok((new, recorder, sink))
}

fn kind<T>(r: asr_core::Result<T>) -> Option<ErrorKind> {
    r.err().map(|e| e.kind())
}

#[test]
fn attaching_writes_the_counters_first() -> TestResult {
    let (_new, recorder, _) = attached(&VaultCounters::default())?;
    assert_eq!(recorder.count(), 1);
    assert_eq!(recorder.last(), Some(VaultCounters::default()));
    Ok(())
}

#[test]
fn a_store_that_cannot_write_is_not_attached() -> TestResult {
    let new = Vault::create(
        config()?,
        memory(),
        Arc::new(MemorySink::new(16)),
        PASSPHRASE,
    )?;
    let failing = Arc::new(Recorder::default());
    failing.fail(true);
    assert_eq!(
        kind(
            new.vault
                .attach_counter_store(failing, &VaultCounters::default())
        ),
        Some(ErrorKind::Platform)
    );
    // Nothing was attached, so another store can be.
    new.vault
        .attach_counter_store(Arc::new(Recorder::default()), &VaultCounters::default())?;
    Ok(())
}

#[test]
fn a_store_is_attached_once_and_only_to_a_sealed_vault() -> TestResult {
    let (new, _, _) = attached(&VaultCounters::default())?;
    assert_eq!(
        kind(
            new.vault
                .attach_counter_store(Arc::new(Recorder::default()), &VaultCounters::default())
        ),
        Some(ErrorKind::InvalidState)
    );
    let other = Vault::create(
        config()?,
        memory(),
        Arc::new(MemorySink::new(16)),
        PASSPHRASE,
    )?;
    other.vault.unlock(PASSPHRASE)?;
    assert_eq!(
        kind(
            other
                .vault
                .attach_counter_store(Arc::new(Recorder::default()), &VaultCounters::default())
        ),
        Some(ErrorKind::InvalidState)
    );
    Ok(())
}

#[test]
fn an_attempt_the_store_cannot_count_is_never_tried() -> TestResult {
    let (new, recorder, sink) = attached(&VaultCounters::default())?;
    let v = &new.vault;
    recorder.fail(true);
    // Even the right passphrase is refused: the attempt could not be counted, so it is not made.
    assert_eq!(kind(v.unlock(PASSPHRASE)), Some(ErrorKind::Platform));
    assert_eq!(v.state(), State::Sealed);
    assert!(
        !sink
            .events()
            .iter()
            .any(|e| e.kind == EventKind::AuthenticationFailed)
    );
    assert!(sink.events().iter().any(|e| {
        e.kind == EventKind::OperationRefused && e.error == Some(ErrorKind::Platform)
    }));
    // The same for a reset with the recovery secret.
    assert_eq!(
        kind(v.reset_passphrase(new.recovery_secret.expose(), b"new passphrase")),
        Some(ErrorKind::Platform)
    );
    assert_eq!(v.state(), State::Sealed);
    recorder.fail(false);
    v.unlock(PASSPHRASE)?;
    assert_eq!(v.state(), State::Operational);
    Ok(())
}

#[test]
fn each_attempt_is_stored_as_failed_and_a_success_clears_it() -> TestResult {
    let (new, recorder, _) = attached(&VaultCounters::default())?;
    let v = &new.vault;
    assert_eq!(kind(v.unlock(WRONG)), Some(ErrorKind::AuthenticationFailed));
    assert_eq!(recorder.last().map(|c| c.failures), Some(1));
    let before = recorder.count();
    v.unlock(PASSPHRASE)?;
    let writes = recorder
        .writes
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    // The attempt was written as a second failure before the passphrase was tried, then cleared.
    let new_writes: Vec<u32> = writes
        .get(before..)
        .unwrap_or_default()
        .iter()
        .map(|c| c.failures)
        .collect();
    assert_eq!(new_writes, vec![2, 0]);
    Ok(())
}

#[test]
fn stored_failures_carry_over_and_quarantine_at_the_limit() -> TestResult {
    let stored = VaultCounters {
        failures: 2,
        ..VaultCounters::default()
    };
    let (new, recorder, _) = attached(&stored)?;
    let v = &new.vault;
    assert_eq!(v.state(), State::Sealed);
    // One more failure reaches the limit of 3: the two from before the restart counted.
    assert_eq!(kind(v.unlock(WRONG)), Some(ErrorKind::AuthenticationFailed));
    assert_eq!(v.state(), State::Quarantined);
    let last = recorder.last().ok_or("no write")?;
    assert!(last.quarantined);
    assert_eq!(last.failures, 3);
    // Recovery clears both, in the store too.
    v.recover(new.recovery_secret.expose())?;
    assert_eq!(recorder.last(), Some(VaultCounters::default()));
    Ok(())
}

#[test]
fn a_stored_quarantine_or_a_count_at_the_limit_quarantines_on_attach() -> TestResult {
    for stored in [
        VaultCounters {
            quarantined: true,
            ..VaultCounters::default()
        },
        VaultCounters {
            failures: 3,
            ..VaultCounters::default()
        },
        VaultCounters {
            failures: u32::MAX,
            ..VaultCounters::default()
        },
    ] {
        let (new, recorder, _) = attached(&stored)?;
        let v = &new.vault;
        assert_eq!(v.state(), State::Quarantined, "{stored:?}");
        assert_eq!(kind(v.unlock(PASSPHRASE)), Some(ErrorKind::InvalidState));
        assert!(recorder.last().ok_or("no write")?.quarantined);
        // Only the recovery secret opens it, and the reset is stored.
        v.reset_passphrase(new.recovery_secret.expose(), b"a new passphrase")?;
        assert_eq!(v.state(), State::Sealed);
        assert_eq!(recorder.last(), Some(VaultCounters::default()));
        v.unlock(b"a new passphrase")?;
    }
    Ok(())
}

#[test]
fn wrap_counts_are_stored_before_each_wrap_and_carry_over() -> TestResult {
    let mut wraps = BTreeMap::new();
    wraps.insert(1, 2);
    let stored = VaultCounters {
        wraps,
        ..VaultCounters::default()
    };
    let (new, recorder, _) = attached(&stored)?;
    let v = &new.vault;
    v.unlock(PASSPHRASE)?;
    // The limit is 3 wraps per version; 2 were made before the restart.
    v.encrypt(PW, b"third")?;
    assert_eq!(
        recorder.last().and_then(|c| c.wraps.get(&1).copied()),
        Some(3)
    );
    assert_eq!(
        kind(v.encrypt(PW, b"fourth")),
        Some(ErrorKind::ResourceLimit)
    );
    // A new version starts from zero, and its count is stored too.
    let version = v.rotate_key()?;
    v.encrypt(PW, b"under the new version")?;
    assert_eq!(
        recorder.last().and_then(|c| c.wraps.get(&version).copied()),
        Some(1)
    );
    // Retiring keeps the old version's count: until the keyring without it is stored, a restart
    // loads a keyring that still holds it.
    v.retire_key(1)?;
    assert_eq!(
        recorder.last().and_then(|c| c.wraps.get(&1).copied()),
        Some(3)
    );
    // Pruning, once the keyring is stored, drops it; a failed write keeps it for the next try.
    recorder.fail(true);
    assert_eq!(kind(v.prune_wrap_counts()), Some(ErrorKind::Platform));
    recorder.fail(false);
    v.encrypt(PW, b"still counted")?;
    assert_eq!(
        recorder.last().and_then(|c| c.wraps.get(&1).copied()),
        Some(3)
    );
    v.prune_wrap_counts()?;
    let last = recorder.last().ok_or("no write")?;
    assert!(!last.wraps.contains_key(&1));
    assert_eq!(last.wraps.get(&version).copied(), Some(2));
    Ok(())
}

#[test]
fn a_wrap_the_store_cannot_count_does_not_happen() -> TestResult {
    let (new, recorder, _) = attached(&VaultCounters::default())?;
    let v = &new.vault;
    v.unlock(PASSPHRASE)?;
    let stored = v.encrypt(PW, b"kept")?;
    recorder.fail(true);
    assert_eq!(kind(v.encrypt(PW, b"refused")), Some(ErrorKind::Platform));
    assert_eq!(kind(v.rewrap(&stored)), Some(ErrorKind::Platform));
    recorder.fail(false);
    // The refused wraps still count in memory (they were counted before use): with the one
    // that succeeded they use up the 3, so none is left, never more.
    assert_eq!(kind(v.encrypt(PW, b"over")), Some(ErrorKind::ResourceLimit));
    Ok(())
}

#[test]
fn a_quarantine_after_an_integrity_failure_is_stored() -> TestResult {
    let (new, recorder, _) = attached(&VaultCounters::default())?;
    let v = &new.vault;
    v.unlock(PASSPHRASE)?;
    let mut stored = v.encrypt(PW, b"secret")?;
    if let Some(last) = stored.last_mut() {
        *last ^= 1;
    }
    assert_eq!(
        kind(v.open_object(&stored, PW, None)),
        Some(ErrorKind::IntegrityFailure)
    );
    assert_eq!(v.state(), State::Quarantined);
    assert!(recorder.last().ok_or("no write")?.quarantined);
    Ok(())
}

#[test]
fn a_quarantine_the_store_cannot_write_still_happens_and_is_recorded() -> TestResult {
    let (new, recorder, sink) = attached(&VaultCounters::default())?;
    let v = &new.vault;
    recorder.fail(true);
    v.quarantine("test")?;
    assert_eq!(v.state(), State::Quarantined);
    assert!(sink.events().iter().any(|e| {
        e.kind == EventKind::OperationRefused && e.context == "quarantine not stored"
    }));
    Ok(())
}

#[test]
fn a_quarantine_the_store_missed_is_written_by_the_next_call() -> TestResult {
    let (new, recorder, sink) = attached(&VaultCounters::default())?;
    let v = &new.vault;
    v.unlock(PASSPHRASE)?;
    recorder.fail(true);
    v.quarantine("test")?;
    assert!(!v.counters_stored());
    assert!(!recorder.last().ok_or("no write")?.quarantined);
    // Each call retries and fails quietly: the first failure was the one recorded.
    assert_eq!(
        kind(v.encrypt(PW, b"refused")),
        Some(ErrorKind::InvalidState)
    );
    assert_eq!(kind(v.unlock(PASSPHRASE)), Some(ErrorKind::InvalidState));
    let recorded = |context: &str| {
        sink.events()
            .iter()
            .filter(|e| e.kind == EventKind::OperationRefused && e.context == context)
            .count()
    };
    assert_eq!(recorded("quarantine not stored"), 1);
    // Once the store takes writes again, the next call stores the quarantine before it is
    // refused, and the stored counters then match the vault's.
    recorder.fail(false);
    assert_eq!(kind(v.unlock(PASSPHRASE)), Some(ErrorKind::InvalidState));
    assert!(recorder.last().ok_or("no write")?.quarantined);
    assert!(v.counters_stored());
    assert_eq!(v.state(), State::Quarantined);
    Ok(())
}

#[test]
fn write_counters_and_shutdown_say_when_the_store_still_misses_them() -> TestResult {
    let (new, recorder, _) = attached(&VaultCounters::default())?;
    let v = &new.vault;
    recorder.fail(true);
    v.quarantine("test")?;
    assert_eq!(kind(v.write_counters()), Some(ErrorKind::Platform));
    // The vault shuts down all the same; the error says the store lacks the quarantine.
    assert_eq!(kind(v.shutdown()), Some(ErrorKind::Platform));
    assert_eq!(v.state(), State::Shutdown);
    assert!(!v.counters_stored());
    recorder.fail(false);
    let writes = recorder.count();
    v.write_counters()?;
    assert_eq!(recorder.count(), writes + 1);
    assert!(recorder.last().ok_or("no write")?.quarantined);
    assert!(v.counters_stored());
    Ok(())
}

#[test]
fn counters_the_store_holds_are_not_written_again() -> TestResult {
    let (new, recorder, _) = attached(&VaultCounters::default())?;
    let v = &new.vault;
    v.unlock(PASSPHRASE)?;
    v.encrypt(PW, b"one")?;
    let writes = recorder.count();
    assert!(v.counters_stored());
    v.write_counters()?;
    v.lock()?;
    v.shutdown()?;
    assert_eq!(recorder.count(), writes);
    Ok(())
}

#[test]
fn current_key_version_follows_rotation() -> TestResult {
    let (new, _, _) = attached(&VaultCounters::default())?;
    let v = &new.vault;
    assert_eq!(kind(v.current_key_version()), Some(ErrorKind::InvalidState));
    v.unlock(PASSPHRASE)?;
    assert_eq!(v.current_key_version()?, 1);
    let next = v.rotate_key()?;
    assert_eq!(v.current_key_version()?, next);
    Ok(())
}

#[test]
fn without_a_store_nothing_changes() -> TestResult {
    let new = Vault::create(
        config()?,
        memory(),
        Arc::new(MemorySink::new(64)),
        PASSPHRASE,
    )?;
    let v = &new.vault;
    v.unlock(PASSPHRASE)?;
    for _ in 0..3 {
        v.encrypt(PW, b"x")?;
    }
    assert_eq!(kind(v.encrypt(PW, b"x")), Some(ErrorKind::ResourceLimit));
    assert!(v.counters_stored());
    v.write_counters()?;
    Ok(())
}
