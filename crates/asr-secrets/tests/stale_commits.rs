// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! A credential change commits only onto the keyring it was built from. `Vault` holds no lock
//! while a change opens the keyring, runs Argon2id and lends a new recovery secret to `deliver`,
//! and its lifecycle state can leave and come back meanwhile (a quarantine, a recovery, a reset).
//! A change that such a sequence overtook must fail, and leave the newer credentials and key
//! versions working: it must never bring back a credential that a later call replaced and
//! returned `Ok` for, or drop a key version added since.
//!
//! Every interleaving here is forced: the stale call's `deliver` blocks until the test lets it go.
//! The unlock and recovery variants, which have no callback, are unit tests in `vault.rs`.
//!
//! Helpers return `Result` (the workspace's clippy floor allows `unwrap` only in `#[test]`
//! functions).

use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asr_core::{ErrorKind, EventKind, Identifier, MemorySink, SecurityScope, State, TrustDomain};
use asr_crypto::kdf::Argon2idParams;
use asr_memory::{LockRequirement, MemoryConfig, SensitiveMemory};
use asr_secrets::{IntegrityResponse, SecretClass, Vault, VaultConfig};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Test only. Not real credentials.
const P0: &[u8] = b"stale commit test, the first passphrase";
const P1: &[u8] = b"stale commit test, the owner's reset";
const STALE: &[u8] = b"stale commit test, the overtaken call's passphrase";
const WRONG: &[u8] = b"stale commit test, a wrong guess";
const LIMIT: u32 = 3;

fn memory() -> SensitiveMemory {
    SensitiveMemory::new(MemoryConfig {
        max_sensitive_bytes: 1 << 22,
        max_buffers: 1024,
        lock: LockRequirement::BestEffort,
        buffers: asr_memory::BufferKind::Heap,
    })
}

fn config() -> asr_core::Result<VaultConfig> {
    Ok(VaultConfig {
        scope: SecurityScope::new(
            TrustDomain::PersonalSecrets,
            Identifier::new("stale-product")?,
        ),
        vault: Identifier::new("stale-vault")?,
        policy: Identifier::new("test-policy")?,
        kdf: Argon2idParams::FLOOR,
        max_wraps_per_key: 1_000,
        auth_failure_limit: LIMIT,
        idle_timeout: Duration::from_secs(3_600),
        max_session: Duration::from_secs(3_600),
        on_integrity_failure: IntegrityResponse::Reject,
    })
}

fn open(stored: &[u8]) -> asr_core::Result<Vault> {
    Vault::open(config()?, memory(), Arc::new(MemorySink::new(64)), stored)
}

/// `passphrase` unlocks a fresh vault opened from `stored`.
fn passphrase_opens(stored: &[u8], passphrase: &[u8]) -> asr_core::Result<bool> {
    Ok(open(stored)?.unlock(passphrase).is_ok())
}

/// `secret` is the recovery secret of a fresh vault opened from `stored`.
fn recovery_opens(stored: &[u8], secret: &[u8]) -> asr_core::Result<bool> {
    Ok(open(stored)?.reset_passphrase(secret, b"probe").is_ok())
}

/// A point a callback stops at: it says it got there, then waits to be let go.
struct Gate {
    reached: Sender<()>,
    go: Receiver<()>,
}

/// The test's side of a [`Gate`].
struct Control {
    reached: Receiver<()>,
    go: Sender<()>,
}

fn new_gate() -> (Gate, Control) {
    let (reached_tx, reached_rx) = channel();
    let (go_tx, go_rx) = channel();
    (
        Gate {
            reached: reached_tx,
            go: go_rx,
        },
        Control {
            reached: reached_rx,
            go: go_tx,
        },
    )
}

impl Gate {
    fn wait(&self) -> asr_core::Result<()> {
        let lost = || asr_core::Error::new(ErrorKind::Platform, "test gate");
        self.reached.send(()).map_err(|_| lost())?;
        self.go.recv().map_err(|_| lost())
    }
}

fn wrong_guesses_until_quarantined(vault: &Vault) -> TestResult {
    for _ in 0..LIMIT {
        let err = vault.unlock(WRONG).err().ok_or("a wrong guess unlocked")?;
        assert_eq!(err.kind(), ErrorKind::AuthenticationFailed);
    }
    assert_eq!(vault.state(), State::Quarantined);
    Ok(())
}

/// A reset begun from QUARANTINED, its delivery held, while the owner recovers, replaces the
/// recovery secret, rotates the vault key, stores an object under the new version and locks, and
/// a guesser quarantines the vault again. The stale reset must not commit.
#[test]
fn a_reset_overtaken_by_recovery_and_rotation_fails() -> TestResult {
    let sink = Arc::new(MemorySink::new(512));
    let new = Vault::create(config()?, memory(), sink.clone(), P0)?;
    let vault = new.vault;
    let r0 = new.recovery_secret.expose().to_vec();
    wrong_guesses_until_quarantined(&vault)?;

    let stale_secret = Arc::new(Mutex::new(Vec::new()));
    let kept = stale_secret.clone();
    std::thread::scope(|s| -> TestResult {
        // Inside the scope: a failed assertion drops these and lets every held call go.
        let (gate, control) = new_gate();
        let stale = s.spawn(|| {
            vault.reset_passphrase_and_recovery_secret(&r0, STALE, move |secret| {
                if let Ok(mut kept) = kept.lock() {
                    *kept = secret.to_vec();
                }
                gate.wait()
            })
        });
        control.reached.recv()?;

        // The owner: recover, revoke r0 with a new recovery secret, rotate, store under v2.
        vault.recover(&r0)?;
        let mut rb = Vec::new();
        vault.change_recovery_secret(P0, |secret| {
            rb = secret.to_vec();
            Ok(())
        })?;
        vault.unlock(P0)?;
        assert_eq!(vault.rotate_key()?, 2);
        let under_v2 = vault.encrypt(SecretClass::RecoverablePassword, b"under v2")?;
        vault.lock()?;
        let owner_keyring = vault.stored_keyring();
        // A guesser quarantines it again.
        wrong_guesses_until_quarantined(&vault)?;

        control.go.send(())?;
        let result = stale.join().map_err(|_| "stale call panicked")?;
        let err = result.err().ok_or("the stale reset committed")?;
        assert_eq!(err.kind(), ErrorKind::InvalidState);
        assert_eq!(vault.state(), State::Quarantined);
        assert!(sink.events().iter().any(|e| {
            e.kind == EventKind::OperationRefused
                && e.error == Some(ErrorKind::InvalidState)
                && e.context == "reset passphrase and recovery secret"
        }));

        // Nothing changed: the owner's keyring stands, with its credentials and both versions.
        let after = vault.stored_keyring();
        assert_eq!(after, owner_keyring);
        let stale_secret = stale_secret.lock().map_err(|_| "poisoned")?.clone();
        assert!(recovery_opens(&after, &rb)?);
        assert!(!recovery_opens(&after, &r0)?);
        assert!(!recovery_opens(&after, &stale_secret)?);
        assert!(passphrase_opens(&after, P0)?);
        assert!(!passphrase_opens(&after, STALE)?);
        vault.recover(&rb)?;
        vault.unlock(P0)?;
        assert_eq!(vault.current_key_version()?, 2);
        let handle = vault.open_object(&under_v2, SecretClass::RecoverablePassword, None)?;
        assert!(vault.with_plaintext(handle, |p| p == b"under v2")?);
        Ok(())
    })
}

/// A recovery-secret change begun from SEALED, its delivery held in AUTHENTICATING. The product
/// quarantines, the owner resets the passphrase to P1 (`Ok`), and the owner's own change enters
/// AUTHENTICATING. The stale change must not commit onto that, and the owner's must.
#[test]
fn a_sealed_change_overtaken_by_a_quarantine_and_a_reset_fails() -> TestResult {
    let new = Vault::create(config()?, memory(), Arc::new(MemorySink::new(512)), P0)?;
    let vault = new.vault;
    let r0 = new.recovery_secret.expose().to_vec();
    let stale_secret = Arc::new(Mutex::new(Vec::new()));
    let kept = stale_secret.clone();
    let owner_secret = Arc::new(Mutex::new(Vec::new()));
    let owner_kept = owner_secret.clone();
    std::thread::scope(|s| -> TestResult {
        // Inside the scope: a failed assertion drops these and lets every held call go.
        let (gate, control) = new_gate();
        let (owner_gate, owner_control) = new_gate();
        let stale = s.spawn(|| {
            vault.change_recovery_secret(P0, move |secret| {
                if let Ok(mut kept) = kept.lock() {
                    *kept = secret.to_vec();
                }
                gate.wait()
            })
        });
        control.reached.recv()?;
        // While it holds AUTHENTICATING, no other credential call gets in.
        assert_eq!(
            vault.unlock(WRONG).err().map(|e| e.kind()),
            Some(ErrorKind::InvalidState)
        );
        assert_eq!(
            vault.reset_passphrase(&r0, P1).err().map(|e| e.kind()),
            Some(ErrorKind::InvalidState)
        );
        // But a quarantine does, and then the owner's reset, and the owner's next change.
        vault.quarantine("test quarantine")?;
        vault.reset_passphrase(&r0, P1)?;
        let owner = s.spawn(|| {
            vault.change_recovery_secret(P1, move |secret| {
                if let Ok(mut kept) = owner_kept.lock() {
                    *kept = secret.to_vec();
                }
                owner_gate.wait()
            })
        });
        owner_control.reached.recv()?;
        assert_eq!(vault.state(), State::Authenticating);

        control.go.send(())?;
        let stale = stale.join().map_err(|_| "stale call panicked")?;
        assert_eq!(
            stale.err().map(|e| e.kind()),
            Some(ErrorKind::InvalidState),
            "the stale change committed"
        );
        owner_control.go.send(())?;
        owner.join().map_err(|_| "owner's call panicked")??;
        assert_eq!(vault.state(), State::Sealed);

        let after = vault.stored_keyring();
        let stale_secret = stale_secret.lock().map_err(|_| "poisoned")?.clone();
        let owner_secret = owner_secret.lock().map_err(|_| "poisoned")?.clone();
        assert!(passphrase_opens(&after, P1)?);
        assert!(!passphrase_opens(&after, P0)?);
        assert!(recovery_opens(&after, &owner_secret)?);
        assert!(!recovery_opens(&after, &r0)?);
        assert!(!recovery_opens(&after, &stale_secret)?);
        Ok(())
    })
}

/// The legitimate case: a change whose delivery waits, with nothing in between, still commits,
/// from either state.
#[test]
fn a_slow_change_with_nothing_in_between_commits() -> TestResult {
    let new = Vault::create(config()?, memory(), Arc::new(MemorySink::new(512)), P0)?;
    let vault = new.vault;
    let r0 = new.recovery_secret.expose().to_vec();

    // From SEALED.
    let rb = Arc::new(Mutex::new(Vec::new()));
    let kept = rb.clone();
    std::thread::scope(|s| -> TestResult {
        // Inside the scope: a failed assertion drops these and lets every held call go.
        let (gate, control) = new_gate();
        let change = s.spawn(|| {
            vault.change_recovery_secret(P0, move |secret| {
                if let Ok(mut kept) = kept.lock() {
                    *kept = secret.to_vec();
                }
                gate.wait()
            })
        });
        control.reached.recv()?;
        control.go.send(())?;
        change.join().map_err(|_| "panicked")??;
        Ok(())
    })?;
    let rb = rb.lock().map_err(|_| "poisoned")?.clone();
    assert!(recovery_opens(&vault.stored_keyring(), &rb)?);
    assert!(!recovery_opens(&vault.stored_keyring(), &r0)?);

    // From QUARANTINED.
    wrong_guesses_until_quarantined(&vault)?;
    std::thread::scope(|s| -> TestResult {
        // Inside the scope: a failed assertion drops these and lets every held call go.
        let (gate, control) = new_gate();
        let reset =
            s.spawn(|| vault.reset_passphrase_and_recovery_secret(&rb, P1, move |_| gate.wait()));
        control.reached.recv()?;
        control.go.send(())?;
        reset.join().map_err(|_| "panicked")??;
        Ok(())
    })?;
    assert_eq!(vault.state(), State::Sealed);
    vault.unlock(P1)?;
    Ok(())
}
