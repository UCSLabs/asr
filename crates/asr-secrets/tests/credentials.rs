// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Credential changes: every one makes a new keyring key, so an older stored
//! keyring and the credential that opened it no longer open the new one, and a new recovery secret
//! revokes the old one.
//!
//! Helpers return `Result` (the workspace's clippy floor allows `unwrap` only in `#[test]`
//! functions); tests return [`TestResult`] and use `?`.

use std::sync::Arc;
use std::time::Duration;

use asr_core::{ErrorKind, EventKind, Identifier, MemorySink, SecurityScope, State, TrustDomain};
use asr_crypto::kdf::Argon2idParams;
use asr_memory::{LockRequirement, MemoryConfig, SensitiveMemory};
use asr_secrets::{
    IntegrityResponse, NewVault, RECOVERY_SECRET_LEN, SecretClass, Vault, VaultConfig,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Test only. Not real credentials.
const PASSPHRASE: &[u8] = b"credential test passphrase";
const NEW_PASSPHRASE: &[u8] = b"credential test, the new passphrase";
const SECRET: &[u8] = b"a stored secret, test only";
const PRODUCT: &str = "credential-product";
const VAULT: &str = "credential-vault";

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
        scope: SecurityScope::new(TrustDomain::PersonalSecrets, Identifier::new(PRODUCT)?),
        vault: Identifier::new(VAULT)?,
        policy: Identifier::new("test-policy")?,
        kdf: Argon2idParams::FLOOR,
        max_wraps_per_key: 1_000,
        auth_failure_limit: 3,
        idle_timeout: Duration::from_secs(3_600),
        max_session: Duration::from_secs(3_600),
        on_integrity_failure: IntegrityResponse::Reject,
    })
}

fn create() -> asr_core::Result<(NewVault, Arc<MemorySink>)> {
    let sink = Arc::new(MemorySink::new(256));
    let new = Vault::create(config()?, memory(), sink.clone(), PASSPHRASE)?;
    Ok((new, sink))
}

fn open(stored: &[u8]) -> asr_core::Result<Vault> {
    Vault::open(config()?, memory(), Arc::new(MemorySink::new(64)), stored)
}

/// A sealed vault, its recovery secret, an object it holds, and its sink.
type WithObject = (Vault, Vec<u8>, Vec<u8>, Arc<MemorySink>);

/// A vault created with [`PASSPHRASE`] holding one object, sealed again.
fn with_object() -> Result<WithObject, Box<dyn std::error::Error>> {
    let (new, sink) = create()?;
    new.vault.unlock(PASSPHRASE)?;
    let object = new
        .vault
        .encrypt(SecretClass::RecoverablePassword, SECRET)?;
    new.vault.lock()?;
    Ok((
        new.vault,
        new.recovery_secret.expose().to_vec(),
        object,
        sink,
    ))
}

/// Whether `stored` unlocks with `passphrase` and still opens `object` to [`SECRET`].
fn opens(stored: &[u8], passphrase: &[u8], object: &[u8]) -> asr_core::Result<bool> {
    let vault = open(stored)?;
    if vault.unlock(passphrase).is_err() {
        return Ok(false);
    }
    let handle = vault.open_object(object, SecretClass::RecoverablePassword, None)?;
    vault.with_plaintext(handle, |p| p == SECRET)
}

/// Whether `stored` opens with the recovery secret `secret`.
fn recovers(stored: &[u8], secret: &[u8]) -> asr_core::Result<bool> {
    let vault = open(stored)?;
    vault.quarantine("test")?;
    Ok(vault.recover(secret).is_ok())
}

/// Where the passphrase wrap, the recovery wrap and the body start in this test's keyrings: after
/// the header (magic, version, domain, two names, three cost fields and the salt).
fn offsets() -> (usize, usize, usize) {
    let header = 4 + 1 + 1 + 1 + PRODUCT.len() + 1 + VAULT.len() + 12 + 16;
    (header, header + 60, header + 120)
}

/// The recovery secret a change lends, kept by the test (a real caller shows it to the user).
fn keep(into: &mut Vec<u8>) -> impl FnOnce(&[u8]) -> asr_core::Result<()> + '_ {
    |secret| {
        into.extend_from_slice(secret);
        Ok(())
    }
}

/// A new recovery secret from the passphrase.
fn by_passphrase(vault: &Vault, passphrase: &[u8]) -> asr_core::Result<Vec<u8>> {
    let mut secret = Vec::new();
    vault.change_recovery_secret(passphrase, keep(&mut secret))?;
    Ok(secret)
}

/// A new recovery secret and passphrase from the recovery secret.
fn by_recovery(vault: &Vault, secret: &[u8], passphrase: &[u8]) -> asr_core::Result<Vec<u8>> {
    let mut new = Vec::new();
    vault.reset_passphrase_and_recovery_secret(secret, passphrase, keep(&mut new))?;
    Ok(new)
}

fn events(sink: &MemorySink, kind: EventKind) -> usize {
    sink.events().iter().filter(|e| e.kind == kind).count()
}

#[test]
fn a_reset_makes_a_new_keyring_key_that_the_old_keyring_cannot_reach() -> TestResult {
    let (vault, secret, object, _) = with_object()?;
    let before = vault.stored_keyring();
    vault.reset_passphrase(&secret, NEW_PASSPHRASE)?;
    let after = vault.stored_keyring();
    assert_eq!(vault.state(), State::Sealed);

    assert!(opens(&after, NEW_PASSPHRASE, &object)?);
    assert!(!opens(&after, PASSPHRASE, &object)?);
    assert!(recovers(&after, &secret)?);

    // The old passphrase wrap, put beside the new recovery wrap and body: the old passphrase
    // opens the old keyring key from it, and before 2026-12-17 that key opened the new body
    // too. Now the key is new and the body binds its wraps, so this is an integrity failure.
    let (p, r, _) = offsets();
    let mut spliced = after.clone();
    spliced
        .get_mut(p..r)
        .ok_or("short")?
        .copy_from_slice(before.get(p..r).ok_or("short")?);
    let err = open(&spliced)?.unlock(PASSPHRASE).err();
    assert_eq!(err.map(|e| e.kind()), Some(ErrorKind::IntegrityFailure));
    Ok(())
}

#[test]
fn a_reset_from_quarantine_also_makes_a_new_key() -> TestResult {
    let (vault, secret, object, sink) = with_object()?;
    let before = vault.stored_keyring();
    vault.quarantine("test")?;
    vault.reset_passphrase(&secret, NEW_PASSPHRASE)?;
    assert_eq!(vault.state(), State::Sealed);
    assert_eq!(events(&sink, EventKind::PassphraseReset), 1);
    assert_eq!(events(&sink, EventKind::RecoverySecretChanged), 0);
    let after = vault.stored_keyring();
    let (p, r, _) = offsets();
    let mut spliced = after.clone();
    spliced
        .get_mut(p..r)
        .ok_or("short")?
        .copy_from_slice(before.get(p..r).ok_or("short")?);
    assert!(!opens(&spliced, PASSPHRASE, &object)?);
    assert!(opens(&after, NEW_PASSPHRASE, &object)?);
    Ok(())
}

#[test]
fn a_new_recovery_secret_from_the_passphrase_revokes_the_old_one() -> TestResult {
    let (vault, old_secret, object, sink) = with_object()?;
    let before = vault.stored_keyring();
    let new_secret = by_passphrase(&vault, PASSPHRASE)?;
    assert_eq!(new_secret.len(), RECOVERY_SECRET_LEN);
    assert_ne!(new_secret, old_secret);
    assert_eq!(vault.state(), State::Sealed);
    assert_eq!(events(&sink, EventKind::RecoverySecretChanged), 1);
    assert_eq!(events(&sink, EventKind::PassphraseReset), 0);
    let last = sink.events().into_iter().last().ok_or("no events")?;
    assert_eq!(last.kind, EventKind::RecoverySecretChanged);
    assert_eq!(last.context, "change recovery secret");

    let after = vault.stored_keyring();
    // The passphrase is kept, and the objects open.
    assert!(opens(&after, PASSPHRASE, &object)?);
    // Only the new recovery secret opens it, by either recovery path.
    assert!(recovers(&after, &new_secret)?);
    assert!(!recovers(&after, &old_secret)?);
    assert!(open(&after)?.reset_passphrase(&old_secret, b"x").is_err());
    // The old recovery wrap beside the new body: the old secret opens the old key, which opens
    // nothing new.
    let (_, r, end) = offsets();
    let mut spliced = after.clone();
    spliced
        .get_mut(r..end)
        .ok_or("short")?
        .copy_from_slice(before.get(r..end).ok_or("short")?);
    let spliced_vault = open(&spliced)?;
    spliced_vault.quarantine("test")?;
    let err = spliced_vault.recover(&old_secret).err();
    assert_eq!(err.map(|e| e.kind()), Some(ErrorKind::IntegrityFailure));
    // The vault in memory took the new keyring: it unlocks, and a reset with the new secret works.
    vault.reset_passphrase(&new_secret, NEW_PASSPHRASE)?;
    assert!(opens(&vault.stored_keyring(), NEW_PASSPHRASE, &object)?);
    Ok(())
}

#[test]
fn a_new_recovery_secret_from_the_old_one_sets_a_new_passphrase() -> TestResult {
    let (vault, old_secret, object, sink) = with_object()?;
    let new_secret = by_recovery(&vault, &old_secret, NEW_PASSPHRASE)?;
    assert_eq!(vault.state(), State::Sealed);
    let after = vault.stored_keyring();
    assert!(opens(&after, NEW_PASSPHRASE, &object)?);
    assert!(!opens(&after, PASSPHRASE, &object)?);
    assert!(recovers(&after, &new_secret)?);
    assert!(!recovers(&after, &old_secret)?);
    // Both changes are recorded, the passphrase first.
    let kinds: Vec<EventKind> = sink
        .events()
        .iter()
        .map(|e| e.kind)
        .filter(|k| {
            matches!(
                k,
                EventKind::PassphraseReset | EventKind::RecoverySecretChanged
            )
        })
        .collect();
    assert_eq!(
        kinds,
        [EventKind::PassphraseReset, EventKind::RecoverySecretChanged]
    );

    // From quarantine too, which it lifts.
    vault.quarantine("test")?;
    let third = by_recovery(&vault, &new_secret, PASSPHRASE)?;
    assert_eq!(vault.state(), State::Sealed);
    let again = vault.stored_keyring();
    assert!(opens(&again, PASSPHRASE, &object)?);
    assert!(recovers(&again, &third)?);
    assert!(!recovers(&again, &new_secret)?);
    Ok(())
}

#[test]
fn a_recovery_secret_change_by_passphrase_is_counted_like_an_unlock() -> TestResult {
    let (vault, secret, _, sink) = with_object()?;
    // Two wrong passphrases: counted, refused, no change.
    let before = vault.stored_keyring();
    for _ in 0..2 {
        let err = by_passphrase(&vault, b"wrong").err();
        assert_eq!(err.map(|e| e.kind()), Some(ErrorKind::AuthenticationFailed));
        assert_eq!(vault.state(), State::Sealed);
    }
    assert_eq!(vault.stored_keyring(), before);
    assert_eq!(events(&sink, EventKind::RecoverySecretChanged), 0);
    // The third reaches the limit, as an unlock would.
    assert!(by_passphrase(&vault, b"wrong").is_err());
    assert_eq!(vault.state(), State::Quarantined);
    // A quarantined vault needs its recovery secret: the passphrase is not tried.
    let err = by_passphrase(&vault, PASSPHRASE).err();
    assert_eq!(err.map(|e| e.kind()), Some(ErrorKind::InvalidState));
    assert_eq!(vault.state(), State::Quarantined);
    vault.recover(&secret)?;
    // A right passphrase clears the count.
    by_passphrase(&vault, b"wrong").err();
    by_passphrase(&vault, PASSPHRASE)?;
    for _ in 0..2 {
        assert!(by_passphrase(&vault, b"wrong").is_err());
    }
    assert_eq!(vault.state(), State::Sealed);
    Ok(())
}

#[test]
fn a_recovery_secret_change_needs_a_sealed_vault() -> TestResult {
    let (vault, _, _, _) = with_object()?;
    vault.unlock(PASSPHRASE)?;
    let before = vault.stored_keyring();
    let err = by_passphrase(&vault, PASSPHRASE).err();
    assert_eq!(err.map(|e| e.kind()), Some(ErrorKind::InvalidState));
    let err = vault
        .reset_passphrase_and_recovery_secret(&[0u8; RECOVERY_SECRET_LEN], NEW_PASSPHRASE, |_| {
            Ok(())
        })
        .err();
    assert_eq!(err.map(|e| e.kind()), Some(ErrorKind::InvalidState));
    assert_eq!(vault.state(), State::Operational);
    assert_eq!(vault.stored_keyring(), before);
    Ok(())
}

#[test]
fn a_wrong_recovery_secret_changes_nothing() -> TestResult {
    let (vault, _, _, sink) = with_object()?;
    let before = vault.stored_keyring();
    let err = vault
        .reset_passphrase_and_recovery_secret(&[1u8; RECOVERY_SECRET_LEN], NEW_PASSPHRASE, |_| {
            Ok(())
        })
        .err();
    assert_eq!(err.map(|e| e.kind()), Some(ErrorKind::AuthenticationFailed));
    assert_eq!(vault.stored_keyring(), before);
    assert_eq!(events(&sink, EventKind::RecoverySecretChanged), 0);
    assert_eq!(events(&sink, EventKind::PassphraseReset), 0);
    Ok(())
}

#[test]
fn a_new_recovery_secret_not_taken_changes_nothing_and_is_not_counted() -> TestResult {
    let (vault, secret, object, sink) = with_object()?;
    let before = vault.stored_keyring();
    let refuse = |_: &[u8]| Err(asr_core::Error::new(ErrorKind::Platform, "not kept"));
    // More times than the failure limit: a delivery that fails is no failed attempt.
    for _ in 0..4 {
        let err = vault.change_recovery_secret(PASSPHRASE, refuse).err();
        assert_eq!(err.map(|e| e.kind()), Some(ErrorKind::Platform));
        assert_eq!(vault.state(), State::Sealed);
        let err = vault
            .reset_passphrase_and_recovery_secret(&secret, NEW_PASSPHRASE, refuse)
            .err();
        assert_eq!(err.map(|e| e.kind()), Some(ErrorKind::Platform));
        assert_eq!(vault.state(), State::Sealed);
    }
    assert_eq!(vault.stored_keyring(), before);
    // From quarantine: refused, still quarantined.
    vault.quarantine("test")?;
    let err = vault
        .reset_passphrase_and_recovery_secret(&secret, NEW_PASSPHRASE, refuse)
        .err();
    assert_eq!(err.map(|e| e.kind()), Some(ErrorKind::Platform));
    assert_eq!(vault.state(), State::Quarantined);
    assert_eq!(vault.stored_keyring(), before);
    assert_eq!(events(&sink, EventKind::RecoverySecretChanged), 0);
    assert_eq!(events(&sink, EventKind::PassphraseReset), 0);
    assert_eq!(events(&sink, EventKind::AuthenticationFailed), 0);
    // The old credentials still work.
    vault.recover(&secret)?;
    assert!(opens(&before, PASSPHRASE, &object)?);
    Ok(())
}

#[test]
fn a_delivery_that_panics_changes_nothing_and_is_not_counted() -> TestResult {
    let (vault, secret, object, sink) = with_object()?;
    let before = vault.stored_keyring();
    let panics = |_: &[u8]| -> asr_core::Result<()> { panic!("deliver panicked, test only") };
    // More times than the failure limit: a caught panic must leave the vault usable and the
    // attempt uncounted, not stuck in AUTHENTICATING.
    for _ in 0..4 {
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            vault.change_recovery_secret(PASSPHRASE, panics)
        }));
        assert!(caught.is_err(), "the panic reaches the caller");
        assert_eq!(vault.state(), State::Sealed);
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            vault.reset_passphrase_and_recovery_secret(&secret, NEW_PASSPHRASE, panics)
        }));
        assert!(caught.is_err(), "the panic reaches the caller");
        assert_eq!(vault.state(), State::Sealed);
    }
    assert_eq!(vault.stored_keyring(), before);
    assert_eq!(events(&sink, EventKind::RecoverySecretChanged), 0);
    assert_eq!(events(&sink, EventKind::AuthenticationFailed), 0);
    assert_eq!(events(&sink, EventKind::OperationRefused), 8);
    // Still sealed with the old credentials, which both still work.
    vault.unlock(PASSPHRASE)?;
    vault.lock()?;
    assert!(opens(&before, PASSPHRASE, &object)?);
    assert!(recovers(&before, &secret)?);
    Ok(())
}
