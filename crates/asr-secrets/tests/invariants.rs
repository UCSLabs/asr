// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Executable invariants for the vault. Each test names the invariant it
//! checks; `docs/invariants.md` maps every invariant to its tests or says why there are none.
//!
//! Helpers return `Result` (the workspace's clippy floor allows `unwrap` only in `#[test]`
//! functions); tests return [`TestResult`] and use `?`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use asr_core::{ErrorKind, EventKind, Identifier, MemorySink, SecurityScope, State, TrustDomain};
use asr_crypto::kdf::Argon2idParams;
use asr_crypto::sign::SignatureContext;
use asr_memory::{LockRequirement, MemoryConfig, SensitiveMemory};
use asr_secrets::{
    IntegrityResponse, NewVault, RECOVERY_SECRET_LEN, SecretClass, Vault, VaultConfig, peek_header,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PASSPHRASE: &[u8] = b"correct horse battery staple";
const SECRET: &[u8] = b"hunter2-but-longer-and-unique-7f3a";
const PW: SecretClass = SecretClass::RecoverablePassword;

fn test_context() -> asr_core::Result<SignatureContext> {
    SignatureContext::new(b"asr-test/secrets")
}

fn memory() -> SensitiveMemory {
    SensitiveMemory::new(MemoryConfig {
        max_sensitive_bytes: 1 << 20,
        max_buffers: 512,
        lock: LockRequirement::BestEffort,
        buffers: asr_memory::BufferKind::Heap,
    })
}

fn sink() -> Arc<MemorySink> {
    Arc::new(MemorySink::new(256))
}

fn config(domain: TrustDomain, product: &str, vault: &str) -> asr_core::Result<VaultConfig> {
    Ok(VaultConfig {
        scope: SecurityScope::new(domain, Identifier::new(product)?),
        vault: Identifier::new(vault)?,
        policy: Identifier::new("test-policy")?,
        kdf: Argon2idParams::FLOOR,
        max_wraps_per_key: 1_000,
        auth_failure_limit: 3,
        idle_timeout: Duration::from_secs(3_600),
        max_session: Duration::from_secs(3_600),
        on_integrity_failure: IntegrityResponse::Reject,
    })
}

fn default_config() -> asr_core::Result<VaultConfig> {
    config(TrustDomain::PersonalSecrets, "password-manager", "personal")
}

/// Configs that differ from [`default_config`] in exactly one of vault, product or domain.
fn neighbours() -> asr_core::Result<[VaultConfig; 3]> {
    Ok([
        config(TrustDomain::PersonalSecrets, "password-manager", "work")?,
        config(TrustDomain::PersonalSecrets, "auth-client", "personal")?,
        config(TrustDomain::Identity, "password-manager", "personal")?,
    ])
}

fn create(config: VaultConfig) -> asr_core::Result<(NewVault, Arc<MemorySink>)> {
    let sink = sink();
    let new = Vault::create(config, memory(), sink.clone(), PASSPHRASE)?;
    Ok((new, sink))
}

fn unlocked(config: VaultConfig) -> asr_core::Result<(NewVault, Arc<MemorySink>)> {
    let (new, sink) = create(config)?;
    new.vault.unlock(PASSPHRASE)?;
    Ok((new, sink))
}

fn reopen(config: VaultConfig, stored: &[u8]) -> asr_core::Result<Vault> {
    Vault::open(config, memory(), sink(), stored)
}

/// The error kind of a result, or `None` if it succeeded.
fn kind<T>(r: asr_core::Result<T>) -> Option<ErrorKind> {
    r.err().map(|e| e.kind())
}

fn flip_last(bytes: &mut [u8]) {
    if let Some(last) = bytes.last_mut() {
        *last ^= 0x01;
    }
}

#[test]
fn a_new_vault_is_sealed_and_unlocks_with_its_passphrase() -> TestResult {
    let (new, _) = create(default_config()?)?;
    assert_eq!(new.vault.state(), State::Sealed);
    assert_eq!(new.recovery_secret.len(), RECOVERY_SECRET_LEN);
    new.vault.unlock(PASSPHRASE)?;
    assert_eq!(new.vault.state(), State::Operational);
    let stored = new.vault.encrypt(PW, SECRET)?;
    let h = new.vault.open_object(&stored, PW, None)?;
    assert_eq!(new.vault.with_plaintext(h, <[u8]>::to_vec)?, SECRET);
    Ok(())
}

#[test]
fn inv_003_operation_only_classes_never_release_plaintext() -> TestResult {
    let (new, _) = unlocked(default_config()?)?;
    let v = &new.vault;
    let (stored, public) = v.generate_signing_key()?;
    let h = v.open_object(&stored, SecretClass::NonExportableSigningKey, None)?;
    assert_eq!(
        kind(v.with_plaintext(h, <[u8]>::to_vec)),
        Some(ErrorKind::PolicyViolation)
    );
    // The key is usable through the operation, and only through it.
    let sig = v.sign(h, b"release manifest", test_context()?)?;
    public.verify(b"release manifest", test_context()?, &sig)?;
    // The vault's signing keys are ML-DSA-87: 2592-byte public keys
    // and 4627-byte signatures.
    assert_eq!((public.to_bytes().len(), sig.len()), (2592, 4627));
    // `encrypt` refuses `NonExportableEncryptionKey`: nothing creates that class yet.
    for class in [SecretClass::TotpSeed, SecretClass::SshPrivateKey] {
        let stored = v.encrypt(class, &[7u8; 32])?;
        let h = v.open_object(&stored, class, None)?;
        assert_eq!(
            kind(v.with_plaintext(h, <[u8]>::to_vec)),
            Some(ErrorKind::PolicyViolation),
            "{class:?}"
        );
    }
    // Asking for another class does not relabel the object: the class is authenticated.
    assert_eq!(
        kind(v.open_object(&stored, PW, None)),
        Some(ErrorKind::IntegrityFailure)
    );
    // A password is not a signing key.
    let pw = v.encrypt(PW, SECRET)?;
    let pw = v.open_object(&pw, PW, None)?;
    assert_eq!(
        kind(v.sign(pw, b"m", test_context()?)),
        Some(ErrorKind::PolicyViolation)
    );
    Ok(())
}

#[test]
fn inv_004_no_byte_of_an_object_can_change_unnoticed() -> TestResult {
    let (new, _) = unlocked(default_config()?)?;
    let v = &new.vault;
    let stored = v.encrypt(PW, SECRET)?;
    for i in 0..stored.len() {
        let mut bad = stored.clone();
        if let Some(b) = bad.get_mut(i) {
            *b ^= 0x01;
        }
        // Refused either as tampered (authentication failed, or the header names another
        // vault), or as malformed before anything is decrypted (a shifted length field can read
        // as too large, which is refused before allocation).
        let err = kind(v.open_object(&bad, PW, None));
        assert!(
            matches!(
                err,
                Some(
                    ErrorKind::IntegrityFailure
                        | ErrorKind::UnsupportedFormat
                        | ErrorKind::ResourceLimit
                )
            ),
            "byte {i}: {err:?}"
        );
    }
    for len in 0..stored.len() {
        let truncated = stored.get(..len).ok_or("slice")?;
        assert!(v.open_object(truncated, PW, None).is_err(), "length {len}");
    }
    let mut longer = stored.clone();
    longer.push(0);
    assert!(v.open_object(&longer, PW, None).is_err());
    // Reject leaves the vault working, and nothing was decrypted.
    assert_eq!(v.state(), State::Operational);
    assert_eq!(v.live_handles(), 0);
    Ok(())
}

#[test]
fn inv_005_debug_output_carries_no_secret() -> TestResult {
    let (new, _) = unlocked(default_config()?)?;
    let stored = new.vault.encrypt(PW, SECRET)?;
    let h = new.vault.open_object(&stored, PW, None)?;
    let recovery_hex: String = new
        .recovery_secret
        .expose()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let recovery_list = format!("{:?}", new.recovery_secret.expose());
    for text in [
        format!("{new:?}"),
        format!("{:?}", new.vault),
        format!("{h:?}"),
        format!("{:?}", new.recovery_secret),
    ] {
        let lower = text.to_lowercase();
        assert!(!lower.contains("hunter2"), "{text}");
        assert!(!lower.contains("horse"), "{text}");
        assert!(!lower.contains(&recovery_hex), "{text}");
        assert!(!text.contains(&recovery_list), "{text}");
    }
    Ok(())
}

#[test]
fn inv_006_objects_cannot_move_between_vaults_products_or_domains() -> TestResult {
    let (a, _) = unlocked(default_config()?)?;
    let stored = a.vault.encrypt(PW, SECRET)?;
    for other in neighbours()? {
        let (b, _) = unlocked(other)?;
        assert_eq!(
            kind(b.vault.open_object(&stored, PW, None)),
            Some(ErrorKind::IntegrityFailure)
        );
    }
    // Within one vault, an object cannot stand in for another one either.
    let other = a.vault.encrypt(PW, b"another")?;
    let wanted = peek_header(&stored)?.object_id;
    assert_eq!(
        kind(a.vault.open_object(&other, PW, Some(wanted))),
        Some(ErrorKind::IntegrityFailure)
    );
    a.vault.open_object(&stored, PW, Some(wanted))?;
    Ok(())
}

#[test]
fn inv_007_sealed_and_quarantined_vaults_refuse_operations() -> TestResult {
    let (new, _) = create(default_config()?)?;
    let v = &new.vault;
    let refused = Some(ErrorKind::InvalidState);
    assert_eq!(
        kind(v.encrypt(PW, SECRET)),
        refused,
        "before the first unlock"
    );
    v.unlock(PASSPHRASE)?;
    let stored = v.encrypt(PW, SECRET)?;
    let h = v.open_object(&stored, PW, None)?;
    v.lock()?;
    assert_eq!(kind(v.encrypt(PW, SECRET)), refused);
    assert_eq!(kind(v.open_object(&stored, PW, None)), refused);
    assert_eq!(kind(v.with_plaintext(h, <[u8]>::to_vec)), refused);
    assert_eq!(kind(v.describe(h)), refused);
    assert_eq!(kind(v.sign(h, b"m", test_context()?)), refused);
    assert_eq!(kind(v.generate_signing_key()), refused);
    assert_eq!(kind(v.rotate_key()), refused);
    assert_eq!(kind(v.rewrap(&stored)), refused);
    assert_eq!(kind(v.retire_key(1)), refused);
    v.quarantine("test")?;
    assert_eq!(kind(v.unlock(PASSPHRASE)), refused);
    assert_eq!(kind(v.encrypt(PW, SECRET)), refused);
    v.shutdown()?;
    assert_eq!(v.state(), State::Shutdown);
    assert_eq!(kind(v.unlock(PASSPHRASE)), refused);
    assert_eq!(kind(v.recover(new.recovery_secret.expose())), refused);
    Ok(())
}

#[test]
fn inv_007_sealing_drops_every_key_and_decrypted_secret() -> TestResult {
    let memory = memory();
    let NewVault {
        vault,
        recovery_secret,
    } = Vault::create(default_config()?, memory.clone(), sink(), PASSPHRASE)?;
    drop(recovery_secret);
    assert_eq!(
        memory.stats().live_buffers,
        0,
        "a sealed vault holds no key"
    );
    vault.unlock(PASSPHRASE)?;
    let stored = vault.encrypt(PW, SECRET)?;
    let _h = vault.open_object(&stored, PW, None)?;
    assert!(memory.stats().live_buffers > 0);
    vault.lock()?;
    assert_eq!(memory.stats().live_buffers, 0);
    assert_eq!(memory.stats().live_bytes, 0);
    assert_eq!(vault.live_handles(), 0);
    Ok(())
}

#[test]
fn inv_009_handles_do_not_survive_their_session_or_their_vault() -> TestResult {
    let (new, _) = unlocked(default_config()?)?;
    let v = &new.vault;
    let stored = v.encrypt(PW, SECRET)?;
    let h = v.open_object(&stored, PW, None)?;
    assert!(v.holds(h));
    v.lock()?;
    assert!(!v.holds(h));
    v.unlock(PASSPHRASE)?;
    assert!(!v.holds(h), "not even in the next session");
    assert_eq!(
        kind(v.with_plaintext(h, <[u8]>::to_vec)),
        Some(ErrorKind::HandleInvalid)
    );
    assert_eq!(kind(v.describe(h)), Some(ErrorKind::HandleInvalid));

    // Released handles are dead.
    let h = v.open_object(&stored, PW, None)?;
    assert_eq!(v.describe(h)?, (PW, peek_header(&stored)?.object_id));
    v.release(h)?;
    assert!(!v.holds(h));
    assert_eq!(
        kind(v.with_plaintext(h, <[u8]>::to_vec)),
        Some(ErrorKind::HandleInvalid)
    );
    assert_eq!(kind(v.release(h)), Some(ErrorKind::HandleInvalid));

    // A second instance of the same vault does not honour the first one's handles.
    let h = v.open_object(&stored, PW, None)?;
    let twin = reopen(default_config()?, &v.stored_keyring())?;
    twin.unlock(PASSPHRASE)?;
    let _ = twin.open_object(&stored, PW, None)?;
    assert!(v.holds(h) && !twin.holds(h));
    assert_eq!(
        kind(twin.with_plaintext(h, <[u8]>::to_vec)),
        Some(ErrorKind::HandleInvalid)
    );
    Ok(())
}

#[test]
fn inv_010_integrity_failures_quarantine_but_never_destroy() -> TestResult {
    let mut cfg = default_config()?;
    cfg.on_integrity_failure = IntegrityResponse::Quarantine;
    let (new, sink) = unlocked(cfg)?;
    let v = &new.vault;
    let stored = v.encrypt(PW, SECRET)?;
    let keyring = v.stored_keyring();
    let mut bad = stored.clone();
    flip_last(&mut bad);
    assert_eq!(
        kind(v.open_object(&bad, PW, None)),
        Some(ErrorKind::IntegrityFailure)
    );
    assert_eq!(v.state(), State::Quarantined);
    assert!(
        sink.events()
            .iter()
            .any(|e| e.kind == EventKind::IntegrityFailure)
    );
    // Nothing was destroyed: the keyring is unchanged and recovery brings everything back.
    assert_eq!(v.stored_keyring(), keyring);
    v.recover(new.recovery_secret.expose())?;
    assert_eq!(v.state(), State::Sealed);
    v.unlock(PASSPHRASE)?;
    let h = v.open_object(&stored, PW, None)?;
    assert_eq!(v.with_plaintext(h, <[u8]>::to_vec)?, SECRET);
    Ok(())
}

#[test]
fn inv_010_integrity_failures_can_seal_instead() -> TestResult {
    let mut cfg = default_config()?;
    cfg.on_integrity_failure = IntegrityResponse::Seal;
    let (new, _) = unlocked(cfg)?;
    let mut bad = new.vault.encrypt(PW, SECRET)?;
    flip_last(&mut bad);
    assert_eq!(
        kind(new.vault.open_object(&bad, PW, None)),
        Some(ErrorKind::IntegrityFailure)
    );
    assert_eq!(new.vault.state(), State::Sealed);
    // A malformed object is not a verified integrity failure, so it does not seal.
    new.vault.unlock(PASSPHRASE)?;
    assert_eq!(
        kind(new.vault.open_object(b"not an object", PW, None)),
        Some(ErrorKind::UnsupportedFormat)
    );
    assert_eq!(new.vault.state(), State::Operational);
    Ok(())
}

#[test]
fn inv_010_a_tampered_keyring_body_is_an_integrity_failure_not_a_wrong_passphrase() -> TestResult {
    let mut cfg = default_config()?;
    cfg.on_integrity_failure = IntegrityResponse::Quarantine;
    let (new, _) = create(cfg.clone())?;
    let mut stored = new.vault.stored_keyring();
    flip_last(&mut stored);
    let v = reopen(cfg, &stored)?;
    assert_eq!(
        kind(v.unlock(PASSPHRASE)),
        Some(ErrorKind::IntegrityFailure)
    );
    assert_eq!(v.state(), State::Quarantined);
    Ok(())
}

#[test]
fn inv_014_019_022_keyrings_are_bound_to_one_vault_product_and_domain() -> TestResult {
    let (new, _) = create(default_config()?)?;
    let stored = new.vault.stored_keyring();
    for other in neighbours()? {
        assert_eq!(
            kind(reopen(other, &stored)),
            Some(ErrorKind::IntegrityFailure)
        );
    }
    // A stored cost above the policy's is refused before any work is done on it.
    let mut costlier = default_config()?;
    costlier.kdf.iterations += 1;
    let (dear, _) = create(costlier)?;
    assert_eq!(
        kind(reopen(default_config()?, &dear.vault.stored_keyring())),
        Some(ErrorKind::PolicyViolation)
    );
    // The same passphrase in two vaults gives two unrelated key hierarchies (covered for
    // objects by inv_006; here for keyrings).
    let (twin, _) = create(default_config()?)?;
    assert_ne!(twin.vault.stored_keyring(), stored);
    Ok(())
}

#[test]
fn failed_unlocks_quarantine_at_the_limit_and_only_recovery_reopens() -> TestResult {
    let (new, sink) = create(default_config()?)?;
    let v = &new.vault;
    for attempt in 1..=3 {
        assert_eq!(
            kind(v.unlock(b"wrong passphrase")),
            Some(ErrorKind::AuthenticationFailed)
        );
        let expected = if attempt < 3 {
            State::Sealed
        } else {
            State::Quarantined
        };
        assert_eq!(v.state(), expected, "attempt {attempt}");
    }
    assert_eq!(kind(v.unlock(PASSPHRASE)), Some(ErrorKind::InvalidState));
    assert_eq!(
        kind(v.recover(&[0u8; RECOVERY_SECRET_LEN])),
        Some(ErrorKind::AuthenticationFailed)
    );
    assert_eq!(v.state(), State::Quarantined);
    v.recover(new.recovery_secret.expose())?;
    assert_eq!(v.state(), State::Sealed, "recovery does not unlock");
    v.unlock(PASSPHRASE)?;
    assert_eq!(
        sink.events()
            .iter()
            .filter(|e| e.kind == EventKind::AuthenticationFailed)
            .count(),
        4
    );
    Ok(())
}

#[test]
fn unlock_errors_that_are_not_authentication_failures_never_count_or_quarantine() -> TestResult {
    let cfg = default_config()?;
    let limit = cfg.auth_failure_limit;
    let sink = sink();
    let mem = SensitiveMemory::new(MemoryConfig {
        max_sensitive_bytes: 1 << 20,
        max_buffers: 64,
        lock: LockRequirement::BestEffort,
        buffers: asr_memory::BufferKind::Heap,
    });
    let new = Vault::create(cfg, mem.clone(), sink.clone(), PASSPHRASE)?;
    let v = &new.vault;
    // Use up every buffer the runtime allows, so the unlock cannot allocate.
    let mut hogs = Vec::new();
    while let Ok(buf) = mem.alloc(1) {
        hogs.push(buf);
    }
    for attempt in 0..=(limit + 2) {
        assert_eq!(
            kind(v.unlock(PASSPHRASE)),
            Some(ErrorKind::ResourceLimit),
            "attempt {attempt}"
        );
        assert_eq!(v.state(), State::Sealed, "attempt {attempt}");
    }
    assert!(
        !sink
            .events()
            .iter()
            .any(|e| e.kind == EventKind::AuthenticationFailed)
    );
    assert!(sink.events().iter().any(|e| {
        e.kind == EventKind::OperationRefused && e.error == Some(ErrorKind::ResourceLimit)
    }));
    // With memory again, the right passphrase works, and the count was never raised: wrong
    // passphrases still quarantine only at the limit.
    drop(hogs);
    v.unlock(PASSPHRASE)?;
    v.lock()?;
    for attempt in 1..=limit {
        assert_eq!(
            kind(v.unlock(b"wrong passphrase")),
            Some(ErrorKind::AuthenticationFailed)
        );
        let expected = if attempt < limit {
            State::Sealed
        } else {
            State::Quarantined
        };
        assert_eq!(v.state(), expected, "wrong attempt {attempt}");
    }
    Ok(())
}

#[test]
fn a_resource_failure_between_wrong_passphrases_does_not_advance_the_limit() -> TestResult {
    let cfg = default_config()?;
    let limit = cfg.auth_failure_limit;
    let mem = SensitiveMemory::new(MemoryConfig {
        max_sensitive_bytes: 1 << 20,
        max_buffers: 64,
        lock: LockRequirement::BestEffort,
        buffers: asr_memory::BufferKind::Heap,
    });
    let new = Vault::create(cfg, mem.clone(), sink(), PASSPHRASE)?;
    let v = &new.vault;
    for _ in 0..(limit - 1) {
        assert_eq!(
            kind(v.unlock(b"wrong")),
            Some(ErrorKind::AuthenticationFailed)
        );
    }
    let mut hogs = Vec::new();
    while let Ok(buf) = mem.alloc(1) {
        hogs.push(buf);
    }
    for _ in 0..5 {
        assert_eq!(kind(v.unlock(b"wrong")), Some(ErrorKind::ResourceLimit));
        assert_eq!(v.state(), State::Sealed);
    }
    drop(hogs);
    // One more wrong passphrase reaches the limit, exactly.
    assert_eq!(
        kind(v.unlock(b"wrong")),
        Some(ErrorKind::AuthenticationFailed)
    );
    assert_eq!(v.state(), State::Quarantined);
    Ok(())
}

#[test]
fn a_successful_unlock_resets_the_failure_count() -> TestResult {
    let (new, _) = create(default_config()?)?;
    let v = &new.vault;
    for _ in 0..2 {
        assert!(v.unlock(b"wrong").is_err());
    }
    v.unlock(PASSPHRASE)?;
    v.lock()?;
    for _ in 0..2 {
        assert!(v.unlock(b"wrong").is_err());
    }
    assert_eq!(v.state(), State::Sealed);
    Ok(())
}

#[test]
fn sessions_expire() -> TestResult {
    let mut cfg = default_config()?;
    cfg.idle_timeout = Duration::ZERO;
    let (new, _) = unlocked(cfg)?;
    assert_eq!(
        kind(new.vault.encrypt(PW, SECRET)),
        Some(ErrorKind::InvalidState)
    );
    assert_eq!(new.vault.state(), State::Sealed);

    let mut cfg = default_config()?;
    cfg.max_session = Duration::ZERO;
    let (new, _) = unlocked(cfg)?;
    assert!(new.vault.enforce_expiry()?);
    assert_eq!(new.vault.state(), State::Sealed);
    assert!(!new.vault.enforce_expiry()?);
    Ok(())
}

#[test]
fn rotation_rewrap_and_retirement() -> TestResult {
    let (new, _) = unlocked(default_config()?)?;
    let v = &new.vault;
    let old = v.encrypt(PW, SECRET)?;
    let before_rotation = v.stored_keyring();
    assert_eq!(peek_header(&old)?.key_version, 1);
    assert_eq!(v.rotate_key()?, 2);
    assert_ne!(v.stored_keyring(), before_rotation);

    // Old objects stay readable until their version is retired.
    v.open_object(&old, PW, None)?;
    let moved = v.rewrap(&old)?;
    assert_eq!(peek_header(&moved)?.key_version, 2);
    assert_eq!(peek_header(&moved)?.object_id, peek_header(&old)?.object_id);
    let fresh = v.encrypt(PW, b"new")?;
    assert_eq!(peek_header(&fresh)?.key_version, 2);

    // Interrupted rotation: if the rotated keyring was never persisted, objects still under the
    // old version open with the old keyring. Objects already under the new one do not, so the
    // keyring must be persisted before any object written under the new version.
    let stale = reopen(default_config()?, &before_rotation)?;
    stale.unlock(PASSPHRASE)?;
    stale.open_object(&old, PW, None)?;
    assert_eq!(
        kind(stale.open_object(&moved, PW, None)),
        Some(ErrorKind::IntegrityFailure)
    );

    assert_eq!(
        kind(v.retire_key(2)),
        Some(ErrorKind::InvalidArgument),
        "the current version"
    );
    assert_eq!(
        kind(v.retire_key(9)),
        Some(ErrorKind::InvalidArgument),
        "an unknown version"
    );
    v.retire_key(1)?;
    assert_eq!(
        kind(v.open_object(&old, PW, None)),
        Some(ErrorKind::IntegrityFailure)
    );
    let h = v.open_object(&moved, PW, None)?;
    assert_eq!(v.with_plaintext(h, <[u8]>::to_vec)?, SECRET);

    // The persisted keyring carries the rotation and the retirement, and both the passphrase and
    // the recovery secret still open it.
    let reopened = reopen(default_config()?, &v.stored_keyring())?;
    reopened.unlock(PASSPHRASE)?;
    reopened.open_object(&moved, PW, None)?;
    assert!(reopened.open_object(&old, PW, None).is_err());
    reopened.quarantine("test")?;
    reopened.recover(new.recovery_secret.expose())?;
    Ok(())
}

#[test]
fn the_wrap_limit_forces_rotation() -> TestResult {
    let mut cfg = default_config()?;
    cfg.max_wraps_per_key = 2;
    let (new, _) = unlocked(cfg)?;
    let v = &new.vault;
    let first = v.encrypt(PW, SECRET)?;
    v.encrypt(PW, SECRET)?;
    assert_eq!(kind(v.encrypt(PW, SECRET)), Some(ErrorKind::ResourceLimit));
    v.rotate_key()?;
    v.rewrap(&first)?;
    v.encrypt(PW, SECRET)?;
    assert_eq!(kind(v.encrypt(PW, SECRET)), Some(ErrorKind::ResourceLimit));
    Ok(())
}

#[test]
fn concurrent_use_and_sealing_never_expose_a_cleared_secret() -> TestResult {
    let (new, _) = unlocked(default_config()?)?;
    let vault = Arc::new(new.vault);
    let stored = vault.encrypt(PW, SECRET)?;
    let h = vault.open_object(&stored, PW, None)?;
    let stop = Arc::new(AtomicBool::new(false));
    let started = Arc::new(AtomicU32::new(0));
    let readers: Vec<_> = (0..4)
        .map(|_| {
            let vault = Arc::clone(&vault);
            let stop = Arc::clone(&stop);
            let started = Arc::clone(&started);
            std::thread::spawn(move || {
                let mut ok = 0u32;
                while !stop.load(Ordering::SeqCst) {
                    match vault.with_plaintext(h, <[u8]>::to_vec) {
                        Ok(p) => {
                            assert_eq!(p, SECRET);
                            ok += 1;
                            started.fetch_add(1, Ordering::SeqCst);
                        }
                        Err(e) => {
                            assert!(
                                matches!(
                                    e.kind(),
                                    ErrorKind::InvalidState | ErrorKind::HandleInvalid
                                ),
                                "{e}"
                            );
                            break;
                        }
                    }
                }
                ok
            })
        })
        .collect();
    // Seal only once the readers have really read; the bound only ends a hang.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while started.load(Ordering::SeqCst) == 0 && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    vault.lock()?;
    stop.store(true, Ordering::SeqCst);
    let mut reads = 0u32;
    for r in readers {
        reads += r.join().map_err(|_| "reader panicked")?;
    }
    assert!(reads > 0, "the readers ran before the seal");
    assert_eq!(vault.live_handles(), 0);
    assert_eq!(
        kind(vault.with_plaintext(h, <[u8]>::to_vec)),
        Some(ErrorKind::InvalidState)
    );
    Ok(())
}

/// A runtime whose byte budget the test controls.
fn budget_memory() -> SensitiveMemory {
    SensitiveMemory::new(MemoryConfig {
        max_sensitive_bytes: BUDGET,
        max_buffers: 4096,
        lock: LockRequirement::BestEffort,
        buffers: asr_memory::BufferKind::Heap,
    })
}

const BUDGET: usize = 1 << 20;

/// Take all the budget but `leave` bytes, so the next allocations hit the limit.
fn squeeze(memory: &SensitiveMemory, leave: usize) -> asr_core::Result<asr_memory::SecretBuf> {
    let live = memory.stats().live_bytes;
    memory.alloc(BUDGET.saturating_sub(live).saturating_sub(leave))
}

#[test]
fn a_failed_rotation_changes_nothing() -> TestResult {
    let mem = budget_memory();
    let new = Vault::create(default_config()?, mem.clone(), sink(), PASSPHRASE)?;
    let v = &new.vault;
    v.unlock(PASSPHRASE)?;
    let before = v.stored_keyring();
    // 32 bytes for the new key fit; the 78-byte body of a two-key keyring does not.
    let hog = squeeze(&mem, 40)?;
    assert_eq!(kind(v.rotate_key()), Some(ErrorKind::ResourceLimit));
    assert_eq!(v.stored_keyring(), before, "stored keyring unchanged");
    drop(hog);
    let obj = v.encrypt(PW, SECRET)?;
    assert_eq!(peek_header(&obj)?.key_version, 1, "still the old key");
    // And a later rotation works and is what gets stored.
    assert_eq!(v.rotate_key()?, 2);
    assert_ne!(v.stored_keyring(), before);
    let again = v.encrypt(PW, SECRET)?;
    assert_eq!(peek_header(&again)?.key_version, 2);
    // The stored form reopens to the same state.
    let reopened = Vault::open(default_config()?, memory(), sink(), &v.stored_keyring())?;
    reopened.unlock(PASSPHRASE)?;
    let h = reopened.open_object(&again, PW, None)?;
    assert_eq!(reopened.with_plaintext(h, <[u8]>::to_vec)?, SECRET);
    Ok(())
}

#[test]
fn a_failed_retirement_changes_nothing() -> TestResult {
    let mem = budget_memory();
    let new = Vault::create(default_config()?, mem.clone(), sink(), PASSPHRASE)?;
    let v = &new.vault;
    v.unlock(PASSPHRASE)?;
    let old = v.encrypt(PW, SECRET)?;
    v.rotate_key()?;
    let before = v.stored_keyring();
    // The one-key body is 42 bytes; leave 10.
    let hog = squeeze(&mem, 10)?;
    assert_eq!(kind(v.retire_key(1)), Some(ErrorKind::ResourceLimit));
    assert_eq!(v.stored_keyring(), before);
    drop(hog);
    // Version 1 is still held: the old object still opens.
    let h = v.open_object(&old, PW, None)?;
    assert_eq!(v.with_plaintext(h, <[u8]>::to_vec)?, SECRET);
    Ok(())
}

fn dearer_config() -> asr_core::Result<VaultConfig> {
    let mut cfg = default_config()?;
    cfg.kdf.iterations += 1;
    Ok(cfg)
}

#[test]
fn a_stronger_policy_cost_opens_older_vaults_and_upgrades_them_on_unlock() -> TestResult {
    let (new, _) = create(default_config()?)?;
    let old_stored = new.vault.stored_keyring();
    let dear = dearer_config()?;
    // The policy now asks for more than the keyring has: it opens, at its old cost.
    let v = reopen(dear.clone(), &old_stored)?;
    assert_eq!(v.state(), State::Sealed);
    v.unlock(PASSPHRASE)?;
    let upgraded = v.stored_keyring();
    assert_ne!(upgraded, old_stored, "the passphrase slot was re-wrapped");
    // The upgraded keyring opens under the new policy, and no longer under the old (it is dearer).
    let again = reopen(dear.clone(), &upgraded)?;
    again.unlock(PASSPHRASE)?;
    assert_eq!(
        again.stored_keyring(),
        upgraded,
        "nothing left to upgrade at the policy's cost"
    );
    assert_eq!(
        kind(reopen(default_config()?, &upgraded)),
        Some(ErrorKind::PolicyViolation)
    );
    // The recovery secret still works on the upgraded keyring.
    again.quarantine("test")?;
    again.recover(new.recovery_secret.expose())?;
    Ok(())
}

#[test]
fn a_stored_cost_outside_the_policy_range_is_refused() -> TestResult {
    let (new, _) = create(dearer_config()?)?;
    let stored = new.vault.stored_keyring();
    // Above the policy's cost.
    assert_eq!(
        kind(reopen(default_config()?, &stored)),
        Some(ErrorKind::PolicyViolation)
    );
    // Below the floor: patch the iteration count in the header (after magic, version, domain,
    // product and vault, then the memory field).
    let (product, vault) = ("password-manager".len(), "personal".len());
    let at = 4 + 1 + 1 + 1 + product + 1 + vault + 4;
    let mut weak = stored.clone();
    weak.get_mut(at..at + 4)
        .ok_or("header too short")?
        .copy_from_slice(&1u32.to_be_bytes());
    assert_eq!(
        kind(reopen(dearer_config()?, &weak)),
        Some(ErrorKind::PolicyViolation)
    );
    Ok(())
}

fn config_at(memory_kib: u32, iterations: u32, parallelism: u32) -> asr_core::Result<VaultConfig> {
    let mut cfg = default_config()?;
    cfg.kdf = Argon2idParams {
        memory_kib,
        iterations,
        parallelism,
    };
    Ok(cfg)
}

const MIB: u32 = 1024;

#[test]
fn a_mixed_cost_change_that_costs_no_more_to_unlock_opens_and_upgrades() -> TestResult {
    // The policy trades passes for memory: (64 MiB, t=4) becomes (128 MiB, t=3). Memory times
    // passes goes from 256 to 384 MiB-passes and memory from 64 to 128 MiB, so the old keyring
    // costs less to unlock in both. It must open, not lock the vault out.
    let (new, _) = create(config_at(64 * MIB, 4, 1)?)?;
    let old_stored = new.vault.stored_keyring();
    let policy = config_at(128 * MIB, 3, 1)?;
    let v = reopen(policy.clone(), &old_stored)?;
    assert_eq!(v.state(), State::Sealed);
    v.unlock(PASSPHRASE)?;
    assert_eq!(v.state(), State::Operational);
    let upgraded = v.stored_keyring();
    assert_ne!(upgraded, old_stored, "re-wrapped at the policy's cost");
    // At the policy's cost now: another vault under it has nothing left to upgrade.
    let again = reopen(policy, &upgraded)?;
    again.unlock(PASSPHRASE)?;
    assert_eq!(again.stored_keyring(), upgraded);
    Ok(())
}

#[test]
fn a_stored_cost_differing_only_in_parallelism_opens_and_upgrades() -> TestResult {
    // Parallelism changes neither the peak memory nor the time (the lanes run one after another),
    // so it is not compared. The next unlock still moves the keyring to the policy's cost.
    let (new, _) = create(config_at(64 * MIB, 3, 2)?)?;
    let old_stored = new.vault.stored_keyring();
    let policy = default_config()?;
    let v = reopen(policy.clone(), &old_stored)?;
    v.unlock(PASSPHRASE)?;
    let upgraded = v.stored_keyring();
    assert_ne!(upgraded, old_stored);
    let again = reopen(policy, &upgraded)?;
    again.unlock(PASSPHRASE)?;
    assert_eq!(again.stored_keyring(), upgraded, "now at the policy's cost");
    Ok(())
}

#[test]
fn a_stored_cost_above_the_policys_memory_or_work_is_refused() -> TestResult {
    // More memory than the policy, though fewer passes: memory times passes is within the
    // policy's (384 against 512), but one unlock would allocate more than the policy allows.
    let (more_memory, _) = create(config_at(128 * MIB, 3, 1)?)?;
    assert_eq!(
        kind(reopen(
            config_at(64 * MIB, 8, 1)?,
            &more_memory.vault.stored_keyring()
        )),
        Some(ErrorKind::PolicyViolation)
    );
    // Memory within the policy's, but memory times passes above it (512 against 384).
    let (more_work, _) = create(config_at(64 * MIB, 8, 1)?)?;
    assert_eq!(
        kind(reopen(
            config_at(128 * MIB, 3, 1)?,
            &more_work.vault.stored_keyring()
        )),
        Some(ErrorKind::PolicyViolation)
    );
    Ok(())
}

#[test]
fn the_recovery_secret_resets_a_forgotten_passphrase() -> TestResult {
    let (new, _) = unlocked(default_config()?)?;
    let v = &new.vault;
    let obj = v.encrypt(PW, SECRET)?;
    v.lock()?;
    // A wrong recovery secret counts like a wrong passphrase.
    assert_eq!(
        kind(v.reset_passphrase(&[0u8; RECOVERY_SECRET_LEN], b"new passphrase")),
        Some(ErrorKind::AuthenticationFailed)
    );
    assert_eq!(v.state(), State::Sealed);
    v.reset_passphrase(new.recovery_secret.expose(), b"new passphrase")?;
    assert_eq!(v.state(), State::Sealed);
    let stored = v.stored_keyring();
    // After a restart, only the new passphrase opens it, and the objects are still readable.
    let reopened = reopen(default_config()?, &stored)?;
    assert_eq!(
        kind(reopened.unlock(PASSPHRASE)),
        Some(ErrorKind::AuthenticationFailed)
    );
    reopened.unlock(b"new passphrase")?;
    let h = reopened.open_object(&obj, PW, None)?;
    assert_eq!(reopened.with_plaintext(h, <[u8]>::to_vec)?, SECRET);
    // The recovery slot is as it was: the same secret still recovers, and resets again.
    reopened.quarantine("test")?;
    reopened.reset_passphrase(new.recovery_secret.expose(), b"third passphrase")?;
    assert_eq!(reopened.state(), State::Sealed);
    reopened.unlock(b"third passphrase")?;
    Ok(())
}

#[test]
fn a_wrong_recovery_secret_counts_toward_quarantine_and_quarantine_still_resets() -> TestResult {
    let (new, _) = create(default_config()?)?;
    let v = &new.vault;
    for attempt in 1..=3 {
        assert_eq!(
            kind(v.reset_passphrase(&[1u8; RECOVERY_SECRET_LEN], b"x")),
            Some(ErrorKind::AuthenticationFailed)
        );
        let expected = if attempt < 3 {
            State::Sealed
        } else {
            State::Quarantined
        };
        assert_eq!(v.state(), expected, "attempt {attempt}");
    }
    // Quarantined: a wrong secret is refused without more counting, the right one resets.
    assert_eq!(
        kind(v.reset_passphrase(&[1u8; RECOVERY_SECRET_LEN], b"x")),
        Some(ErrorKind::AuthenticationFailed)
    );
    assert_eq!(v.state(), State::Quarantined);
    v.reset_passphrase(new.recovery_secret.expose(), b"fresh start")?;
    assert_eq!(v.state(), State::Sealed);
    v.unlock(b"fresh start")?;
    // An operational vault cannot be reset.
    assert_eq!(
        kind(v.reset_passphrase(new.recovery_secret.expose(), b"y")),
        Some(ErrorKind::InvalidState)
    );
    Ok(())
}

#[test]
fn reaching_the_failure_limit_leaves_no_room_for_an_extra_guess() -> TestResult {
    let (new, sink) = create(default_config()?)?;
    let v = &new.vault;
    let base = sink.events().len();
    for _ in 0..3 {
        assert_eq!(
            kind(v.unlock(b"wrong passphrase")),
            Some(ErrorKind::AuthenticationFailed)
        );
    }
    assert_eq!(v.state(), State::Quarantined);
    let step = |from, to| (EventKind::StateChanged { from, to }, None);
    let failed = (
        EventKind::AuthenticationFailed,
        Some(ErrorKind::AuthenticationFailed),
    );
    let tail: Vec<_> = sink
        .events()
        .iter()
        .skip(base)
        .map(|e| (e.kind, e.error))
        .collect();
    // Each failed guess is judged once. The last one goes from AUTHENTICATING straight to
    // QUARANTINED: the vault is never SEALED after it, so no further guess can begin.
    assert_eq!(
        tail,
        [
            step(State::Sealed, State::Authenticating),
            failed,
            step(State::Authenticating, State::Sealed),
            step(State::Sealed, State::Authenticating),
            failed,
            step(State::Authenticating, State::Sealed),
            step(State::Sealed, State::Authenticating),
            failed,
            step(State::Authenticating, State::Quarantined),
        ]
    );
    // The right passphrase is refused now, and nothing is judged.
    assert_eq!(kind(v.unlock(PASSPHRASE)), Some(ErrorKind::InvalidState));
    assert_eq!(v.state(), State::Quarantined);
    let after: Vec<_> = sink
        .events()
        .iter()
        .skip(base + tail.len())
        .copied()
        .collect();
    assert!(
        after.iter().all(|e| e.kind
            == EventKind::TransitionRefused {
                state: State::Quarantined
            }),
        "{after:?}"
    );
    assert!(!after.is_empty());
    Ok(())
}

#[test]
fn sessions_expire_when_only_the_wall_clock_saw_the_time_pass() -> TestResult {
    // A suspended machine: the monotonic clock stood still, the wall clock moved on.
    let mut cfg = default_config()?;
    cfg.idle_timeout = Duration::from_secs(600);
    cfg.max_session = Duration::from_secs(3_600);
    let (new, _) = unlocked(cfg.clone())?;
    let v = &new.vault;
    let stored = v.encrypt(PW, SECRET)?;
    v.advance_wall_clock_for_tests(Duration::from_secs(300));
    assert!(!v.enforce_expiry()?, "inside the idle limit");
    v.advance_wall_clock_for_tests(Duration::from_secs(400));
    assert_eq!(kind(v.encrypt(PW, SECRET)), Some(ErrorKind::InvalidState));
    assert_eq!(v.state(), State::Sealed);
    // The maximum session ends the session whatever the activity. Keep using it in wall-clock
    // steps of 500 s (each below the 600 s idle limit, so the idle timer never fires): after 7
    // steps (3 500 s) the session is still inside its 3 600 s maximum, and the 8th step (4 000 s)
    // crosses it. Were `max_session` ignored, the 8th operation would succeed.
    v.unlock(PASSPHRASE)?;
    for step in 1..=7 {
        v.advance_wall_clock_for_tests(Duration::from_secs(500));
        v.open_object(&stored, PW, None)
            .map_err(|e| format!("step {step} ended early: {:?}", e.kind()))?;
    }
    assert_eq!(v.state(), State::Operational, "just inside the maximum");
    assert!(!v.enforce_expiry()?);
    v.advance_wall_clock_for_tests(Duration::from_secs(500));
    assert_eq!(
        kind(v.open_object(&stored, PW, None)),
        Some(ErrorKind::InvalidState)
    );
    assert_eq!(v.state(), State::Sealed);
    Ok(())
}

#[test]
fn only_the_vault_creates_non_exportable_signing_keys() -> TestResult {
    let (new, _) = unlocked(default_config()?)?;
    assert_eq!(
        kind(
            new.vault
                .encrypt(SecretClass::NonExportableSigningKey, &[7u8; 32])
        ),
        Some(ErrorKind::PolicyViolation)
    );
    new.vault.generate_signing_key()?;
    Ok(())
}

#[test]
fn rewrap_refuses_a_corrupted_object() -> TestResult {
    let (new, _) = unlocked(default_config()?)?;
    let v = &new.vault;
    let mut obj = v.encrypt(PW, SECRET)?;
    v.rotate_key()?;
    flip_last(&mut obj);
    assert_eq!(kind(v.rewrap(&obj)), Some(ErrorKind::IntegrityFailure));
    Ok(())
}

#[test]
fn only_the_vault_creates_non_exportable_keys_so_encrypt_refuses_both_classes() -> TestResult {
    let (new, _) = unlocked(default_config()?)?;
    assert_eq!(
        kind(
            new.vault
                .encrypt(SecretClass::NonExportableEncryptionKey, &[7u8; 32])
        ),
        Some(ErrorKind::PolicyViolation)
    );
    // The refusal does not spend a wrap or leave the vault unusable.
    new.vault.encrypt(PW, SECRET)?;
    Ok(())
}

#[test]
fn max_wraps_per_key_is_checked_when_the_vault_is_built() -> TestResult {
    let with = |wraps: u64| -> asr_core::Result<VaultConfig> {
        let mut cfg = default_config()?;
        cfg.max_wraps_per_key = wraps;
        Ok(cfg)
    };
    let (existing, _) = create(default_config()?)?;
    let stored = existing.vault.stored_keyring();
    // Zero would make every `encrypt` fail.
    assert_eq!(
        kind(Vault::create(with(0)?, memory(), sink(), PASSPHRASE)),
        Some(ErrorKind::InvalidArgument)
    );
    assert_eq!(
        kind(reopen(with(0)?, &stored)),
        Some(ErrorKind::InvalidArgument)
    );
    // 2^32 is the most the random-nonce bound allows.
    assert_eq!(asr_secrets::MAX_WRAPS_PER_KEY, 1 << 32);
    let (at_bound, _) = create(with(1 << 32)?)?;
    assert_eq!(at_bound.vault.state(), State::Sealed);
    reopen(with(1 << 32)?, &stored)?;
    // One more is refused.
    assert_eq!(
        kind(Vault::create(
            with((1 << 32) + 1)?,
            memory(),
            sink(),
            PASSPHRASE
        )),
        Some(ErrorKind::PolicyViolation)
    );
    assert_eq!(
        kind(reopen(with((1 << 32) + 1)?, &stored)),
        Some(ErrorKind::PolicyViolation)
    );
    Ok(())
}
