// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Golden fixtures: committed keyrings and committed objects that today's code must still open,
//! and the old ones it must keep refusing.
//!
//! The current formats are keyring version 4 (`keyring-v4.bin`) and object version 2
//! (`object-v2-*.bin`), both AES-256-GCM-SIV. The files in
//! `tests/fixtures/` were written by a version of the format and are never rewritten to make a
//! test pass. If one of the tests below fails, the keyring or object format changed in a way that
//! breaks stored data: either restore compatibility, or ship a new format version that keeps
//! reading (or deliberately refuses, with a test) the old one.
//!
//! `keyring-v4.bin` is `keyring-v3.bin` sealed again as version 4, which differs only in the version
//! byte and in the name that starts every label. It was made without ASR: Argon2id,
//! HKDF-SHA-384 and AES-256-GCM-SIV by Python and OpenSSL. The passphrase, the salt, the keyring key
//! and the vault keys are the same, so the object fixtures and `recovery-secret.bin`, written beside
//! the version 3 keyring, still go with it, and the objects show that nothing stored in an object
//! depends on the keyring's version.
//!
//! The older files are kept because their versions are refused on purpose: `keyring-v1.bin` and
//! `keyring-v2.bin` (AES-256-GCM; version 2 is version 1 after the recovery secret reset its
//! passphrase) and `object-v1-*.bin` (AES-256-GCM objects of the same vault), with
//! `recovery-secret-keyring-v1-v2.bin`, the recovery secret of both keyrings; `keyring-v3.bin`; and
//! `keyring-v3-before-2026-12-17.bin`, the same keyring before 2026-12-17, when what its body binds changed.
//! They were written by the code of their time, and no product stored a keyring in them, so they are
//! not read.
//! The fixtures hold no real secret; the passphrase and plaintexts below are public test values.
//!
//! Helpers return `Result` (the workspace's clippy floor allows `unwrap` only in `#[test]`
//! functions).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use asr_core::{ErrorKind, Identifier, MemorySink, SecurityScope, State, TrustDomain};
use asr_crypto::kdf::Argon2idParams;
use asr_memory::{LockRequirement, MemoryConfig, SensitiveMemory};
use asr_secrets::{IntegrityResponse, SecretClass, Vault, VaultConfig, peek_header};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Test only. Not a real passphrase.
const PASSPHRASE: &[u8] = b"asr golden fixture, test only";

/// The fixture objects (format version 2): file name, class, plaintext, the key version that
/// wrapped them.
const OBJECTS: [(&str, SecretClass, &[u8], u32); 4] = [
    (
        "object-v2-recoverable-password.bin",
        SecretClass::RecoverablePassword,
        b"golden-password-not-a-real-secret",
        1,
    ),
    (
        "object-v2-public-material.bin",
        SecretClass::PublicMaterial,
        b"golden public material, not secret",
        1,
    ),
    (
        "object-v2-totp-seed.bin",
        SecretClass::TotpSeed,
        b"golden-totp-seed-test-only-00000",
        1,
    ),
    (
        "object-v2-oauth-refresh-token.bin",
        SecretClass::OAuthRefreshToken,
        b"golden-refresh-token-after-rotation",
        2,
    ),
];

/// The committed keyring and the format version byte it must carry.
const KEYRING: (&str, u8) = ("keyring-v4.bin", 4);
const RECOVERY_FILE: &str = "recovery-secret.bin";

/// The length of the fixture keyrings' header: magic, version, domain, the two names, three cost
/// fields and the salt. The two 60-byte wraps follow it, then the body.
const HEADER_LEN: usize =
    4 + 1 + 1 + 1 + "golden-product".len() + 1 + "golden-vault".len() + 12 + 16;

/// The keyrings of the retired formats, the version byte each carries and the recovery secret that
/// opened it. Refused on purpose. Version 2 is version 1 after a passphrase reset, which keeps the
/// recovery secret; the secret of version 3 is the current keyring's too.
const OLD_KEYRINGS: [(&str, u8, &str); 4] = [
    ("keyring-v1.bin", 1, "recovery-secret-keyring-v1-v2.bin"),
    ("keyring-v2.bin", 2, "recovery-secret-keyring-v1-v2.bin"),
    ("keyring-v3-before-2026-12-17.bin", 3, RECOVERY_FILE),
    ("keyring-v3.bin", 3, RECOVERY_FILE),
];
/// The objects of the retired format (version 1) and the class each was stored as, refused on
/// purpose. A list of its own, not paired with [`OBJECTS`] by position: these four files are fixed
/// for good (version 1 can no longer be written), while a new current-format fixture needs no
/// version 1 counterpart.
const OLD_OBJECTS: [(&str, SecretClass); 4] = [
    (
        "object-v1-recoverable-password.bin",
        SecretClass::RecoverablePassword,
    ),
    ("object-v1-public-material.bin", SecretClass::PublicMaterial),
    ("object-v1-totp-seed.bin", SecretClass::TotpSeed),
    (
        "object-v1-oauth-refresh-token.bin",
        SecretClass::OAuthRefreshToken,
    ),
];

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn read(name: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(std::fs::read(fixture_path(name))?)
}

fn memory() -> SensitiveMemory {
    SensitiveMemory::new(MemoryConfig {
        max_sensitive_bytes: 1 << 20,
        max_buffers: 512,
        lock: LockRequirement::BestEffort,
        buffers: asr_memory::BufferKind::Heap,
    })
}

/// The configuration the fixtures were made under. The KDF cost is the policy floor, the lowest
/// the runtime accepts, so the test is fast.
fn config() -> asr_core::Result<VaultConfig> {
    Ok(VaultConfig {
        scope: SecurityScope::new(
            TrustDomain::PersonalSecrets,
            Identifier::new("golden-product")?,
        ),
        vault: Identifier::new("golden-vault")?,
        policy: Identifier::new("golden-policy")?,
        kdf: Argon2idParams::FLOOR,
        max_wraps_per_key: 1_000,
        auth_failure_limit: 3,
        idle_timeout: Duration::from_secs(3_600),
        max_session: Duration::from_secs(3_600),
        on_integrity_failure: IntegrityResponse::Reject,
    })
}

fn open_keyring(file: &str) -> Result<Vault, Box<dyn std::error::Error>> {
    let vault = Vault::open(
        config()?,
        memory(),
        Arc::new(MemorySink::new(64)),
        &read(file)?,
    )?;
    Ok(vault)
}

/// Write a new fixture, never over an existing one.
fn write_new(name: &str, bytes: &[u8]) -> TestResult {
    use std::io::Write;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(fixture_path(name))?
        .write_all(bytes)?;
    Ok(())
}

/// Writes a fresh keyring, recovery secret and objects. **Do not run this to make a failing test
/// pass.** The fixtures prove that data stored by an older release still opens; regenerating them
/// hides a break. It refuses to overwrite any file: for a deliberate new keyring or object format
/// version, keep the old fixtures (with the version in the name) as long as the old version is
/// still supported or must be refused on purpose, and write the new ones beside them. Rename the
/// fixtures it would overwrite first (`git mv`), then update the names, versions and the refusal
/// tests above.
///
/// `cargo test -p ucslabs-asr-secrets --test golden -- --ignored regenerate_fixtures`
#[test]
#[ignore = "writes new fixtures; only for a deliberate new format version"]
fn regenerate_fixtures() -> TestResult {
    let dir = fixture_path("");
    std::fs::create_dir_all(&dir)?;
    let new = Vault::create(
        config()?,
        memory(),
        Arc::new(MemorySink::new(64)),
        PASSPHRASE,
    )?;
    new.vault.unlock(PASSPHRASE)?;
    for (file, class, plaintext, version) in OBJECTS {
        if version == 2 {
            // Rotate once, before the objects of key version 2.
            if new.vault.rotate_key()? != 2 {
                return Err("unexpected key version after rotation".into());
            }
        }
        write_new(file, &new.vault.encrypt(class, plaintext)?)?;
    }
    write_new(KEYRING.0, &new.vault.stored_keyring())?;
    write_new(RECOVERY_FILE, new.recovery_secret.expose())?;
    Ok(())
}

#[test]
fn the_golden_keyring_carries_its_format_version() -> TestResult {
    let (file, version) = KEYRING;
    let bytes = read(file)?;
    assert_eq!(bytes.get(..4), Some(&b"ASRK"[..]), "{file}");
    assert_eq!(bytes.get(4), Some(&version), "{file}");
    Ok(())
}

#[test]
fn the_golden_keyring_unlocks_with_the_fixture_passphrase() -> TestResult {
    let vault = open_keyring(KEYRING.0)?;
    assert_eq!(vault.state(), State::Sealed);
    let before = vault.stored_keyring();
    vault.unlock(PASSPHRASE)?;
    assert_eq!(vault.state(), State::Operational);
    // Stored at the policy's cost already, so unlocking rewrites nothing.
    assert_eq!(vault.stored_keyring(), before);
    Ok(())
}

#[test]
fn the_golden_keyring_refuses_a_wrong_passphrase() -> TestResult {
    let vault = open_keyring(KEYRING.0)?;
    let err = vault.unlock(b"not the fixture passphrase").err();
    assert_eq!(err.map(|e| e.kind()), Some(ErrorKind::AuthenticationFailed));
    Ok(())
}

#[test]
fn the_golden_objects_still_have_their_headers() -> TestResult {
    let cfg = config()?;
    let mut ids = Vec::new();
    for (file, class, _, version) in OBJECTS {
        let bytes = read(file)?;
        assert_eq!(bytes.get(..4), Some(&b"ASRO"[..]), "{file}");
        assert_eq!(bytes.get(4), Some(&2), "{file}: object format version");
        let header = peek_header(&bytes)?;
        assert_eq!(header.class, class, "{file}");
        assert_eq!(header.domain, cfg.scope.domain(), "{file}");
        assert_eq!(&header.product, cfg.scope.product(), "{file}");
        assert_eq!(header.vault, cfg.vault, "{file}");
        assert_eq!(header.policy, cfg.policy, "{file}");
        assert_eq!(header.key_version, version, "{file}");
        ids.push(header.object_id);
    }
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), OBJECTS.len(), "object ids are distinct");
    Ok(())
}

#[test]
fn the_golden_objects_still_open_and_hold_their_plaintext() -> TestResult {
    let vault = open_keyring(KEYRING.0)?;
    vault.unlock(PASSPHRASE)?;
    for (file, class, plaintext, _) in OBJECTS {
        let stored = read(file)?;
        let handle = vault.open_object(&stored, class, None)?;
        let (described, id) = vault.describe(handle)?;
        assert_eq!(described, class, "{file}");
        assert_eq!(id, peek_header(&stored)?.object_id, "{file}");
        if class.releases_plaintext() {
            assert_eq!(
                vault.with_plaintext(handle, <[u8]>::to_vec)?,
                plaintext,
                "{file}"
            );
        } else {
            // Operation-only classes still open, and still refuse to release their plaintext.
            let err = vault.with_plaintext(handle, <[u8]>::to_vec).err();
            assert_eq!(
                err.map(|e| e.kind()),
                Some(ErrorKind::PolicyViolation),
                "{file}"
            );
        }
        vault.release(handle)?;
    }
    Ok(())
}

#[test]
fn a_golden_object_is_bound_to_its_class() -> TestResult {
    let vault = open_keyring(KEYRING.0)?;
    vault.unlock(PASSPHRASE)?;
    let stored = read(OBJECTS[0].0)?;
    let err = vault
        .open_object(&stored, SecretClass::TemporaryCredential, None)
        .err();
    assert_eq!(err.map(|e| e.kind()), Some(ErrorKind::IntegrityFailure));
    Ok(())
}

#[test]
fn the_golden_recovery_secret_still_recovers_the_keyring() -> TestResult {
    let vault = open_keyring(KEYRING.0)?;
    vault.unlock(PASSPHRASE)?;
    vault.quarantine("golden test")?;
    assert_eq!(vault.state(), State::Quarantined);
    vault.recover(&read(RECOVERY_FILE)?)?;
    assert_eq!(vault.state(), State::Sealed);
    vault.unlock(PASSPHRASE)?;
    let (file, class, plaintext, _) = OBJECTS[3];
    let handle = vault.open_object(&read(file)?, class, None)?;
    assert_eq!(vault.with_plaintext(handle, <[u8]>::to_vec)?, plaintext);
    Ok(())
}

#[test]
fn the_golden_recovery_secret_resets_the_passphrase() -> TestResult {
    let vault = open_keyring(KEYRING.0)?;
    vault.reset_passphrase(&read(RECOVERY_FILE)?, b"a new passphrase, test only")?;
    let stored = vault.stored_keyring();
    assert_eq!(stored.get(4), Some(&KEYRING.1));
    // A reset makes a new keyring key: both wraps are new, not only the
    // passphrase's.
    let golden = read(KEYRING.0)?;
    let (header, body) = (HEADER_LEN, HEADER_LEN + 120);
    assert_eq!(stored.get(..header), golden.get(..header));
    assert_ne!(
        stored.get(header..header + 60),
        golden.get(header..header + 60)
    );
    assert_ne!(stored.get(header + 60..body), golden.get(header + 60..body));
    // The recovery secret is kept.
    let recovered = Vault::open(config()?, memory(), Arc::new(MemorySink::new(64)), &stored)?;
    recovered.quarantine("golden test")?;
    recovered.recover(&read(RECOVERY_FILE)?)?;
    let reopened = Vault::open(config()?, memory(), Arc::new(MemorySink::new(64)), &stored)?;
    let err = reopened.unlock(PASSPHRASE).err();
    assert_eq!(err.map(|e| e.kind()), Some(ErrorKind::AuthenticationFailed));
    reopened.unlock(b"a new passphrase, test only")?;
    let (file, class, plaintext, _) = OBJECTS[0];
    let handle = reopened.open_object(&read(file)?, class, None)?;
    assert_eq!(reopened.with_plaintext(handle, <[u8]>::to_vec)?, plaintext);
    Ok(())
}

// The retired formats: refused on purpose, with the real
// bytes the code of their time wrote.

#[test]
fn the_old_keyrings_are_the_versions_they_say() -> TestResult {
    for (file, version, _) in OLD_KEYRINGS {
        let bytes = read(file)?;
        assert_eq!(bytes.get(..4), Some(&b"ASRK"[..]), "{file}");
        assert_eq!(bytes.get(4), Some(&version), "{file}");
    }
    Ok(())
}

#[test]
fn keyring_versions_1_to_3_are_refused_on_purpose() -> TestResult {
    for (file, ..) in OLD_KEYRINGS {
        let err = Vault::open(
            config()?,
            memory(),
            Arc::new(MemorySink::new(64)),
            &read(file)?,
        )
        .err()
        .ok_or("an old keyring was opened")?;
        assert_eq!(err.kind(), ErrorKind::UnsupportedFormat, "{file}");
        assert_eq!(err.context(), "keyring version", "{file}");
    }
    Ok(())
}

#[test]
fn an_old_keyring_does_not_pass_as_version_4() -> TestResult {
    // Setting the version byte to 4 gets an old keyring past the parser (the rest of the header is
    // the same), but its wraps were sealed over a header with another version byte and under
    // another label, and those of versions 1 and 2 are AES-256-GCM, not GCM-SIV: the right
    // passphrase does not open it.
    for (file, ..) in OLD_KEYRINGS {
        let mut bytes = read(file)?;
        *bytes.get_mut(4).ok_or("short keyring")? = KEYRING.1;
        let vault = Vault::open(config()?, memory(), Arc::new(MemorySink::new(64)), &bytes)?;
        let err = vault.unlock(PASSPHRASE).err();
        assert_eq!(
            err.map(|e| e.kind()),
            Some(ErrorKind::AuthenticationFailed),
            "{file}"
        );
    }
    Ok(())
}

#[test]
fn an_old_keyrings_own_recovery_secret_does_not_open_it_either() -> TestResult {
    // The recovery side of the test above. With the version byte set to 4 an old keyring gets past
    // the parser, and the secret that recovered it in its time (the committed bytes) still opens
    // nothing: the refusal does not depend on the credential being the wrong one.
    for (file, _, recovery) in OLD_KEYRINGS {
        let secret = read(recovery)?;
        // A damaged fixture would be refused for its length alone, and prove nothing.
        assert_eq!(secret.len(), asr_secrets::RECOVERY_SECRET_LEN, "{recovery}");
        let mut bytes = read(file)?;
        *bytes.get_mut(4).ok_or("short keyring")? = KEYRING.1;
        let vault = Vault::open(config()?, memory(), Arc::new(MemorySink::new(64)), &bytes)?;
        let err = vault
            .reset_passphrase(&secret, b"a new passphrase, test only")
            .err();
        assert_eq!(
            err.map(|e| e.kind()),
            Some(ErrorKind::AuthenticationFailed),
            "{file}"
        );
    }
    Ok(())
}

#[test]
fn object_version_1_is_refused_on_purpose() -> TestResult {
    let vault = open_keyring(KEYRING.0)?;
    vault.unlock(PASSPHRASE)?;
    for (file, class) in OLD_OBJECTS {
        let bytes = read(file)?;
        assert_eq!(bytes.get(..4), Some(&b"ASRO"[..]), "{file}");
        assert_eq!(bytes.get(4), Some(&1), "{file}");
        let err = peek_header(&bytes).err().ok_or("an old object parsed")?;
        assert_eq!(err.kind(), ErrorKind::UnsupportedFormat, "{file}");
        assert_eq!(err.context(), "object version", "{file}");
        let err = vault
            .open_object(&bytes, class, None)
            .err()
            .ok_or("an old object opened")?;
        assert_eq!(err.kind(), ErrorKind::UnsupportedFormat, "{file}");
        let err = vault
            .rewrap(&bytes)
            .err()
            .ok_or("an old object rewrapped")?;
        assert_eq!(err.kind(), ErrorKind::UnsupportedFormat, "{file}");
    }
    Ok(())
}
