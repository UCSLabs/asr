// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! A vault kept in a folder, across restarts: what is written, in what order, and what a changed
//! or out-of-step folder does.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use asr_core::{ErrorKind, EventKind, Identifier, MemorySink, SecurityScope, State, TrustDomain};
use asr_crypto::hash::sha384;
use asr_crypto::kdf::Argon2idParams;
use asr_memory::{LockRequirement, MemoryConfig, SensitiveMemory};
use asr_secrets::{IntegrityResponse, SecretClass, VaultConfig};
use asr_storage::{FloorRecord, PolicyFloor, StateRecord, StoredVault};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PASSPHRASE: &[u8] = b"correct horse battery staple";
const WRONG: &[u8] = b"not the passphrase";
const PW: SecretClass = SecretClass::RecoverablePassword;

/// A folder of its own under the test target's temporary folder, removed when dropped.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let tag = u64::from_be_bytes(asr_crypto::random::array()?);
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{tag:016x}"));
        Ok(Self(path))
    }

    fn vault(&self) -> PathBuf {
        self.0.join("vault")
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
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

fn config_for(vault: &str) -> asr_core::Result<VaultConfig> {
    Ok(VaultConfig {
        scope: SecurityScope::new(
            TrustDomain::PersonalSecrets,
            Identifier::new("password-manager")?,
        ),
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

fn config() -> asr_core::Result<VaultConfig> {
    config_for("personal")
}

fn sink() -> Arc<MemorySink> {
    Arc::new(MemorySink::new(256))
}

fn open(dir: &Path, config: VaultConfig) -> asr_core::Result<StoredVault> {
    StoredVault::open(dir, config, memory(), sink())
}

fn kind<T>(r: asr_core::Result<T>) -> Option<ErrorKind> {
    r.err().map(|e| e.kind())
}

fn plaintext(v: &StoredVault, id: &[u8; 16]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let handle = v.open_object(id, PW)?;
    Ok(v.with_plaintext(handle, <[u8]>::to_vec)?)
}

fn record(dir: &Path) -> Result<StateRecord, Box<dyn std::error::Error>> {
    Ok(StateRecord::parse(&fs::read(dir.join("state"))?)?)
}

#[test]
fn a_vault_and_its_objects_survive_a_restart() -> TestResult {
    let folder = Folder::new("restart")?;
    let dir = folder.vault();
    let new = StoredVault::create(&dir, config()?, memory(), sink(), PASSPHRASE)?;
    assert_eq!(new.vault.state(), State::Sealed);
    assert_eq!(new.vault.generation(), 1);
    new.vault.unlock(PASSPHRASE)?;
    let first = new.vault.encrypt(PW, b"first secret")?;
    let second = new.vault.encrypt(PW, b"second secret")?;
    let mut ids = vec![first, second];
    ids.sort_unstable();
    assert_eq!(new.vault.object_ids()?, ids);
    drop(new);

    let v = open(&dir, config()?)?;
    assert_eq!(v.state(), State::Sealed);
    v.unlock(PASSPHRASE)?;
    assert_eq!(plaintext(&v, &first)?, b"first secret");
    assert_eq!(plaintext(&v, &second)?, b"second secret");
    Ok(())
}

#[test]
fn create_never_overwrites_and_open_needs_a_stored_vault() -> TestResult {
    let folder = Folder::new("create")?;
    let dir = folder.vault();
    assert_eq!(kind(open(&dir, config()?)), Some(ErrorKind::InvalidState));
    let new = StoredVault::create(&dir, config()?, memory(), sink(), PASSPHRASE)?;
    drop(new);
    let keyring = fs::read(dir.join("keyring"))?;
    assert_eq!(
        kind(StoredVault::create(
            &dir,
            config()?,
            memory(),
            sink(),
            b"other"
        )),
        Some(ErrorKind::InvalidState)
    );
    assert_eq!(fs::read(dir.join("keyring"))?, keyring, "untouched");
    // A keyring with no state record (creation stopped between the writes) opens as nothing.
    fs::rename(dir.join("state"), folder.0.join("state-aside"))?;
    assert_eq!(kind(open(&dir, config()?)), Some(ErrorKind::InvalidState));
    assert_eq!(
        kind(StoredVault::create(
            &dir,
            config()?,
            memory(),
            sink(),
            b"other"
        )),
        Some(ErrorKind::InvalidState)
    );
    Ok(())
}

#[test]
fn create_refuses_a_folder_that_still_holds_objects() -> TestResult {
    let folder = Folder::new("orphans")?;
    let dir = folder.vault();
    let new = StoredVault::create(&dir, config()?, memory(), sink(), PASSPHRASE)?;
    new.vault.unlock(PASSPHRASE)?;
    new.vault.encrypt(PW, b"of the old vault")?;
    drop(new);
    // Keyring and state gone, the old vault's objects left behind: no new vault over them.
    fs::remove_file(dir.join("keyring"))?;
    fs::remove_file(dir.join("state"))?;
    assert_eq!(
        kind(StoredVault::create(
            &dir,
            config()?,
            memory(),
            sink(),
            PASSPHRASE
        )),
        Some(ErrorKind::InvalidState)
    );
    assert!(!dir.join("keyring").exists(), "nothing written");
    Ok(())
}

#[test]
fn a_folder_is_open_once_at_a_time() -> TestResult {
    let folder = Folder::new("lock")?;
    let dir = folder.vault();
    let new = StoredVault::create(&dir, config()?, memory(), sink(), PASSPHRASE)?;
    // A second instance would count failures of its own: refused while the first is open.
    assert_eq!(kind(open(&dir, config()?)), Some(ErrorKind::InvalidState));
    drop(new);
    let v = open(&dir, config()?)?;
    assert_eq!(kind(open(&dir, config()?)), Some(ErrorKind::InvalidState));
    drop(v);
    open(&dir, config()?)?;
    Ok(())
}

#[test]
fn failures_and_quarantine_survive_a_restart() -> TestResult {
    let folder = Folder::new("failures")?;
    let dir = folder.vault();
    let new = StoredVault::create(&dir, config()?, memory(), sink(), PASSPHRASE)?;
    let recovery = new.recovery_secret.expose().to_vec();
    for _ in 0..2 {
        assert_eq!(
            kind(new.vault.unlock(WRONG)),
            Some(ErrorKind::AuthenticationFailed)
        );
    }
    drop(new);
    // Two failures were stored: one more reaches the limit of 3 after the restart.
    let v = open(&dir, config()?)?;
    assert_eq!(record(&dir)?.counters.failures, 2);
    assert_eq!(kind(v.unlock(WRONG)), Some(ErrorKind::AuthenticationFailed));
    assert_eq!(v.state(), State::Quarantined);
    drop(v);
    // The quarantine was stored: a restart does not lift it.
    let v = open(&dir, config()?)?;
    assert_eq!(v.state(), State::Quarantined);
    assert_eq!(kind(v.unlock(PASSPHRASE)), Some(ErrorKind::InvalidState));
    v.recover(&recovery)?;
    drop(v);
    let v = open(&dir, config()?)?;
    assert_eq!(v.state(), State::Sealed);
    v.unlock(PASSPHRASE)?;
    assert_eq!(record(&dir)?.counters.failures, 0);
    Ok(())
}

#[test]
fn wrap_counts_survive_a_restart() -> TestResult {
    let folder = Folder::new("wraps")?;
    let dir = folder.vault();
    let mut cfg = config()?;
    cfg.max_wraps_per_key = 3;
    let new = StoredVault::create(&dir, cfg.clone(), memory(), sink(), PASSPHRASE)?;
    new.vault.unlock(PASSPHRASE)?;
    new.vault.encrypt(PW, b"one")?;
    new.vault.encrypt(PW, b"two")?;
    drop(new);
    let v = open(&dir, cfg)?;
    v.unlock(PASSPHRASE)?;
    v.encrypt(PW, b"three")?;
    assert_eq!(kind(v.encrypt(PW, b"four")), Some(ErrorKind::ResourceLimit));
    v.rotate_key()?;
    v.encrypt(PW, b"under version 2")?;
    Ok(())
}

#[test]
fn the_keyring_is_written_before_any_object_under_a_new_key() -> TestResult {
    let folder = Folder::new("order")?;
    let dir = folder.vault();
    let new = StoredVault::create(&dir, config()?, memory(), sink(), PASSPHRASE)?;
    new.vault.unlock(PASSPHRASE)?;
    let version = new.vault.rotate_key()?;
    assert_eq!(new.vault.generation(), 2);
    let id = new.vault.encrypt(PW, b"under the new key")?;
    drop(new);
    let v = open(&dir, config()?)?;
    v.unlock(PASSPHRASE)?;
    assert_eq!(v.current_key_version()?, version);
    assert_eq!(plaintext(&v, &id)?, b"under the new key");
    Ok(())
}

#[test]
fn a_key_version_in_use_is_not_retired() -> TestResult {
    let folder = Folder::new("retire")?;
    let dir = folder.vault();
    let new = StoredVault::create(&dir, config()?, memory(), sink(), PASSPHRASE)?;
    let v = &new.vault;
    v.unlock(PASSPHRASE)?;
    let old = v.encrypt(PW, b"old")?;
    let version = v.rotate_key()?;
    let new_id = v.encrypt(PW, b"new")?;
    assert_eq!(kind(v.retire_key(1)), Some(ErrorKind::InvalidState));
    assert_eq!(v.rewrap_all()?, 1);
    assert_eq!(v.rewrap_all()?, 0, "nothing left to move");
    v.retire_key(1)?;
    assert_eq!(
        kind(v.retire_key(version)),
        Some(ErrorKind::InvalidArgument)
    );
    drop(new);
    let v = open(&dir, config()?)?;
    v.unlock(PASSPHRASE)?;
    assert_eq!(plaintext(&v, &old)?, b"old");
    assert_eq!(plaintext(&v, &new_id)?, b"new");
    // The retirement was stored: the reopened keyring no longer holds version 1.
    assert_eq!(kind(v.retire_key(1)), Some(ErrorKind::InvalidArgument));
    Ok(())
}

#[test]
fn an_object_that_cannot_be_read_stops_a_retirement() -> TestResult {
    let folder = Folder::new("retire-damaged")?;
    let dir = folder.vault();
    let events = Arc::new(MemorySink::new(64));
    let mut cfg = config()?;
    cfg.on_integrity_failure = IntegrityResponse::Seal;
    let new = StoredVault::create(&dir, cfg, memory(), events.clone(), PASSPHRASE)?;
    let v = &new.vault;
    v.unlock(PASSPHRASE)?;
    let a = v.encrypt(PW, b"a")?;
    let b = v.encrypt(PW, b"b")?;
    v.rotate_key()?;
    v.rewrap_all()?;
    let objects = dir.join("objects");
    let name = |id: &[u8; 16]| {
        let hex: String = id.iter().map(|x| format!("{x:02x}")).collect();
        objects.join(format!("{hex}.asro"))
    };
    // A malformed object: its own error, and version 1 is kept.
    let kept = fs::read(name(&a))?;
    fs::write(name(&a), b"not an object")?;
    assert_eq!(kind(v.retire_key(1)), Some(ErrorKind::UnsupportedFormat));
    // An object copied over another's name: an integrity failure, answered as the policy says.
    fs::write(name(&a), &kept)?;
    fs::copy(name(&a), name(&b))?;
    assert_eq!(kind(v.retire_key(1)), Some(ErrorKind::IntegrityFailure));
    assert_eq!(v.state(), State::Sealed);
    assert!(events.events().iter().any(|e| {
        e.kind == EventKind::IntegrityFailure && e.context == "object stored under another id"
    }));
    drop(new);
    let v = open(&dir, config()?)?;
    v.unlock(PASSPHRASE)?;
    assert_eq!(v.current_key_version()?, 2);
    assert_eq!(plaintext(&v, &a)?, b"a");
    // Version 1 was never retired: retiring it is still possible once the folder is sound.
    fs::remove_file(name(&b))?;
    v.retire_key(1)?;
    Ok(())
}

#[test]
fn an_object_opens_only_under_its_own_id() -> TestResult {
    let folder = Folder::new("ids")?;
    let dir = folder.vault();
    let new = StoredVault::create(&dir, config()?, memory(), sink(), PASSPHRASE)?;
    let v = &new.vault;
    v.unlock(PASSPHRASE)?;
    let a = v.encrypt(PW, b"a")?;
    let b = v.encrypt(PW, b"b")?;
    let objects = dir.join("objects");
    let name = |id: &[u8; 16]| {
        let hex: String = id.iter().map(|x| format!("{x:02x}")).collect();
        objects.join(format!("{hex}.asro"))
    };
    fs::copy(name(&a), name(&b))?;
    assert_eq!(
        kind(v.open_object(&b, PW)),
        Some(ErrorKind::IntegrityFailure)
    );
    assert_eq!(
        kind(v.open_object(&[0; 16], PW)),
        Some(ErrorKind::InvalidArgument)
    );
    assert_eq!(kind(v.rewrap_all()), Some(ErrorKind::IntegrityFailure));
    Ok(())
}

#[test]
fn a_keyring_out_of_step_with_its_record_is_refused() -> TestResult {
    let folder = Folder::new("rollback")?;
    let dir = folder.vault();
    let new = StoredVault::create(&dir, config()?, memory(), sink(), PASSPHRASE)?;
    let first = fs::read(dir.join("keyring"))?;
    new.vault.unlock(PASSPHRASE)?;
    new.vault.rotate_key()?;
    drop(new);
    // The keyring from before the rotation, restored on its own.
    fs::write(dir.join("keyring"), &first)?;
    let events = sink();
    assert_eq!(
        kind(StoredVault::open(&dir, config()?, memory(), events.clone())),
        Some(ErrorKind::IntegrityFailure)
    );
    assert!(events.events().iter().any(|e| {
        e.kind == EventKind::IntegrityFailure
            && e.context == "stored keyring does not match its state record"
    }));
    // Nor a missing one.
    fs::remove_file(dir.join("keyring"))?;
    assert_eq!(
        kind(open(&dir, config()?)),
        Some(ErrorKind::IntegrityFailure)
    );
    Ok(())
}

#[test]
fn a_stop_between_the_keyring_writes_opens_either_way() -> TestResult {
    let folder = Folder::new("crash")?;
    let dir = folder.vault();
    let new = StoredVault::create(&dir, config()?, memory(), sink(), PASSPHRASE)?;
    let old_keyring = fs::read(dir.join("keyring"))?;
    let old_record = record(&dir)?;
    new.vault.unlock(PASSPHRASE)?;
    new.vault.rotate_key()?;
    drop(new);
    let new_keyring = fs::read(dir.join("keyring"))?;

    // Stopped after the pending record and the keyring, before the commit: the new keyring.
    let mut pending = old_record.clone();
    pending.pending = Some(sha384(&new_keyring));
    fs::write(dir.join("state"), pending.encode()?)?;
    let v = open(&dir, config()?)?;
    assert_eq!(v.generation(), 2);
    let settled = record(&dir)?;
    assert_eq!(settled.keyring, sha384(&new_keyring));
    assert_eq!(settled.pending, None);
    v.unlock(PASSPHRASE)?;
    assert_eq!(v.current_key_version()?, 2);
    drop(v);

    // Stopped after the pending record, before the keyring: the old keyring.
    fs::write(dir.join("state"), pending.encode()?)?;
    fs::write(dir.join("keyring"), &old_keyring)?;
    let v = open(&dir, config()?)?;
    assert_eq!(v.generation(), 1);
    assert_eq!(record(&dir)?.pending, None);
    v.unlock(PASSPHRASE)?;
    assert_eq!(v.current_key_version()?, 1);
    Ok(())
}

#[test]
fn a_folder_of_another_vault_or_a_damaged_record_is_refused() -> TestResult {
    let folder = Folder::new("scope")?;
    let dir = folder.vault();
    drop(StoredVault::create(
        &dir,
        config()?,
        memory(),
        sink(),
        PASSPHRASE,
    )?);
    assert_eq!(
        kind(open(&dir, config_for("work")?)),
        Some(ErrorKind::IntegrityFailure)
    );
    let mut state = fs::read(dir.join("state"))?;
    if let Some(b) = state.get_mut(40) {
        *b ^= 1;
    }
    fs::write(dir.join("state"), &state)?;
    assert!(open(&dir, config()?).is_err());
    Ok(())
}

#[test]
fn a_reset_passphrase_is_written() -> TestResult {
    let folder = Folder::new("reset")?;
    let dir = folder.vault();
    let new = StoredVault::create(&dir, config()?, memory(), sink(), PASSPHRASE)?;
    new.vault
        .reset_passphrase(new.recovery_secret.expose(), b"a new passphrase")?;
    drop(new);
    let v = open(&dir, config()?)?;
    assert_eq!(
        kind(v.unlock(PASSPHRASE)),
        Some(ErrorKind::AuthenticationFailed)
    );
    v.unlock(b"a new passphrase")?;
    Ok(())
}

#[test]
fn a_reset_makes_a_new_keyring_key_on_disk() -> TestResult {
    let folder = Folder::new("reset-rekey")?;
    let dir = folder.vault();
    let new = StoredVault::create(&dir, config()?, memory(), sink(), PASSPHRASE)?;
    let before = fs::read(dir.join("keyring"))?;
    new.vault
        .reset_passphrase(new.recovery_secret.expose(), b"a new passphrase")?;
    let after = fs::read(dir.join("keyring"))?;
    // Both wraps are new (the keyring key changed), not only the passphrase's. The header (to the
    // end of its salt) is kept: the cost is the policy's, which did not change.
    let header = 4 + 1 + 1 + 1 + "password-manager".len() + 1 + "personal".len() + 12 + 16;
    assert_eq!(after.len(), before.len());
    assert_eq!(after.get(..header), before.get(..header));
    assert_ne!(
        after.get(header..header + 60),
        before.get(header..header + 60)
    );
    assert_ne!(
        after.get(header + 60..header + 120),
        before.get(header + 60..header + 120)
    );
    Ok(())
}

#[test]
fn a_new_recovery_secret_is_written() -> TestResult {
    let folder = Folder::new("recovery-change")?;
    let dir = folder.vault();
    let new = StoredVault::create(&dir, config()?, memory(), sink(), PASSPHRASE)?;
    let old = new.recovery_secret.expose().to_vec();
    let mut fresh = Vec::new();
    new.vault.change_recovery_secret(PASSPHRASE, |secret| {
        fresh.extend_from_slice(secret);
        Ok(())
    })?;
    drop(new);
    let v = open(&dir, config()?)?;
    v.quarantine("test")?;
    assert_eq!(kind(v.recover(&old)), Some(ErrorKind::AuthenticationFailed));
    v.recover(&fresh)?;
    v.unlock(PASSPHRASE)?;
    v.lock()?;

    // And by the recovery secret, with a new passphrase.
    let mut third = Vec::new();
    v.reset_passphrase_and_recovery_secret(&fresh, b"a new passphrase", |secret| {
        third.extend_from_slice(secret);
        Ok(())
    })?;
    drop(v);
    let v = open(&dir, config()?)?;
    assert_eq!(
        kind(v.unlock(PASSPHRASE)),
        Some(ErrorKind::AuthenticationFailed)
    );
    v.quarantine("test")?;
    assert_eq!(
        kind(v.recover(&fresh)),
        Some(ErrorKind::AuthenticationFailed)
    );
    v.recover(&third)?;
    v.unlock(b"a new passphrase")?;
    Ok(())
}

#[test]
fn a_new_recovery_secret_not_taken_writes_nothing() -> TestResult {
    let folder = Folder::new("recovery-refused")?;
    let dir = folder.vault();
    let new = StoredVault::create(&dir, config()?, memory(), sink(), PASSPHRASE)?;
    let before = fs::read(dir.join("keyring"))?;
    let state = fs::read(dir.join("state"))?;
    let refused = new.vault.change_recovery_secret(PASSPHRASE, |_| {
        Err(asr_core::Error::new(ErrorKind::Platform, "not kept"))
    });
    assert_eq!(kind(refused), Some(ErrorKind::Platform));
    assert_eq!(fs::read(dir.join("keyring"))?, before);
    assert_eq!(fs::read(dir.join("state"))?, state);
    Ok(())
}

#[test]
fn signing_keys_are_stored_and_used_by_id() -> TestResult {
    let folder = Folder::new("sign")?;
    let dir = folder.vault();
    let new = StoredVault::create(&dir, config()?, memory(), sink(), PASSPHRASE)?;
    new.vault.unlock(PASSPHRASE)?;
    let (id, public) = new.vault.generate_signing_key()?;
    drop(new);
    let v = open(&dir, config()?)?;
    v.unlock(PASSPHRASE)?;
    let handle = v.open_object(&id, SecretClass::NonExportableSigningKey)?;
    let context = asr_crypto::sign::SignatureContext::new(b"asr-test/storage")?;
    let signature = v.sign(handle, b"message", context)?;
    public.verify(b"message", context, &signature)?;
    Ok(())
}

#[test]
fn leftover_temporary_files_are_ignored() -> TestResult {
    let folder = Folder::new("temp")?;
    let dir = folder.vault();
    let new = StoredVault::create(&dir, config()?, memory(), sink(), PASSPHRASE)?;
    new.vault.unlock(PASSPHRASE)?;
    let id = new.vault.encrypt(PW, b"kept")?;
    fs::write(dir.join("objects").join(".x.asro.0123.tmp"), b"junk")?;
    fs::write(dir.join("objects").join("notes.txt"), b"junk")?;
    assert_eq!(new.vault.object_ids()?, vec![id]);
    assert_eq!(new.vault.rewrap_all()?, 0);
    Ok(())
}

/// The name of the temporary file a write of `name` makes.
fn temporary(name: &str) -> String {
    format!(".{name}.0123456789abcdef.tmp")
}

/// What a stopped write left is removed when the vault is opened, and nothing else is.
#[test]
fn an_unfinished_write_is_removed_when_the_vault_is_opened() -> TestResult {
    let folder = Folder::new("unfinished-open")?;
    let dir = folder.vault();
    let new = StoredVault::create(&dir, config()?, memory(), sink(), PASSPHRASE)?;
    new.vault.unlock(PASSPHRASE)?;
    let id = new.vault.encrypt(PW, b"kept")?;
    drop(new);
    let object = format!("{}.asro", "ab".repeat(16));
    let gone = [
        dir.join(temporary("keyring")),
        dir.join(temporary("state")),
        dir.join("objects").join(temporary(&object)),
    ];
    let kept = [
        dir.join("keyring.bak"),
        dir.join(".keyring.0123.tmp"),
        dir.join(temporary("notes")),
        dir.join(temporary(&object)),
        dir.join("objects").join(temporary("keyring")),
        dir.join("objects").join(".x.asro.0123456789abcdef.tmp"),
    ];
    for path in gone.iter().chain(&kept) {
        fs::copy(dir.join("keyring"), path)?;
    }
    // Not a file, so not a write of ASR's.
    fs::create_dir(dir.join(".keyring.fedcba9876543210.tmp"))?;
    let events = sink();
    let v = StoredVault::open(&dir, config()?, memory(), events.clone())?;
    for path in &gone {
        assert!(!path.exists(), "{}", path.display());
    }
    for path in &kept {
        assert!(path.exists(), "{}", path.display());
    }
    assert!(dir.join(".keyring.fedcba9876543210.tmp").is_dir());
    assert!(
        !events
            .events()
            .iter()
            .any(|e| e.kind == EventKind::OperationRefused)
    );
    v.unlock(PASSPHRASE)?;
    assert_eq!(plaintext(&v, &id)?, b"kept");
    Ok(())
}

/// Once a credential or a key is taken away, no keyring that still holds it is left in
/// the folder.
#[test]
fn an_unfinished_write_is_removed_before_a_credential_or_key_is_taken_away() -> TestResult {
    let folder = Folder::new("unfinished-revoke")?;
    let dir = folder.vault();
    let left = dir.join(temporary("keyring"));
    let leave = || fs::copy(dir.join("keyring"), &left);
    let new = StoredVault::create(&dir, config()?, memory(), sink(), PASSPHRASE)?;
    let v = &new.vault;
    let mut recovery = new.recovery_secret.expose().to_vec();

    leave()?;
    v.reset_passphrase(&recovery, b"second")?;
    assert!(!left.exists(), "reset_passphrase");

    leave()?;
    let mut next = Vec::new();
    v.change_recovery_secret(b"second", |secret| {
        next = secret.to_vec();
        Ok(())
    })?;
    assert!(!left.exists(), "change_recovery_secret");
    recovery = next;

    leave()?;
    v.reset_passphrase_and_recovery_secret(&recovery, b"third", |_| Ok(()))?;
    assert!(!left.exists(), "reset_passphrase_and_recovery_secret");

    v.unlock(b"third")?;
    let old = v.current_key_version()?;
    v.rotate_key()?;
    leave()?;
    v.retire_key(old)?;
    assert!(!left.exists(), "retire_key");
    Ok(())
}

/// Write a line to the log, for a test that did not run or not all of it, with the test's name. Not
/// `eprintln!`: the test harness keeps to itself what a passing test prints that way.
#[cfg(unix)]
fn to_log(line: &str) {
    use std::io::Write as _;
    let test = std::thread::current();
    let test = test.name().unwrap_or("a test");
    let _written = writeln!(std::io::stderr().lock(), "{line} ({test})");
}

/// A leftover that cannot be removed stops a credential change before anything changes,
/// and is reported when the vault is opened.
#[cfg(unix)]
#[test]
fn an_unfinished_write_that_cannot_be_removed_is_never_passed_over() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let folder = Folder::new("unfinished-stuck")?;
    let dir = folder.vault();
    let objects = dir.join("objects");
    let new = StoredVault::create(&dir, config()?, memory(), sink(), PASSPHRASE)?;
    let left = objects.join(temporary(&format!("{}.asro", "ab".repeat(16))));
    fs::write(&left, b"left")?;
    let mode = |mode: u32| fs::set_permissions(&objects, fs::Permissions::from_mode(mode));
    mode(0o500)?;
    if fs::write(objects.join("probe"), b"").is_ok() {
        mode(0o700)?;
        to_log("SKIPPED: this user may write anywhere (root?)");
        return Ok(());
    }
    let before = fs::read(dir.join("keyring"))?;
    let refused = kind(
        new.vault
            .reset_passphrase(new.recovery_secret.expose(), b"a new passphrase"),
    );
    drop(new);
    let events = sink();
    let opened = StoredVault::open(&dir, config()?, memory(), events.clone());
    // Before any assertion, so that the folder can be removed whatever fails.
    mode(0o700)?;
    assert_eq!(refused, Some(ErrorKind::Platform));
    assert_eq!(fs::read(dir.join("keyring"))?, before);
    opened?.unlock(PASSPHRASE)?;
    assert!(events.events().iter().any(|e| {
        e.kind == EventKind::OperationRefused
            && e.error == Some(ErrorKind::Platform)
            && e.context == "unfinished write not removed"
    }));
    assert!(left.exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn files_and_folders_are_owner_only() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let folder = Folder::new("modes")?;
    let dir = folder.vault();
    let new = StoredVault::create(&dir, config()?, memory(), sink(), PASSPHRASE)?;
    new.vault.unlock(PASSPHRASE)?;
    let id = new.vault.encrypt(PW, b"x")?;
    let mode =
        |p: PathBuf| -> std::io::Result<u32> { Ok(fs::metadata(p)?.permissions().mode() & 0o777) };
    assert_eq!(mode(dir.clone())?, 0o700);
    assert_eq!(mode(dir.join("objects"))?, 0o700);
    for name in ["keyring", "state", "lock"] {
        assert_eq!(mode(dir.join(name))?, 0o600, "{name}");
    }
    let hex: String = id.iter().map(|x| format!("{x:02x}")).collect();
    assert_eq!(
        mode(dir.join("objects").join(format!("{hex}.asro")))?,
        0o600
    );
    Ok(())
}

#[test]
fn the_policy_floor_only_rises() -> TestResult {
    let folder = Folder::new("floor")?;
    let dir = folder.0.join("policy");
    let product = Identifier::new("example-server")?;
    let policy = Identifier::new("example-server-production")?;
    assert_eq!(
        kind(PolicyFloor::open(&dir, &product, &policy)),
        Some(ErrorKind::InvalidState),
        "a missing floor is never 0"
    );
    let floor = PolicyFloor::create(&dir, &product, &policy)?;
    assert_eq!(floor.min_version()?, 0);
    assert_eq!(
        kind(PolicyFloor::create(&dir, &product, &policy)),
        Some(ErrorKind::InvalidState)
    );
    floor.record(5)?;
    floor.record(5)?;
    assert_eq!(kind(floor.record(4)), Some(ErrorKind::PolicyViolation));
    assert_eq!(floor.min_version()?, 5);

    // Another instance raised it meanwhile: this one cannot lower it.
    let other = PolicyFloor::open(&dir, &product, &policy)?;
    other.record(9)?;
    assert_eq!(floor.min_version()?, 9, "read again, not cached");
    assert_eq!(kind(floor.record(7)), Some(ErrorKind::PolicyViolation));
    drop(floor);
    let reopened = PolicyFloor::open(&dir, &product, &policy)?;
    assert_eq!(reopened.min_version()?, 9);

    // A floor for another product or policy is refused, even under the right file name.
    let foreign = FloorRecord {
        product: Identifier::new("other-server")?,
        policy: policy.clone(),
        floor: 0,
    };
    fs::write(
        dir.join("policy-example-server-production.floor"),
        foreign.encode()?,
    )?;
    assert_eq!(
        kind(PolicyFloor::open(&dir, &product, &policy)),
        Some(ErrorKind::IntegrityFailure)
    );
    assert_eq!(kind(reopened.record(10)), Some(ErrorKind::IntegrityFailure));
    Ok(())
}
